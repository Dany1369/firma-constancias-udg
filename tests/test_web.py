"""Pruebas de la app web local (Flask test client)."""
import base64
import io
import json
import secrets
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "web"))

from app import create_app  # noqa: E402

PASS = secrets.token_urlsafe(18)
ALUMNO = dict(nombre="María López Pérez", codigo="221234567",
              carrera="Licenciatura en Ciberseguridad", promedio="92.5")


@pytest.fixture
def client(tmp_path):
    app = create_app(keys_dir=tmp_path / "keys")
    app.testing = True
    return app.test_client()


@pytest.fixture
def ready(client):
    r = client.post("/api/llaves", data={"passphrase": PASS, "confirmar": PASS})
    assert r.status_code == 200 and r.json["llaves"]
    return client


def emitir(c, **extra):
    return c.post("/api/emitir", data={**ALUMNO, "passphrase": PASS, **extra})


def verificar(c, pdf: bytes, env):
    sig = env if isinstance(env, bytes) else json.dumps(env).encode()
    return c.post("/api/verificar", data={
        "pdf": (io.BytesIO(pdf), "c.pdf"), "sig": (io.BytesIO(sig), "c.pdf.sig")},
        content_type="multipart/form-data")


def test_estado_sin_llaves(client):
    assert client.get("/api/estado").json == {"llaves": False}


def test_index_y_cabeceras_de_seguridad(client):
    r = client.get("/")
    assert r.status_code == 200 and b"Constancias" in r.data
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["Cache-Control"] == "no-store"


def test_keygen_rechaza_passphrase_corta_o_distinta(client):
    assert client.post("/api/llaves", data={"passphrase": "corta", "confirmar": "corta"}).status_code == 400
    assert client.post("/api/llaves", data={"passphrase": PASS, "confirmar": PASS + "x"}).status_code == 400


def test_keygen_no_sobrescribe(ready):
    assert ready.post("/api/llaves", data={"passphrase": PASS, "confirmar": PASS}).status_code == 409


def test_emitir_y_verificar_ok(ready):
    d = emitir(ready).json
    assert d["ok"] and d["firma"]["alg"] == "Ed25519"
    pdf = base64.b64decode(d["pdf_b64"])
    assert pdf.startswith(b"%PDF-")
    v = verificar(ready, pdf, d["firma"]).json
    assert v["valido"] is True and v["sha256_calculado"] == d["firma"]["doc_sha256"]


def test_emitir_passphrase_incorrecta_mensaje_generico(ready):
    r = emitir(ready, passphrase="esta-no-es-la-buena")
    assert r.status_code == 400 and r.json["mensaje"] == "No fue posible firmar el documento."


def test_emitir_valida_entradas(ready):
    assert emitir(ready, promedio="abc").status_code == 400
    assert emitir(ready, codigo="<script>").status_code == 400
    assert emitir(ready, nombre="x" * 200).status_code == 400


def test_verificar_rechaza_pdf_alterado(ready):
    d = emitir(ready).json
    pdf = bytearray(base64.b64decode(d["pdf_b64"]))
    pdf[300] ^= 0x01
    v = verificar(ready, bytes(pdf), d["firma"]).json
    assert v["valido"] is False and "firma" not in v


def test_verificar_rechaza_sig_corrupto(ready):
    pdf = base64.b64decode(emitir(ready).json["pdf_b64"])
    assert verificar(ready, pdf, b"no es json").json["valido"] is False


def test_firmar_pdf_subido_y_verificar(ready):
    pdf = (ROOT / "docs_prueba" / "constancia_alumno_A.pdf").read_bytes()
    r = ready.post("/api/firmar", data={"pdf": (io.BytesIO(pdf), "a.pdf"), "passphrase": PASS},
                   content_type="multipart/form-data")
    assert r.json["ok"]
    assert verificar(ready, pdf, r.json["firma"]).json["valido"] is True


def test_firmar_rechaza_no_pdf(ready):
    r = ready.post("/api/firmar", data={"pdf": (io.BytesIO(b"MZ\x90\x00"), "x.pdf"), "passphrase": PASS},
                   content_type="multipart/form-data")
    assert r.status_code == 400


def test_firma_de_otra_universidad_rechazada(ready, tmp_path):
    """Una firma hecha con otras llaves no valida contra la llave de esta app."""
    otra = create_app(keys_dir=tmp_path / "otra").test_client()
    otra.post("/api/llaves", data={"passphrase": PASS, "confirmar": PASS})
    d = emitir(otra).json
    v = verificar(ready, base64.b64decode(d["pdf_b64"]), d["firma"]).json
    assert v["valido"] is False


def test_descarga_llave_publica(ready):
    r = ready.get("/api/llave-publica")
    assert r.status_code == 200 and b"BEGIN PUBLIC KEY" in r.data


# --- Panel de pruebas en la interfaz ---------------------------------------
import pruebas  # noqa: E402  (web/ ya está en sys.path)

PANEL = {"X-Constancias-Panel": "1"}


def test_panel_pruebas_requiere_cabecera(client, monkeypatch):
    """Sin la cabecera propia (p. ej., un formulario de otro sitio) se bloquea."""
    llamado = []
    monkeypatch.setattr(pruebas, "ejecutar_suite", lambda: llamado.append(1) or {})
    assert client.post("/api/pruebas/suite").status_code == 403
    assert client.post("/api/pruebas/demo").status_code == 403
    r = client.post("/api/pruebas/suite", headers={**PANEL, "Origin": "https://sitio-malicioso.example"})
    assert r.status_code == 403
    assert llamado == []


def test_panel_pruebas_desactivable(client, monkeypatch):
    monkeypatch.setenv("CONSTANCIAS_PANEL_PRUEBAS", "0")
    assert client.get("/api/pruebas/estado").json == {"disponible": False}
    assert client.post("/api/pruebas/suite", headers=PANEL).status_code == 404


def test_panel_pruebas_una_a_la_vez(client):
    pruebas._lock.acquire()
    try:
        r = client.post("/api/pruebas/suite", headers=PANEL)
        assert r.status_code == 429
    finally:
        pruebas._lock.release()


def test_panel_pruebas_comandos_fijos(client, monkeypatch):
    """Los parámetros que envíe el usuario se ignoran; no hay shell."""
    capturado = {}

    def falso_run(cmd, **kw):
        capturado["cmd"], capturado["kw"] = cmd, kw
        raise OSError  # no ejecutar nada de verdad
    monkeypatch.setattr(pruebas.subprocess, "run", falso_run)
    monkeypatch.setattr(pruebas, "_last_run", 0.0)
    monkeypatch.setenv("CONSTANCIAS_PASSPHRASE", "no-debe-heredarse")
    r = client.post("/api/pruebas/suite", headers=PANEL,
                    data={"args": "; rm -rf /", "k": "x", "ruta": "../../etc"})
    assert r.status_code == 500 and r.json["mensaje"] == "No fue posible ejecutar las pruebas."
    cmd = capturado["cmd"]
    assert isinstance(cmd, tuple) and capturado["kw"]["shell"] is False
    assert cmd[1:9] == ("-m", "pytest", "tests", "-q", "-p", "no:cacheprovider", "-o", "addopts=")
    assert not any("rm -rf" in c or "etc" in c for c in cmd)
    assert "CONSTANCIAS_PASSPHRASE" not in capturado["kw"]["env"]


def test_panel_demo_de_ataque(client, monkeypatch):
    monkeypatch.setattr(pruebas, "_last_run", 0.0)
    d = client.post("/api/pruebas/demo", headers=PANEL).json
    assert d["ok"], f"La demo terminó con error: {d.get('error')}"
    assert d["nonce_repetido"] and d["llave_recuperada"] and d["falsificacion_aceptada"]
    assert d["r1"] == d["r2"] and d["d"].startswith("0x")
