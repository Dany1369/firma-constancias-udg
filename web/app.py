#!/usr/bin/env python3
"""
web/app.py — Aplicación web LOCAL para emitir, firmar y verificar constancias.

Toda la criptografía se delega en src/main_secure.py (librería `cryptography`).
Flask solo es la capa de presentación; no realiza operaciones criptográficas.

Medidas de seguridad de la capa web:
  * Escucha únicamente en 127.0.0.1 (no expuesta a la red).
  * La passphrase llega por POST, se usa y se descarta; nunca se registra.
  * No se guarda ningún PDF en el servidor: todo se procesa en memoria.
  * Tamaño máximo de carga (10 MB) y validación de cabecera %PDF-.
  * Cabeceras: CSP estricta, nosniff, no-referrer, no-store.
  * Respuestas de error genéricas (no revelan la causa del fallo).
  * Panel de pruebas: solo comandos fijos (ver web/pruebas.py), exige una
    cabecera propia (bloquea peticiones de otros sitios) y se desactiva con
    CONSTANCIAS_PANEL_PRUEBAS=0.

Uso:  python web/app.py [--puerto 5000] [--abrir]
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import secrets
import sys
import threading
import webbrowser
from datetime import date
from pathlib import Path

from flask import Flask, jsonify, render_template, request, send_file

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "docs_prueba"))

import main_secure as ms  # noqa: E402
from generar_pdfs import make_constancia  # noqa: E402

sys.path.insert(0, str(ROOT / "web"))
import pruebas  # noqa: E402  (ejecución controlada de pruebas y demo)

MAX_UPLOAD = 10 * 1024 * 1024
MIN_PASSPHRASE = 12
TEXT_RE = re.compile(r"^[\w\sÁÉÍÓÚÜÑáéíóúüñ.,'\-()]{1,80}$")
CODIGO_RE = re.compile(r"^[A-Za-z0-9\-]{3,20}$")

ERR_SIGN = "No fue posible firmar el documento."
ERR_INPUT = "Datos de entrada no válidos."
ERR_KEYGEN = "No fue posible generar las llaves."


def create_app(keys_dir: Path | None = None) -> Flask:
    keys_dir = Path(keys_dir or os.environ.get("CONSTANCIAS_KEYS_DIR", ROOT / "keys"))
    priv_path = keys_dir / "universidad_priv.pem"
    pub_path = keys_dir / "universidad_pub.pem"

    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD
    app.json.ensure_ascii = False

    # ------------------------------------------------------------ helpers ---
    def keys_exist() -> bool:
        return priv_path.exists() and pub_path.exists()

    def fail(msg: str, code: int = 400):
        return jsonify(ok=False, mensaje=msg), code

    def read_pdf_upload(field: str) -> bytes | None:
        f = request.files.get(field)
        if not f:
            return None
        data = f.read(MAX_UPLOAD + 1)
        if len(data) > MAX_UPLOAD or not data.startswith(b"%PDF-"):
            return None
        return data

    def sign_bytes(pdf: bytes, passphrase: str) -> dict:
        if not keys_exist() or not passphrase:
            raise ms.SigningError
        priv = ms.load_private_key(priv_path, passphrase.encode("utf-8"))
        return ms.make_envelope(ms.sha256_bytes(pdf), priv)

    # --------------------------------------------------------- seguridad ---
    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; frame-src 'self' blob:; object-src 'none'; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.errorhandler(413)
    def too_large(_):
        return fail("El archivo excede el tamaño permitido (10 MB).", 413)

    # ------------------------------------------------------------- vistas ---
    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/api/estado")
    def estado():
        if not keys_exist():
            return jsonify(llaves=False)
        try:
            pub = ms.load_public_key(pub_path)
        except ms.VerificationError:
            return jsonify(llaves=False)
        return jsonify(llaves=True, key_id=ms.key_fingerprint(pub),
                       alg=ms.SIG_ALG, hash=ms.HASH_ALG)

    @app.post("/api/llaves")
    def generar_llaves():
        if keys_exist():
            return fail("Ya existen llaves. Bórrelas manualmente de la carpeta keys/ para regenerarlas.", 409)
        p1 = request.form.get("passphrase", "")
        p2 = request.form.get("confirmar", "")
        if len(p1) < MIN_PASSPHRASE or p1 != p2:
            return fail(f"La passphrase debe tener al menos {MIN_PASSPHRASE} caracteres y coincidir.")
        try:
            ms.generate_keypair(priv_path, pub_path, p1.encode("utf-8"))
        except Exception:
            return fail(ERR_KEYGEN, 500)
        return estado()

    @app.get("/api/llave-publica")
    def llave_publica():
        if not pub_path.exists():
            return fail("Aún no hay llave pública.", 404)
        return send_file(pub_path, mimetype="application/x-pem-file",
                         as_attachment=True, download_name="universidad_pub.pem")

    @app.post("/api/emitir")
    def emitir():
        """Genera una constancia PDF a partir de un formulario y la firma."""
        nombre = request.form.get("nombre", "").strip()
        codigo = request.form.get("codigo", "").strip()
        carrera = request.form.get("carrera", "").strip()
        promedio = request.form.get("promedio", "").strip()
        try:
            prom = float(promedio)
            if not 0 <= prom <= 100:
                raise ValueError
        except ValueError:
            return fail(ERR_INPUT)
        if not (TEXT_RE.match(nombre) and TEXT_RE.match(carrera) and CODIGO_RE.match(codigo)):
            return fail(ERR_INPUT)
        if not keys_exist():
            return fail("Primero genere las llaves de la universidad (pestaña Llaves).", 409)

        key_id = ms.key_fingerprint(ms.load_public_key(pub_path))
        folio = f"UDG-{date.today():%Y}-{secrets.token_hex(4).upper()}"
        pdf = make_constancia(nombre, codigo, carrera, f"{prom:g}", folio, key_id)
        try:
            env = sign_bytes(pdf, request.form.get("passphrase", ""))
        except ms.SigningError:
            return fail(ERR_SIGN)
        return jsonify(ok=True, archivo=f"constancia_{folio}.pdf",
                       pdf_b64=base64.b64encode(pdf).decode("ascii"), firma=env)

    @app.post("/api/firmar")
    def firmar():
        """Firma un PDF existente subido por el usuario."""
        pdf = read_pdf_upload("pdf")
        if pdf is None:
            return fail("Debe subir un archivo PDF válido.")
        try:
            env = sign_bytes(pdf, request.form.get("passphrase", ""))
        except ms.SigningError:
            return fail(ERR_SIGN)
        return jsonify(ok=True, firma=env)

    @app.post("/api/verificar")
    def verificar():
        """Verifica PDF + .sig. Siempre responde 200 con un veredicto genérico."""
        invalid = jsonify(ok=True, valido=False, mensaje=ms.MSG_FAIL)
        pdf = read_pdf_upload("pdf")
        sig = request.files.get("sig")
        if pdf is None or sig is None or not pub_path.exists():
            return invalid
        try:
            env = json.loads(sig.read(64 * 1024).decode("utf-8"))
            pub = ms.load_public_key(pub_path)
            ms.verify_envelope(ms.sha256_bytes(pdf), env, pub)
        except (ValueError, UnicodeDecodeError, ms.VerificationError):
            return invalid
        return jsonify(ok=True, valido=True, mensaje=ms.MSG_OK, firma=env,
                       sha256_calculado=ms.sha256_bytes(pdf).hex())

    # ---------------------------------------------------- panel de pruebas ---
    PANEL_HEADER = "X-Constancias-Panel"

    def panel_guard():
        """
        Devuelve una respuesta de error si la petición no debe ejecutarse.
        * Panel desactivado → 404 (como si no existiera).
        * Falta la cabecera propia → 403. Un sitio externo no puede enviarla
          sin una verificación previa (preflight CORS) que esta app no
          autoriza, así que no puede disparar ejecuciones a escondidas.
        * Origin distinto al de la app → 403.
        """
        if not pruebas.habilitado():
            return fail("No disponible.", 404)
        if request.headers.get(PANEL_HEADER) != "1":
            return fail("Solicitud no permitida.", 403)
        origin = request.headers.get("Origin")
        if origin and origin.rstrip("/") != request.host_url.rstrip("/"):
            return fail("Solicitud no permitida.", 403)
        return None

    @app.get("/api/pruebas/estado")
    def pruebas_estado():
        return jsonify(disponible=pruebas.habilitado())

    @app.post("/api/pruebas/suite")
    def pruebas_suite():
        if (err := panel_guard()) is not None:
            return err
        try:
            return jsonify(pruebas.ejecutar_suite())
        except pruebas.Ocupado:
            return fail("Ya hay una ejecución en curso. Espera unos segundos.", 429)
        except pruebas.FalloEjecucion:
            return fail("No fue posible ejecutar las pruebas.", 500)

    @app.post("/api/pruebas/demo")
    def pruebas_demo():
        if (err := panel_guard()) is not None:
            return err
        try:
            return jsonify(pruebas.ejecutar_demo())
        except pruebas.Ocupado:
            return fail("Ya hay una ejecución en curso. Espera unos segundos.", 429)
        except pruebas.FalloEjecucion:
            return fail("No fue posible ejecutar la demo.", 500)

    return app


def main() -> None:
    ap = argparse.ArgumentParser(description="App web local de constancias firmadas")
    ap.add_argument("--puerto", type=int, default=5000)
    ap.add_argument("--abrir", action="store_true", help="Abrir el navegador al iniciar")
    a = ap.parse_args()
    url = f"http://127.0.0.1:{a.puerto}"
    if a.abrir:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    print(f"\n  Constancias firmadas — servidor local en {url}\n  (Ctrl+C para detener)\n")
    create_app().run(host="127.0.0.1", port=a.puerto, debug=False)


if __name__ == "__main__":
    main()
