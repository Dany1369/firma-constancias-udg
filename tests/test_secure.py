"""Pruebas de la solución segura (pytest)."""
import base64
import json
import os
import secrets
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import main_secure as ms  # noqa: E402


@pytest.fixture
def passphrase():
    return secrets.token_urlsafe(24).encode()  # nunca hardcodeada


@pytest.fixture
def keys(tmp_path, passphrase):
    priv, pub = tmp_path / "priv.pem", tmp_path / "pub.pem"
    ms.generate_keypair(priv, pub, passphrase)
    return ms.load_private_key(priv, passphrase), ms.load_public_key(pub), priv, pub


@pytest.fixture
def pdf(tmp_path):
    src = ROOT / "docs_prueba" / "constancia_alumno_A.pdf"
    dst = tmp_path / "constancia.pdf"
    dst.write_bytes(src.read_bytes())
    return dst


# --- Funcionales -----------------------------------------------------------
def test_firma_y_verificacion_valida(keys, pdf):
    priv, pub, *_ = keys
    sig = ms.sign_document(pdf, priv)
    assert sig.exists() and sig.name == "constancia.pdf.sig"
    assert ms.verify_document(pdf, pub) is True


def test_formato_del_sobre(keys, pdf):
    priv, *_ = keys
    env = json.loads(ms.sign_document(pdf, priv).read_text())
    assert env["alg"] == "Ed25519" and env["hash"] == "SHA-256"
    assert len(base64.b64decode(env["signature"])) == 64


def test_ed25519_determinista(keys, pdf):
    """Mismo mensaje → misma firma: no depende de un RNG en tiempo de firma."""
    priv, *_ = keys
    m = ms._message_to_sign(ms.sha256_file(pdf))
    assert priv.sign(m) == priv.sign(m)


# --- Seguridad: alteración -------------------------------------------------
def test_rechaza_documento_modificado_un_byte(keys, pdf):
    priv, pub, *_ = keys
    ms.sign_document(pdf, priv)
    data = bytearray(pdf.read_bytes())
    data[len(data) // 2] ^= 0x01
    pdf.write_bytes(bytes(data))
    with pytest.raises(ms.VerificationError):
        ms.verify_document(pdf, pub)


def test_rechaza_documento_con_bytes_agregados(keys, pdf):
    priv, pub, *_ = keys
    ms.sign_document(pdf, priv)
    with open(pdf, "ab") as f:
        f.write(b"\n% incremental update malicioso")
    with pytest.raises(ms.VerificationError):
        ms.verify_document(pdf, pub)


# --- Seguridad: falsificación ----------------------------------------------
def test_rechaza_firma_de_otra_llave(tmp_path, keys, pdf, passphrase):
    _, pub_legit, *_ = keys
    p2, q2 = tmp_path / "atk_priv.pem", tmp_path / "atk_pub.pem"
    ms.generate_keypair(p2, q2, passphrase)
    ms.sign_document(pdf, ms.load_private_key(p2, passphrase))
    with pytest.raises(ms.VerificationError):
        ms.verify_document(pdf, pub_legit)


def test_rechaza_firma_alterada(keys, pdf):
    priv, pub, *_ = keys
    sig = ms.sign_document(pdf, priv)
    env = json.loads(sig.read_text())
    raw = bytearray(base64.b64decode(env["signature"]))
    raw[0] ^= 0x80
    env["signature"] = base64.b64encode(bytes(raw)).decode()
    sig.write_text(json.dumps(env))
    with pytest.raises(ms.VerificationError):
        ms.verify_document(pdf, pub)


def test_rechaza_firma_trasplantada(tmp_path, keys):
    """La firma de la constancia A no sirve para la B."""
    priv, pub, *_ = keys
    a, b = tmp_path / "a.pdf", tmp_path / "b.pdf"
    a.write_bytes((ROOT / "docs_prueba" / "constancia_alumno_A.pdf").read_bytes())
    b.write_bytes((ROOT / "docs_prueba" / "constancia_alumno_B.pdf").read_bytes())
    sig_a = ms.sign_document(a, priv)
    with pytest.raises(ms.VerificationError):
        ms.verify_document(b, pub, sig_file=sig_a)


@pytest.mark.parametrize("contenido", ["", "{}", "no-json", '{"version":1,"alg":"RSA"}'])
def test_rechaza_sig_corrupto_o_ausente(keys, pdf, contenido):
    _, pub, *_ = keys
    ms.sig_path_for(pdf).write_text(contenido)
    with pytest.raises(ms.VerificationError):
        ms.verify_document(pdf, pub)


def test_sin_archivo_sig(keys, pdf):
    _, pub, *_ = keys
    with pytest.raises(ms.VerificationError):
        ms.verify_document(pdf, pub)


# --- Manejo de secretos y errores -----------------------------------------
def test_passphrase_incorrecta_error_generico(keys):
    *_, priv_path, _ = keys
    with pytest.raises(ms.SigningError) as e:
        ms.load_private_key(priv_path, b"passphrase-equivocada")
    assert str(e.value) == ""  # no filtra detalles


def test_llave_privada_cifrada(keys):
    *_, priv_path, _ = keys
    assert b"ENCRYPTED PRIVATE KEY" in priv_path.read_bytes()


@pytest.mark.skipif(os.name == "nt", reason="Windows no usa permisos POSIX 0600")
def test_llave_privada_permisos_0600(keys):
    *_, priv_path, _ = keys
    assert (priv_path.stat().st_mode & 0o777) == 0o600


def test_error_de_verificacion_no_revela_causa(keys, pdf):
    _, pub, *_ = keys
    ms.sig_path_for(pdf).write_text("{}")
    with pytest.raises(ms.VerificationError) as e:
        ms.verify_document(pdf, pub)
    assert str(e.value) == "" and e.value.__cause__ is None


def test_codigo_no_usa_random_ni_llaves_hardcodeadas():
    src = (ROOT / "src" / "main_secure.py").read_text()
    assert "import random" not in src and "from random" not in src
    assert "BEGIN PRIVATE KEY" not in src and "BEGIN ENCRYPTED" not in src
