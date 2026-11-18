#!/usr/bin/env python3
"""
main_secure.py — Firma y verificación de constancias académicas (Escenario 5).

Flujo:
    1. keygen : genera un par Ed25519. La llave privada se guarda cifrada
                (PKCS#8 + BestAvailableEncryption) con una passphrase que NUNCA
                está en el código: se lee de la variable de entorno
                CONSTANCIAS_PASSPHRASE o se pide por consola (getpass).
    2. sign   : calcula SHA-256 del PDF y firma con Ed25519 el mensaje
                CONTEXTO || digest. Guarda <archivo>.sig junto al documento.
    3. verify : recalcula SHA-256, verifica con la llave pública y responde
                únicamente VÁLIDO / NO VÁLIDO (mensaje genérico).

Única librería criptográfica: `cryptography`. Aleatoriedad: la genera
`cryptography` desde el CSPRNG del sistema operativo (os.urandom). No se usa
el módulo `random`.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

# --------------------------------------------------------------------------
# Constantes de protocolo (no son secretos)
# --------------------------------------------------------------------------
SIG_VERSION = 1
SIG_ALG = "Ed25519"
HASH_ALG = "SHA-256"
# Separación de dominio: la firma sólo es válida en el contexto de constancias.
CONTEXT = b"UDG-CONSTANCIAS-ACADEMICAS-v1\x00"
CHUNK = 64 * 1024
PASSPHRASE_ENV = "CONSTANCIAS_PASSPHRASE"

MSG_OK = "VÁLIDO: la constancia es auténtica y no ha sido alterada."
MSG_FAIL = "NO VÁLIDO: la constancia no pudo ser verificada."  # genérico
MSG_SIGN_FAIL = "Error: no fue posible firmar el documento."     # genérico


class VerificationError(Exception):
    """Error genérico de verificación (no revela la causa)."""


class SigningError(Exception):
    """Error genérico de firma (no revela la causa)."""


# --------------------------------------------------------------------------
# Utilidades
# --------------------------------------------------------------------------
def sha256_file(path: Path) -> bytes:
    """Hash SHA-256 del archivo leído por bloques (soporta PDFs grandes)."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(CHUNK), b""):
            h.update(block)
    return h.digest()


def sha256_bytes(data: bytes) -> bytes:
    """Hash SHA-256 de un documento ya cargado en memoria (usado por la web)."""
    return hashlib.sha256(data).digest()


def _message_to_sign(digest: bytes) -> bytes:
    return CONTEXT + digest


def _get_passphrase(confirm: bool = False) -> bytes:
    """Obtiene la passphrase de la llave privada sin hardcodearla."""
    env = os.environ.get(PASSPHRASE_ENV)
    if env:
        return env.encode("utf-8")
    p1 = getpass.getpass("Passphrase de la llave privada: ")
    if confirm and p1 != getpass.getpass("Confirmar passphrase: "):
        raise SigningError
    if len(p1) < 12:
        raise SigningError
    return p1.encode("utf-8")


def sig_path_for(doc: Path) -> Path:
    return doc.with_name(doc.name + ".sig")


# --------------------------------------------------------------------------
# Gestión de llaves
# --------------------------------------------------------------------------
def generate_keypair(priv_path: Path, pub_path: Path, passphrase: bytes) -> None:
    """Genera Ed25519 (semilla de 32 bytes desde el CSPRNG del SO)."""
    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase),
    )
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    # Crear la llave privada con permisos 0600 desde el inicio.
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(priv_pem)
    pub_path.write_bytes(pub_pem)


def load_private_key(path: Path, passphrase: bytes) -> Ed25519PrivateKey:
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=passphrase)
    except Exception:
        raise SigningError from None
    if not isinstance(key, Ed25519PrivateKey):
        raise SigningError
    return key


def load_public_key(path: Path) -> Ed25519PublicKey:
    try:
        key = serialization.load_pem_public_key(path.read_bytes())
    except Exception:
        raise VerificationError from None
    if not isinstance(key, Ed25519PublicKey):
        raise VerificationError
    return key


def key_fingerprint(pub: Ed25519PublicKey) -> str:
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()


# --------------------------------------------------------------------------
# Firma y verificación
# --------------------------------------------------------------------------
def make_envelope(digest: bytes, priv: Ed25519PrivateKey) -> dict:
    """Firma CONTEXTO || digest y devuelve el sobre JSON de la firma."""
    try:
        signature = priv.sign(_message_to_sign(digest))
        return {
            "version": SIG_VERSION,
            "alg": SIG_ALG,
            "hash": HASH_ALG,
            "doc_sha256": digest.hex(),
            "key_id": key_fingerprint(priv.public_key()),
            "signature": base64.b64encode(signature).decode("ascii"),
        }
    except Exception:
        raise SigningError from None


def verify_envelope(digest: bytes, envelope: object, pub: Ed25519PublicKey) -> bool:
    """
    Verifica un sobre contra el digest RECALCULADO del documento.
    Ante CUALQUIER fallo lanza VerificationError sin detallar la causa.
    """
    try:
        if not isinstance(envelope, dict):
            raise ValueError
        if (envelope.get("version") != SIG_VERSION or envelope.get("alg") != SIG_ALG
                or envelope.get("hash") != HASH_ALG):
            raise ValueError
        signature = base64.b64decode(envelope["signature"], validate=True)
        if len(signature) != 64:
            raise ValueError
        # Chequeo informativo en tiempo constante; la decisión la toma la firma.
        hmac.compare_digest(digest.hex(), str(envelope.get("doc_sha256", "")))
        pub.verify(signature, _message_to_sign(digest))  # lanza InvalidSignature
        return True
    except (InvalidSignature, ValueError, KeyError, TypeError,
            base64.binascii.Error):
        raise VerificationError from None


def sign_document(doc: Path, priv: Ed25519PrivateKey) -> Path:
    """Firma SHA-256(doc) y guarda <doc>.sig (JSON) junto al archivo."""
    try:
        envelope = make_envelope(sha256_file(doc), priv)
        out = sig_path_for(doc)
        out.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
        return out
    except Exception:
        raise SigningError from None


def verify_document(doc: Path, pub: Ed25519PublicKey, sig_file: Path | None = None) -> bool:
    """Verifica <doc> con su archivo .sig. Lanza VerificationError si falla."""
    sig_file = sig_file or sig_path_for(doc)
    try:
        envelope = json.loads(sig_file.read_text(encoding="utf-8"))
        digest = sha256_file(doc)
    except (OSError, ValueError, UnicodeDecodeError):
        raise VerificationError from None
    return verify_envelope(digest, envelope, pub)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def _cli() -> int:
    ap = argparse.ArgumentParser(description="Firma de constancias académicas (Ed25519 + SHA-256)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("keygen", help="Generar par de llaves")
    g.add_argument("--priv", type=Path, default=Path("keys/universidad_priv.pem"))
    g.add_argument("--pub", type=Path, default=Path("keys/universidad_pub.pem"))

    s = sub.add_parser("sign", help="Firmar una constancia")
    s.add_argument("documento", type=Path)
    s.add_argument("--priv", type=Path, default=Path("keys/universidad_priv.pem"))

    v = sub.add_parser("verify", help="Verificar una constancia")
    v.add_argument("documento", type=Path)
    v.add_argument("--pub", type=Path, default=Path("keys/universidad_pub.pem"))
    v.add_argument("--sig", type=Path, default=None)

    a = ap.parse_args()
    try:
        if a.cmd == "keygen":
            generate_keypair(a.priv, a.pub, _get_passphrase(confirm=True))
            print(f"Llaves generadas. Pública: {a.pub}")
        elif a.cmd == "sign":
            out = sign_document(a.documento, load_private_key(a.priv, _get_passphrase()))
            print(f"Documento firmado. Firma: {out}")
        elif a.cmd == "verify":
            verify_document(a.documento, load_public_key(a.pub), a.sig)
            print(MSG_OK)
        return 0
    except VerificationError:
        print(MSG_FAIL)
        return 1
    except (SigningError, OSError):
        print(MSG_SIGN_FAIL)
        return 2


if __name__ == "__main__":
    sys.exit(_cli())
