#!/usr/bin/env python3
"""
demo_attack.py — DEMOSTRACIÓN DIDÁCTICA de una implementación VULNERABLE.

⚠  Este script es intencionalmente inseguro. Solo usa `ecdsa` (permitido
   exclusivamente para la demo) y NO debe reutilizarse en producción.

Escenario: un sistema débil firma constancias con ECDSA (NIST P-256 / SHA-256)
pero reutiliza el mismo nonce k para dos documentos distintos. Un atacante
que observe ambas firmas públicas recupera la llave privada d y puede
falsificar constancias arbitrarias.

Matemática (n = orden del grupo, G = generador):
    r  = (k·G).x mod n          ← idéntico en ambas firmas si k se repite
    s1 = k⁻¹ (z1 + r·d) mod n
    s2 = k⁻¹ (z2 + r·d) mod n
  Restando:  s1 − s2 = k⁻¹ (z1 − z2)  ⇒  k = (z1 − z2)·(s1 − s2)⁻¹ mod n
  Despejando d:                         d = (s1·k − z1)·r⁻¹ mod n
"""

from __future__ import annotations

import hashlib
import secrets
import sys
from pathlib import Path

from ecdsa import NIST256p, BadSignatureError, SigningKey
from ecdsa.util import sigdecode_string

CURVE = NIST256p
N = CURVE.order
HASHFUNC = hashlib.sha256


# ---------------------------------------------------------------- víctima ---
class WeakSigner:
    """Firmador vulnerable: genera k UNA vez y lo reutiliza (bug intencional)."""

    def __init__(self) -> None:
        # Llave generada con CSPRNG: la llave en sí es fuerte, el fallo es k.
        self.sk = SigningKey.generate(curve=CURVE, entropy=secrets.token_bytes)
        self.vk = self.sk.get_verifying_key()
        self._k = secrets.randbelow(N - 1) + 1        # nonce aleatorio... ¡pero fijo!

    def sign(self, data: bytes) -> bytes:
        return self.sk.sign(data, hashfunc=HASHFUNC, k=self._k)


# --------------------------------------------------------------- atacante ---
def h2int(data: bytes) -> int:
    """z = SHA-256(m) como entero (bitlen(n)=256, no hay truncamiento)."""
    return int.from_bytes(HASHFUNC(data).digest(), "big")


def recover_private_key(m1: bytes, sig1: bytes, m2: bytes, sig2: bytes) -> tuple[int, int]:
    r1, s1 = sigdecode_string(sig1, N)
    r2, s2 = sigdecode_string(sig2, N)
    if r1 != r2:
        raise ValueError("r distinto: el nonce no se reutilizó.")
    if (s1 - s2) % N == 0:
        raise ValueError("s1 == s2: mensajes con el mismo hash, no se puede despejar.")
    z1, z2 = h2int(m1), h2int(m2)
    r = r1
    k = ((z1 - z2) * pow(s1 - s2, -1, N)) % N
    d = ((s1 * k - z1) * pow(r, -1, N)) % N
    return d, k


def forge(d: int, message: bytes) -> bytes:
    """Con d recuperada, el atacante firma lo que quiera (nonce nuevo y seguro)."""
    sk = SigningKey.from_secret_exponent(d, curve=CURVE, hashfunc=HASHFUNC)
    return sk.sign(message, hashfunc=HASHFUNC)


# ------------------------------------------------------------------- demo ---
def _load_docs() -> tuple[bytes, bytes]:
    base = Path(__file__).resolve().parent.parent / "docs_prueba"
    a, b = base / "constancia_alumno_A.pdf", base / "constancia_alumno_B.pdf"
    if a.exists() and b.exists():
        return a.read_bytes(), b.read_bytes()
    return b"Constancia: Alumno A, promedio 9.1", b"Constancia: Alumno B, promedio 8.4"


def main() -> int:
    print("=" * 70)
    print(" DEMO DE ATAQUE: reutilización de nonce en ECDSA (P-256/SHA-256)")
    print("=" * 70)

    victim = WeakSigner()
    m1, m2 = _load_docs()
    sig1, sig2 = victim.sign(m1), victim.sign(m2)

    r1, s1 = sigdecode_string(sig1, N)
    r2, s2 = sigdecode_string(sig2, N)
    print("\n[1] La universidad (vulnerable) publica dos constancias firmadas:")
    print(f"    r1 = {r1:#066x}")
    print(f"    r2 = {r2:#066x}")
    print(f"    ¿r1 == r2? {r1 == r2}  ← indicio de nonce reutilizado")

    print("\n[2] El atacante solo usa datos PÚBLICOS: (m1, sig1), (m2, sig2), n.")
    d_rec, k_rec = recover_private_key(m1, sig1, m2, sig2)
    d_real = victim.sk.privkey.secret_multiplier
    print(f"    k recuperado = {k_rec:#066x}")
    print(f"    d recuperada = {d_rec:#066x}")
    print(f"    ¿d recuperada == d real? {d_rec == d_real}")

    print("\n[3] Falsificación: el atacante emite una constancia apócrifa.")
    fake = b"Constancia: Atacante, Titulo de Doctorado con mencion honorifica"
    fake_sig = forge(d_rec, fake)
    try:
        victim.vk.verify(fake_sig, fake, hashfunc=HASHFUNC)
        print("    La llave PÚBLICA de la universidad ACEPTA la constancia falsa. ✗")
    except BadSignatureError:
        print("    Falsificación rechazada (no esperado).")
        return 1

    print("\nConclusión: un solo nonce repetido compromete la llave privada por completo.")
    print("La solución (main_secure.py) usa Ed25519, cuyo nonce es determinista:")
    print("    r = SHA-512(prefijo_secreto || M)  → distinto para cada mensaje.")
    return 0 if d_rec == d_real else 1


if __name__ == "__main__":
    sys.exit(main())
