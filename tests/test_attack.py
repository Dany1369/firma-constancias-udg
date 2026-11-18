"""Pruebas de la demo de ataque (nonce reutilizado en ECDSA)."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "attack"))

import demo_attack as da  # noqa: E402


@pytest.mark.parametrize("_", range(5))
def test_recupera_llave_privada(_):
    v = da.WeakSigner()
    m1, m2 = b"constancia A", b"constancia B"
    d, k = da.recover_private_key(m1, v.sign(m1), m2, v.sign(m2))
    assert d == v.sk.privkey.secret_multiplier
    assert k == v._k


def test_falsificacion_aceptada_por_llave_publica_victima():
    v = da.WeakSigner()
    m1, m2 = b"A", b"B"
    d, _ = da.recover_private_key(m1, v.sign(m1), m2, v.sign(m2))
    fake = b"constancia apocrifa"
    assert v.vk.verify(da.forge(d, fake), fake, hashfunc=da.HASHFUNC)


def test_sin_reutilizacion_de_nonce_el_ataque_falla():
    v = da.WeakSigner()
    m1, m2 = b"A", b"B"
    s1 = v.sk.sign(m1, hashfunc=da.HASHFUNC)  # k fresco (RFC6979 / aleatorio)
    s2 = v.sk.sign(m2, hashfunc=da.HASHFUNC)
    with pytest.raises(ValueError):
        da.recover_private_key(m1, s1, m2, s2)


def test_demo_completa_termina_ok():
    assert da.main() == 0


def test_demo_no_usa_random():
    src = (ROOT / "attack" / "demo_attack.py").read_text()
    assert "import random" not in src and "from random" not in src
