"""Demonstracja ataku przez wydłużenie (A15, rozdział 8.4).

Celowo podatny „MAC”: t = SHA256(k || m). NIE UŻYWAĆ poza demonstracją.
"""

from __future__ import annotations

import hashlib
import struct

from .hashing import Crypto, constant_time_equal
from .sha256 import SHA256, padding


def vulnerable_mac(key: bytes, msg: bytes) -> bytes:
    return hashlib.sha256(key + msg).digest()


def forge(msg: bytes, tag: bytes, key_len: int, suffix: bytes) -> tuple[bytes, bytes]:
    """Zna m, t i długość klucza; nie zna klucza. Zwraca (m', t')."""
    pad = padding(key_len + len(msg))
    state = struct.unpack(">8I", tag)
    h = SHA256.from_state(state, key_len + len(msg) + len(pad))
    h.update(suffix)
    return msg + pad + suffix, h.finalize()


def vulnerable_verify(key: bytes, msg: bytes, tag: bytes) -> bool:
    return constant_time_equal(vulnerable_mac(key, msg), tag)


def hmac_verify(key: bytes, msg: bytes, tag: bytes) -> bool:
    return constant_time_equal(Crypto("lib").hmac(key, msg), tag)


def sha3_prefix_verify(key: bytes, msg: bytes, tag: bytes) -> bool:
    return constant_time_equal(hashlib.sha3_256(key + msg).digest(), tag)


def demo(trials: int = 100, key_len: int = 16) -> dict[str, int]:
    import os
    ok = {"SHA256(k||m)": 0, "HMAC-SHA-256": 0, "SHA3-256(k||m)": 0}
    msg = b"kwota=100&odbiorca=Jan"
    for _ in range(trials):
        key = os.urandom(key_len)
        # atakujący zna m i tag, ale nie klucz
        for name, mac, verify in (
            ("SHA256(k||m)", vulnerable_mac, vulnerable_verify),
            ("HMAC-SHA-256", lambda k, m: Crypto("lib").hmac(k, m), hmac_verify),
            ("SHA3-256(k||m)", lambda k, m: hashlib.sha3_256(k + m).digest(), sha3_prefix_verify),
        ):
            m2, t2 = forge(msg, mac(key, msg), key_len, b"&odbiorca=Eve")
            if verify(key, m2, t2):
                ok[name] += 1
    return ok
