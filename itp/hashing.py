"""HashProvider (6.2): SHA-256 (own | lib), HMAC (RFC 2104), HKDF (RFC 5869)."""

from __future__ import annotations

import hashlib

from . import sha256 as _own

IMPLS = ("own", "lib")


class _LibSHA256:
    """Opakowanie hashlib w ten sam interfejs co własna implementacja."""

    digest_size = 32
    block_size = 64
    name = "sha256"

    def __init__(self, data: bytes = b"", _h=None) -> None:
        self._h = _h if _h is not None else hashlib.sha256(data)

    def update(self, data: bytes) -> None:
        self._h.update(data)

    def copy(self) -> "_LibSHA256":
        return _LibSHA256(_h=self._h.copy())

    def finalize(self) -> bytes:
        return self._h.digest()


def new_hasher(alg: str = "sha256", impl: str = "lib"):
    """``new(alg, impl) -> Hasher``. Implementacja własna dotyczy tylko SHA-256."""
    if alg != "sha256":
        raise ValueError(f"nieobsługiwany algorytm skrótu: {alg}")
    if impl == "own":
        return _own.SHA256()
    if impl == "lib":
        return _LibSHA256()
    raise ValueError(f"nieznana implementacja: {impl}")


def constant_time_equal(a: bytes, b: bytes) -> bool:
    """Porównanie niezależne od pozycji pierwszego różnego bajtu (7.6)."""
    if len(a) != len(b):
        return False
    acc = 0
    for x, y in zip(a, b):
        acc |= x ^ y
    return acc == 0


class HmacKey:
    """HMAC z przeliczonymi raz na klucz stanami ipad/opad (2.5)."""

    def __init__(self, key: bytes, factory) -> None:
        h = factory()
        block = h.block_size
        if len(key) > block:
            k = factory()
            k.update(key)
            key = k.finalize()
        key = key.ljust(block, b"\x00")
        self._inner = factory()
        self._inner.update(bytes(b ^ 0x36 for b in key))
        self._outer = factory()
        self._outer.update(bytes(b ^ 0x5C for b in key))
        self.digest_size = h.digest_size

    def mac(self, data: bytes) -> bytes:
        i = self._inner.copy()
        i.update(data)
        inner_digest = i.finalize()
        o = self._outer.copy()
        o.update(inner_digest)
        return o.finalize()


class Crypto:
    """Funkcje pochodne zbudowane na jednym interfejsie skrótu."""

    HASH_LEN = 32

    def __init__(self, impl: str = "lib") -> None:
        if impl not in IMPLS:
            raise ValueError(f"nieznana implementacja: {impl}")
        self.impl = impl

    def _factory(self):
        return new_hasher("sha256", self.impl)

    def sha256(self, data: bytes) -> bytes:
        h = self._factory()
        h.update(data)
        return h.finalize()

    def hmac_key(self, key: bytes) -> HmacKey:
        return HmacKey(key, self._factory)

    def hmac(self, key: bytes, data: bytes) -> bytes:
        return self.hmac_key(key).mac(data)

    def hkdf_extract(self, salt: bytes, ikm: bytes) -> bytes:
        if not salt:
            salt = b"\x00" * self.HASH_LEN
        return self.hmac(salt, ikm)

    def hkdf_expand(self, prk: bytes, info: bytes, length: int) -> bytes:
        if length > 255 * self.HASH_LEN:
            raise ValueError("za duża długość OKM")
        key = self.hmac_key(prk)
        out = b""
        t = b""
        i = 1
        while len(out) < length:
            t = key.mac(t + info + bytes([i]))
            out += t
            i += 1
        return out[:length]
