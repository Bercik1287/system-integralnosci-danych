"""Własna implementacja SHA-256 według FIPS 180-4 (rozdział 3 sprawozdania).

Cel dydaktyczny: czytelność i możliwość eksperymentów (``from_state`` do ataku
przez wydłużenie). Implementacja jest wolna; w systemie domyślnie używana jest
wersja biblioteczna (``hashlib``).
"""

from __future__ import annotations

import struct

_M = 0xFFFFFFFF

# Wartości początkowe H(0) (3.2)
H0 = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)

# Stałe rund K[0..63] (3.2)
K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)


def _icbrt(n: int) -> int:
    """Całkowity pierwiastek sześcienny (wyszukiwanie binarne)."""
    lo, hi = 0, 1 << ((n.bit_length() + 2) // 3 + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** 3 <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _first_primes(n: int) -> list[int]:
    primes: list[int] = []
    c = 2
    while len(primes) < n:
        if all(c % p for p in primes):
            primes.append(c)
        c += 1
    return primes


def generate_constants() -> tuple[tuple[int, ...], tuple[int, ...]]:
    """Wylicza H(0) i K z pierwiastków liczb pierwszych (test T1.7)."""
    from math import isqrt

    primes = _first_primes(64)
    h = tuple(isqrt(p << 64) & _M for p in primes[:8])
    k = tuple(_icbrt(p << 96) & _M for p in primes)
    return h, k


def _compress(h: list[int], block: bytes) -> list[int]:
    w = list(struct.unpack(">16I", block))
    for t in range(16, 64):
        x = w[t - 15]
        y = w[t - 2]
        s0 = ((x >> 7 | x << 25) ^ (x >> 18 | x << 14) ^ (x >> 3)) & _M
        s1 = ((y >> 17 | y << 15) ^ (y >> 19 | y << 13) ^ (y >> 10)) & _M
        w.append((w[t - 16] + s0 + w[t - 7] + s1) & _M)

    a, b, c, d, e, f, g, hh = h
    for t in range(64):
        big_s1 = ((e >> 6 | e << 26) ^ (e >> 11 | e << 21) ^ (e >> 25 | e << 7)) & _M
        ch = (e & f) ^ (~e & g)
        t1 = (hh + big_s1 + ch + K[t] + w[t]) & _M
        big_s0 = ((a >> 2 | a << 30) ^ (a >> 13 | a << 19) ^ (a >> 22 | a << 10)) & _M
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (big_s0 + maj) & _M
        hh = g
        g = f
        f = e
        e = (d + t1) & _M
        d = c
        c = b
        b = a
        a = (t1 + t2) & _M
    # dodanie Daviesa-Meyera (feed-forward)
    return [(x + y) & _M for x, y in zip(h, (a, b, c, d, e, f, g, hh))]


class SHA256:
    """Interfejs strumieniowy (3.7): update / finalize / copy / from_state."""

    digest_size = 32
    block_size = 64
    name = "sha256"

    def __init__(self, data: bytes = b"") -> None:
        self._h = list(H0)
        self._buf = bytearray()
        self._len = 0  # liczba bajtów wiadomości (licznik 64-bitowy w paddingu)
        self._done = False
        if data:
            self.update(data)

    @classmethod
    def from_state(cls, words, length: int) -> "SHA256":
        """TYLKO DYDAKTYCZNIE: obiekt z dowolnego stanu (atak przez wydłużenie).

        ``length`` to liczba bajtów już przetworzonych (wielokrotność 64).
        """
        if length % 64:
            raise ValueError("długość przetworzonych danych musi być wielokrotnością 64")
        if len(words) != 8:
            raise ValueError("stan to 8 słów 32-bitowych")
        obj = cls()
        obj._h = [w & _M for w in words]
        obj._len = length
        return obj

    def _process(self) -> None:
        buf = bytes(self._buf)
        n = len(buf) // 64 * 64
        h = self._h
        for i in range(0, n, 64):
            h = _compress(h, buf[i:i + 64])
        self._h = h
        del self._buf[:n]

    def update(self, data: bytes) -> None:
        if self._done:
            raise ValueError("obiekt po finalize() jest bezużyteczny")
        self._len += len(data)
        self._buf += data
        self._process()

    def copy(self) -> "SHA256":
        o = SHA256()
        o._h = list(self._h)
        o._buf = bytearray(self._buf)
        o._len = self._len
        return o

    def finalize(self) -> bytes:
        if self._done:
            raise ValueError("finalize() wywołane dwukrotnie")
        pad = b"\x80" + b"\x00" * ((55 - self._len) % 64) + struct.pack(">Q", (self._len * 8) & 0xFFFFFFFFFFFFFFFF)
        self._buf += pad
        self._process()
        self._done = True
        return struct.pack(">8I", *self._h)


def sha256(data: bytes = b"") -> bytes:
    return SHA256(data).finalize()


def padding(length_bytes: int) -> bytes:
    """Padding SHA-256 dla wiadomości o danej długości (do ataku przez wydłużenie)."""
    return b"\x80" + b"\x00" * ((55 - length_bytes) % 64) + struct.pack(">Q", length_bytes * 8)
