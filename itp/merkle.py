"""Drzewo Merkle wg RFC 6962 z separacją domen (2.7, 6.9)."""

from __future__ import annotations

from .hashing import Crypto, constant_time_equal


def leaf_hash(crypto: Crypto, block: bytes) -> bytes:
    return crypto.sha256(b"\x00" + block)


def node_hash(crypto: Crypto, left: bytes, right: bytes) -> bytes:
    return crypto.sha256(b"\x01" + left + right)


def _split(n: int) -> int:
    """Największa potęga dwójki mniejsza od n (n > 1)."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def merkle_root(crypto: Crypto, leaves: list[bytes]) -> bytes:
    """Korzeń drzewa dla listy liści (już zahashowanych z prefiksem 0x00).

    Dla pustej listy (plik 0 B): H("") jak w RFC 6962.
    """
    n = len(leaves)
    if n == 0:
        return crypto.sha256(b"")
    if n == 1:
        return leaves[0]
    k = _split(n)
    return node_hash(crypto, merkle_root(crypto, leaves[:k]), merkle_root(crypto, leaves[k:]))


def merkle_proof(crypto: Crypto, leaves: list[bytes], index: int) -> list[bytes]:
    """Dowód przynależności liścia: skróty rodzeństwa od liścia do korzenia."""
    n = len(leaves)
    if not 0 <= index < n:
        raise IndexError(index)
    if n == 1:
        return []
    k = _split(n)
    if index < k:
        return merkle_proof(crypto, leaves[:k], index) + [merkle_root(crypto, leaves[k:])]
    return merkle_proof(crypto, leaves[k:], index - k) + [merkle_root(crypto, leaves[:k])]


def verify_proof(crypto: Crypto, leaf: bytes, index: int, n: int, proof: list[bytes], root: bytes) -> bool:
    """Weryfikacja dowodu (RFC 6962, 2.1.1) bez znajomości reszty liści."""
    if not 0 <= index < n:
        return False

    def rec(idx: int, size: int, p: list[bytes]) -> bytes | None:
        if size == 1:
            return leaf if not p else None
        if not p:
            return None
        k = _split(size)
        sibling = p[-1]
        if idx < k:
            sub = rec(idx, k, p[:-1])
            return None if sub is None else node_hash(crypto, sub, sibling)
        sub = rec(idx - k, size - k, p[:-1])
        return None if sub is None else node_hash(crypto, sibling, sub)

    calc = rec(index, n, list(proof))
    return calc is not None and constant_time_equal(calc, root)
