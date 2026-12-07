"""Dziennik audytowy z łańcuchem HMAC (6.2 AuditLog).

Każdy wpis to jedna linia JSON. Pole ``prev`` zawiera HMAC(k_log, poprzednia
linia). Zmiana lub usunięcie wpisu w środku zrywa łańcuch. Usunięcia OSTATNICH
wpisów łańcuch nie wykrywa: wartość ostatniego ogniwa trzeba zapisywać poza
maszyną (``last_link`` + parametr ``expected_last`` w ``verify_log``).
"""

from __future__ import annotations

import json
import os
import threading
import time

from .hashing import Crypto, constant_time_equal

GENESIS = "0" * 64


def derive_log_key(psk: bytes, crypto: Crypto | None = None) -> bytes:
    """Wygodny wariant: k_log z PSK. Bezpieczniej trzymać osobny klucz w pliku."""
    c = crypto or Crypto("lib")
    return c.hkdf_expand(c.hkdf_extract(b"", psk), b"ITP1 audit", 32)


def _link(crypto: Crypto, key: bytes, line: bytes) -> str:
    return crypto.hmac(key, line).hex()


class AuditLog:
    def __init__(self, path: str, key: bytes, crypto: Crypto | None = None) -> None:
        self.path = path
        self._key = key
        self._crypto = crypto or Crypto("lib")
        self._lock = threading.Lock()
        self._prev = self._load_last()

    def _load_last(self) -> str:
        if not os.path.exists(self.path):
            return GENESIS
        last = None
        with open(self.path, "rb") as f:
            for line in f:
                if line.strip():
                    last = line.rstrip(b"\n")
        return GENESIS if last is None else _link(self._crypto, self._key, last)

    def log(self, code: str, peer: str = "", session_id: bytes | None = None,
            seq_expected: int | None = None, seq_received: int | None = None,
            frame_hash: bytes | None = None, detail: str = "") -> None:
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "peer": peer,
            "session_id": session_id.hex() if session_id else "",
            "code": code,
            "seq_expected": seq_expected,
            "seq_received": seq_received,
            "frame_sha256": frame_hash.hex() if frame_hash else "",
            "detail": detail,
            "prev": None,
        }
        with self._lock:
            entry["prev"] = self._prev
            line = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()
            with open(self.path, "ab") as f:
                f.write(line + b"\n")
            self._prev = _link(self._crypto, self._key, line)

    def last_link(self) -> str:
        """Ostatnie ogniwo łańcucha: do zapisania poza maszyną (kotwica)."""
        return self._prev


def read_entries(path: str) -> list[dict]:
    out = []
    with open(path, "rb") as f:
        for line in f:
            if line.strip():
                out.append(json.loads(line))
    return out


def verify_log(path: str, key: bytes, expected_last: str | None = None,
               crypto: Crypto | None = None) -> int | None:
    """Zwraca numer (od 1) pierwszej linii z zerwanym łańcuchem albo None.

    Przy podanym ``expected_last`` wykrywa też usunięcie końcówki dziennika
    (wtedy zwraca numer linii za ostatnią istniejącą).
    """
    c = crypto or Crypto("lib")
    prev = GENESIS
    n = 0
    with open(path, "rb") as f:
        for raw in f:
            line = raw.rstrip(b"\n")
            if not line.strip():
                continue
            n += 1
            try:
                entry = json.loads(line)
            except ValueError:
                return n
            if not constant_time_equal(str(entry.get("prev", "")).encode(), prev.encode()):
                return n
            prev = _link(c, key, line)
    if expected_last is not None and not constant_time_equal(prev.encode(), expected_last.encode()):
        return n + 1
    return None
