"""Format ramki ITP v1 (6.6). Wszystkie liczby big-endian."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass

from .errors import ConnectionClosed

VERSION = 0x01
HEADER_LEN = 32
TAG_LEN = 32
MAX_PAYLOAD = 1 << 20  # 1 MiB
CHUNK_OVERHEAD = 16 + 8  # file_id + index
MAX_CHUNK_DATA = MAX_PAYLOAD - CHUNK_OVERHEAD

_HEADER = struct.Struct(">BBBB16sQI")
assert _HEADER.size == HEADER_LEN

# typy ramek
T_HELLO = 0x01
T_HELLO_ACK = 0x02
T_CONFIRM = 0x03
T_DATA = 0x10
T_FILE_BEGIN = 0x11
T_CHUNK = 0x12
T_FILE_END = 0x13
T_RESUME_STATE = 0x14
T_FIN = 0x20
T_FIN_ACK = 0x21
T_ALERT = 0x7F

KNOWN_TYPES = {
    T_HELLO, T_HELLO_ACK, T_CONFIRM, T_DATA, T_FILE_BEGIN, T_CHUNK,
    T_FILE_END, T_RESUME_STATE, T_FIN, T_FIN_ACK, T_ALERT,
}
HANDSHAKE_TYPES = {T_HELLO, T_HELLO_ACK, T_CONFIRM}
ACTIVE_TYPES = {
    T_DATA, T_FILE_BEGIN, T_CHUNK, T_FILE_END, T_RESUME_STATE,
    T_FIN, T_FIN_ACK, T_ALERT,
}

# identyfikatory algorytmów (tabela 4.7); w tej implementacji tylko 0x01
ALG_HMAC_SHA256 = 0x01
SUPPORTED_ALGS = (ALG_HMAC_SHA256,)

ZERO_SID = b"\x00" * 16


@dataclass
class Header:
    version: int
    alg_id: int
    type: int
    flags: int
    session_id: bytes
    seq: int
    length: int


def pack_header(alg_id: int, typ: int, session_id: bytes, seq: int, length: int,
                version: int = VERSION, flags: int = 0) -> bytes:
    return _HEADER.pack(version, alg_id, typ, flags, session_id, seq, length)


def parse_header(raw: bytes) -> Header:
    return Header(*_HEADER.unpack(raw))


def format_problem(h: Header) -> str | None:
    """Krok 1 reguł weryfikacji (6.7): składnia. Zwraca opis błędu lub None."""
    if h.version != VERSION:
        return "wersja"
    if h.flags != 0:
        return "flags"
    if h.type not in KNOWN_TYPES:
        return "typ"
    if h.length > MAX_PAYLOAD:
        return "length"
    return None


def read_exact(sock: socket.socket, n: int) -> bytes:
    chunks = []
    got = 0
    while got < n:
        try:
            part = sock.recv(min(n - got, 1 << 16))
        except (socket.timeout, OSError) as e:
            raise ConnectionClosed(str(e)) from e
        if not part:
            raise ConnectionClosed("EOF")
        chunks.append(part)
        got += len(part)
    return b"".join(chunks)
