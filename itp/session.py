"""Sesja ITP: uzgodnienie (6.4), klucze (6.5), ramki (6.6), weryfikacja (6.7),
maszyna stanów (6.8) i przesyłanie plików z drzewem Merkle (6.9).

Moduły z rozdziału 6.2 (Framer, Signer/Verifier, ReplayGuard, SessionManager,
FileTransfer, KeyManager) są tu zebrane w jednej klasie ``Session``; granice
między nimi widać w nazwach metod (``_seal``, ``_next_frame``, ``_on_*``).
"""

from __future__ import annotations

import json
import os
import socket
import struct
from collections import deque
from dataclasses import dataclass

from . import errors as E
from .audit import AuditLog
from .frame import (
    ACTIVE_TYPES, ALG_HMAC_SHA256, HEADER_LEN, MAX_CHUNK_DATA, MAX_PAYLOAD, SUPPORTED_ALGS,
    T_ALERT, T_CHUNK, T_CONFIRM, T_DATA, T_FILE_BEGIN, T_FILE_END, T_FIN, T_FIN_ACK, T_HELLO,
    T_HELLO_ACK, T_RESUME_STATE, TAG_LEN, ZERO_SID, format_problem, pack_header, parse_header,
    read_exact,
)
from .hashing import Crypto, constant_time_equal
from .errors import ConnectionClosed
from .merkle import leaf_hash, merkle_root

CLIENT, SERVER = "client", "server"
S_INIT, S_ACTIVE, S_CLOSED, S_FAILED = "init", "active", "closed", "failed"

PARTIAL_DIR = ".itp-partial"


# --- zdarzenia dla aplikacji -------------------------------------------------

@dataclass
class DataEvent:
    payload: bytes
    committed: bool = False  # prawda dopiero po poprawnym FIN (rozdz. 6.8)


@dataclass
class FileEvent:
    path: str
    name: str
    size: int
    root: bytes
    file_id: bytes


@dataclass
class FinEvent:
    frame_count: int


def _safe_name(name: str) -> bool:
    return bool(name) and name not in (".", "..") and not any(c in name for c in "/\\\x00") \
        and len(name.encode()) <= 255


def bitmap_encode(have: set[int], count: int) -> bytes:
    out = bytearray((count + 7) // 8)
    for i in have:
        out[i // 8] |= 0x80 >> (i % 8)
    return bytes(out)


def bitmap_decode(bm: bytes, count: int) -> set[int]:
    return {i for i in range(count) if i // 8 < len(bm) and bm[i // 8] & (0x80 >> (i % 8))}


class _RxFile:
    def __init__(self, file_id, name, size, chunk_size, count, root):
        self.file_id, self.name, self.size = file_id, name, size
        self.chunk_size, self.count, self.root = chunk_size, count, root
        self.leaves: dict[int, bytes] = {}
        self.fh = None


class Session:
    def __init__(self, sock: socket.socket, role: str, psk: bytes, impl: str = "lib",
                 audit: AuditLog | None = None, dest_dir: str | None = None,
                 timeout: float | None = 30.0, algs=SUPPORTED_ALGS, first_seq: int = 0) -> None:
        if role not in (CLIENT, SERVER):
            raise ValueError(role)
        if len(psk) < 32:
            raise ValueError("PSK musi mieć co najmniej 256 bitów (5.3)")
        self.sock, self.role = sock, role
        self._psk = psk
        self.crypto = Crypto(impl)
        self.audit, self.dest_dir = audit, dest_dir
        self.algs = tuple(algs)
        self.state = S_INIT
        self._first_seq = first_seq  # produkcyjnie 0; testowo bliżej granicy epoki
        self._tx_seq = self._rx_seq = first_seq
        self._sid = ZERO_SID
        self._alg = 0
        self._prk = bytearray()
        self._keys: dict = {}
        self._inbox: deque = deque()
        self._rx_files: dict[bytes, _RxFile] = {}
        self._resume: dict[bytes, bytes] = {}
        self._fin_sent = self._fin_acked = self._peer_fin = False
        self._fin_count = 0
        self._tx_broken = False
        self.fault = None  # FaultInjector lub None (symulacja błędów)
        if timeout is not None:
            sock.settimeout(timeout)
        try:
            self.peer = "%s:%s" % sock.getpeername()[:2]
        except (OSError, TypeError, ValueError):
            self.peer = "?"

    # ------------------------------------------------------------------ log

    def _log(self, code, seq_expected=None, seq_received=None, raw=None, detail=""):
        if self.audit is not None:
            fh = self.crypto.sha256(raw) if raw is not None else None
            self.audit.log(code, peer=self.peer, session_id=self._sid if self._sid != ZERO_SID else None,
                           seq_expected=seq_expected, seq_received=seq_received,
                           frame_hash=fh, detail=detail)

    # ------------------------------------------------------------- zamykanie

    def _persist_partial(self) -> None:
        """Zachowanie stanu częściowych plików do wznowienia (6.9)."""
        for st in list(self._rx_files.values()):
            try:
                if st.fh:
                    st.fh.flush()
                    st.fh.close()
                    st.fh = None
                pdir = os.path.join(self.dest_dir, PARTIAL_DIR)
                meta = {"file_id": st.file_id.hex(), "name": st.name, "size": st.size,
                        "chunk_size": st.chunk_size, "count": st.count, "root": st.root.hex(),
                        "leaves": {str(i): v.hex() for i, v in st.leaves.items()}}
                tmp = os.path.join(pdir, st.file_id.hex() + ".json.tmp")
                with open(tmp, "w") as f:
                    json.dump(meta, f)
                os.replace(tmp, os.path.join(pdir, st.file_id.hex() + ".json"))
            except OSError:
                pass
        self._rx_files.clear()

    def _wipe(self) -> None:
        for i in range(len(self._prk)):
            self._prk[i] = 0
        self._keys.clear()

    def _finish(self, state: str) -> None:
        if self.state in (S_CLOSED, S_FAILED):
            return
        self.state = state
        self._persist_partial()
        try:
            if state == S_CLOSED:
                self.sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass
        self._wipe()

    def abort(self) -> None:
        """Gwałtowne zerwanie połączenia bez FIN (do testów ucięcia)."""
        self._finish(S_FAILED)

    def _fail(self, code, detail="", seq_expected=None, seq_received=None, raw=None,
              alert=True, exc=E.ProtocolError):
        self._log(code, seq_expected, seq_received, raw, detail)
        if alert and self.state == S_ACTIVE:
            try:
                self._seal(T_ALERT, b"", reply=True)
            except Exception:
                pass
        self._finish(S_FAILED)
        raise exc(code, detail)

    def _truncated(self, detail=""):
        self._log(E.TRUNCATED, seq_expected=self._rx_seq, detail=detail)
        self._finish(S_FAILED)
        raise E.TruncatedError(detail)

    # ----------------------------------------------------------------- klucze

    def _derive(self, nonce_c: bytes, nonce_s: bytes, sid: bytes, alg: int) -> bytes:
        c = self.crypto
        self._prk = bytearray(c.hkdf_extract(nonce_c + nonce_s, self._psk))
        self._ctx = sid + bytes([alg])
        return c.hkdf_expand(bytes(self._prk), b"ITP1 handshake" + self._ctx, 32)

    def _key(self, label: str, epoch: int):
        k = (label, epoch)
        if k not in self._keys:
            raw = self.crypto.hkdf_expand(bytes(self._prk),
                                          b"ITP1 " + label.encode() + self._ctx + struct.pack(">I", epoch), 32)
            self._keys[k] = self.crypto.hmac_key(raw)
        return self._keys[k]

    @property
    def _send_label(self):
        return "c2s" if self.role == CLIENT else "s2c"

    @property
    def _recv_label(self):
        return "s2c" if self.role == CLIENT else "c2s"

    # ------------------------------------------------------------ uzgodnienie

    def _hs_send(self, raw: bytes) -> None:
        try:
            self.sock.sendall(raw)
        except OSError as e:
            raise ConnectionClosed(str(e)) from e

    def _hs_read(self):
        raw_hdr = read_exact(self.sock, HEADER_LEN)
        hdr = parse_header(raw_hdr)
        prob = format_problem(hdr)
        if prob:
            self._log(E.BAD_FORMAT, seq_received=hdr.seq, raw=raw_hdr, detail=prob)
            self._finish(S_FAILED)
            raise E.HandshakeFailed(E.BAD_FORMAT, prob)
        payload = read_exact(self.sock, hdr.length) if hdr.length else b""
        return raw_hdr, hdr, payload

    def _hs_fail(self, detail: str, alert: bool = True):
        self._log(E.HANDSHAKE_FAIL, detail=detail)
        if alert:
            try:
                self.sock.sendall(pack_header(0, T_ALERT, ZERO_SID, 0, 0))
            except OSError:
                pass
        self._finish(S_FAILED)
        raise E.HandshakeFailed(E.HANDSHAKE_FAIL, detail)

    def handshake(self) -> "Session":
        try:
            if self.role == CLIENT:
                self._client_handshake()
            else:
                self._server_handshake()
        except ConnectionClosed as e:
            if self.state != S_FAILED:
                self._hs_fail("połączenie przerwane w trakcie uzgodnienia: " + str(e), alert=False)
            raise E.HandshakeFailed(E.HANDSHAKE_FAIL, str(e))
        self.state = S_ACTIVE
        self._log(E.SESSION_OK)
        return self

    def _client_handshake(self) -> None:
        nonce_c = os.urandom(32)
        offered = bytes(self.algs)
        hello = pack_header(0, T_HELLO, ZERO_SID, 0, 33 + len(offered)) + nonce_c + bytes([len(offered)]) + offered
        self._hs_send(hello)

        raw_hdr, hdr, payload = self._hs_read()
        if hdr.type == T_ALERT:
            self._hs_fail("serwer zakończył uzgodnienie (ALERT)", alert=False)
        if hdr.type != T_HELLO_ACK or hdr.length != 64 or hdr.seq != 0 or hdr.alg_id not in offered:
            self._hs_fail("niepoprawna ramka HELLO_ACK")
        nonce_s, tag_s = payload[:32], payload[32:]
        self._sid, self._alg = hdr.session_id, hdr.alg_id
        k_hs = self._derive(nonce_c, nonce_s, self._sid, self._alg)
        th1 = self.crypto.sha256(hello + raw_hdr + nonce_s)
        if not constant_time_equal(self.crypto.hmac(k_hs, b"ITP1 server" + th1), tag_s):
            self._hs_fail("zły tag_s (inne PSK albo zmieniona lista algorytmów)")
        th2 = self.crypto.sha256(hello + raw_hdr + payload)
        tag_c = self.crypto.hmac(k_hs, b"ITP1 client" + th2)
        self._hs_send(pack_header(self._alg, T_CONFIRM, self._sid, 0, 32) + tag_c)

    def _server_handshake(self) -> None:
        raw_hdr, hdr, payload = self._hs_read()
        hello = raw_hdr + payload
        if hdr.type != T_HELLO or hdr.session_id != ZERO_SID or hdr.seq != 0 or hdr.alg_id != 0 \
                or hdr.length < 33 or len(payload) != 33 + payload[32]:
            self._hs_fail("niepoprawny HELLO")
        nonce_c, offered = payload[:32], payload[33:]
        alg = next((a for a in offered if a in self.algs), None)
        if alg is None:
            self._hs_fail("brak wspólnego algorytmu")
        self._sid, self._alg = os.urandom(16), alg
        nonce_s = os.urandom(32)
        k_hs = self._derive(nonce_c, nonce_s, self._sid, alg)
        ack_hdr = pack_header(alg, T_HELLO_ACK, self._sid, 0, 64)
        th1 = self.crypto.sha256(hello + ack_hdr + nonce_s)
        tag_s = self.crypto.hmac(k_hs, b"ITP1 server" + th1)
        ack = ack_hdr + nonce_s + tag_s
        self._hs_send(ack)

        raw_hdr, hdr, payload = self._hs_read()
        if hdr.type == T_ALERT:
            self._hs_fail("klient zakończył uzgodnienie (ALERT)", alert=False)
        th2 = self.crypto.sha256(hello + ack)
        if hdr.type != T_CONFIRM or hdr.session_id != self._sid or hdr.alg_id != alg \
                or hdr.seq != 0 or hdr.length != 32:
            self._hs_fail("niepoprawny CONFIRM")
        if not constant_time_equal(self.crypto.hmac(k_hs, b"ITP1 client" + th2), payload):
            self._hs_fail("zły tag_c")

    # ---------------------------------------------------------- wysyłanie ramek

    def _require_active(self) -> None:
        if self.state != S_ACTIVE or self._fin_sent or self._peer_fin:
            raise E.SessionClosed("SESSION_CLOSED", "sesja nie jest aktywna")

    def _seal(self, typ: int, payload: bytes, reply: bool = False) -> None:
        """Signer.seal: kolejny seq, tag nad całym nagłówkiem i treścią.

        ``reply=True``: odpowiedź informacyjna (RESUME_STATE, FIN_ACK, ALERT). Jej błąd zapisu
        nie przerywa sesji od razu: druga strona mogła już zamknąć gniazdo, ale dane, które
        zdążyła wysłać, nadal leżą w buforze i trzeba je odebrać (wyścig przy zerwaniu połączenia).
        """
        if len(payload) > MAX_PAYLOAD:
            raise ValueError("payload przekracza 1 MiB")
        seq = self._tx_seq
        if seq >= 1 << 64:
            self._fail(E.BAD_CONTEXT, "licznik seq wyczerpany", alert=False)
        hdr = pack_header(self._alg, typ, self._sid, seq, len(payload))
        tag = self._key(self._send_label, seq >> 32).mac(hdr + payload)
        self._tx_seq = seq + 1
        data = hdr + payload + tag
        # hak do symulacji błędów (faults.py): podmiana ramki po podpisaniu, tuż przed wysłaniem
        frames = [data] if self.fault is None else self.fault(data, typ)
        try:
            for f in frames:
                self.sock.sendall(f)
        except OSError as e:
            self._tx_broken = True
            if not reply:
                self._truncated("błąd zapisu: " + str(e))

    def send_data(self, payload: bytes) -> None:
        self._require_active()
        self._seal(T_DATA, payload)

    # ------------------------------------------------------------ odbiór ramek

    def _next_frame(self):
        """Framer + Verifier + ReplayGuard: reguły 6.7 w kolejności."""
        try:
            raw_hdr = read_exact(self.sock, HEADER_LEN)
        except ConnectionClosed as e:
            self._truncated(str(e))
        hdr = parse_header(raw_hdr)
        prob = format_problem(hdr)
        if prob:  # 1. format (limit długości sprawdzany PRZED wczytaniem treści)
            self._fail(E.BAD_FORMAT, prob, self._rx_seq, hdr.seq, raw_hdr)
        try:
            body = read_exact(self.sock, hdr.length + TAG_LEN)
        except ConnectionClosed as e:
            self._truncated(str(e))
        raw = raw_hdr + body
        payload, tag = body[:hdr.length], body[hdr.length:]
        if hdr.session_id != self._sid or hdr.alg_id != self._alg or hdr.type not in ACTIVE_TYPES:
            self._fail(E.BAD_CONTEXT, "session_id/alg_id/typ", self._rx_seq, hdr.seq, raw)  # 2.
        expected = self._key(self._recv_label, hdr.seq >> 32).mac(raw_hdr + payload)
        if not constant_time_equal(expected, tag):  # 3. tag
            self._fail(E.BAD_TAG, "", self._rx_seq, hdr.seq, raw)
        if hdr.seq != self._rx_seq:  # 4. kolejność (seq już uwierzytelniony)
            self._fail(E.REPLAY_OR_REORDER, "", self._rx_seq, hdr.seq, raw)
        self._rx_seq += 1  # 5. przyjęcie
        return hdr, payload, raw

    def _step(self):
        """Odbiera jedną ramkę i zwraca zdarzenie dla aplikacji albo None."""
        if self.state != S_ACTIVE:
            raise E.SessionClosed("SESSION_CLOSED", "sesja zamknięta")
        hdr, payload, raw = self._next_frame()
        t = hdr.type
        if t == T_DATA:
            return DataEvent(payload)
        if t == T_FILE_BEGIN:
            self._on_file_begin(payload, raw)
        elif t == T_CHUNK:
            self._on_chunk(payload, raw)
        elif t == T_FILE_END:
            return self._on_file_end(payload, raw)
        elif t == T_RESUME_STATE:
            if len(payload) < 16:
                self._fail(E.BAD_FORMAT, "RESUME_STATE", raw=raw)
            self._resume[payload[:16]] = payload[16:]
        elif t == T_FIN:
            return self._on_fin(payload, raw)
        elif t == T_FIN_ACK:
            self._on_fin_ack(payload, raw)
        elif t == T_ALERT:
            self._log(E.PEER_ALERT, raw=raw)
            self._finish(S_FAILED)
            raise E.PeerAlert()
        return None

    def recv_event(self):
        while True:
            if self._inbox:
                return self._inbox.popleft()
            ev = self._step()
            if ev is not None:
                return ev

    def receive_until_fin(self) -> list:
        """Zwraca zdarzenia DATA/plik dopiero po poprawnym FIN (zatwierdzone).

        Przy ucięciu rzuca TruncatedError z ``partial`` (dane niezatwierdzone).
        """
        got: list = []
        while True:
            try:
                ev = self.recv_event()
            except E.TruncatedError as e:
                e.partial = got
                raise
            if isinstance(ev, FinEvent):
                for g in got:
                    if isinstance(g, DataEvent):
                        g.committed = True
                return got
            got.append(ev)

    # ---------------------------------------------------------------- FIN

    def _on_fin(self, payload: bytes, raw: bytes):
        if len(payload) != 8:
            self._fail(E.BAD_FORMAT, "FIN", raw=raw)
        (count,) = struct.unpack(">Q", payload)
        received = self._rx_seq - self._first_seq  # z samym FIN
        if count != received:
            self._fail(E.FIN_MISMATCH, f"frame_count={count}, odebrano {received}", raw=raw)
        self._seal(T_FIN_ACK, struct.pack(">QB", received, 0), reply=True)
        self._peer_fin = True
        if not self._fin_sent:
            self._finish(S_CLOSED)
        return FinEvent(count)

    def _on_fin_ack(self, payload: bytes, raw: bytes) -> None:
        if not self._fin_sent or len(payload) != 9:
            self._fail(E.BAD_CONTEXT, "nieoczekiwany FIN_ACK", raw=raw)
        count, status = struct.unpack(">QB", payload)
        if status != 0 or count != self._fin_count:
            self._fail(E.FIN_MISMATCH, f"FIN_ACK: {count}/{status}", raw=raw)
        self._fin_acked = True

    def close(self) -> None:
        """Poprawne zakończenie: FIN i oczekiwanie na uwierzytelniony FIN_ACK."""
        if self.state == S_CLOSED:
            return
        if self.state != S_ACTIVE:
            raise E.SessionClosed("SESSION_CLOSED", "sesja zerwana")
        self._fin_count = self._tx_seq - self._first_seq + 1
        self._fin_sent = True
        self._seal(T_FIN, struct.pack(">Q", self._fin_count))
        while not self._fin_acked:
            ev = self._step()
            if ev is not None:
                self._inbox.append(ev)
        self._finish(S_CLOSED)

    # ------------------------------------------------------------------ pliki

    def send_file(self, path: str, chunk_size: int = 64 * 1024, resume: bool = False,
                  file_id: bytes | None = None, _abort_after: int | None = None,
                  progress=None) -> dict:
        self._require_active()
        if not 1 <= chunk_size <= MAX_CHUNK_DATA:
            raise ValueError(f"chunk_size poza zakresem 1..{MAX_CHUNK_DATA}")
        size = os.path.getsize(path)
        count = -(-size // chunk_size)
        leaves = []
        with open(path, "rb") as f:
            for _ in range(count):
                leaves.append(leaf_hash(self.crypto, f.read(chunk_size)))
        root = merkle_root(self.crypto, leaves)
        name = os.path.basename(path)
        fid = file_id or self.crypto.sha256(root + name.encode())[:16]
        self._seal(T_FILE_BEGIN, struct.pack(">16sQIQ32s", fid, size, chunk_size, count, root) + name.encode())
        have: set[int] = set()
        if resume:
            while fid not in self._resume:
                ev = self._step()
                if ev is not None:
                    self._inbox.append(ev)
            have = bitmap_decode(self._resume.pop(fid), count)
        sent = 0
        with open(path, "rb") as f:
            for i in range(count):
                if i in have:
                    continue
                f.seek(i * chunk_size)
                self._seal(T_CHUNK, fid + struct.pack(">Q", i) + f.read(chunk_size))
                sent += 1
                if progress is not None:
                    progress(i + 1, count, len(have))
                if _abort_after is not None and sent >= _abort_after:
                    self.abort()
                    raise ConnectionAbortedError("przerwano testowo")
        self._seal(T_FILE_END, fid + struct.pack(">Q", count))
        return {"chunks": count, "sent": sent, "skipped": len(have), "root": root, "file_id": fid}

    def _partial_paths(self, fid: bytes):
        pdir = os.path.join(self.dest_dir, PARTIAL_DIR)
        return pdir, os.path.join(pdir, fid.hex() + ".part"), os.path.join(pdir, fid.hex() + ".json")

    def _on_file_begin(self, payload: bytes, raw: bytes) -> None:
        if self.dest_dir is None:
            self._fail(E.BAD_CONTEXT, "odbiór plików wyłączony", raw=raw)
        if len(payload) < 68:
            self._fail(E.BAD_FORMAT, "FILE_BEGIN", raw=raw)
        fid, size, cs, count, root = struct.unpack(">16sQIQ32s", payload[:68])
        try:
            name = payload[68:].decode("utf-8")
        except UnicodeDecodeError:
            self._fail(E.BAD_FORMAT, "nazwa pliku", raw=raw)
        if not _safe_name(name) or not 1 <= cs <= MAX_CHUNK_DATA or count != -(-size // cs) \
                or (count + 7) // 8 + 16 > MAX_PAYLOAD:
            self._fail(E.BAD_FORMAT, "parametry pliku", raw=raw)
        old = self._rx_files.pop(fid, None)
        if old and old.fh:
            old.fh.close()
        st = _RxFile(fid, name, size, cs, count, root)
        pdir, part, meta_path = self._partial_paths(fid)
        os.makedirs(pdir, exist_ok=True)
        loaded = False
        try:
            if os.path.exists(meta_path) and os.path.exists(part):
                with open(meta_path) as f:
                    m = json.load(f)
                if (m["root"], m["size"], m["chunk_size"], m["count"]) == (root.hex(), size, cs, count):
                    st.leaves = {int(i): bytes.fromhex(v) for i, v in m["leaves"].items()
                                 if int(i) < count and len(v) == 64}
                    loaded = True
        except (OSError, ValueError, KeyError):
            loaded = False
        if not loaded:  # niezgodny korzeń/parametry: stan częściowy odrzucony, od początku
            for p in (part, meta_path):
                if os.path.exists(p):
                    os.remove(p)
            st.leaves = {}
        st.fh = open(part, "r+b" if loaded else "w+b")
        self._rx_files[fid] = st
        self._seal(T_RESUME_STATE, fid + bitmap_encode(set(st.leaves), count), reply=True)

    def _rx_file(self, fid: bytes, raw: bytes) -> _RxFile:
        st = self._rx_files.get(fid)
        if st is None:
            self._fail(E.BAD_CONTEXT, "nieznany file_id", raw=raw)
        return st

    def _on_chunk(self, payload: bytes, raw: bytes) -> None:
        if len(payload) < 24:
            self._fail(E.BAD_FORMAT, "CHUNK", raw=raw)
        fid = payload[:16]
        (idx,) = struct.unpack(">Q", payload[16:24])
        data = payload[24:]
        st = self._rx_file(fid, raw)
        if idx >= st.count:
            self._fail(E.BAD_FORMAT, "indeks bloku", raw=raw)
        expected = st.chunk_size if idx < st.count - 1 else st.size - (st.count - 1) * st.chunk_size
        if len(data) != expected:
            self._fail(E.BAD_FORMAT, "rozmiar bloku", raw=raw)
        st.fh.seek(idx * st.chunk_size)
        st.fh.write(data)
        st.leaves[idx] = leaf_hash(self.crypto, data)

    def _on_file_end(self, payload: bytes, raw: bytes):
        if len(payload) != 24:
            self._fail(E.BAD_FORMAT, "FILE_END", raw=raw)
        fid = payload[:16]
        (count,) = struct.unpack(">Q", payload[16:])
        st = self._rx_file(fid, raw)
        if count != st.count:
            self._fail(E.BAD_FORMAT, "chunk_count", raw=raw)
        if len(st.leaves) != st.count:
            self._fail(E.FILE_INCOMPLETE, f"{len(st.leaves)}/{st.count} bloków", raw=raw)
        root = merkle_root(self.crypto, [st.leaves[i] for i in range(st.count)])
        if not constant_time_equal(root, st.root):
            del self._rx_files[fid]
            st.fh.close()
            _, part, meta = self._partial_paths(fid)
            for p in (part, meta):
                if os.path.exists(p):
                    os.remove(p)
            self._fail(E.MERKLE_MISMATCH, st.name, raw=raw)
        st.fh.flush()
        st.fh.truncate(st.size)
        st.fh.close()
        _, part, meta = self._partial_paths(fid)
        dest = os.path.join(self.dest_dir, st.name)
        os.replace(part, dest)
        if os.path.exists(meta):
            os.remove(meta)
        del self._rx_files[fid]
        return FileEvent(dest, st.name, st.size, st.root, fid)


# --- fabryki ------------------------------------------------------------------

def client_session(sock, psk, **kw) -> Session:
    return Session(sock, CLIENT, psk, **kw).handshake()


def server_session(sock, psk, **kw) -> Session:
    return Session(sock, SERVER, psk, **kw).handshake()
