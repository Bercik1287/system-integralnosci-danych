import hashlib
import os
import random
import socket
import threading

import pytest

from itp import errors as E
from itp.audit import AuditLog, GENESIS, derive_log_key, read_entries, verify_log
from itp.frame import HEADER_LEN, T_FILE_END, T_FIN, ZERO_SID, T_HELLO, pack_header, read_exact
from itp.lenext import demo, forge, vulnerable_mac
from itp.session import client_session, server_session
from helpers import PSK, Relay, codes, run_pair

N = 8  # liczba wiadomości DATA w scenariuszach; ramki c2s: idx 0 HELLO, 1 CONFIRM, 2.. DATA


def server(s):
    return s.receive_until_fin()


def client(c):
    for i in range(N):
        c.send_data(b"m%d" % i)
    c.close()


def mutator(fn):
    return lambda d, i, f, ctx: fn(d, i, f, ctx)


def flip(frame, pos, mask=0x01):
    b = bytearray(frame)
    b[pos] ^= mask
    return bytes(b)


def attack(tmp_path, fn, **kw):
    return run_pair(server, client, tmp_path, mutate=mutator(fn), timeout=3, **kw)


def only_c2s(idx, make):
    def m(d, i, f, ctx):
        if d == "c2s" and i == idx:
            return make(f, ctx)
        return [f]
    return m


def test_a1_flip_payload_bit(tmp_path):
    so, co, slog, *_ = attack(tmp_path, only_c2s(5, lambda f, c: [flip(f, HEADER_LEN)]))
    assert isinstance(so.error, E.ProtocolError) and so.error.code == "BAD_TAG"
    assert "BAD_TAG" in codes(slog)


@pytest.mark.parametrize("mask,expected", [(0x01, "BAD_TAG"), (0x45, "BAD_FORMAT")])
def test_a2_flip_header_type(tmp_path, mask, expected):
    so, *_ = attack(tmp_path, only_c2s(5, lambda f, c: [flip(f, 2, mask)]))
    assert so.error.code == expected


def test_a3_flip_tag_bit(tmp_path):
    so, *_ = attack(tmp_path, only_c2s(5, lambda f, c: [flip(f, len(f) - 1)]))
    assert so.error.code == "BAD_TAG"


def test_a4_inject_random_tag(tmp_path):
    so, *_ = attack(tmp_path, only_c2s(5, lambda f, c: [f[:-32] + os.urandom(32)]))
    assert so.error.code == "BAD_TAG"


def test_a5_replay_frame(tmp_path):
    so, co, slog, *_ = attack(tmp_path, only_c2s(5, lambda f, c: [f, f]))
    assert so.error.code == "REPLAY_OR_REORDER"
    e = [x for x in read_entries(slog) if x["code"] == "REPLAY_OR_REORDER"][0]
    assert e["seq_expected"] == 4 and e["seq_received"] == 3 and e["frame_sha256"]


def test_a7_reorder_frames(tmp_path):
    held = {}

    def m(d, i, f, ctx):
        if d == "c2s" and i == 5:
            held["f"] = f
            return []
        if d == "c2s" and i == 6:
            return [f, held["f"]]
        return [f]
    so, co, slog, *_ = attack(tmp_path, m)
    assert so.error.code == "REPLAY_OR_REORDER"


def test_a8_drop_frame(tmp_path):
    so, *_ = attack(tmp_path, only_c2s(5, lambda f, c: []))
    assert so.error.code == "REPLAY_OR_REORDER"


def test_a9_truncation_drops_fin(tmp_path):
    def m(d, i, f, ctx):
        if d == "c2s" and f[2] == T_FIN:
            ctx.close()
            return []
        return [f]
    so, co, slog, *_ = attack(tmp_path, m)
    assert isinstance(so.error, E.TruncatedError)
    assert len(so.error.partial) == N and not any(e.committed for e in so.error.partial)
    assert "TRUNCATED" in codes(slog)


def test_a9_truncated_file_not_committed(tmp_path):
    src = tmp_path / "t.bin"
    src.write_bytes(os.urandom(50_000))

    def cl(c):
        c.send_file(str(src), chunk_size=5000)
        c.close()

    def m(d, i, f, ctx):
        if d == "c2s" and f[2] == T_FILE_END:
            ctx.close()
            return []
        return [f]
    so, *_ = run_pair(server, cl, tmp_path, mutate=m, timeout=3)
    assert isinstance(so.error, E.TruncatedError)
    assert not (tmp_path / "srv" / "t.bin").exists()


def test_a10_reflection_to_client(tmp_path):
    def m(d, i, f, ctx):
        if d == "c2s" and i == 3:
            ctx.send_to("s2c", f)  # odesłanie klientowi jego własnej ramki
        return [f]

    def cl(c):
        c.send_data(b"x")
        c.send_data(b"y")
        c.send_data(b"z")
        c.recv_event()

    so, co, slog, clog, _ = run_pair(server, cl, tmp_path, mutate=m, timeout=3)
    assert isinstance(co.error, E.ProtocolError) and co.error.code in ("BAD_TAG", "BAD_CONTEXT")
    assert "BAD_TAG" in codes(clog)


def test_a11_downgrade_detected_via_transcript(tmp_path):
    def cl(c):
        c.close()

    # kontrola: bez ataku uzgodnienie z listą (0x02, 0x01) działa
    so, co, *_ = run_pair(server, cl, tmp_path, client_kw={"algs": (0x02, 0x01)})
    assert so.error is None and co.error is None

    def m(d, i, f, ctx):
        if d == "c2s" and i == 0:  # usunięcie 0x02 z listy w HELLO
            nonce = f[HEADER_LEN:HEADER_LEN + 32]
            return [pack_header(0, T_HELLO, ZERO_SID, 0, 34) + nonce + bytes([1, 1])]
        return [f]
    so, co, slog, clog, _ = run_pair(server, cl, tmp_path, mutate=m, client_kw={"algs": (0x02, 0x01)}, timeout=3)
    assert isinstance(co.error, E.HandshakeFailed)
    assert "HANDSHAKE_FAIL" in codes(clog)


def _record_session(tmp_path):
    so, co, *_ , relay = run_pair(server, client, tmp_path, mutate=lambda d, i, f, c: [f], timeout=3)
    assert so.error is None
    return relay.history


def test_a6_replay_whole_previous_session(tmp_path):
    (tmp_path / "rec").mkdir()
    hist = _record_session(tmp_path / "rec")
    a, b = socket.socketpair()
    log = AuditLog(str(tmp_path / "s2.log"), derive_log_key(PSK))
    res = {}

    def srv():
        try:
            server_session(b, PSK, audit=log, timeout=3)
        except Exception as e:  # noqa: BLE001
            res["e"] = e
    t = threading.Thread(target=srv)
    t.start()
    a.sendall(hist["c2s"][0])
    read_exact(a, HEADER_LEN + 64)  # nowy HELLO_ACK z innym nonce_s
    a.sendall(hist["c2s"][1])      # stary CONFIRM
    t.join(5)
    assert isinstance(res["e"], E.HandshakeFailed)
    assert "HANDSHAKE_FAIL" in codes(log.path)


def test_a12_frame_from_other_session_rejected(tmp_path):
    (tmp_path / "rec").mkdir()
    hist = _record_session(tmp_path / "rec")
    so, *_ = attack(tmp_path, only_c2s(4, lambda f, c: [hist["c2s"][4]]))
    assert so.error.code in ("BAD_CONTEXT", "BAD_TAG")


def test_a13_random_tags_never_accepted(tmp_path):
    accepted = 0
    for k in range(60):
        d = tmp_path / str(k)
        d.mkdir()
        so, *_ = run_pair(server, lambda c: c.send_data(b"x"), d,
                          mutate=only_c2s(2, lambda f, c: [f[:-32] + os.urandom(32)]), timeout=2)
        accepted += 0 if isinstance(so.error, E.ProtocolError) and so.error.code == "BAD_TAG" else 1
    assert accepted == 0


def test_a14_log_chain(tmp_path):
    p = str(tmp_path / "a.log")
    key = os.urandom(32)
    log = AuditLog(p, key)
    for i in range(10):
        log.log("SESSION_OK", detail=str(i))
    anchor = log.last_link()
    assert verify_log(p, key, expected_last=anchor) is None
    lines = open(p, "rb").read().splitlines(keepends=True)
    # usunięcie wpisu ze środka
    open(p, "wb").write(b"".join(lines[:4] + lines[5:]))
    assert verify_log(p, key) == 5
    # modyfikacja wpisu
    open(p, "wb").write(b"".join(lines[:3] + [lines[3].replace(b'"3"', b'"X"')] + lines[4:]))
    assert verify_log(p, key) == 5
    # usunięcie końcówki: wykrywalne tylko z zewnętrzną kotwicą
    open(p, "wb").write(b"".join(lines[:7]))
    assert verify_log(p, key) is None
    assert verify_log(p, key, expected_last=anchor) == 8
    # napastnik bez k_log nie przeliczy łańcucha zwykłym skrótem
    open(p, "wb").write(b"".join(lines[:4] + lines[5:]))
    assert verify_log(p, os.urandom(32)) == 2  # wpis 1 ma prev=GENESIS, pęka od 2.
    # nowa instancja kontynuuje łańcuch
    open(p, "wb").write(b"".join(lines))
    AuditLog(p, key).log("SESSION_OK")
    assert verify_log(p, key) is None


def test_a15_length_extension():
    key, msg = os.urandom(16), b"kwota=100&odbiorca=Jan"
    m2, t2 = forge(msg, vulnerable_mac(key, msg), 16, b"&odbiorca=Eve")
    assert t2 == hashlib.sha256(key + m2).digest()
    assert m2.startswith(msg) and m2.endswith(b"&odbiorca=Eve")
    res = demo(40)
    assert res == {"SHA256(k||m)": 40, "HMAC-SHA-256": 0, "SHA3-256(k||m)": 0}
