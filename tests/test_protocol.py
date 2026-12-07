import os
import random
import socket
import struct
import threading
import time

import pytest

from itp import errors as E
from itp.frame import MAX_CHUNK_DATA, MAX_PAYLOAD, T_DATA, T_FILE_BEGIN, ZERO_SID, pack_header
from itp.session import DataEvent, FileEvent, FinEvent, client_session, server_session
from helpers import PSK, codes, run_pair


def srv_collect(s):
    return s.receive_until_fin()


def cli_send(msgs):
    def fn(c):
        for m in msgs:
            c.send_data(m)
        c.close()
    return fn


def test_t3_1_thousand_messages_both_directions(tmp_path):
    n = 1000

    def server(s):
        got = [s.recv_event().payload for _ in range(n)]
        for i in range(n):
            s.send_data(b"re:%d" % i)
        ev = s.recv_event()
        assert isinstance(ev, FinEvent)
        return got

    def client(c):
        for i in range(n):
            c.send_data(b"msg:%d" % i)
        back = [c.recv_event().payload for _ in range(n)]
        c.close()
        return back

    so, co, *_ = run_pair(server, client, tmp_path, timeout=20)
    assert so.error is None and co.error is None
    assert so.value == [b"msg:%d" % i for i in range(n)]
    assert co.value == [b"re:%d" % i for i in range(n)]


@pytest.mark.parametrize("s_impl,c_impl", [("own", "lib"), ("lib", "own"), ("own", "own")])
def test_t3_2_own_vs_lib_interoperate(tmp_path, s_impl, c_impl):
    so, co, *_ = run_pair(srv_collect, cli_send([b"a", b"b", b"c"]), tmp_path,
                          server_kw={"impl": s_impl}, client_kw={"impl": c_impl}, timeout=20)
    assert so.error is None and co.error is None
    assert [e.payload for e in so.value] == [b"a", b"b", b"c"]
    assert all(e.committed for e in so.value)


def test_t3_4_no_common_algorithm(tmp_path):
    so, co, slog, clog, _ = run_pair(srv_collect, cli_send([]), tmp_path, client_kw={"algs": (0x05,)})
    assert isinstance(co.error, E.HandshakeFailed)
    assert isinstance(so.error, E.HandshakeFailed)
    assert "HANDSHAKE_FAIL" in codes(slog)


def test_t3_5_different_psk(tmp_path):
    so, co, slog, clog, _ = run_pair(srv_collect, cli_send([]), tmp_path, server_psk=bytes(32))
    assert isinstance(co.error, E.HandshakeFailed)
    assert "HANDSHAKE_FAIL" in codes(clog)


@pytest.mark.parametrize("size", [0, 1, 64 * 1024, 64 * 1024 + 1, 300_000])
def test_t3_6_file_sizes(tmp_path, size):
    src = tmp_path / "src.bin"
    data = random.Random(size).randbytes(size)
    src.write_bytes(data)

    def client(c):
        r = c.send_file(str(src))
        c.close()
        return r

    so, co, *_ = run_pair(srv_collect, client, tmp_path, timeout=20)
    assert so.error is None and co.error is None, (so.error, co.error)
    files = [e for e in so.value if isinstance(e, FileEvent)]
    assert len(files) == 1
    assert open(files[0].path, "rb").read() == data
    assert files[0].root == co.value["root"]


def test_file_committed_only_after_file_end_and_truncation(tmp_path):
    src = tmp_path / "big.bin"
    src.write_bytes(os.urandom(100_000))

    def client(c):
        c.send_data(b"before")
        c.send_file(str(src), chunk_size=10_000, _abort_after=3)

    so, co, slog, *_ = run_pair(srv_collect, client, tmp_path)
    assert isinstance(so.error, E.TruncatedError)
    assert [e.payload for e in so.error.partial if isinstance(e, DataEvent)] == [b"before"]
    assert not any(e.committed for e in so.error.partial if isinstance(e, DataEvent))
    assert not (tmp_path / "srv" / "big.bin").exists()
    assert "TRUNCATED" in codes(slog)


def test_t3_7_resume_sends_only_missing_blocks(tmp_path):
    src = tmp_path / "res.bin"
    data = os.urandom(20 * 4096 + 123)
    src.write_bytes(data)

    def first(c):
        c.send_file(str(src), chunk_size=4096, _abort_after=7)

    so, co, *_ = run_pair(srv_collect, first, tmp_path)
    assert isinstance(so.error, E.TruncatedError)

    def second(c):
        r = c.send_file(str(src), chunk_size=4096, resume=True)
        c.close()
        return r

    so, co, *_ = run_pair(srv_collect, second, tmp_path)
    assert so.error is None and co.error is None, (so.error, co.error)
    assert co.value["skipped"] == 7 and co.value["sent"] == 21 - 7
    assert open(tmp_path / "srv" / "res.bin", "rb").read() == data


def test_resume_with_changed_file_restarts_from_scratch(tmp_path):
    src = tmp_path / "chg.bin"
    src.write_bytes(os.urandom(10 * 1000))
    fid = b"F" * 16

    def first(c):
        c.send_file(str(src), chunk_size=1000, file_id=fid, _abort_after=4)

    run_pair(srv_collect, first, tmp_path)
    src.write_bytes(os.urandom(10 * 1000))  # plik zmienił się między sesjami: inny korzeń

    def second(c):
        r = c.send_file(str(src), chunk_size=1000, file_id=fid, resume=True)
        c.close()
        return r

    so, co, *_ = run_pair(srv_collect, second, tmp_path)
    assert co.error is None and co.value["skipped"] == 0 and co.value["sent"] == 10
    assert open(tmp_path / "srv" / "chg.bin", "rb").read() == src.read_bytes()


def test_t3_8_key_rotation_across_epoch(tmp_path):
    start = (1 << 32) - 5
    seen = {}

    # klucze są czyszczone po zamknięciu, więc obserwujemy epoki w trakcie sesji
    def client2(c):
        for i in range(20):
            c.send_data(b"%d" % i)
        seen["epochs"] = {e for (lab, e) in c._keys if lab == "c2s"}
        c.close()

    so, co, *_ = run_pair(srv_collect, client2, tmp_path, server_kw={"first_seq": start},
                          client_kw={"first_seq": start})
    assert so.error is None and co.error is None, (so.error, co.error)
    assert len(so.value) == 20
    assert seen["epochs"] == {0, 1}


def test_t3_9_oversized_length_rejected_before_allocation(tmp_path):
    def client(c):
        hdr = pack_header(c._alg, T_DATA, c._sid, c._tx_seq, MAX_PAYLOAD + 1)
        c.sock.sendall(hdr)  # nie wysyłamy treści: serwer nie może na nią czekać
        time.sleep(0.2)

    t0 = time.time()
    so, co, slog, *_ = run_pair(srv_collect, client, tmp_path, timeout=5)
    assert isinstance(so.error, E.ProtocolError) and so.error.code == "BAD_FORMAT"
    assert time.time() - t0 < 3
    assert "BAD_FORMAT" in codes(slog)


def test_path_traversal_file_name_rejected(tmp_path):
    def client(c):
        body = struct.pack(">16sQIQ32s", b"x" * 16, 0, 1000, 0, bytes(32)) + b"../evil"
        c._seal(T_FILE_BEGIN, body)
        time.sleep(0.2)

    so, *_ = run_pair(srv_collect, client, tmp_path)
    assert isinstance(so.error, E.ProtocolError) and so.error.code == "BAD_FORMAT"
    assert not (tmp_path / "evil").exists()


def test_chunk_size_limit_enforced_by_sender(tmp_path):
    src = tmp_path / "s.bin"
    src.write_bytes(b"x")

    def client(c):
        with pytest.raises(ValueError):
            c.send_file(str(src), chunk_size=MAX_CHUNK_DATA + 1)
        c.send_file(str(src), chunk_size=MAX_CHUNK_DATA)
        c.close()

    so, co, *_ = run_pair(srv_collect, client, tmp_path)
    assert so.error is None and co.error is None, (so.error, co.error)


def test_real_tcp_loopback(tmp_path):
    srv = socket.create_server(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    out = {}

    def serve():
        conn, _ = srv.accept()
        s = server_session(conn, PSK)
        out["got"] = s.receive_until_fin()

    t = threading.Thread(target=serve)
    t.start()
    c = client_session(socket.create_connection(("127.0.0.1", port)), PSK)
    c.send_data(b"hello tcp")
    c.close()
    t.join(5)
    srv.close()
    assert out["got"][0].payload == b"hello tcp"
