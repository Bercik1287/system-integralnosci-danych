import os
import random

import pytest

from itp import errors as E
from itp.audit import read_entries
from itp.faults import CONCRETE, MODES, FaultInjector
from helpers import codes, run_pair


def server(s):
    return s.receive_until_fin()


def client_with(mode, n=4, every=1, seed=1):
    inj = FaultInjector(mode, every=every, rng=random.Random(seed))

    def fn(c):
        c.fault = inj
        for i in range(n):
            c.send_data(b"m%d" % i)
        c.close()
    fn.inj = inj
    return fn


EXPECT = {"bit_payload": "BAD_TAG", "bit_tag": "BAD_TAG", "bit_header": "BAD_TAG",
          "replay": "REPLAY_OR_REORDER", "reorder": "REPLAY_OR_REORDER", "drop": "REPLAY_OR_REORDER"}


@pytest.mark.parametrize("mode", CONCRETE)
def test_each_fault_is_detected_with_expected_code(tmp_path, mode):
    cl = client_with(mode)
    so, co, slog, clog, _ = run_pair(server, cl, tmp_path, timeout=3)
    assert isinstance(so.error, E.ProtocolError), (mode, so.error, so.value)
    assert so.error.code == EXPECT[mode]
    assert EXPECT[mode] in codes(slog)
    assert cl.inj.count >= 1 and cl.inj.last_mode == mode


def test_no_fault_means_no_error(tmp_path):
    so, co, *_ = run_pair(server, lambda c: [c.send_data(b"x") for _ in range(3)] and c.close(), tmp_path)
    assert so.error is None and co.error is None


def test_every_n_skips_first_messages(tmp_path):
    cl = client_with("bit_payload", n=5, every=3)
    so, *_ = run_pair(server, cl, tmp_path, timeout=3)
    assert so.error.code == "BAD_TAG"
    e = [x for x in read_entries(tmp_path / "s.log")
         if x["code"] == "BAD_TAG"][0]
    assert e["seq_received"] == 2  # 3. wiadomość (numer 2 od zera), wcześniejsze przyjęte


def test_random_mode_only_produces_known_detections(tmp_path):
    for seed in range(12):
        d = tmp_path / str(seed)
        d.mkdir()
        so, *_ = run_pair(server, client_with("random", seed=seed), d, timeout=3)
        assert isinstance(so.error, E.ProtocolError)
        assert so.error.code in ("BAD_TAG", "REPLAY_OR_REORDER")


def test_only_messages_are_corrupted_files_pass(tmp_path):
    src = tmp_path / "f.bin"
    src.write_bytes(os.urandom(50_000))

    def cl(c):
        c.fault = FaultInjector("bit_payload")
        c.send_file(str(src), chunk_size=8192)  # FILE_BEGIN/CHUNK/FILE_END nie są wiadomościami
        c.close()

    so, co, *_ = run_pair(server, cl, tmp_path, timeout=5)
    assert so.error is None and co.error is None
    assert (tmp_path / "srv" / "f.bin").read_bytes() == src.read_bytes()


def test_unknown_mode_rejected():
    with pytest.raises(ValueError):
        FaultInjector("nie-ma")
    assert "random" in MODES
