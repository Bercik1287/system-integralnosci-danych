"""Uproszczone pomiary P1, P2, P5 z rozdziału 8.5 (mediana z powtórzeń)."""

from __future__ import annotations

import hashlib
import os
import socket
import statistics
import threading
import time

from .hashing import Crypto
from .session import client_session, server_session


def _median(fn, reps=7):
    ts = []
    for _ in range(reps):
        t = time.perf_counter()
        fn()
        ts.append(time.perf_counter() - t)
    return statistics.median(ts)


def run():
    print("P1: przepustowość skrótu [MB/s]")
    for size in (64, 1024, 65536, 1 << 20):
        data = os.urandom(size)
        row = []
        own_reps = 1 if size > 65536 else 3
        for name, fn, reps in (
            ("own", lambda: Crypto("own").sha256(data), own_reps),
            ("lib", lambda: hashlib.sha256(data).digest(), 20),
            ("sha3-256", lambda: hashlib.sha3_256(data).digest(), 20),
            ("blake2b", lambda: hashlib.blake2b(data, digest_size=32).digest(), 20),
        ):
            n = max(1, 2000 if size <= 1024 else 20)
            t = _median(lambda: [fn() for _ in range(n)] if reps > 3 else fn(), reps)
            row.append(f"{name}={size * (n if reps > 3 else 1) / t / 1e6:9.2f}")
        print(f"  {size:>8} B  " + "  ".join(row))

    print("P2: HMAC-SHA-256, µs/wiadomość (lib)")
    key = os.urandom(32)
    for size in (64, 1024, 4096):
        data = os.urandom(size)
        c = Crypto("lib")
        hk = c.hmac_key(key)
        pre = _median(lambda: [hk.mac(data) for _ in range(1000)]) / 1000 * 1e6
        raw = _median(lambda: [c.hmac(key, data) for _ in range(1000)]) / 1000 * 1e6
        print(f"  {size:>5} B  ze stanami ipad/opad: {pre:7.2f}  bez: {raw:7.2f}")

    print("P5: uzgodnienie sesji")
    psk = os.urandom(32)

    def one():
        a, b = socket.socketpair()
        th = threading.Thread(target=lambda: server_session(b, psk))
        th.start()
        client_session(a, psk)
        th.join()
    ms = _median(one, 20) * 1e3
    print(f"  {ms:.2f} ms/sesję ({1000 / ms:.0f} sesji/s)")
