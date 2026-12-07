"""Wspólne narzędzia testów: pary sesji i proxy MITM działające na poziomie ramek."""

from __future__ import annotations

import os
import socket
import threading

from itp.audit import AuditLog, derive_log_key, read_entries
from itp.frame import HEADER_LEN, TAG_LEN, parse_header, read_exact
from itp.session import client_session, server_session

PSK = bytes(range(32))


class Relay:
    """Pośrednik między klientem a serwerem. mutate(dir, idx, frame, ctx) -> list|None."""

    def __init__(self, c_side, s_side, mutate=None):
        self.c, self.s, self.mutate = c_side, s_side, mutate
        self.history = {"c2s": [], "s2c": []}
        self.threads = []
        self.closed = False

    def send_to(self, direction, data):
        try:
            (self.s if direction == "c2s" else self.c).sendall(data)
        except OSError:
            pass

    def close(self):
        self.closed = True
        for sk in (self.c, self.s):
            try:
                sk.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sk.close()
            except OSError:
                pass

    def _pump(self, direction):
        src, dst = (self.c, self.s) if direction == "c2s" else (self.s, self.c)
        idx = 0
        untagged = 2 if direction == "c2s" else 1
        try:
            while not self.closed:
                hdr = read_exact(src, HEADER_LEN)
                h = parse_header(hdr)
                body = read_exact(src, h.length + (0 if idx < untagged else TAG_LEN))
                frame = hdr + body
                self.history[direction].append(frame)
                out = [frame] if self.mutate is None else self.mutate(direction, idx, frame, self)
                idx += 1
                for f in out or []:
                    dst.sendall(f)
        except Exception:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def start(self):
        for d in ("c2s", "s2c"):
            t = threading.Thread(target=self._pump, args=(d,), daemon=True)
            t.start()
            self.threads.append(t)


class Outcome:
    def __init__(self):
        self.value = None
        self.error = None


def run_pair(server_fn, client_fn, tmp_path, mutate=None, psk=PSK, server_psk=None,
             server_kw=None, client_kw=None, timeout=5.0):
    """Uruchamia serwer w wątku, klienta w bieżącym; zwraca (wynik_s, wynik_c, log_s, log_c)."""
    a, b = socket.socketpair()
    relay = None
    if mutate is not None:
        c_app, c_proxy = a, None
        pa, pb = socket.socketpair()
        qa, qb = socket.socketpair()
        # klient <-> pa ; proxy: pb <-> qa ; qb <-> serwer
        c_app, s_app = pa, qb
        relay = Relay(pb, qa, mutate)
        # pb: strona klienta, qa: strona serwera
        relay.c, relay.s = pb, qa
        relay.start()
    else:
        c_app, s_app = a, b
    logs = {}
    for who in ("s", "c"):
        logs[who] = AuditLog(str(tmp_path / f"{who}.log"), derive_log_key(psk))
    s_out, c_out = Outcome(), Outcome()
    skw = dict(audit=logs["s"], timeout=timeout, dest_dir=str(tmp_path / "srv"))
    skw.update(server_kw or {})
    ckw = dict(audit=logs["c"], timeout=timeout, dest_dir=str(tmp_path / "cli"))
    ckw.update(client_kw or {})
    os.makedirs(tmp_path / "srv", exist_ok=True)
    os.makedirs(tmp_path / "cli", exist_ok=True)

    def srv():
        try:
            s = server_session(s_app, server_psk or psk, **skw)
            s_out.value = server_fn(s)
        except BaseException as e:  # noqa: BLE001
            s_out.error = e

    th = threading.Thread(target=srv, daemon=True)
    th.start()
    try:
        c = client_session(c_app, psk, **ckw)
        c_out.value = client_fn(c)
    except BaseException as e:  # noqa: BLE001
        c_out.error = e
    th.join(timeout + 2)
    if relay:
        relay.close()
    for sk in (c_app, s_app):
        try:
            sk.close()
        except OSError:
            pass
    return s_out, c_out, logs["s"].path, logs["c"].path, relay


def codes(path):
    try:
        return [e["code"] for e in read_entries(path)]
    except FileNotFoundError:
        return []
