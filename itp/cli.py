"""Interfejs wiersza poleceń: python -m itp <polecenie>."""

from __future__ import annotations

import argparse
import socket
import sys
import threading

from . import errors as E
from .audit import AuditLog, derive_log_key, verify_log
from .keys import generate_psk, load_psk
from .session import DataEvent, FileEvent, FinEvent, client_session, server_session


def _audit(args, psk):
    if not args.log:
        return None
    key = open(args.log_key, "rb").read() if args.log_key else derive_log_key(psk)
    return AuditLog(args.log, key)


def _serve_conn(conn, addr, psk, args, audit):
    try:
        s = server_session(conn, psk, impl=args.impl, audit=audit, dest_dir=args.dest)
        print(f"[{addr[0]}:{addr[1]}] sesja aktywna")
        got = s.receive_until_fin()
        for ev in got:
            if isinstance(ev, DataEvent):
                print(f"[{addr[0]}:{addr[1]}] DATA: {ev.payload!r}")
            elif isinstance(ev, FileEvent):
                print(f"[{addr[0]}:{addr[1]}] PLIK: {ev.path} ({ev.size} B, korzeń {ev.root.hex()[:16]}…)")
        print(f"[{addr[0]}:{addr[1]}] zakończono poprawnie (FIN)")
    except E.TruncatedError as e:
        print(f"[{addr[0]}:{addr[1]}] UCIĘCIE: {len(e.partial)} niezatwierdzonych zdarzeń odrzucono", file=sys.stderr)
    except E.ITPError as e:
        print(f"[{addr[0]}:{addr[1]}] odrzucono: {e}", file=sys.stderr)


def cmd_serve(args):
    psk = load_psk(args.psk)
    audit = _audit(args, psk)  # jedna instancja dla wszystkich połączeń (łańcuch HMAC jest współdzielony)
    with socket.create_server((args.host, args.port)) as srv:
        print(f"nasłuch na {args.host}:{args.port} (impl={args.impl}, katalog={args.dest})")
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=_serve_conn, args=(conn, addr, psk, args, audit), daemon=True).start()


def cmd_send(args):
    psk = load_psk(args.psk)
    sock = socket.create_connection((args.host, args.port), timeout=30)
    s = client_session(sock, psk, impl=args.impl, audit=_audit(args, psk))
    if args.fault:
        from .faults import FaultInjector, mode_expectation
        s.fault = FaultInjector(args.fault, every=args.fault_every,
                                on_fault=lambda m, d: print(f"SYMULACJA BŁĘDU: {d}; spodziewana reakcja: {mode_expectation(m)}"))
    try:
        for m in args.message or []:
            s.send_data(m.encode())
    except E.ITPError as e:
        print(f"sesja przerwana przez serwer lub sieć: {e}", file=sys.stderr)
        sys.exit(2)
    try:
        for f in args.file or []:
            r = s.send_file(f, chunk_size=args.chunk, resume=args.resume)
            print(f"{f}: wysłano {r['sent']}/{r['chunks']} bloków (pominięto {r['skipped']}), korzeń {r['root'].hex()}")
        s.close()
    except E.ITPError as e:
        print(f"sesja przerwana przez serwer lub sieć: {e}", file=sys.stderr)
        sys.exit(2)
    print("zakończono poprawnie (FIN/FIN_ACK)")


def cmd_keygen(args):
    generate_psk(args.path)
    print(f"zapisano 32 B losowych bajtów do {args.path} (0600)")


def cmd_verify_log(args):
    psk = load_psk(args.psk) if args.psk else b""
    key = open(args.log_key, "rb").read() if args.log_key else derive_log_key(psk)
    bad = verify_log(args.path, key, expected_last=args.anchor)
    if bad is None:
        print("dziennik spójny")
    else:
        print(f"ŁAŃCUCH ZERWANY przy linii {bad}")
        sys.exit(1)


def cmd_lenext(args):
    from .lenext import demo
    res = demo(args.trials)
    print(f"atak przez wydłużenie, {args.trials} prób:")
    for k, v in res.items():
        print(f"  {k:16s} udane: {v}/{args.trials}")


def cmd_bench(args):
    from .bench import run
    run()


def cmd_gui(args):
    from .gui import main as gui_main
    gui_main()


def main(argv=None):
    p = argparse.ArgumentParser(prog="itp", description="Integrity Transfer Protocol (SHA-256)")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--psk", required=True, help="plik PSK (32 B, uprawnienia 0600)")
        sp.add_argument("--impl", choices=("own", "lib"), default="lib", help="implementacja SHA-256")
        sp.add_argument("--log", help="plik dziennika audytowego")
        sp.add_argument("--log-key", help="plik klucza k_log (domyślnie z PSK)")

    sp = sub.add_parser("keygen"); sp.add_argument("path"); sp.set_defaults(fn=cmd_keygen)
    sp = sub.add_parser("serve"); common(sp)
    sp.add_argument("--host", default="127.0.0.1"); sp.add_argument("--port", type=int, default=9000)
    sp.add_argument("--dest", default=".", help="katalog zapisu plików"); sp.set_defaults(fn=cmd_serve)
    sp = sub.add_parser("send"); common(sp)
    sp.add_argument("--host", default="127.0.0.1"); sp.add_argument("--port", type=int, default=9000)
    sp.add_argument("-m", "--message", action="append"); sp.add_argument("-f", "--file", action="append")
    sp.add_argument("--chunk", type=int, default=64 * 1024); sp.add_argument("--resume", action="store_true")
    from .faults import MODES as _MODES
    sp.add_argument("--fault", choices=list(_MODES), help="symuluj błędy w wiadomościach (-m)")
    sp.add_argument("--fault-every", type=int, default=1, help="uszkadzaj co N-tą wiadomość (domyślnie każdą)")
    sp.set_defaults(fn=cmd_send)
    sp = sub.add_parser("verify-log"); sp.add_argument("path")
    sp.add_argument("--psk"); sp.add_argument("--log-key"); sp.add_argument("--anchor", help="oczekiwane ostatnie ogniwo")
    sp.set_defaults(fn=cmd_verify_log)
    sp = sub.add_parser("lenext-demo"); sp.add_argument("--trials", type=int, default=100); sp.set_defaults(fn=cmd_lenext)
    sp = sub.add_parser("bench"); sp.set_defaults(fn=cmd_bench)
    sp = sub.add_parser("gui", help="okno graficzne (tkinter)"); sp.set_defaults(fn=cmd_gui)

    sys.stdout.reconfigure(line_buffering=True)
    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
