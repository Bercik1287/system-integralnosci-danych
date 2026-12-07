"""Logika okna graficznego bez zależności od tkinter (testowalna w pythonie bez ekranu).

Sesje ITP są blokujące, więc serwer i klient działają w wątkach, a do interfejsu wysyłają
zdarzenia przez ``emit(kind, *args)``:
  ("log", cel, poziom, tekst)      cel: "server" | "client"; poziom: info | ok | warn | err
  ("state", cel, stan)             stany klienta: idle | connecting | active | closed | failed;
                                   serwera: stopped | listening
  ("progress", wartosc, maks, tekst)
"""

from __future__ import annotations

import os
import select
import socket
import threading
from concurrent.futures import ThreadPoolExecutor

from . import errors as E
from .audit import AuditLog, derive_log_key
from .faults import FaultInjector, mode_expectation
from .session import DataEvent, FileEvent, FinEvent, client_session, server_session


_AUDITS: dict[tuple[str, bytes], AuditLog] = {}
_AUDITS_LOCK = threading.Lock()


def make_audit(path: str | None, psk: bytes, key: bytes | None = None) -> AuditLog | None:
    """Jedna instancja dziennika na plik w procesie.

    Serwer i klient w tym samym oknie domyślnie piszą do tego samego pliku. Gdyby każdy miał własną
    instancję (własne „ostatnie ogniwo”), ich wpisy przeplatałyby się i łańcuch HMAC by się zerwał.
    """
    if not path:
        return None
    k = key or derive_log_key(psk)
    ident = (os.path.abspath(path), k)
    with _AUDITS_LOCK:
        if ident not in _AUDITS:
            _AUDITS[ident] = AuditLog(path, k)
        return _AUDITS[ident]


class ServerRunner:
    def __init__(self, emit):
        self.emit = emit
        self._srv: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.port = 0

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self, host: str, port: int, psk: bytes, impl: str, dest: str, audit: AuditLog | None):
        if self.running:
            raise RuntimeError("serwer już działa")
        os.makedirs(dest, exist_ok=True)
        self._srv = socket.create_server((host, port))
        self._srv.settimeout(0.3)
        self.port = self._srv.getsockname()[1]
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, args=(psk, impl, dest, audit), daemon=True)
        self._thread.start()
        self.emit("state", "server", "listening")
        self.emit("log", "server", "info", f"nasłuch na {host}:{self.port} (SHA-256: {impl}), katalog: {dest}")

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(2)
        if self._srv:
            self._srv.close()
        self._srv = None
        self.emit("state", "server", "stopped")
        self.emit("log", "server", "info", "serwer zatrzymany")

    def _loop(self, psk, impl, dest, audit):
        while not self._stop.is_set():
            try:
                conn, addr = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn, addr, psk, impl, dest, audit), daemon=True).start()

    def _handle(self, conn, addr, psk, impl, dest, audit):
        who = f"{addr[0]}:{addr[1]}"
        log = lambda lvl, t: self.emit("log", "server", lvl, f"[{who}] {t}")  # noqa: E731
        pending = 0
        try:
            s = server_session(conn, psk, impl=impl, audit=audit, dest_dir=dest, timeout=60)
            log("ok", "sesja aktywna (uzgodnienie i klucze OK)")
            while True:
                ev = s.recv_event()
                if isinstance(ev, DataEvent):
                    pending += 1
                    log("info", f"DATA (niezatwierdzone): {ev.payload.decode('utf-8', 'replace')!r}")
                elif isinstance(ev, FileEvent):
                    log("ok", f"PLIK zapisany po weryfikacji korzenia Merkle: {ev.path} ({ev.size} B)")
                elif isinstance(ev, FinEvent):
                    log("ok", f"FIN: sesja zakończona poprawnie, zatwierdzono {pending} wiadomości")
                    return
        except E.TruncatedError as e:
            log("warn", "połączenie zerwane bez FIN (TRUNCATED): dane niezatwierdzone odrzucone"
                f" ({pending} wiadomości); częściowe pliki zachowane do wznowienia")
        except E.ITPError as e:
            extra = f"; odrzucono {pending} niezatwierdzonych wiadomości" if pending else ""
            log("err", f"sesja odrzucona: {e}{extra}")
        except Exception as e:  # noqa: BLE001
            log("err", f"błąd: {e}")


class ClientRunner:
    """Jedna sesja klienta; operacje wykonywane kolejno w jednym wątku roboczym."""

    def __init__(self, emit):
        self.emit = emit
        self.session = None
        self.fault_mode: str | None = None  # None = bez symulacji błędów
        self._pool = ThreadPoolExecutor(max_workers=1)

    # --- symulacja błędów w wiadomościach (faults.py)
    def _injector(self):
        def noted(mode, label):
            self._log("warn", f"SYMULACJA BŁĘDU: {label}. Spodziewana reakcja serwera: {mode_expectation(mode)}")
        return FaultInjector(self.fault_mode, on_fault=noted)

    def set_fault(self, mode: str | None) -> None:
        """Włącza (tryb z faults.MODES) lub wyłącza (None) uszkadzanie wysyłanych wiadomości."""
        self.fault_mode = mode
        if self.session is not None:
            self.session.fault = self._injector() if mode else None

    def _await_reaction(self) -> None:
        """Po wiadomości z symulacją czeka chwilę na reakcję serwera (ALERT i zamknięcie sesji)."""
        sock = self.session.sock
        ready, _, _ = select.select([sock], [], [], 0.6)
        if not ready:
            return
        try:
            self.session.recv_event()
        except E.PeerAlert:
            self._log("err", "serwer wykrył błąd i przerwał sesję (ALERT). Połącz się ponownie, aby kontynuować.")
            self.emit("state", "client", "failed")
        except E.TruncatedError:
            self._log("err", "serwer zamknął połączenie bez ALERT (np. z powodu bezczynności), a nie z powodu "
                             "wykrytego błędu. Połącz się ponownie, aby kontynuować.")
            self.emit("state", "client", "failed")
        except E.ProtocolError as e:
            self._log("err", f"klient odrzucił ramkę od serwera: {e}. Połącz się ponownie.")
            self.emit("state", "client", "failed")

    def _log(self, lvl, text):
        self.emit("log", "client", lvl, text)

    def _run(self, fn, *a):
        def wrapped():
            try:
                fn(*a)
            except E.TruncatedError:
                self._log("warn", "połączenie zerwane (TRUNCATED). Wznów wysyłanie w nowej sesji z opcją „wznów”.")
                self.emit("state", "client", "failed")
            except E.ITPError as e:
                self._log("err", f"sesja przerwana: {e}")
                self.emit("state", "client", "failed")
            except (OSError, ValueError, RuntimeError) as e:
                self._log("err", str(e))
                if self.session is None or self.session.state != "active":
                    self.emit("state", "client", "failed" if self.session else "idle")
        return self._pool.submit(wrapped)

    def connect(self, host, port, psk, impl, audit):
        def work():
            self.emit("state", "client", "connecting")
            sock = socket.create_connection((host, port), timeout=10)
            try:
                self.session = client_session(sock, psk, impl=impl, audit=audit, timeout=60)
            except Exception:
                self.session = None
                raise
            if self.fault_mode:
                self.session.fault = self._injector()
            self._log("ok", f"połączono z {host}:{port}; sesja aktywna, klucze wyprowadzone")
            self.emit("state", "client", "active")
        return self._run(work)

    def send_message(self, text):
        def work():
            inj = self.session.fault
            before = inj.count if inj else 0
            was_holding = bool(inj and inj.holding)
            self.session.send_data(text.encode())
            self._log(*self._describe_send(text, inj, before, was_holding))
            if self.session.fault is not None:
                self._await_reaction()
        return self._run(work)

    @staticmethod
    def _describe_send(text, inj, before, was_holding):
        """Zwraca (poziom, tekst) opisujący, co FAKTYCZNIE opuściło klienta."""
        if inj is None or inj.count == before:
            if was_holding:
                return ("warn", f"wysłano DATA {text!r} PRZED wstrzymaną wcześniej ramką (kolejność zamieniona)")
            return ("info", f"wysłano DATA: {text!r}")
        mode = inj.last_mode
        if mode == "drop":
            return ("warn", f"NIE wysłano DATA {text!r}: ramka usunięta. Serwer wykryje lukę dopiero przy następnej ramce")
        if mode == "reorder":
            return ("warn", f"wstrzymano DATA {text!r}: zostanie wysłana po następnej ramce (kolejność zamieniona), "
                            "więc serwer na razie jej nie widzi")
        if mode == "replay":
            return ("warn", f"wysłano DATA {text!r} dwukrotnie (ta sama ramka)")
        return ("warn", f"wysłano DATA {text!r} z uszkodzeniem")

    def send_file(self, path, chunk_size, resume):
        def work():
            def prog(done, total, skipped):
                self.emit("progress", done, total, f"{os.path.basename(path)}: blok {done}/{total}"
                          + (f" (pominięto {skipped})" if skipped else ""))
            self.emit("progress", 0, 1, "liczenie drzewa Merkle…")
            r = self.session.send_file(path, chunk_size=chunk_size, resume=resume, progress=prog)
            self.emit("progress", 1, 1, "gotowe")
            self._log("ok", f"plik wysłany: {r['sent']}/{r['chunks']} bloków (pominięto {r['skipped']}), "
                            f"korzeń {r['root'].hex()[:16]}…")
        return self._run(work)

    def close(self):
        def work():
            self.session.close()
            self._log("ok", "sesja zakończona poprawnie (FIN / FIN_ACK)")
            self.emit("state", "client", "closed")
        return self._run(work)

    def abort(self):
        """Natychmiastowe zerwanie połączenia bez FIN (symulacja awarii sieci)."""
        if self.session is not None:
            self.session.abort()
            self._log("warn", "połączenie zerwane ręcznie (bez FIN)")
            self.emit("state", "client", "failed")
