import os
import queue
import time

import pytest

from itp.audit import derive_log_key, read_entries, verify_log
from itp.gui_backend import ClientRunner, ServerRunner, make_audit
from itp.keys import generate_psk, load_psk

PSK = bytes(range(32))


def wait_for(pred, timeout=8.0, pump=None):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if pump:
            pump()
        if pred():
            return True
        time.sleep(0.02)
    return False


class Collector:
    def __init__(self):
        self.q = queue.Queue()
        self.events = []

    def __call__(self, *ev):
        self.events.append(ev)

    def logs(self, target):
        return [e[3] for e in self.events if e[0] == "log" and e[1] == target]

    def states(self, target):
        return [e[2] for e in self.events if e[0] == "state" and e[1] == target]


def start_pair(tmp_path, col):
    audit = make_audit(str(tmp_path / "a.log"), PSK)
    srv = ServerRunner(col)
    srv.start("127.0.0.1", 0, PSK, "lib", str(tmp_path / "srv"), audit)
    cli = ClientRunner(col)
    return srv, cli, audit


def test_backend_message_file_and_fin(tmp_path):
    col = Collector()
    srv, cli, audit = start_pair(tmp_path, col)
    src = tmp_path / "plik.bin"
    src.write_bytes(os.urandom(150_000))
    cli.connect("127.0.0.1", srv.port, PSK, "lib", audit).result(10)
    assert col.states("client")[-1] == "active"
    cli.send_message("witaj").result(5)
    cli.send_file(str(src), 16384, False).result(10)
    cli.close().result(5)
    assert col.states("client")[-1] == "closed"
    assert wait_for(lambda: any("FIN: sesja zakończona" in t for t in col.logs("server")))
    assert (tmp_path / "srv" / "plik.bin").read_bytes() == src.read_bytes()
    assert any("DATA (niezatwierdzone)" in t and "witaj" in t for t in col.logs("server"))
    assert any(e[0] == "progress" and e[1] == e[2] for e in col.events)
    srv.stop()
    assert col.states("server")[-1] == "stopped"
    assert verify_log(str(tmp_path / "a.log"), derive_log_key(PSK)) is None


def test_backend_abort_then_resume(tmp_path):
    col = Collector()
    srv, cli, audit = start_pair(tmp_path, col)
    src = tmp_path / "duzy.bin"
    src.write_bytes(os.urandom(4096 * 60))
    cli.connect("127.0.0.1", srv.port, PSK, "lib", audit).result(10)
    started = []

    def prog(done, total, skipped):
        started.append(done)
        if done == 10:
            cli.session.abort()

    with pytest.raises(Exception):
        cli.session.send_file(str(src), chunk_size=4096, progress=prog)
    assert wait_for(lambda: any("TRUNCATED" in t for t in col.logs("server")))
    cli2 = ClientRunner(col)
    cli2.connect("127.0.0.1", srv.port, PSK, "lib", audit).result(10)
    cli2.send_file(str(src), 4096, True).result(10)
    cli2.close().result(5)
    assert wait_for(lambda: (tmp_path / "srv" / "duzy.bin").exists())
    assert (tmp_path / "srv" / "duzy.bin").read_bytes() == src.read_bytes()
    assert any("pominięto" in e[3] for e in col.events if e[0] == "progress")
    srv.stop()


def test_backend_wrong_psk_reports_error(tmp_path):
    col = Collector()
    srv, cli, audit = start_pair(tmp_path, col)
    cli.connect("127.0.0.1", srv.port, bytes(32), "lib", None).result(10)
    assert col.states("client")[-1] in ("failed", "idle")
    assert any(e[0] == "log" and e[2] == "err" for e in col.events)
    assert wait_for(lambda: any("odrzucona" in t for t in col.logs("server")))
    srv.stop()


def test_backend_abort_when_not_connected_is_noop():
    ClientRunner(Collector()).abort()


def test_keys_require_private_permissions(tmp_path):
    p = tmp_path / "k"
    generate_psk(str(p))
    assert len(load_psk(str(p))) == 32
    os.chmod(p, 0o644)
    with pytest.raises(PermissionError):
        load_psk(str(p))


def tk_root():
    tk = pytest.importorskip("tkinter")
    if not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"):
        pytest.skip("brak ekranu")
    try:
        return tk.Tk()
    except tk.TclError:
        pytest.skip("brak dostępu do ekranu")


def test_gui_window_end_to_end(tmp_path, monkeypatch):
    from tkinter import messagebox
    from itp.gui import App
    errors = []
    monkeypatch.setattr(messagebox, "showerror", lambda *a, **k: errors.append(a))
    monkeypatch.setattr(messagebox, "showwarning", lambda *a, **k: errors.append(a))
    root = tk_root()
    try:
        app = App(root)
        pump = root.update
        psk = tmp_path / "psk.key"
        generate_psk(str(psk))
        app.psk_var.set(str(psk))
        app.audit_var.set(str(tmp_path / "gui.log"))
        app.s_dest.set(str(tmp_path / "odebrane"))
        app.s_port.set("0")
        app._toggle_server()
        assert wait_for(lambda: app.s_btn.cget("text") == "Zatrzymaj serwer", pump=pump)
        assert app.server.running
        app.c_port.set(str(app.server.port))
        assert str(app.c_send.cget("state")) == "disabled"
        app._connect()
        assert wait_for(lambda: app.c_state.cget("text") == "sesja aktywna", pump=pump)
        assert str(app.c_send.cget("state")) == "normal"
        app.c_msg.set("z okna")
        app._send_msg()
        src = tmp_path / "f.bin"
        src.write_bytes(os.urandom(70_000))
        app.c_file.set(str(src))
        app.c_chunk.set("8192")
        app._send_file()
        assert wait_for(lambda: "gotowe" in app.c_prog_text.cget("text"), pump=pump)
        app.client.close()
        assert wait_for(lambda: app.c_state.cget("text") == "sesja zamknięta", pump=pump)
        assert wait_for(lambda: (tmp_path / "odebrane" / "f.bin").exists(), pump=pump)
        assert (tmp_path / "odebrane" / "f.bin").read_bytes() == src.read_bytes()
        s_text = app.s_log.text.get("1.0", "end")
        assert "z okna" in s_text and "PLIK zapisany" in s_text
        app._refresh_audit()
        assert len(app.tree.get_children()) >= 2
        app._set_anchor()
        app._verify_audit()
        assert "spójny" in app.a_info.cget("text")
        # zła ścieżka do PSK: komunikat błędu, brak wyjątku
        app.psk_var.set(str(tmp_path / "nie-ma"))
        app._connect()
        assert errors
        app._on_close()
    finally:
        app = None  # noqa: F841
        import gc
        gc.collect()  # zmienne tkinter sprzątamy przed zniszczeniem okna (bez ostrzeżeń w innym wątku)
        try:
            root.destroy()
        except Exception:
            pass


def test_gui_fault_simulation_option(tmp_path, monkeypatch):
    from tkinter import messagebox
    from itp.gui import App
    monkeypatch.setattr(messagebox, "showerror", lambda *a, **k: None)
    root = tk_root()
    try:
        app = App(root)
        pump = root.update
        psk = tmp_path / "psk.key"
        generate_psk(str(psk))
        app.psk_var.set(str(psk))
        app.audit_var.set(str(tmp_path / "gui.log"))
        app.s_dest.set(str(tmp_path / "odebrane"))
        app.s_port.set("0")
        app._toggle_server()
        assert wait_for(lambda: app.server.running, pump=pump)
        app.c_port.set(str(app.server.port))
        # opcja wyłączona: wiadomość przechodzi
        app._connect()
        assert wait_for(lambda: app.c_state.cget("text") == "sesja aktywna", pump=pump)
        app.c_msg.set("poprawna")
        app._send_msg()
        assert wait_for(lambda: "poprawna" in app.s_log.text.get("1.0", "end"), pump=pump)
        app.client.close()
        assert wait_for(lambda: app.c_state.cget("text") == "sesja zamknięta", pump=pump)
        # opcja włączona: zmiana bitu w treści -> serwer odrzuca ramkę
        app.c_fault_on.set(True)
        app.c_fault_label.set("Zmiana bitu w treści")
        app._fault_changed()
        assert "BAD_TAG" in app.c_fault_info.cget("text")
        app._connect()
        assert wait_for(lambda: app.c_state.cget("text") == "sesja aktywna", pump=pump)
        app.c_msg.set("uszkodzona")
        app._send_msg()
        assert wait_for(lambda: "BAD_TAG" in app.s_log.text.get("1.0", "end"), pump=pump)
        assert wait_for(lambda: app.c_state.cget("text") == "sesja przerwana", pump=pump)
        c_text = app.c_log.text.get("1.0", "end")
        assert "SYMULACJA BŁĘDU: Zmiana bitu w treści" in c_text
        assert "serwer wykrył błąd" in c_text
        # wyłączenie opcji przywraca normalne działanie
        app.c_fault_on.set(False)
        app._fault_changed()
        assert "Wyłączona" in app.c_fault_info.cget("text")
        app._connect()
        assert wait_for(lambda: app.c_state.cget("text") == "sesja aktywna", pump=pump)
        app.c_msg.set("znowu dobra")
        app._send_msg()
        assert wait_for(lambda: "znowu dobra" in app.s_log.text.get("1.0", "end"), pump=pump)
        app._on_close()
    finally:
        app = None  # noqa: F841
        import gc
        gc.collect()  # zmienne tkinter sprzątamy przed zniszczeniem okna (bez ostrzeżeń w innym wątku)
        try:
            root.destroy()
        except Exception:
            pass


def test_cli_send_with_fault_is_rejected(tmp_path, capsys):
    from itp import cli
    psk = tmp_path / "psk.key"
    generate_psk(str(psk))
    col = Collector()
    srv = ServerRunner(col)
    srv.start("127.0.0.1", 0, load_psk(str(psk)), "lib", str(tmp_path / "srv"), None)
    try:
        with pytest.raises(SystemExit) as ex:
            cli.main(["send", "--psk", str(psk), "--port", str(srv.port), "-m", "a", "-m", "b", "-m", "c",
                      "--fault", "bit_payload"])
        assert ex.value.code == 2
        out = capsys.readouterr()
        assert "SYMULACJA BŁĘDU" in out.out
        assert wait_for(lambda: any("BAD_TAG" in t for t in col.logs("server")))
        # bez --fault ta sama komenda przechodzi
        cli.main(["send", "--psk", str(psk), "--port", str(srv.port), "-m", "ok"])
        assert "zakończono poprawnie" in capsys.readouterr().out
    finally:
        srv.stop()


def _client_logs(col):
    return col.logs("client")


def _connect_pair(tmp_path, col, mode):
    srv = ServerRunner(col)
    srv.start("127.0.0.1", 0, PSK, "lib", str(tmp_path / "srv"), None)
    cli = ClientRunner(col)
    cli.set_fault(mode)
    cli.connect("127.0.0.1", srv.port, PSK, "lib", None).result(10)
    return srv, cli


def test_messages_say_what_actually_left_the_client(tmp_path):
    col = Collector()
    srv, cli = _connect_pair(tmp_path, col, "drop")
    cli.send_message("pierwsza").result(5)
    assert any("NIE wysłano" in t and "pierwsza" in t for t in _client_logs(col))
    assert not any("wysłano DATA: 'pierwsza'" in t for t in _client_logs(col))
    # druga wiadomość przechodzi (po usunięciu następna nie jest uszkadzana) i ujawnia lukę
    cli.send_message("druga").result(5)
    assert wait_for(lambda: any("REPLAY_OR_REORDER" in t for t in col.logs("server")))
    assert any("serwer wykrył błąd i przerwał sesję (ALERT)" in t for t in _client_logs(col))
    srv.stop()


def test_reorder_is_described_as_held_then_swapped(tmp_path):
    col = Collector()
    srv, cli = _connect_pair(tmp_path, col, "reorder")
    cli.send_message("jeden").result(5)
    assert any("wstrzymano DATA 'jeden'" in t for t in _client_logs(col))
    assert not any("DATA 'jeden'" in t for t in col.logs("server"))  # serwer jej jeszcze nie widzi
    cli.send_message("dwa").result(5)
    assert any("PRZED wstrzymaną" in t for t in _client_logs(col))
    assert wait_for(lambda: any("REPLAY_OR_REORDER" in t for t in col.logs("server")))
    srv.stop()


def test_server_reports_discarded_uncommitted_messages(tmp_path):
    col = Collector()
    srv, cli = _connect_pair(tmp_path, col, None)
    cli.send_message("dobra").result(5)
    cli.set_fault("replay")
    cli.send_message("zduplikowana").result(5)
    assert wait_for(lambda: any("odrzucono 2 niezatwierdzonych wiadomości" in t for t in col.logs("server")))
    assert any("dwukrotnie" in t for t in _client_logs(col))
    srv.stop()


def test_closed_connection_is_not_reported_as_detected_error(tmp_path):
    """Serwer zamyka połączenie bez ALERT (np. bezczynność): klient nie może twierdzić, że wykrył błąd."""
    import socket
    import threading
    from itp.session import server_session
    lsock = socket.create_server(("127.0.0.1", 0))
    port = lsock.getsockname()[1]

    def serve():
        conn, _ = lsock.accept()
        s = server_session(conn, PSK, timeout=5)
        s.abort()  # zamknięcie gniazda bez FIN i bez ALERT

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    col = Collector()
    cli = ClientRunner(col)
    cli.set_fault("bit_payload")
    cli.connect("127.0.0.1", port, PSK, "lib", None).result(10)
    t.join(5)
    cli.send_message("x").result(10)
    lsock.close()
    logs = _client_logs(col)
    assert any("bez ALERT" in x for x in logs), logs
    assert not any("wykrył błąd i przerwał sesję (ALERT)" in x for x in logs)
