"""Okno graficzne (tkinter): serwer, klient i podgląd dziennika audytowego. Uruchomienie: python -m itp gui"""

from __future__ import annotations

import os
import queue
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .audit import derive_log_key, read_entries, verify_log
from .faults import MODES, mode_expectation
from .gui_backend import ClientRunner, ServerRunner, make_audit
from .keys import generate_psk, load_psk

TAGS = {"info": None, "ok": "#12805c", "warn": "#a15c00", "err": "#b3261e"}
CLIENT_STATES = {"idle": "niepołączony", "connecting": "łączenie…", "active": "sesja aktywna",
                 "closed": "sesja zamknięta", "failed": "sesja przerwana"}
SERVER_STATES = {"stopped": "zatrzymany", "listening": "nasłuchuje"}
CODE_HELP = {
    "SESSION_OK": "uzgodnienie zakończone",
    "BAD_TAG": "zły tag HMAC: ramka zmieniona lub sfałszowana",
    "BAD_FORMAT": "niepoprawna składnia ramki",
    "BAD_CONTEXT": "ramka z innej sesji lub w złym stanie",
    "REPLAY_OR_REORDER": "powtórzenie, przestawienie lub usunięcie ramki",
    "HANDSHAKE_FAIL": "uzgodnienie nieudane (PSK, algorytm)",
    "TRUNCATED": "połączenie zerwane bez FIN",
    "PEER_ALERT": "druga strona przerwała sesję",
    "FIN_MISMATCH": "niezgodna liczba ramek w FIN",
    "MERKLE_MISMATCH": "zły korzeń Merkle pliku",
    "FILE_INCOMPLETE": "brakuje bloków pliku",
}


class LogBox(ttk.Frame):
    """Tylko-do-odczytu pole tekstowe z kolorowaniem poziomów."""

    def __init__(self, master, height=12):
        super().__init__(master)
        self.text = tk.Text(self, height=height, wrap="word", state="disabled", relief="flat",
                            borderwidth=1, font=("TkFixedFont", 10))
        sb = ttk.Scrollbar(self, command=self.text.yview)
        self.text.configure(yscrollcommand=sb.set)
        self.text.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        for lvl, color in TAGS.items():
            if color:
                self.text.tag_configure(lvl, foreground=color)

    def add(self, level, line):
        self.text.configure(state="normal")
        self.text.insert("end", time.strftime("%H:%M:%S ") + line + "\n", level)
        self.text.configure(state="disabled")
        self.text.see("end")


class App(ttk.Frame):
    def __init__(self, root):
        super().__init__(root, padding=8)
        self.root = root
        root.title("ITP: Integrity Transfer Protocol")
        root.minsize(760, 600)
        self.pack(fill="both", expand=True)
        self.q: queue.Queue = queue.Queue()
        emit = lambda *ev: self.q.put(ev)  # noqa: E731  (zdarzenia z wątków roboczych)
        self.server = ServerRunner(emit)
        self.client = ClientRunner(emit)
        self._psk: bytes | None = None
        self._build()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._poll()

    # ---------------------------------------------------------------- budowa

    def _build(self):
        cfg = ttk.LabelFrame(self, text="Ustawienia wspólne", padding=8)
        cfg.pack(fill="x")
        base = os.path.join(os.path.expanduser("~"), "ITP")  # domyślny katalog roboczy użytkownika
        os.makedirs(base, exist_ok=True)
        self.base = base
        self.psk_var = tk.StringVar(value=os.path.join(base, "psk.key"))
        self.impl_var = tk.StringVar(value="lib")
        self.audit_var = tk.StringVar(value=os.path.join(base, "itp-audit.log"))
        ttk.Label(cfg, text="Plik PSK (32 B)").grid(row=0, column=0, sticky="w")
        ttk.Entry(cfg, textvariable=self.psk_var).grid(row=0, column=1, sticky="ew", padx=6)
        ttk.Button(cfg, text="Wybierz…", command=lambda: self._pick_open(self.psk_var)).grid(row=0, column=2)
        ttk.Button(cfg, text="Generuj nowy…", command=self._gen_psk).grid(row=0, column=3, padx=(6, 0))
        ttk.Label(cfg, text="SHA-256").grid(row=1, column=0, sticky="w", pady=(6, 0))
        ttk.Combobox(cfg, textvariable=self.impl_var, values=("lib", "own"), state="readonly", width=8
                     ).grid(row=1, column=1, sticky="w", padx=6, pady=(6, 0))
        ttk.Label(cfg, text="(own = własna implementacja, ok. 3000× wolniejsza)").grid(row=1, column=1, sticky="e")
        ttk.Label(cfg, text="Dziennik audytowy").grid(row=2, column=0, sticky="w", pady=(6, 0))
        ttk.Entry(cfg, textvariable=self.audit_var).grid(row=2, column=1, sticky="ew", padx=6, pady=(6, 0))
        ttk.Button(cfg, text="Wybierz…", command=lambda: self._pick_save(self.audit_var)).grid(row=2, column=2, pady=(6, 0))
        cfg.columnconfigure(1, weight=1)

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, pady=(8, 0))
        self.nb = nb
        self._build_server(nb)
        self._build_client(nb)
        self._build_audit(nb)

    def _build_server(self, nb):
        f = ttk.Frame(nb, padding=8)
        nb.add(f, text="Serwer")
        self.s_host = tk.StringVar(value="127.0.0.1")
        self.s_port = tk.StringVar(value="9000")
        self.s_dest = tk.StringVar(value=os.path.join(os.path.expanduser("~"), "ITP", "odebrane"))
        row = ttk.Frame(f)
        row.pack(fill="x")
        ttk.Label(row, text="Adres").pack(side="left")
        ttk.Entry(row, textvariable=self.s_host, width=16).pack(side="left", padx=6)
        ttk.Label(row, text="Port").pack(side="left")
        ttk.Entry(row, textvariable=self.s_port, width=7).pack(side="left", padx=6)
        self.s_btn = ttk.Button(row, text="Uruchom serwer", command=self._toggle_server)
        self.s_btn.pack(side="left", padx=6)
        self.s_state = ttk.Label(row, text=SERVER_STATES["stopped"], font=("TkDefaultFont", 10, "bold"))
        self.s_state.pack(side="left", padx=6)
        row2 = ttk.Frame(f)
        row2.pack(fill="x", pady=6)
        ttk.Label(row2, text="Katalog odebranych plików").pack(side="left")
        ttk.Entry(row2, textvariable=self.s_dest).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(row2, text="Wybierz…", command=lambda: self._pick_dir(self.s_dest)).pack(side="left")
        self.s_log = LogBox(f)
        self.s_log.pack(fill="both", expand=True)

    def _build_client(self, nb):
        f = ttk.Frame(nb, padding=8)
        nb.add(f, text="Klient")
        self.c_host = tk.StringVar(value="127.0.0.1")
        self.c_port = tk.StringVar(value="9000")
        row = ttk.Frame(f)
        row.pack(fill="x")
        ttk.Label(row, text="Serwer").pack(side="left")
        ttk.Entry(row, textvariable=self.c_host, width=16).pack(side="left", padx=6)
        ttk.Label(row, text="Port").pack(side="left")
        ttk.Entry(row, textvariable=self.c_port, width=7).pack(side="left", padx=6)
        self.c_connect = ttk.Button(row, text="Połącz", command=self._connect)
        self.c_connect.pack(side="left", padx=6)
        self.c_state = ttk.Label(row, text=CLIENT_STATES["idle"], font=("TkDefaultFont", 10, "bold"))
        self.c_state.pack(side="left", padx=6)

        msg = ttk.LabelFrame(f, text="Wiadomość", padding=6)
        msg.pack(fill="x", pady=6)
        self.c_msg = tk.StringVar()
        self.c_msg_entry = ttk.Entry(msg, textvariable=self.c_msg)
        self.c_msg_entry.pack(side="left", fill="x", expand=True)
        self.c_msg_entry.bind("<Return>", lambda e: self._send_msg())
        self.c_send = ttk.Button(msg, text="Wyślij", command=self._send_msg)
        self.c_send.pack(side="left", padx=(6, 0))

        fa = ttk.LabelFrame(f, text="Symulacja błędów (do demonstracji wykrywania)", padding=6)
        fa.pack(fill="x", pady=(0, 6))
        self.c_fault_on = tk.BooleanVar(value=False)
        self.c_fault_label = tk.StringVar(value=MODES["random"][0])
        r0 = ttk.Frame(fa)
        r0.pack(fill="x")
        ttk.Checkbutton(r0, text="Symuluj błędy w wiadomościach", variable=self.c_fault_on,
                        command=self._fault_changed).pack(side="left")
        self.c_fault_combo = ttk.Combobox(r0, textvariable=self.c_fault_label, state="readonly", width=34,
                                          values=[v[0] for v in MODES.values()])
        self.c_fault_combo.pack(side="left", padx=8)
        self.c_fault_combo.bind("<<ComboboxSelected>>", lambda e: self._fault_changed())
        self.c_fault_info = ttk.Label(fa, text="", wraplength=640, foreground="#a15c00")
        self.c_fault_info.pack(anchor="w", pady=(4, 0))
        self._fault_changed()

        fl = ttk.LabelFrame(f, text="Plik (drzewo Merkle, wznawianie)", padding=6)
        fl.pack(fill="x")
        self.c_file = tk.StringVar()
        self.c_chunk = tk.StringVar(value="65536")
        self.c_resume = tk.BooleanVar(value=False)
        r1 = ttk.Frame(fl)
        r1.pack(fill="x")
        ttk.Entry(r1, textvariable=self.c_file).pack(side="left", fill="x", expand=True)
        self.c_pick = ttk.Button(r1, text="Wybierz…", command=lambda: self._pick_open(self.c_file))
        self.c_pick.pack(side="left", padx=(6, 0))
        r2 = ttk.Frame(fl)
        r2.pack(fill="x", pady=(6, 0))
        ttk.Label(r2, text="Rozmiar bloku").pack(side="left")
        ttk.Combobox(r2, textvariable=self.c_chunk, values=("4096", "16384", "65536", "262144", "1048552"),
                     width=9).pack(side="left", padx=6)
        ttk.Checkbutton(r2, text="wznów (pomiń bloki, które serwer już ma)", variable=self.c_resume).pack(side="left", padx=6)
        self.c_sendfile = ttk.Button(r2, text="Wyślij plik", command=self._send_file)
        self.c_sendfile.pack(side="right")
        self.c_prog = ttk.Progressbar(fl, maximum=1, value=0)
        self.c_prog.pack(fill="x", pady=(8, 0))
        self.c_prog_text = ttk.Label(fl, text="")
        self.c_prog_text.pack(anchor="w")

        row3 = ttk.Frame(f)
        row3.pack(fill="x", pady=6)
        self.c_close = ttk.Button(row3, text="Zakończ sesję (FIN)", command=lambda: self.client.close())
        self.c_close.pack(side="left")
        self.c_abort = ttk.Button(row3, text="Zerwij połączenie (bez FIN)", command=lambda: self.client.abort())
        self.c_abort.pack(side="left", padx=6)
        self.c_log = LogBox(f)
        self.c_log.pack(fill="both", expand=True)
        self._client_state("idle")

    def _build_audit(self, nb):
        f = ttk.Frame(nb, padding=8)
        nb.add(f, text="Dziennik audytowy")
        bar = ttk.Frame(f)
        bar.pack(fill="x")
        ttk.Button(bar, text="Odśwież", command=self._refresh_audit).pack(side="left")
        ttk.Button(bar, text="Weryfikuj łańcuch", command=self._verify_audit).pack(side="left", padx=6)
        ttk.Label(bar, text="kotwica (ostatnie ogniwo, opcjonalnie)").pack(side="left", padx=(12, 4))
        self.anchor = tk.StringVar()
        ttk.Entry(bar, textvariable=self.anchor, width=24).pack(side="left")
        ttk.Button(bar, text="Ustaw z bieżącego", command=self._set_anchor).pack(side="left", padx=6)
        self.a_info = ttk.Label(f, text="")
        self.a_info.pack(anchor="w", pady=4)
        cols = ("nr", "czas", "kod", "peer", "seq", "opis")
        self.tree = ttk.Treeview(f, columns=cols, show="headings", height=14)
        for c, w in zip(cols, (40, 140, 150, 130, 110, 320)):
            self.tree.heading(c, text=c)
            self.tree.column(c, width=w, anchor="w")
        self.tree.tag_configure("bad", foreground="#b3261e")
        sb = ttk.Scrollbar(f, command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

    # ---------------------------------------------------------------- pomocnicze

    def _pick_open(self, var):
        p = filedialog.askopenfilename(initialdir=os.path.dirname(var.get()) or ".")
        if p:
            var.set(p)

    def _pick_save(self, var):
        p = filedialog.asksaveasfilename(initialfile=os.path.basename(var.get()), confirmoverwrite=False)
        if p:
            var.set(p)

    def _pick_dir(self, var):
        p = filedialog.askdirectory(initialdir=var.get() or ".")
        if p:
            var.set(p)

    def _gen_psk(self):
        p = filedialog.asksaveasfilename(initialdir=self.base, initialfile="psk.key", title="Zapisz nowy PSK")
        if not p:
            return
        try:
            generate_psk(p)
        except OSError as e:
            messagebox.showerror("PSK", f"Nie można utworzyć pliku: {e}")
            return
        self.psk_var.set(p)
        messagebox.showinfo("PSK", "Zapisano 32 losowe bajty (uprawnienia 0600).\n"
                                   "Ten sam plik musi mieć druga strona.")

    def _load_psk(self) -> bytes | None:
        try:
            self._psk = load_psk(self.psk_var.get())
            return self._psk
        except (OSError, ValueError) as e:
            messagebox.showerror("PSK", str(e))
            return None

    def _audit(self, psk):
        try:
            return make_audit(self.audit_var.get().strip() or None, psk)
        except OSError as e:
            messagebox.showerror("Dziennik", str(e))
            return None

    def _port(self, var) -> int | None:
        try:
            p = int(var.get())
            if 0 <= p <= 65535:
                return p
        except ValueError:
            pass
        messagebox.showerror("Port", "Port musi być liczbą 0–65535.")
        return None

    # ---------------------------------------------------------------- akcje

    def _toggle_server(self):
        if self.server.running:
            self.server.stop()
            return
        psk, port = self._load_psk(), self._port(self.s_port)
        if psk is None or port is None:
            return
        try:
            self.server.start(self.s_host.get(), port, psk, self.impl_var.get(), self.s_dest.get(),
                              self._audit(psk))
        except OSError as e:
            messagebox.showerror("Serwer", f"Nie można uruchomić serwera: {e}")

    def _connect(self):
        psk, port = self._load_psk(), self._port(self.c_port)
        if psk is None or port is None:
            return
        self.client.connect(self.c_host.get(), port, psk, self.impl_var.get(), self._audit(psk))

    def _send_msg(self):
        text = self.c_msg.get()
        if text and self.client.session is not None:
            self.client.send_message(text)
            self.c_msg.set("")

    def _send_file(self):
        path = self.c_file.get()
        if not os.path.isfile(path):
            messagebox.showwarning("Plik", "Wybierz istniejący plik.")
            return
        try:
            chunk = int(self.c_chunk.get())
        except ValueError:
            messagebox.showerror("Blok", "Rozmiar bloku musi być liczbą.")
            return
        self.client.send_file(path, chunk, self.c_resume.get())

    def _fault_mode(self) -> str | None:
        if not self.c_fault_on.get():
            return None
        label = self.c_fault_label.get()
        return next((k for k, v in MODES.items() if v[0] == label), "random")

    def _fault_changed(self):
        mode = self._fault_mode()
        self.client.set_fault(mode)
        self.c_fault_info.configure(
            text=("Każda wysłana wiadomość zostanie uszkodzona po podpisaniu (jak w sieci). "
                  "Spodziewana reakcja serwera: " + mode_expectation(mode)) if mode else
            "Wyłączona: wiadomości wysyłane są bez zmian.")

    # ---------------------------------------------------------------- dziennik

    def _key(self):
        psk = self._psk or self._load_psk()
        return derive_log_key(psk) if psk else None

    def _refresh_audit(self):
        self.tree.delete(*self.tree.get_children())
        path = self.audit_var.get()
        if not os.path.exists(path):
            self.a_info.configure(text="Brak pliku dziennika.")
            return
        for i, e in enumerate(read_entries(path), 1):
            seq = "" if e["seq_received"] is None else f"{e['seq_expected']}/{e['seq_received']}"
            desc = e["detail"] or CODE_HELP.get(e["code"], "")
            bad = e["code"] != "SESSION_OK"
            self.tree.insert("", "end", values=(i, e["ts"][5:19].replace("T", " "), e["code"], e["peer"], seq, desc),
                             tags=("bad",) if bad else ())
        self.tree.yview_moveto(1)
        self.a_info.configure(text=f"{len(self.tree.get_children())} wpisów")

    def _verify_audit(self):
        key = self._key()
        if key is None or not os.path.exists(self.audit_var.get()):
            return
        bad = verify_log(self.audit_var.get(), key, expected_last=self.anchor.get().strip() or None)
        ok = bad is None
        self.a_info.configure(text="Łańcuch spójny." if ok else f"ŁAŃCUCH ZERWANY przy wpisie {bad}.",
                              foreground="#12805c" if ok else "#b3261e")

    def _set_anchor(self):
        from .audit import AuditLog
        key = self._key()
        if key is not None and os.path.exists(self.audit_var.get()):
            self.anchor.set(AuditLog(self.audit_var.get(), key).last_link())

    # ---------------------------------------------------------------- zdarzenia z wątków

    def _client_state(self, st):
        self.c_state.configure(text=CLIENT_STATES.get(st, st))
        act = st == "active"
        for w in (self.c_msg_entry, self.c_send, self.c_sendfile, self.c_close):
            w.configure(state="normal" if act else "disabled")
        self.c_connect.configure(state="normal" if st in ("idle", "closed", "failed") else "disabled")
        self.c_abort.configure(state="normal" if st in ("active", "connecting") else "disabled")
        if st == "idle":
            self.client.session = None

    def _poll(self):
        try:
            while True:
                ev = self.q.get_nowait()
                kind = ev[0]
                if kind == "log":
                    _, target, lvl, text = ev
                    (self.s_log if target == "server" else self.c_log).add(lvl, text)
                    if lvl in ("warn", "err"):
                        self._refresh_audit_quiet()
                elif kind == "state":
                    _, target, st = ev
                    if target == "server":
                        self.s_state.configure(text=SERVER_STATES.get(st, st))
                        self.s_btn.configure(text="Zatrzymaj serwer" if st == "listening" else "Uruchom serwer")
                    else:
                        self._client_state(st)
                elif kind == "progress":
                    _, val, mx, text = ev
                    self.c_prog.configure(maximum=max(1, mx), value=val)
                    self.c_prog_text.configure(text=text)
        except queue.Empty:
            pass
        self.after(100, self._poll)

    def _refresh_audit_quiet(self):
        try:
            self._refresh_audit()
        except Exception:  # noqa: BLE001
            pass

    def _on_close(self):
        if self.server.running:
            self.server.stop()
        self.root.destroy()


def main():
    root = tk.Tk()
    try:
        ttk.Style().theme_use("clam")
    except tk.TclError:
        pass
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
