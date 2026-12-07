# ITP: Integrity Transfer Protocol (SHA-256, Python)

Implementacja projektu ze sprawozdania (`../sprawozdanie`, `../latex`) na jednej funkcji skrótu: **SHA-256**
(własna implementacja `own` i biblioteczna `lib`). Bez zależności zewnętrznych (Python ≥ 3.10; testy: `pytest`).

## Układ

| Plik | Rozdział | Zawartość |
|------|----------|-----------|
| `itp/sha256.py` | 3 | własny SHA-256 (`update/finalize/copy/from_state`, generator stałych) |
| `itp/hashing.py` | 6.2 HashProvider | `new_hasher(alg, impl)`, HMAC ze stanami ipad/opad, HKDF, `constant_time_equal` |
| `itp/merkle.py` | 2.7, 6.9 | drzewo RFC 6962 (prefiksy `0x00`/`0x01`), dowody przynależności |
| `itp/frame.py` | 6.6 | format ramki (32 B nagłówka + 32 B tagu), stałe |
| `itp/session.py` | 6.3–6.9 | uzgodnienie, klucze, Signer/Verifier, ReplayGuard, maszyna stanów, FIN, pliki, wznawianie |
| `itp/audit.py` | 6.2 AuditLog | dziennik z łańcuchem HMAC (`k_log`), weryfikacja, kotwica |
| `itp/keys.py` | 6.2 KeyManager | PSK 32 B z pliku `0600` |
| `itp/lenext.py` | 8.4 A15 | atak przez wydłużenie na `SHA256(k‖m)` (własny SHA-256 + `from_state`) |
| `itp/faults.py` | 8.4 | symulacja błędów w wiadomościach (podmiana ramki po podpisaniu) |
| `itp/bench.py` | 8.5 | uproszczone P1, P2, P5 |
| `itp/gui.py`, `itp/gui_backend.py` | | okno graficzne (tkinter) i jego logika bez zależności od ekranu |

## Plik wykonywalny (dla użytkownika)

```bash
./build.sh      # buduje samodzielny plik dist/itp (ok. 17 MB; zawiera Pythona i tkinter)
./install.sh    # opcjonalnie: ~/.local/bin/itp + wpis „ITP” w menu aplikacji, bez sudo
```

Gotowy plik uruchamia się bez zainstalowanego Pythona i bez żadnych zależności:

- `./dist/itp` (albo dwuklik / wpis w menu) otwiera okno graficzne; domyślny katalog roboczy to `~/ITP`
  (PSK, dziennik audytowy, odebrane pliki),
- `./dist/itp serve|send|keygen|verify-log|lenext-demo|bench ...` działa jak wersja konsolowa.

`build.sh` tworzy tymczasowe środowisko `.build-venv` i pobiera PyInstaller z PyPI (potrzebny internet).
Ograniczenia: plik jest zbudowany tylko dla systemu, na którym uruchomiono `build.sh` (tu: Linux x86_64) i wymaga
glibc nie starszej niż na maszynie budującej. Dla starszych dystrybucji zbuduj go na starszym systemie
(np. w kontenerze). Windows i macOS wymagają własnej budowy na tych systemach (`pyinstaller` nie robi
kompilacji krzyżowej).

## Tryb graficzny

```bash
python -m itp gui
```

Okno (tkinter z biblioteki standardowej, bez dodatkowych zależności) ma trzy zakładki na prawdziwym TCP:

- **Serwer:** adres, port, katalog odebranych plików, start/stop; log zdarzeń (kolory: sukces, ostrzeżenie, błąd).
  Wiadomości są oznaczone jako niezatwierdzone aż do FIN.
- **Klient:** połączenie, wiadomości, wysyłanie plików (rozmiar bloku, opcja „wznów”, pasek postępu),
  „Zakończ sesję (FIN)” oraz „Zerwij połączenie (bez FIN)” do demonstracji ucięcia i wznawiania.
- **Dziennik audytowy:** tabela wpisów, weryfikacja łańcucha HMAC i opcjonalna kotwica (ostatnie ogniwo).

- **Symulacja błędów** (zakładka Klient): pole „Symuluj błędy w wiadomościach” i lista rodzajów błędu: zmiana bitu
  w treści, w tagu lub w nagłówku, powtórzenie ramki, zamiana kolejności, usunięcie ramki albo losowy. Błąd jest
  wprowadzany po podpisaniu ramki, tuż przed wysłaniem, więc serwer widzi dokładnie to, co zobaczyłby przy
  prawdziwym ataku, odrzuca ramkę (`BAD_TAG` lub `REPLAY_OR_REORDER`), przerywa sesję i zapisuje zdarzenie w dzienniku.
  Dotyczy tylko wiadomości (DATA), nie plików. Zamiana kolejności i usunięcie wychodzą na jaw dopiero przy następnej ramce.

U góry wspólne ustawienia: plik PSK (można wygenerować nowy), wybór SHA-256 `own`/`lib` i plik dziennika.
Serwer i klient można uruchomić w jednym oknie (adres 127.0.0.1) lub w dwóch oknach na dwóch maszynach.
Logika jest w `gui_backend.py` (wątki robocze, zdarzenia przez kolejkę) i ma testy bez ekranu.

## Użycie

```bash
export PYTHONPATH=.                       # w katalogu itp/
python -m itp keygen psk.key              # 32 B losowych, 0600; ten sam plik po obu stronach
python -m itp serve --psk psk.key --port 9000 --dest odebrane --log serwer.log
python -m itp send  --psk psk.key --port 9000 -m "witaj" -f duzy.bin --log klient.log
python -m itp send  --psk psk.key --port 9000 -f duzy.bin --resume      # wznowienie po przerwaniu
python -m itp send  --psk psk.key --port 9000 -m a -m b -m c --fault bit_payload   # symulacja błędu (też: bit_tag,
                                                                                    # bit_header, replay, reorder, drop, random)
python -m itp verify-log serwer.log --psk psk.key [--anchor <ostatnie ogniwo>]
python -m itp lenext-demo                 # A15: 100% dla SHA256(k‖m), 0% dla HMAC i SHA3
python -m itp bench
python -m pytest -q                       # 91 testów
```

`--impl own|lib` wybiera implementację SHA-256 lokalnie (nie wpływa na protokół). Domyślnie `lib`: własna jest
ok. 3000× wolniejsza (ok. 0,6 MB/s), więc `own` nadaje się do testów i małych danych, nie do pliku 1 GiB.

## Pokrycie testów (rozdział 8)

Okno: `tests/test_gui.py` (backend na TCP; sterowanie oknem, jeśli jest ekran).

T1.1, T1.4–T1.8 (własny SHA-256), T2.1–T2.6 (HMAC, HKDF), T3.1–T3.9, A1–A15 (proxy MITM na poziomie ramek),
dowody Merkle. Testy w `tests/`.

## Odstępstwa i doprecyzowania względem dokumentu

- **Algorytmy:** zaimplementowano wyłącznie `alg_id = 0x01` (HMAC-SHA-256). SHA3-256 i BLAKE2b to tylko miejsce
  w rejestrze `SUPPORTED_ALGS`; handshake i tak zawsze używa HMAC-SHA-256.
- **Nie wykonano:** T1.2/T1.3 (pliki NIST CAVP nie są dołączone), T2.7 (pomiar czasu), T3.6 dla 1 GiB, A16 (MD5),
  A13 w skali 10⁶ (test używa 60 sesji). T3.7 sprawdzono na pliku ok. 80 KiB.
- **RESUME_STATE** odbiorca wysyła zawsze po FILE_BEGIN (mapa bitowa, MSB pierwszy); nadawca czeka na nią tylko
  przy `--resume`, inaczej ją ignoruje.
- **Wznawianie:** stan częściowy (`.itp-partial/<file_id>.part/.json`) zapisywany przy zakończeniu sesji
  (także przerwanej), nie na bieżąco; po awarii procesu jest tracony.
- **`file_id`** = pierwsze 16 B z `SHA256(korzeń ‖ nazwa)` (ten sam plik daje to samo id). Plik 0 B: `chunk_count = 0`,
  korzeń = `H("")` (RFC 6962).
- **Limity:** `DATA` ≤ 1 MiB; `chunk_size` ≤ 2^20 − 24 B. Nazwa pliku to wyłącznie nazwa bez ścieżki (inaczej `BAD_FORMAT`).
- **Dziennik:** kod `BAD_CONTEXT` obejmuje `session_id`, `alg_id` i niedozwolony typ ramki; dodatkowe kody:
  `PEER_ALERT`, `FIN_MISMATCH`, `MERKLE_MISMATCH`, `FILE_INCOMPLETE`. Domyślnie `k_log` wyprowadzany jest z PSK
  (`--log-key` wskazuje osobny plik klucza, zalecane).
- **Zerowanie kluczy:** w Pythonie tylko częściowe (zerowany PRK, czyszczona pamięć podręczna kluczy epok).
- Parametr `first_seq` w `Session` służy wyłącznie testowi rotacji kluczy (T3.8).
