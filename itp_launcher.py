"""Punkt wejścia pliku wykonywalnego.

Bez argumentów (np. dwuklik w menedżerze plików) otwiera okno graficzne.
Z argumentami działa jak `python -m itp ...` (serve, send, keygen, verify-log, ...).
"""

import sys

from itp.cli import main as cli_main


def run() -> None:
    if len(sys.argv) == 1:
        from itp.gui import main as gui_main
        gui_main()
    else:
        cli_main()


if __name__ == "__main__":
    run()
