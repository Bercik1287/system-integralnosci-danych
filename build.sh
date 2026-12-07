#!/usr/bin/env bash
# Buduje samodzielny plik wykonywalny dist/itp (Linux). Wymaga python3 z tkinter i dostępu do PyPI.
set -euo pipefail
cd "$(dirname "$0")"
VENV="${ITP_BUILD_VENV:-.build-venv}"
python3 -m venv "$VENV"
"$VENV/bin/pip" install --quiet pyinstaller
"$VENV/bin/pyinstaller" --noconfirm --clean --onefile --name itp \
  --distpath dist --workpath build --specpath build \
  --collect-submodules itp itp_launcher.py
echo "Gotowe: $(pwd)/dist/itp"
