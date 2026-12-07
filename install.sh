#!/usr/bin/env bash
# Instaluje dist/itp dla bieżącego użytkownika: ~/.local/bin/itp + wpis w menu aplikacji. Bez sudo.
set -euo pipefail
cd "$(dirname "$0")"
[ -x dist/itp ] || { echo "Brak dist/itp. Najpierw uruchom ./build.sh"; exit 1; }
install -Dm755 dist/itp "$HOME/.local/bin/itp"
mkdir -p "$HOME/.local/share/applications"
cat > "$HOME/.local/share/applications/itp.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=ITP
GenericName=Integrity Transfer Protocol
Comment=Bezpieczny transfer danych z kontrolą integralności (SHA-256, HMAC, Merkle)
Exec=$HOME/.local/bin/itp
Terminal=false
Categories=Network;Security;
EOF
echo "Zainstalowano: ~/.local/bin/itp (upewnij się, że ~/.local/bin jest w PATH) oraz wpis „ITP” w menu aplikacji."
