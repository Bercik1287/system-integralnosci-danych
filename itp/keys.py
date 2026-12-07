"""KeyManager (6.2): wczytywanie PSK z pliku dostępnego tylko dla właściciela."""

from __future__ import annotations

import os
import stat


def generate_psk(path: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(os.urandom(32))


def load_psk(path: str) -> bytes:
    mode = stat.S_IMODE(os.stat(path).st_mode)
    if mode & 0o077:
        raise PermissionError(f"{path}: uprawnienia {mode:04o}; wymagane 0600 (chmod 600 {path})")
    data = open(path, "rb").read()
    if len(data) != 32:
        raise ValueError(f"{path}: PSK musi mieć dokładnie 32 bajty (jest {len(data)})")
    return data
