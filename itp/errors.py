"""Wyjątki i kody zdarzeń dziennika audytowego."""

from __future__ import annotations

# Kody zdarzeń (6.2 AuditLog)
BAD_FORMAT = "BAD_FORMAT"
BAD_CONTEXT = "BAD_CONTEXT"
BAD_TAG = "BAD_TAG"
REPLAY_OR_REORDER = "REPLAY_OR_REORDER"
TRUNCATED = "TRUNCATED"
HANDSHAKE_FAIL = "HANDSHAKE_FAIL"
SESSION_OK = "SESSION_OK"
PEER_ALERT = "PEER_ALERT"
FIN_MISMATCH = "FIN_MISMATCH"
MERKLE_MISMATCH = "MERKLE_MISMATCH"
FILE_INCOMPLETE = "FILE_INCOMPLETE"


class ITPError(Exception):
    """Bazowy wyjątek protokołu."""

    code = "ERROR"

    def __init__(self, code: str | None = None, detail: str = "") -> None:
        if code:
            self.code = code
        self.detail = detail
        super().__init__(f"{self.code}: {detail}" if detail else self.code)


class ProtocolError(ITPError):
    """Ramka lub sekwencja zdarzeń naruszyła protokół; sesja została przerwana."""


class HandshakeFailed(ProtocolError):
    """Uzgodnienie sesji nie powiodło się."""


class TruncatedError(ITPError):
    """Połączenie zerwane bez poprawnego FIN: dane są niezatwierdzone."""

    def __init__(self, detail: str = "", partial=None) -> None:
        super().__init__(TRUNCATED, detail)
        self.partial = list(partial or [])


class PeerAlert(ITPError):
    """Druga strona zakończyła sesję ramką ALERT."""

    def __init__(self, detail: str = "") -> None:
        super().__init__(PEER_ALERT, detail)


class SessionClosed(ITPError):
    """Operacja na zamkniętej sesji."""


class ConnectionClosed(Exception):
    """Niskopoziomowe: połączenie zakończone lub przekroczono czas."""
