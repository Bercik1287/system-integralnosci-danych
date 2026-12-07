"""Symulacja błędów w wiadomościach (do demonstracji wykrywania ataków i przekłamań).

Wtyczka podmienia ramkę DOPIERO po jej zbudowaniu i podpisaniu, tuż przed wysłaniem. Odbiorca
widzi więc dokładnie to, co zobaczyłby przy prawdziwym ataku lub przekłamaniu w sieci.
Włączana przez ``session.fault = FaultInjector("random")``.
"""

from __future__ import annotations

import random

from .frame import T_DATA, TAG_LEN

# kod: (opis dla użytkownika, spodziewana reakcja odbiorcy)
MODES: dict[str, tuple[str, str]] = {
    "random": ("Losowy błąd", "zależnie od wylosowanego błędu"),
    "bit_payload": ("Zmiana bitu w treści", "BAD_TAG: tag nie pasuje do zmienionej treści"),
    "bit_tag": ("Zmiana bitu w tagu", "BAD_TAG: tag został zmieniony"),
    "bit_header": ("Zmiana bitu w nagłówku (numer seq)", "BAD_TAG: tag obejmuje cały nagłówek"),
    "replay": ("Powtórzenie ramki", "REPLAY_OR_REORDER: numer seq mniejszy od oczekiwanego"),
    "reorder": ("Zamiana kolejności ramek", "REPLAY_OR_REORDER: ramka z innym numerem seq"),
    "drop": ("Usunięcie ramki", "REPLAY_OR_REORDER: luka w numerach przy następnej ramce"),
}
CONCRETE = [m for m in MODES if m != "random"]
SEQ_BYTE = 27  # najmłodszy bajt pola seq w nagłówku (przesunięcie 20..27)


def mode_label(mode: str) -> str:
    return MODES[mode][0]


def mode_expectation(mode: str) -> str:
    return MODES[mode][1]


class FaultInjector:
    """Wywoływalny obiekt ``(ramka, typ) -> lista ramek do wysłania``.

    ``types``: typy ramek podlegające uszkodzeniu (domyślnie tylko DATA, czyli wiadomości).
    ``every``: uszkadza co N-tą kwalifikującą się ramkę (1 = każdą).
    ``on_fault(tryb, opis)``: wywoływane przy każdym wstrzyknięciu błędu.
    """

    def __init__(self, mode: str = "random", types=(T_DATA,), every: int = 1,
                 rng: random.Random | None = None, on_fault=None) -> None:
        if mode not in MODES:
            raise ValueError(f"nieznany tryb błędu: {mode}")
        self.mode, self.types, self.every = mode, tuple(types), max(1, every)
        self.rng = rng or random.Random()
        self.on_fault = on_fault
        self._seen = 0
        self._held: bytes | None = None
        self._pass_next = False  # po usunięciu ramki następna przechodzi, by luka wyszła na jaw
        self.count = 0
        self.last_mode: str | None = None

    @property
    def holding(self) -> bool:
        """Prawda, gdy jedna ramka jest wstrzymana (zamiana kolejności) i czeka na następną."""
        return self._held is not None

    def _flip(self, frame: bytes, pos: int) -> bytes:
        b = bytearray(frame)
        b[pos] ^= 1 << self.rng.randrange(8)
        return bytes(b)

    def _note(self, mode: str) -> None:
        self.count += 1
        self.last_mode = mode
        if self.on_fault:
            self.on_fault(mode, mode_label(mode))

    def __call__(self, frame: bytes, typ: int) -> list[bytes]:
        out: list[bytes] = []
        if self._held is not None:
            held, self._held = self._held, None
            # zamiana kolejności: bieżąca ramka wyprzedza wstrzymaną
            return [frame, held]
        if typ not in self.types:
            return [frame]
        if self._pass_next:
            self._pass_next = False
            return [frame]
        self._seen += 1
        if self._seen % self.every:
            return [frame]
        mode = self.rng.choice(CONCRETE) if self.mode == "random" else self.mode
        self._note(mode)
        if mode == "bit_payload":
            from .frame import HEADER_LEN
            end = len(frame) - TAG_LEN
            if end > HEADER_LEN:                      # jest treść do zmiany
                return [self._flip(frame, self.rng.randrange(HEADER_LEN, end))]
            return [self._flip(frame, SEQ_BYTE)]      # pusta treść: zmieniamy nagłówek
        if mode == "bit_tag":
            return [self._flip(frame, len(frame) - 1 - self.rng.randrange(TAG_LEN))]
        if mode == "bit_header":
            return [self._flip(frame, SEQ_BYTE)]
        if mode == "replay":
            return [frame, frame]
        if mode == "drop":
            self._pass_next = True
            return out
        if mode == "reorder":
            self._held = frame
            return out
        return [frame]
