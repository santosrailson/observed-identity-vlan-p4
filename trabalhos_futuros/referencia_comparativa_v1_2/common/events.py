"""Relógio e debounce compartilhados pelo adaptador de mobilidade."""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class LinkEvent:
    port: int
    t_down_ns: int
    t0_linkup_ns: int
    debounce_ns: int

    def as_dict(self) -> dict[str, int]:
        return asdict(self)


class LinkEventRecorder:
    """Converte link-down/link-up em um evento com relógio monotônico.

    O runner de referência injeta seus próprios timestamps virtuais. Este
    componente é o ponto de troca para uma coleta BMv2/Mininet real e impede
    que o instante de detecção seja inferido a partir do primeiro ping.
    """

    def __init__(self, debounce_ms: float = 100.0, clock=None) -> None:
        self.debounce_ns = int(round(debounce_ms * 1_000_000))
        self.clock = clock or time.monotonic_ns
        self._down: dict[int, int] = {}
        self.events: list[LinkEvent] = []

    def link_down(self, port: int, now_ns: int | None = None) -> int:
        timestamp = self.clock() if now_ns is None else int(now_ns)
        self._down[port] = timestamp
        return timestamp

    def link_up(self, port: int, now_ns: int | None = None) -> LinkEvent | None:
        timestamp = self.clock() if now_ns is None else int(now_ns)
        down = self._down.pop(port, None)
        if down is None or timestamp - down < self.debounce_ns:
            return None
        event = LinkEvent(port, down, timestamp, self.debounce_ns)
        self.events.append(event)
        return event
