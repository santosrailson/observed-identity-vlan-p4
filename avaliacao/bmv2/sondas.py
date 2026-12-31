"""Sondas contínuas e controle dos enlaces, usados pelos casos no BMv2."""

from __future__ import annotations

import fcntl
import select
import socket
import struct
import threading
import time
from dataclasses import dataclass, field

from avaliacao.bmv2 import quadros
from avaliacao.bmv2.cliente import lab_signals

OLD_PORT, NEW_PORT = 1, 4
# Destino essencial, alcançado também com acesso provisório, e um destino comum
# da mesma VLAN, atrás do trunk.
ESSENTIAL, OTHER = ("p4h2", "02:00:00:00:02:02"), ("p4h3", "02:00:00:00:03:03")
# As sondas da porta p para o destino comum usam a série p + OTHER_SERIES.
OTHER_SERIES = 100
INTERVAL_S = 0.001
SETTLE_S = 0.05
WINDOW_S = 0.25
# A recusa só é considerada persistente com ao menos este número de sondas
# seguidas sem entrega.
MIN_REFUSED = 100
SIOCGIFFLAGS, SIOCSIFFLAGS, IFF_UP = 0x8913, 0x8914, 0x1


def interface_of(port: int) -> str:
    return f"p4h{port}"


def set_link(port: int, up: bool) -> None:
    """Derruba ou levanta a interface do dispositivo ligado à porta."""

    name = interface_of(port).encode()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        request = fcntl.ioctl(control, SIOCGIFFLAGS, struct.pack("16sH14x", name, 0))
        flags = struct.unpack("16sH14x", request)[1]
        flags = flags | IFF_UP if up else flags & ~IFF_UP
        fcntl.ioctl(control, SIOCSIFFLAGS, struct.pack("16sH14x", name, flags))


@dataclass
class Probes:
    """Sondas contínuas de um conjunto de portas para o destino essencial.

    As portas em ``other_ports`` também enviam sondas para o destino comum.
    """

    ports: tuple[int, ...]
    other_ports: tuple[int, ...] = ()
    sent: dict[int, list[int]] = field(default_factory=dict)
    received: dict[int, dict[int, int]] = field(default_factory=dict)

    def __enter__(self) -> "Probes":
        self._stop = threading.Event()
        self._run = f"{time.monotonic_ns():x}"
        self._receivers = [quadros.open_receiver(ESSENTIAL[0])]
        if self.other_ports:
            self._receivers.append(quadros.open_receiver(OTHER[0]))
        self._threads = [threading.Thread(target=self._receive, daemon=True)]
        for series in (*self.ports, *(port + OTHER_SERIES for port in self.other_ports)):
            self.sent[series], self.received[series] = [], {}
            self._threads.append(threading.Thread(target=self._send, args=(series,), daemon=True))
        for thread in self._threads:
            thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._stop.set()
        for thread in self._threads:
            thread.join()
        for receiver in self._receivers:
            receiver.close()

    def _send(self, series: int) -> None:
        port, destination = (series - OTHER_SERIES, OTHER[1]) if series > OTHER_SERIES else (series, ESSENTIAL[1])
        source = lab_signals()["source_mac"]
        sender = quadros.open_sender(interface_of(port))
        sent = self.sent[series]
        following = time.monotonic()
        try:
            while not self._stop.is_set():
                frame = quadros.build(source, destination, f"{self._run}/{series}/{len(sent)}/".encode())
                try:
                    sender.send(frame)
                    # Marcado depois do envio: se o processo for interrompido
                    # no meio, o tempo de recusa fica maior, nunca menor.
                    sent.append(time.monotonic_ns())
                except OSError:
                    pass  # enlace derrubado pelo próprio teste
                following = max(following + INTERVAL_S, time.monotonic())
                time.sleep(max(0.0, following - time.monotonic()))
        finally:
            sender.close()

    def _receive(self) -> None:
        # Continua por um instante após o fim do envio para receber o que
        # ainda está em trânsito.
        limit = None
        while limit is None or time.monotonic() < limit:
            if limit is None and self._stop.is_set():
                limit = time.monotonic() + 0.03
            for receiver in select.select(self._receivers, [], [], 0.005)[0]:
                moment = time.monotonic_ns()
                parts = quadros.receive(receiver).payload.split(b"/")
                if len(parts) >= 4 and parts[0].decode(errors="ignore") == self._run:
                    self.received[int(parts[1])].setdefault(int(parts[2]), moment)

    def accepted_after(self, port: int, since_ns: int) -> tuple[int, int]:
        """Sondas aceitas e enviadas pela porta a partir de um instante."""

        numbers = [index for index, moment in enumerate(self.sent[port]) if moment >= since_ns]
        return sum(index in self.received[port] for index in numbers), len(numbers)

    def refusal_ms(self, port: int, since_ns: int) -> float:
        """Tempo até a primeira sonda de uma sequência só de recusas."""

        last = max(self.received[port], default=-1)
        refused = self.sent[port][last + 1 :]
        if len(refused) < MIN_REFUSED:
            raise RuntimeError(f"porta {port}: a recusa não foi persistente ({len(refused)} sondas)")
        return max(0.0, (refused[0] - since_ns) / 1e6)

    def first_delivery_ms(self, port: int, since_ns: int) -> float:
        moments = [
            moment for index, moment in self.received[port].items() if self.sent[port][index] >= since_ns
        ]
        if not moments:
            raise RuntimeError(f"porta {port}: nenhuma sonda entregue")
        return (min(moments) - since_ns) / 1e6
