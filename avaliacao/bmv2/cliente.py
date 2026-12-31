"""Cliente do serviço da controladora e estatísticas comuns aos testes."""

from __future__ import annotations

import json
import socket
import time
from typing import Sequence

from avaliacao.bmv2 import quadros
from avaliacao.registros import source_hash
from controladora.laboratorio import provision_lab_devices
from controladora.motor import lab_fingerprint_tag, observation_for, profiles_from_devices

DEVICE = "pc-01"


def tested_code() -> str:
    """Identifica o programa P4, a controladora e os testes da coleta."""

    return source_hash(
        "p4/identidade_observada.p4",
        "avaliacao/bmv2/topologia.json",
        "avaliacao/bmv2/dot1x.py",
        "avaliacao/bmv2/radius/radiusd.conf",
        *(f"controladora/{name}.py" for name in ("aplicador", "coleta", "enlace", "inventario", "laboratorio", "mab", "motor", "plano_vlan", "servico", "sessoes")),
    )


def lab_signals() -> dict[str, str]:
    """Os quatro sinais do dispositivo aprovado no laboratório."""

    profile = profiles_from_devices(provision_lab_devices().values())[lab_fingerprint_tag(DEVICE)]
    observation = observation_for(profile)
    return {
        "source_mac": observation.source_mac,
        "dhcp_fingerprint": observation.dhcp_fingerprint,
        "manufacturer": observation.manufacturer,
        "traffic_profile": observation.traffic_profile,
    }


def dhcp_frame(*, source_mac: str | None = None, transaction: int = 1, copied: bool = True) -> bytes:
    """Solicitação DHCP com a assinatura do dispositivo aprovado.

    Sem ``copied``, o quadro tem o MAC dele, mas a assinatura de outro sistema.
    """

    signals = lab_signals()
    return quadros.dhcp_discover(
        source_mac or signals["source_mac"],
        parameter_list=bytes(int(value) for value in signals["dhcp_fingerprint"].split(",")) if copied else bytes([1, 3, 6, 12, 15]),
        vendor_class=signals["manufacturer"].encode() if copied else b"outro-sistema",
        transaction=transaction,
    )


def send_dhcp(port: int, **fields: object) -> None:
    sender = quadros.open_sender(f"p4h{port}")
    try:
        sender.send(dhcp_frame(**fields))
    finally:
        sender.close()


class Controller:
    def __init__(self, address: tuple[str, int] = ("127.0.0.1", 9560), timeout_s: float = 30.0) -> None:
        deadline = time.monotonic() + timeout_s
        while True:
            try:
                self._socket = socket.create_connection(address, timeout=10)
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.1)
        self._socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._file = self._socket.makefile("rb")

    def close(self) -> None:
        self._file.close()
        self._socket.close()

    def call(self, op: str, **fields: object) -> dict[str, object]:
        self._socket.sendall(json.dumps({"op": op, **fields}).encode() + b"\n")
        reply = json.loads(self._file.readline())
        if not reply.pop("ok"):
            raise RuntimeError(f"controladora recusou {op}: {reply['error']}")
        return reply

    def observe(self, port: int, **fields: object) -> dict[str, object]:
        return self.call("observe", port=port, signals=lab_signals(), **fields)

    def connect(self, port: int, **fields: object) -> dict[str, object]:
        """O dispositivo envia um DHCPDISCOVER pela porta, e o teste espera a decisão."""

        self.call("events")
        sent_ns = time.monotonic_ns()
        send_dhcp(port, **fields)
        event = self.wait_event("dhcp")
        if event["port"] != port:
            raise RuntimeError(f"a solicitação da porta {port} foi registrada em outra: {event}")
        return {**event, "sent_ns": sent_ns}

    def wait_event(self, cause: str, timeout_s: float = 3.0) -> dict[str, object]:
        """Espera o registro de um evento que não é resposta a um pedido."""

        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            for event in self.call("events")["events"]:
                if event["cause"] == cause:
                    return event
            time.sleep(0.005)
        raise TimeoutError(f"evento {cause} não foi registrado")


def percentile(values: Sequence[float], quantile: float) -> float:
    ordered = sorted(values)
    position = (len(ordered) - 1) * quantile
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def summary(values_ms: Sequence[float]) -> dict[str, float | int]:
    return {
        "n": len(values_ms),
        "min": round(min(values_ms), 3),
        "p50": round(percentile(values_ms, 0.50), 3),
        "p95": round(percentile(values_ms, 0.95), 3),
        "max": round(max(values_ms), 3),
    }
