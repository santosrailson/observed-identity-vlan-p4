#!/usr/bin/env python3
"""Teste funcional do plano de dados: cinco entregas e seis bloqueios.

A lease do dispositivo é instalada na porta 1 pela controladora, a partir da
solicitação DHCP que ele envia. Cada
repetição envia um quadro por caso e verifica onde ele chega e com qual marca.
"""

from __future__ import annotations

import argparse
import json
import select
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from avaliacao.bmv2 import quadros  # noqa: E402
from avaliacao.bmv2.cliente import Controller, dhcp_frame, lab_signals, summary, tested_code  # noqa: E402

H1, H2, H3 = "p4h1", "p4h2", "p4h3"
LOCAL, TRUNK, OTHER_VLAN = "02:00:00:00:02:02", "02:00:00:00:03:03", "02:00:00:00:20:02"
UNKNOWN = "02:00:00:00:de:ad"
VLAN = 10
BLOCKED_TRUNK_VLAN = 4094
UNKNOWN_DHCP = "DHCP de dispositivo sem lease"


def exchange(frame: bytes, source: str, expected: dict[str, int | None], timeout_s: float) -> dict[str, float]:
    """Envia um quadro e devolve a latência (ms) em cada saída que o recebeu."""

    marker = quadros.parse(frame).payload
    receivers = {quadros.open_receiver(interface): interface for interface in expected}
    sender = quadros.open_sender(source)
    arrived: dict[str, float] = {}
    try:
        sent_ns = time.monotonic_ns()
        sender.send(frame)
        deadline = time.monotonic() + timeout_s
        while len(arrived) < len(expected) and (remaining := deadline - time.monotonic()) > 0:
            for receiver in select.select(list(receivers), [], [], remaining)[0]:
                received_ns = time.monotonic_ns()
                item = quadros.receive(receiver)
                interface = receivers[receiver]
                if item.payload.rstrip(b"\0") == marker and item.vlan == expected[interface]:
                    arrived.setdefault(interface, (received_ns - sent_ns) / 1e6)
    finally:
        sender.close()
        for receiver in receivers:
            receiver.close()
    return arrived


def leaked(frame: bytes, source: str, watched: tuple[str, ...], timeout_s: float) -> bool:
    """Diz se o quadro saiu por alguma das portas observadas, com ou sem marca."""

    marker = quadros.parse(frame).payload
    receivers = [quadros.open_receiver(interface) for interface in watched]
    sender = quadros.open_sender(source)
    try:
        sender.send(frame)
        deadline = time.monotonic() + timeout_s
        while (remaining := deadline - time.monotonic()) > 0:
            for receiver in select.select(receivers, [], [], remaining)[0]:
                if quadros.receive(receiver).payload.rstrip(b"\0") == marker:
                    return True
        return False
    finally:
        sender.close()
        for receiver in receivers:
            receiver.close()


def run(repetitions: int, *, timeout_s: float = 0.25, drop_timeout_s: float = 0.025) -> dict[str, object]:
    device = lab_signals()["source_mac"]
    controller = Controller()
    controller.call("reset")
    lease = controller.connect(1)
    if not lease["accepted"] or lease["vlan"] != VLAN:
        raise RuntimeError(f"a lease de preparação falhou: {lease}")
    entries = controller.call("state")["switch_entries"]

    # origem, MAC de origem, MAC de destino, marca enviada, saídas esperadas
    allowed = {
        "access para access": (H1, device, LOCAL, None, {H2: None}),
        "access para trunk": (H1, device, TRUNK, None, {H3: VLAN}),
        "trunk para access": (H3, TRUNK, LOCAL, VLAN, {H2: None}),
        "broadcast": (H1, device, quadros.BROADCAST, None, {H2: None, H3: VLAN}),
    }
    denied = {
        "MAC desconhecido": (H1, UNKNOWN, LOCAL, None),
        "MAC autorizado em outra porta": (H2, device, TRUNK, None),
        "quadro marcado em access": (H1, device, LOCAL, VLAN),
        "destino em outra VLAN": (H1, device, OTHER_VLAN, None),
        "VLAN não permitida no trunk": (H3, TRUNK, LOCAL, BLOCKED_TRUNK_VLAN),
    }
    deliveries = {f"{name}, saída {output}": 0 for name, case in allowed.items() for output in case[4]}
    latencies: dict[str, list[float]] = {name: [] for name in allowed if name != "broadcast"}
    leaks = dict.fromkeys((*denied, UNKNOWN_DHCP), 0)

    for repetition in range(repetitions):
        for name, (interface, source, destination, tag, outputs) in allowed.items():
            frame = quadros.build(source, destination, f"{name}#{repetition}".encode(), vlan=tag)
            arrived = exchange(frame, interface, outputs, timeout_s)
            for output, latency in arrived.items():
                deliveries[f"{name}, saída {output}"] += 1
                if name in latencies:
                    latencies[name].append(latency)
        frames = {
            name: (interface, quadros.build(source, destination, f"{name}#{repetition}".encode(), vlan=tag))
            for name, (interface, source, destination, tag) in denied.items()
        }
        # Sem lease, a solicitação só pode chegar à controladora.
        frames[UNKNOWN_DHCP] = (H1, dhcp_frame(source_mac=UNKNOWN, transaction=repetition))
        for name, (interface, frame) in frames.items():
            others = tuple(output for output in (H1, H2, H3) if output != interface)
            leaks[name] += leaked(frame, interface, others, drop_timeout_s)

    controller.call("reset")
    return {
        "teste": "funcional",
        "repeticoes": repetitions,
        "codigo_sha256": tested_code(),
        "entradas_no_switch": entries,
        "entregas": deliveries,
        "vazamentos": leaks,
        "latencia_ms": {name: summary(values) for name, values in latencies.items() if values},
        "aprovado": all(count == repetitions for count in deliveries.values()) and not any(leaks.values()),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repetitions", type=int, default=30)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = run(args.repetitions)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["aprovado"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
