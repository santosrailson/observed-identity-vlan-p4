#!/usr/bin/env python3
"""Teste do ciclo de vida da lease no BMv2, com sondas contínuas.

Uma sonda por porta envia um quadro por milissegundo para o recurso local, com
o MAC do dispositivo aprovado. Os quadros que chegam mostram até quando a porta
antiga foi aceita e desde quando a nova funciona.

Casos:

* C00 controle: a controladora ignora a queda do enlace
* C01 mudança de porta: a lease sai da porta 1 e é recriada na porta 4
* C02 expiração sem renovação
* C03 revogação pelo operador
* C04 clone simultâneo na porta 4
* C05 clone sequencial na porta 4 e retorno do dispositivo legítimo à porta 1
"""

from __future__ import annotations

import argparse
import fcntl
import json
import random
import select
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from avaliacao.bmv2 import quadros  # noqa: E402
from avaliacao.bmv2.cliente import Controller, lab_signals, summary, tested_code  # noqa: E402

OLD_PORT, NEW_PORT = 1, 4
OUTPUT = "p4h2"
RESOURCE = "02:00:00:00:02:02"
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
    """Sondas contínuas de um conjunto de portas e recepção no recurso local."""

    ports: tuple[int, ...]
    sent: dict[int, list[int]] = field(default_factory=dict)
    received: dict[int, dict[int, int]] = field(default_factory=dict)

    def __enter__(self) -> "Probes":
        self._stop = threading.Event()
        self._run = f"{time.monotonic_ns():x}"
        self._receiver = quadros.open_receiver(OUTPUT)
        self._threads = [threading.Thread(target=self._receive, daemon=True)]
        for port in self.ports:
            self.sent[port], self.received[port] = [], {}
            self._threads.append(threading.Thread(target=self._send, args=(port,), daemon=True))
        for thread in self._threads:
            thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._stop.set()
        for thread in self._threads:
            thread.join()
        self._receiver.close()

    def _send(self, port: int) -> None:
        source = lab_signals()["source_mac"]
        sender = quadros.open_sender(interface_of(port))
        sent = self.sent[port]
        following = time.monotonic()
        try:
            while not self._stop.is_set():
                frame = quadros.build(source, RESOURCE, f"{self._run}/{port}/{len(sent)}/".encode())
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
            if not select.select([self._receiver], [], [], 0.005)[0]:
                continue
            moment = time.monotonic_ns()
            parts = quadros.receive(self._receiver).payload.split(b"/")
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


def _prepare(controller: Controller, **fields: object) -> dict[str, object]:
    controller.call("reset")
    lease = controller.observe(OLD_PORT, **fields)
    if not lease["accepted"]:
        raise RuntimeError(f"preparação recusada: {lease}")
    return lease


def _unplug(controller: Controller) -> dict[str, float]:
    """Derruba o enlace da porta antiga e mede até a retirada confirmada."""

    controller.call("events")
    start_ns = time.monotonic_ns()
    set_link(OLD_PORT, False)
    event = controller.wait_event("link_down")
    return {"retirada_ms": (event["denied_ns"] - start_ns) / 1e6}


def case_control(controller: Controller) -> dict[str, object]:
    _prepare(controller)
    controller.call("link_events", enabled=False)
    with Probes((OLD_PORT,)) as probes:
        time.sleep(SETTLE_S)
        set_link(OLD_PORT, False)
        time.sleep(SETTLE_S)
        set_link(OLD_PORT, True)
        back_ns = time.monotonic_ns()
        time.sleep(WINDOW_S)
        end_ns = time.monotonic_ns()
        moved = controller.observe(NEW_PORT)
    numbers = [index for index, moment in enumerate(probes.sent[OLD_PORT]) if back_ns <= moment < end_ns - 5_000_000]
    accepted = sum(index in probes.received[OLD_PORT] for index in numbers)
    return {
        "sondas_aceitas_na_porta_antiga": accepted,
        "sondas_enviadas_pela_porta_antiga": len(numbers),
        "reentrada_aceita": moved["accepted"],
        "passou": accepted > 0.95 * len(numbers) and not moved["accepted"],
    }


def case_move(controller: Controller) -> dict[str, object]:
    _prepare(controller)
    with Probes((OLD_PORT, NEW_PORT)) as probes:
        time.sleep(SETTLE_S)
        result: dict[str, object] = dict(_unplug(controller))
        # Outro equipamento ocupa a porta antiga com o mesmo MAC.
        set_link(OLD_PORT, True)
        back_ns = time.monotonic_ns()
        time.sleep(SETTLE_S)
        observed_ns = time.monotonic_ns()
        moved = controller.observe(NEW_PORT)
        time.sleep(WINDOW_S)
    accepted, sent = probes.accepted_after(OLD_PORT, back_ns)
    early = sum(probes.sent[NEW_PORT][index] < observed_ns - 5_000_000 for index in probes.received[NEW_PORT])
    result.update(
        {
            "readmissao_ms": probes.first_delivery_ms(NEW_PORT, observed_ns),
            "sondas_aceitas_na_porta_antiga": accepted,
            "sondas_enviadas_pela_porta_antiga": sent,
            "sondas_aceitas_na_porta_nova_antes_da_lease": early,
            "historico": moved["history"],
        }
    )
    result["passou"] = moved["accepted"] and accepted == 0 and sent >= MIN_REFUSED and early == 0
    return result


def case_expiry(controller: Controller) -> dict[str, object]:
    lease = _prepare(controller, ttl_ms=200)
    with Probes((OLD_PORT,)) as probes:
        event = controller.wait_event("expiry")
        time.sleep(WINDOW_S)
    refusal = probes.refusal_ms(OLD_PORT, lease["expires_ns"])
    return {
        "retirada_ms": (event["denied_ns"] - lease["expires_ns"]) / 1e6,
        "recusa_ms": refusal,
        "passou": bool(probes.received[OLD_PORT]),
    }


def case_revoke(controller: Controller) -> dict[str, object]:
    lease = _prepare(controller)
    with Probes((OLD_PORT,)) as probes:
        time.sleep(SETTLE_S)
        start_ns = time.monotonic_ns()
        event = controller.call("revoke", tag=lease["tag"])
        again = controller.observe(OLD_PORT)
        time.sleep(WINDOW_S)
    return {
        "retirada_ms": (event["denied_ns"] - start_ns) / 1e6,
        "recusa_ms": probes.refusal_ms(OLD_PORT, start_ns),
        "nova_observacao_aceita": again["accepted"],
        "passou": not again["accepted"] and bool(probes.received[OLD_PORT]),
    }


def case_simultaneous(controller: Controller) -> dict[str, object]:
    _prepare(controller)
    with Probes((OLD_PORT, NEW_PORT)) as probes:
        time.sleep(SETTLE_S)
        start_ns = time.monotonic_ns()
        event = controller.observe(NEW_PORT)
        time.sleep(WINDOW_S)
    clone = len(probes.received[NEW_PORT])
    return {
        "retirada_ms": (event["denied_ns"] - start_ns) / 1e6,
        "recusa_ms": probes.refusal_ms(OLD_PORT, start_ns),
        "clone_aceito": event["accepted"],
        "sondas_aceitas_do_clone": clone,
        "passou": not event["accepted"] and clone == 0 and bool(probes.received[OLD_PORT]),
    }


def case_sequential(controller: Controller) -> dict[str, object]:
    _prepare(controller)
    with Probes((OLD_PORT, NEW_PORT)) as probes:
        time.sleep(SETTLE_S)
        _unplug(controller)
        clone_ns = time.monotonic_ns()
        clone = controller.observe(NEW_PORT)
        time.sleep(SETTLE_S)
        # O dispositivo legítimo volta à porta original.
        set_link(OLD_PORT, True)
        return_ns = time.monotonic_ns()
        returned = controller.observe(OLD_PORT)
        time.sleep(WINDOW_S)
    legitimate, _ = probes.accepted_after(OLD_PORT, return_ns)
    return {
        "clone_aceito": clone["accepted"],
        "historico_do_clone": clone["history"],
        "admissao_do_clone_ms": probes.first_delivery_ms(NEW_PORT, clone_ns),
        "recusa_do_clone_apos_retorno_ms": probes.refusal_ms(NEW_PORT, return_ns),
        "legitimo_aceito_no_retorno": returned["accepted"],
        "sondas_aceitas_do_legitimo_no_retorno": legitimate,
        "historico_do_retorno": returned["history"],
        # O teste passa quando o limite declarado aparece como previsto.
        "passou": clone["accepted"] and not returned["accepted"] and legitimate == 0,
    }


CASES = {
    "C00": ("controle sem evento de enlace", case_control),
    "C01": ("mudança de porta", case_move),
    "C02": ("expiração", case_expiry),
    "C03": ("revogação", case_revoke),
    "C04": ("clone simultâneo", case_simultaneous),
    "C05": ("clone sequencial e retorno do legítimo", case_sequential),
}


def run(repetitions: int, seed: int) -> dict[str, object]:
    controller = Controller()
    records: list[dict[str, object]] = []
    for block in range(1, repetitions + 1):
        order = list(CASES)
        random.Random(seed + block).shuffle(order)
        for case in order:
            try:
                result = CASES[case][1](controller)
            finally:
                set_link(OLD_PORT, True)
            records.append({"bloco": block, "caso": case, **result})
    controller.call("reset")

    cases = {}
    for case, (name, _) in CASES.items():
        rows = [record for record in records if record["caso"] == case]
        times = [key for key in rows[0] if key.endswith("_ms")]
        probes = [key for key in rows[0] if key.startswith("sondas_")]
        cases[case] = {
            "nome": name,
            "n": len(rows),
            "conforme_previsto": sum(bool(row["passou"]) for row in rows),
            **{key: summary([row[key] for row in rows]) for key in times},
            **{key: sum(row[key] for row in rows) for key in probes},
        }
    return {
        "teste": "ciclo de vida",
        "repeticoes": repetitions,
        "semente": seed,
        "codigo_sha256": tested_code(),
        "intervalo_entre_sondas_ms": INTERVAL_S * 1000,
        "casos": cases,
        "aprovado": all(bool(record["passou"]) for record in records),
        "registros": records,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repetitions", type=int, default=30)
    parser.add_argument("--seed", type=int, default=20261230)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = run(args.repetitions, args.seed)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in result.items() if key != "registros"}, ensure_ascii=False))
    return 0 if result["aprovado"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
