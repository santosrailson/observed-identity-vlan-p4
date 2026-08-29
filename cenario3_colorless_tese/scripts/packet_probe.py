#!/usr/bin/env python3
"""Sonda Ethernet sem Scapy para provar o dataplane C3-v1.

A sonda usa apenas AF_PACKET, permitindo que o container BMv2 seja pequeno e
que a métrica de forwarding seja o intervalo monotônico entre envio e recepção
na segunda veth. O teste positivo e os dois negativos são separados:

* sessão correta na porta 1 chega à porta 2;
* sessão desconhecida na porta 1 é descartada;
* sessão correta recebida na porta 2 não pode usar a entrada da porta 1.
"""

from __future__ import annotations

import argparse
import json
import os
import select
import socket
import struct
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


ETHERTYPE_IDENTITY = 0x88B5
ETHERTYPE_IPV4 = 0x0800
ETHERNET = struct.Struct("!6s6sH")
IDENTITY = struct.Struct("!I16sH")


def _session_bytes(value: str) -> bytes:
    raw = value.lower().removeprefix("0x")
    if len(raw) != 32 or any(char not in "0123456789abcdef" for char in raw):
        raise ValueError("session-id deve conter exatamente 128 bits em hexadecimal")
    return bytes.fromhex(raw)


def _frame(device_id: int, session_id: bytes, source: bytes, destination: bytes, tag: bytes) -> bytes:
    return (
        ETHERNET.pack(destination, source, ETHERTYPE_IDENTITY)
        + IDENTITY.pack(device_id, session_id, ETHERTYPE_IPV4)
        + tag
    )


def _mac(value: str) -> bytes:
    raw = bytes.fromhex(value.replace(":", ""))
    if len(raw) != 6:
        raise ValueError(f"MAC inválido: {value}")
    return raw


def _send_and_receive(
    source_iface: str,
    observe_iface: str,
    frame: bytes,
    *,
    timeout_s: float,
    expected_tag: bytes,
) -> tuple[bool, int | None]:
    receiver = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    sender = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETHERTYPE_IDENTITY))
    try:
        receiver.bind((observe_iface, 0))
        sender.bind((source_iface, 0))
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            readable, _, _ = select.select([receiver], [], [], 0)
            if not readable:
                break
            receiver.recv(65535)
        sent_ns = time.monotonic_ns()
        sender.send(frame)
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            remaining = max(0.001, deadline - time.monotonic())
            readable, _, _ = select.select([receiver], [], [], remaining)
            if not readable:
                continue
            received = receiver.recv(65535)
            if expected_tag in received:
                return True, time.monotonic_ns() - sent_ns
        return False, None
    finally:
        sender.close()
        receiver.close()


def _percentile(values: list[int], quantile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * quantile
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


def _summary_ms(values: list[int]) -> dict[str, object]:
    return {
        "n": len(values),
        "min_ms": round(min(values) / 1_000_000, 6) if values else None,
        "p50_ms": round(_percentile(values, 0.50) / 1_000_000, 6) if values else None,
        "p95_ms": round(_percentile(values, 0.95) / 1_000_000, 6) if values else None,
        "p99_ms": round(_percentile(values, 0.99) / 1_000_000, 6) if values else None,
        "max_ms": round(max(values) / 1_000_000, 6) if values else None,
    }


def _write_output(value: dict[str, object], destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f".{destination.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, destination)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sonda de dataplane C3-v1")
    parser.add_argument("--source-interface", default="p4h1")
    parser.add_argument("--alternate-interface", default="p4h2")
    parser.add_argument("--observation-interface", default="p4h2")
    parser.add_argument("--alternate-observation-interface", default="p4h1")
    parser.add_argument("--device-id", type=lambda value: int(value, 0), default=1)
    parser.add_argument("--session-id")
    parser.add_argument("--controller-result", type=Path)
    parser.add_argument("--invalid-session-id", default="0xdeadbeefdeadbeefdeadbeefdeadbeef")
    parser.add_argument("--output", type=Path, default=Path("/workspace/results/real_bmv2/packet_probe.json"))
    parser.add_argument("--timeout-ms", type=float, default=250.0)
    parser.add_argument("--drop-timeout-ms", type=float, default=25.0)
    parser.add_argument("--repetitions", type=int, default=30)
    args = parser.parse_args(argv)

    if args.session_id is None and args.controller_result is not None:
        try:
            controller_result = json.loads(args.controller_result.read_text(encoding="utf-8"))
            args.session_id = controller_result["match"]["hdr.identity.session_id"]
            args.device_id = int(controller_result["match"]["hdr.identity.device_id"], 0)
        except (OSError, KeyError, TypeError, ValueError) as exc:
            print(f"[erro] não foi possível ler a sessão do controlador: {exc}", file=sys.stderr)
            return 2
    if args.session_id is None:
        print("[erro] informe --session-id ou --controller-result", file=sys.stderr)
        return 2

    try:
        session_id = _session_bytes(args.session_id)
        invalid_session_id = _session_bytes(args.invalid_session_id)
        source_mac = _mac("02:00:00:00:01:01")
        destination_mac = _mac("02:00:00:00:02:02")
    except ValueError as exc:
        print(f"[erro] {exc}", file=sys.stderr)
        return 2
    if args.repetitions < 1 or args.timeout_ms <= 0 or args.drop_timeout_ms <= 0:
        print("[erro] repetitions e timeouts devem ser positivos", file=sys.stderr)
        return 2

    valid_latencies_ns: list[int] = []
    invalid_forwarded_count = 0
    wrong_port_forwarded_count = 0
    for repetition in range(args.repetitions):
        valid_tag = f"probe-valid-{repetition}".encode("ascii")
        invalid_tag = f"probe-invalid-{repetition}".encode("ascii")
        valid = _frame(args.device_id, session_id, source_mac, destination_mac, valid_tag)
        invalid = _frame(args.device_id, invalid_session_id, source_mac, destination_mac, invalid_tag)
        forwarded, latency_ns = _send_and_receive(
            args.source_interface,
            args.observation_interface,
            valid,
            timeout_s=args.timeout_ms / 1000.0,
            expected_tag=valid_tag,
        )
        if forwarded and latency_ns is not None:
            valid_latencies_ns.append(latency_ns)
        forwarded, _ = _send_and_receive(
            args.source_interface,
            args.observation_interface,
            invalid,
            timeout_s=args.drop_timeout_ms / 1000.0,
            expected_tag=invalid_tag,
        )
        invalid_forwarded_count += int(forwarded)
        forwarded, _ = _send_and_receive(
            args.alternate_interface,
            args.alternate_observation_interface,
            valid,
            timeout_s=args.drop_timeout_ms / 1000.0,
            expected_tag=valid_tag,
        )
        wrong_port_forwarded_count += int(forwarded)

    result = {
        "schema_version": "1.2",
        "run_id": f"real-bmv2-{os.environ.get('REAL_RUN_ID', 'manual')}-probe",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "record_type": "backend_smoke",
        "measurement_mode": "bmv2_p4runtime_dataplane",
        "timestamp_domain": "host_monotonic_ns",
        "clock_calibration_offset_ns": None,
        "clock_calibration": {
            "used": False,
            "reason": "envio e recepção da sonda usam o mesmo CLOCK_MONOTONIC do host",
        },
        "p4runtime_path": "simple_switch_grpc",
        "protocol_status": "real_bmv2_functional_smoke",
        "source_interface": args.source_interface,
        "observation_interface": args.observation_interface,
        "repetitions": args.repetitions,
        "valid_forwarded_count": len(valid_latencies_ns),
        "valid_forward_rate": round(len(valid_latencies_ns) / args.repetitions, 6),
        "valid_forward_latency": _summary_ms(valid_latencies_ns),
        "invalid_session_forwarded_count": invalid_forwarded_count,
        "invalid_session_false_acceptance_rate": round(invalid_forwarded_count / args.repetitions, 6),
        "wrong_port_forwarded_count": wrong_port_forwarded_count,
        "wrong_port_false_acceptance_rate": round(wrong_port_forwarded_count / args.repetitions, 6),
        "security_properties": [
            "valid session forwarded",
            "unknown session dropped",
            "same session on wrong ingress port dropped",
        ],
        "passed": len(valid_latencies_ns) == args.repetitions
        and invalid_forwarded_count == 0
        and wrong_port_forwarded_count == 0,
    }
    _write_output(result, args.output)
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
