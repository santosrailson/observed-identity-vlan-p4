#!/usr/bin/env python3
"""Sonda Ethernet do dataplane C3-agentless.

Ao contrário de ``packet_probe.py`` do C3-v1, este teste não constrói um
cabeçalho de identidade. O pacote é Ethernet comum: a tabela P4 aceita apenas
o ``(ingress_port, source_mac)`` que a controladora já autorizou após a
classificação de fingerprint fora do switch.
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


ETHERTYPE_PROBE = 0x88B6
ETHERNET = struct.Struct("!6s6sH")


def _mac(value: str) -> bytes:
    raw = value.lower().removeprefix("0x").replace(":", "").replace("-", "")
    if len(raw) != 12 or any(char not in "0123456789abcdef" for char in raw):
        raise ValueError(f"MAC inválido: {value}")
    return bytes.fromhex(raw)


def _mac_text(value: bytes) -> str:
    return ":".join(f"{octet:02x}" for octet in value)


def _frame(source: bytes, destination: bytes, tag: bytes) -> bytes:
    return ETHERNET.pack(destination, source, ETHERTYPE_PROBE) + tag


def _send_and_receive(
    source_iface: str,
    observe_iface: str,
    frame: bytes,
    *,
    timeout_s: float,
    expected_tag: bytes,
) -> tuple[bool, int | None]:
    receiver = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    sender = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETHERTYPE_PROBE))
    try:
        receiver.bind((observe_iface, 0))
        sender.bind((source_iface, 0))
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            readable, _, _ = select.select([receiver], [], [], 0)
            if not readable:
                break
            receiver.recv(65_535)
        sent_ns = time.monotonic_ns()
        sender.send(frame)
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            remaining = max(0.001, deadline - time.monotonic())
            readable, _, _ = select.select([receiver], [], [], remaining)
            if not readable:
                continue
            received = receiver.recv(65_535)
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
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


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


def _load_controller_result(path: Path) -> tuple[str, object | None]:
    document = json.loads(path.read_text(encoding="utf-8"))
    source_mac = document["match"]["hdr.ethernet.src_addr"]
    if not isinstance(source_mac, str):
        raise ValueError("match hdr.ethernet.src_addr inválido no resultado do controlador")
    return source_mac, document.get("fingerprint_tag_server_side")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sonda Ethernet comum do dataplane C3-agentless")
    parser.add_argument("--source-interface", default="p4h1")
    parser.add_argument("--alternate-interface", default="p4h2")
    parser.add_argument("--observation-interface", default="p4h2")
    parser.add_argument("--alternate-observation-interface", default="p4h1")
    parser.add_argument("--source-mac", default="02:00:00:00:00:01")
    parser.add_argument("--unknown-mac", default="02:00:00:00:de:ad")
    parser.add_argument("--controller-result", type=Path)
    parser.add_argument("--output", type=Path, default=Path("/workspace/results/real_bmv2/agentless_packet_probe.json"))
    parser.add_argument("--timeout-ms", type=float, default=250.0)
    parser.add_argument("--drop-timeout-ms", type=float, default=25.0)
    parser.add_argument("--repetitions", type=int, default=30)
    args = parser.parse_args(argv)

    fingerprint_tag_server_side: object | None = None
    if args.controller_result is not None:
        try:
            args.source_mac, fingerprint_tag_server_side = _load_controller_result(args.controller_result)
        except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            print(f"[erro] não foi possível ler a lease do controlador: {exc}", file=sys.stderr)
            return 2
    if args.repetitions < 1 or args.timeout_ms <= 0 or args.drop_timeout_ms <= 0:
        print("[erro] repetitions e timeouts devem ser positivos", file=sys.stderr)
        return 2
    try:
        source_mac = _mac(args.source_mac)
        unknown_mac = _mac(args.unknown_mac)
        destination_mac = _mac("02:00:00:00:02:02")
    except ValueError as exc:
        print(f"[erro] {exc}", file=sys.stderr)
        return 2

    valid_latencies_ns: list[int] = []
    unknown_forwarded_count = 0
    wrong_port_forwarded_count = 0
    for repetition in range(args.repetitions):
        valid_tag = f"agentless-valid-{repetition}".encode("ascii")
        unknown_tag = f"agentless-unknown-{repetition}".encode("ascii")
        valid = _frame(source_mac, destination_mac, valid_tag)
        unknown = _frame(unknown_mac, destination_mac, unknown_tag)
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
            unknown,
            timeout_s=args.drop_timeout_ms / 1000.0,
            expected_tag=unknown_tag,
        )
        unknown_forwarded_count += int(forwarded)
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
        "run_id": f"real-bmv2-{os.environ.get('REAL_RUN_ID', 'manual')}-agentless-probe",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "record_type": "backend_smoke",
        "measurement_mode": "bmv2_p4runtime_agentless_dataplane",
        "timestamp_domain": "host_monotonic_ns",
        "p4runtime_path": "simple_switch_grpc",
        "protocol_status": "real_bmv2_functional_smoke",
        "identity_on_wire": False,
        "fingerprint_tag_server_side": fingerprint_tag_server_side,
        "source_mac_authorized_by_controller": _mac_text(source_mac),
        "source_interface": args.source_interface,
        "observation_interface": args.observation_interface,
        "repetitions": args.repetitions,
        "valid_forwarded_count": len(valid_latencies_ns),
        "valid_forward_rate": round(len(valid_latencies_ns) / args.repetitions, 6),
        "valid_forward_latency": _summary_ms(valid_latencies_ns),
        "unknown_mac_forwarded_count": unknown_forwarded_count,
        "unknown_mac_false_acceptance_rate": round(unknown_forwarded_count / args.repetitions, 6),
        "wrong_port_forwarded_count": wrong_port_forwarded_count,
        "wrong_port_false_acceptance_rate": round(wrong_port_forwarded_count / args.repetitions, 6),
        "security_properties": [
            "ordinary Ethernet frame forwarded after server-side classification",
            "unknown source MAC dropped by P4 default action",
            "authorized MAC on wrong ingress port dropped",
        ],
        "passed": len(valid_latencies_ns) == args.repetitions
        and unknown_forwarded_count == 0
        and wrong_port_forwarded_count == 0,
    }
    _write_output(result, args.output)
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
