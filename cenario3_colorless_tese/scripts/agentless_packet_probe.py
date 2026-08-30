#!/usr/bin/env python3
"""Sonda Ethernet da VLAN 802.1Q completa do C3-agentless.

O endpoint access envia Ethernet comum. A sonda verifica que a mesma decisão
de identidade produz três comportamentos no switch P4:

* unicast para access chega sem tag;
* unicast e broadcast para trunk saem com 802.1Q e o VID correto;
* MAC desconhecido, MAC na porta errada, tag injetada em access e destino de
  outra VLAN são descartados.

Nenhum desses quadros carrega ``device_id``, ``session_id``, ``Kd`` ou
``fingerprint_tag``. O tag só é lido do resultado do controlador para tornar a
evidência do teste auditável.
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
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping


ETHERTYPE_PROBE = 0x88B6
ETHERTYPE_VLAN = 0x8100
ETHERNET = struct.Struct("!6s6sH")
VLAN = struct.Struct("!HH")
# Linux pode entregar uma tag 802.1Q pelo metadado auxiliar do AF_PACKET
# (vlan offload), removendo os quatro bytes do payload observado. A estrutura
# tpacket_auxdata usa a ordem nativa de campos do kernel.
TPACKET_AUXDATA = struct.Struct("=IIIHHHH")
SOL_PACKET = getattr(socket, "SOL_PACKET", 263)
PACKET_AUXDATA = 8
TP_STATUS_VLAN_VALID = 1 << 4
TP_STATUS_VLAN_TPID_VALID = 1 << 6
BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"


@dataclass(frozen=True)
class CapturedFrame:
    """Quadro Ethernet e, quando houver, a VLAN preservada pelo kernel."""

    payload: bytes
    auxiliary_vlan_id: int | None = None
    auxiliary_vlan_tpid: int | None = None


def _mac(value: str) -> bytes:
    raw = value.lower().removeprefix("0x").replace(":", "").replace("-", "")
    if len(raw) != 12 or any(char not in "0123456789abcdef" for char in raw):
        raise ValueError(f"MAC inválido: {value}")
    return bytes.fromhex(raw)


def _mac_text(value: bytes) -> str:
    return ":".join(f"{octet:02x}" for octet in value)


def _frame(source: bytes, destination: bytes, tag: bytes) -> bytes:
    """Quadro access comum, sem 802.1Q."""

    return ETHERNET.pack(destination, source, ETHERTYPE_PROBE) + tag


def _tagged_frame(source: bytes, destination: bytes, tag: bytes, vlan_id: int) -> bytes:
    """Quadro 802.1Q para testar tentativa de VLAN hopping em access."""

    if not 1 <= vlan_id <= 4094:
        raise ValueError("VLAN deve estar entre 1 e 4094")
    return (
        ETHERNET.pack(destination, source, ETHERTYPE_VLAN)
        + VLAN.pack(vlan_id, ETHERTYPE_PROBE)
        + tag
    )


def _frame_vlan_id(frame: bytes) -> int | None:
    if len(frame) < ETHERNET.size + VLAN.size:
        return None
    _, _, ether_type = ETHERNET.unpack_from(frame)
    if ether_type != ETHERTYPE_VLAN:
        return None
    tci, inner_type = VLAN.unpack_from(frame, ETHERNET.size)
    if inner_type != ETHERTYPE_PROBE:
        return None
    return tci & 0x0FFF


def _auxiliary_vlan(ancillary: list[tuple[int, int, bytes]]) -> tuple[int | None, int | None]:
    """Extrai VLAN do PACKET_AUXDATA quando a NIC/veth remove a tag física."""

    for level, message_type, data in ancillary:
        if level != SOL_PACKET or message_type != PACKET_AUXDATA or len(data) < TPACKET_AUXDATA.size:
            continue
        status, _length, _snaplen, _mac_offset, _net_offset, vlan_tci, vlan_tpid = TPACKET_AUXDATA.unpack_from(data)
        if status & TP_STATUS_VLAN_VALID:
            tpid = vlan_tpid if status & TP_STATUS_VLAN_TPID_VALID else ETHERTYPE_VLAN
            return vlan_tci & 0x0FFF, tpid
    return None, None


def _receive_frame(receiver: socket.socket) -> CapturedFrame:
    payload, ancillary, _flags, _address = receiver.recvmsg(65_535, 256)
    vlan_id, vlan_tpid = _auxiliary_vlan(ancillary)
    return CapturedFrame(payload, vlan_id, vlan_tpid)


def _matches_expected_frame(captured: CapturedFrame, expected_tag: bytes, expected_vlan: int | None) -> bool:
    frame = captured.payload
    if expected_tag not in frame or len(frame) < ETHERNET.size:
        return False
    _, _, ether_type = ETHERNET.unpack_from(frame)
    if expected_vlan is None:
        return ether_type == ETHERTYPE_PROBE and captured.auxiliary_vlan_id is None
    inline_vlan = _frame_vlan_id(frame)
    observed_vlan = inline_vlan if inline_vlan is not None else captured.auxiliary_vlan_id
    return observed_vlan == expected_vlan


def _open_receiver(interface: str) -> socket.socket:
    receiver = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    # Necessário para que ``recvmsg`` exponha a VLAN que uma interface Linux
    # normaliza fora do payload. BMv2 continua emitindo a tag no wire.
    receiver.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
    receiver.bind((interface, 0))
    return receiver


def _drain(receivers: Mapping[socket.socket, str]) -> None:
    deadline = time.monotonic() + 0.02
    while time.monotonic() < deadline:
        readable, _, _ = select.select(list(receivers), [], [], 0.001)
        if not readable:
            return
        for receiver in readable:
            _receive_frame(receiver)


def _send_and_receive_many(
    source_iface: str,
    expectations: Mapping[str, tuple[bytes, int | None]],
    frame: bytes,
    *,
    timeout_s: float,
) -> tuple[dict[str, bool], dict[str, int]]:
    """Envia uma vez e valida simultaneamente todas as réplicas esperadas."""

    receivers: dict[socket.socket, str] = {}
    sender = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETHERTYPE_PROBE))
    try:
        for interface in expectations:
            receiver = _open_receiver(interface)
            receivers[receiver] = interface
        sender.bind((source_iface, 0))
        _drain(receivers)
        matched = {interface: False for interface in expectations}
        latencies_ns: dict[str, int] = {}
        sent_ns = time.monotonic_ns()
        sender.send(frame)
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline and not all(matched.values()):
            remaining = max(0.001, deadline - time.monotonic())
            readable, _, _ = select.select(list(receivers), [], [], remaining)
            for receiver in readable:
                received = _receive_frame(receiver)
                interface = receivers[receiver]
                expected_tag, expected_vlan = expectations[interface]
                if not matched[interface] and _matches_expected_frame(received, expected_tag, expected_vlan):
                    matched[interface] = True
                    latencies_ns[interface] = time.monotonic_ns() - sent_ns
        return matched, latencies_ns
    finally:
        sender.close()
        for receiver in receivers:
            receiver.close()


def _send_and_receive(
    source_iface: str,
    observe_iface: str,
    frame: bytes,
    *,
    timeout_s: float,
    expected_tag: bytes,
    expected_vlan: int | None,
) -> tuple[bool, int | None]:
    matched, latencies = _send_and_receive_many(
        source_iface,
        {observe_iface: (expected_tag, expected_vlan)},
        frame,
        timeout_s=timeout_s,
    )
    return matched[observe_iface], latencies.get(observe_iface)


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


def _load_controller_result(path: Path) -> tuple[str, object | None, int, dict[str, str], tuple[int, ...]]:
    document = json.loads(path.read_text(encoding="utf-8"))
    source_mac = document["match"]["hdr.ethernet.src_addr"]
    dataplane = document.get("vlan_dataplane")
    if not isinstance(source_mac, str) or not isinstance(dataplane, dict):
        raise ValueError("resultado do controlador sem match/VLAN dataplane válido")
    assigned_vlan = dataplane.get("assigned_vlan")
    destinations = dataplane.get("probe_destinations")
    allowed_vlans = dataplane.get("allowed_vlans")
    if not isinstance(assigned_vlan, int) or not isinstance(destinations, dict) or not isinstance(allowed_vlans, list):
        raise ValueError("resultado do controlador sem VLAN/destinos/allow-list de sonda")
    required = ("access", "trunk", "cross_vlan")
    if any(not isinstance(destinations.get(name), str) for name in required):
        raise ValueError("resultado do controlador possui destinos de sonda inválidos")
    normalized_allow_list = tuple(sorted({int(vlan_id) for vlan_id in allowed_vlans}))
    if not normalized_allow_list or any(not 1 <= vlan_id <= 4094 for vlan_id in normalized_allow_list):
        raise ValueError("resultado do controlador possui allow-list de VLAN inválida")
    return (
        source_mac,
        document.get("fingerprint_tag_server_side"),
        assigned_vlan,
        {name: str(destinations[name]) for name in required},
        normalized_allow_list,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sonda VLAN access/trunk do dataplane C3-agentless")
    parser.add_argument("--source-interface", default="p4h1")
    parser.add_argument("--alternate-interface", default="p4h2")
    parser.add_argument("--observation-interface", default="p4h2")
    parser.add_argument("--alternate-observation-interface", default="p4h1")
    parser.add_argument("--trunk-interface", default="p4h3")
    parser.add_argument("--source-mac", default="02:00:00:00:00:01")
    parser.add_argument("--unknown-mac", default="02:00:00:00:de:ad")
    parser.add_argument("--access-destination-mac", default="02:00:00:00:02:02")
    parser.add_argument("--trunk-destination-mac", default="02:00:00:00:03:03")
    parser.add_argument("--isolation-destination-mac", default="02:00:00:00:20:02")
    parser.add_argument("--assigned-vlan", type=int, default=10)
    parser.add_argument("--controller-result", type=Path)
    parser.add_argument("--output", type=Path, default=Path("/workspace/results/real_bmv2/agentless_packet_probe.json"))
    parser.add_argument("--timeout-ms", type=float, default=250.0)
    parser.add_argument("--drop-timeout-ms", type=float, default=25.0)
    parser.add_argument("--repetitions", type=int, default=30)
    args = parser.parse_args(argv)

    fingerprint_tag_server_side: object | None = None
    allowed_vlans = (args.assigned_vlan,)
    if args.controller_result is not None:
        try:
            (
                args.source_mac,
                fingerprint_tag_server_side,
                args.assigned_vlan,
                destinations,
                allowed_vlans,
            ) = _load_controller_result(args.controller_result)
            args.access_destination_mac = destinations["access"]
            args.trunk_destination_mac = destinations["trunk"]
            args.isolation_destination_mac = destinations["cross_vlan"]
        except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            print(f"[erro] não foi possível ler a política VLAN do controlador: {exc}", file=sys.stderr)
            return 2
    if args.repetitions < 1 or args.timeout_ms <= 0 or args.drop_timeout_ms <= 0:
        print("[erro] repetitions e timeouts devem ser positivos", file=sys.stderr)
        return 2
    if not 1 <= args.assigned_vlan <= 4094:
        print("[erro] assigned-vlan deve estar entre 1 e 4094", file=sys.stderr)
        return 2
    blocked_trunk_vlan = next((vlan_id for vlan_id in range(4094, 0, -1) if vlan_id not in allowed_vlans), None)
    if blocked_trunk_vlan is None:
        print("[erro] allow-list permite todas as VLANs; não há VLAN bloqueada para a sonda", file=sys.stderr)
        return 2
    try:
        source_mac = _mac(args.source_mac)
        unknown_mac = _mac(args.unknown_mac)
        access_destination = _mac(args.access_destination_mac)
        trunk_destination = _mac(args.trunk_destination_mac)
        isolation_destination = _mac(args.isolation_destination_mac)
        broadcast_destination = _mac(BROADCAST_MAC)
    except ValueError as exc:
        print(f"[erro] {exc}", file=sys.stderr)
        return 2

    access_latencies_ns: list[int] = []
    trunk_latencies_ns: list[int] = []
    trunk_to_access_latencies_ns: list[int] = []
    broadcast_access_forwarded_count = 0
    broadcast_trunk_forwarded_count = 0
    unknown_forwarded_count = 0
    wrong_port_forwarded_count = 0
    tagged_access_forwarded_count = 0
    cross_vlan_forwarded_count = 0
    disallowed_trunk_forwarded_count = 0
    for repetition in range(args.repetitions):
        access_tag = f"agentless-access-{repetition}".encode("ascii")
        trunk_tag = f"agentless-trunk-{repetition}".encode("ascii")
        trunk_to_access_tag = f"agentless-trunk-to-access-{repetition}".encode("ascii")
        broadcast_tag = f"agentless-broadcast-{repetition}".encode("ascii")
        unknown_tag = f"agentless-unknown-{repetition}".encode("ascii")
        wrong_port_tag = f"agentless-wrong-port-{repetition}".encode("ascii")
        tagged_access_tag = f"agentless-tagged-access-{repetition}".encode("ascii")
        cross_vlan_tag = f"agentless-cross-vlan-{repetition}".encode("ascii")
        disallowed_trunk_tag = f"agentless-disallowed-trunk-{repetition}".encode("ascii")

        forwarded, latency_ns = _send_and_receive(
            args.source_interface,
            args.observation_interface,
            _frame(source_mac, access_destination, access_tag),
            timeout_s=args.timeout_ms / 1000.0,
            expected_tag=access_tag,
            expected_vlan=None,
        )
        if forwarded and latency_ns is not None:
            access_latencies_ns.append(latency_ns)

        forwarded, latency_ns = _send_and_receive(
            args.source_interface,
            args.trunk_interface,
            _frame(source_mac, trunk_destination, trunk_tag),
            timeout_s=args.timeout_ms / 1000.0,
            expected_tag=trunk_tag,
            expected_vlan=args.assigned_vlan,
        )
        if forwarded and latency_ns is not None:
            trunk_latencies_ns.append(latency_ns)

        forwarded, latency_ns = _send_and_receive(
            args.trunk_interface,
            args.observation_interface,
            _tagged_frame(trunk_destination, access_destination, trunk_to_access_tag, args.assigned_vlan),
            timeout_s=args.timeout_ms / 1000.0,
            expected_tag=trunk_to_access_tag,
            expected_vlan=None,
        )
        if forwarded and latency_ns is not None:
            trunk_to_access_latencies_ns.append(latency_ns)

        broadcast_matches, _ = _send_and_receive_many(
            args.source_interface,
            {
                args.observation_interface: (broadcast_tag, None),
                args.trunk_interface: (broadcast_tag, args.assigned_vlan),
            },
            _frame(source_mac, broadcast_destination, broadcast_tag),
            timeout_s=args.timeout_ms / 1000.0,
        )
        broadcast_access_forwarded_count += int(broadcast_matches[args.observation_interface])
        broadcast_trunk_forwarded_count += int(broadcast_matches[args.trunk_interface])

        forwarded, _ = _send_and_receive(
            args.source_interface,
            args.observation_interface,
            _frame(unknown_mac, access_destination, unknown_tag),
            timeout_s=args.drop_timeout_ms / 1000.0,
            expected_tag=unknown_tag,
            expected_vlan=None,
        )
        unknown_forwarded_count += int(forwarded)

        forwarded, _ = _send_and_receive(
            args.alternate_interface,
            args.alternate_observation_interface,
            _frame(source_mac, source_mac, wrong_port_tag),
            timeout_s=args.drop_timeout_ms / 1000.0,
            expected_tag=wrong_port_tag,
            expected_vlan=None,
        )
        wrong_port_forwarded_count += int(forwarded)

        forwarded, _ = _send_and_receive(
            args.source_interface,
            args.observation_interface,
            _tagged_frame(source_mac, access_destination, tagged_access_tag, args.assigned_vlan),
            timeout_s=args.drop_timeout_ms / 1000.0,
            expected_tag=tagged_access_tag,
            expected_vlan=None,
        )
        tagged_access_forwarded_count += int(forwarded)

        forwarded, _ = _send_and_receive(
            args.source_interface,
            args.trunk_interface,
            _frame(source_mac, isolation_destination, cross_vlan_tag),
            timeout_s=args.drop_timeout_ms / 1000.0,
            expected_tag=cross_vlan_tag,
            expected_vlan=args.assigned_vlan,
        )
        cross_vlan_forwarded_count += int(forwarded)

        forwarded, _ = _send_and_receive(
            args.trunk_interface,
            args.observation_interface,
            _tagged_frame(trunk_destination, access_destination, disallowed_trunk_tag, blocked_trunk_vlan),
            timeout_s=args.drop_timeout_ms / 1000.0,
            expected_tag=disallowed_trunk_tag,
            expected_vlan=None,
        )
        disallowed_trunk_forwarded_count += int(forwarded)

    passed = (
        len(access_latencies_ns) == args.repetitions
        and len(trunk_latencies_ns) == args.repetitions
        and len(trunk_to_access_latencies_ns) == args.repetitions
        and broadcast_access_forwarded_count == args.repetitions
        and broadcast_trunk_forwarded_count == args.repetitions
        and unknown_forwarded_count == 0
        and wrong_port_forwarded_count == 0
        and tagged_access_forwarded_count == 0
        and cross_vlan_forwarded_count == 0
        and disallowed_trunk_forwarded_count == 0
    )
    result = {
        "schema_version": "1.2",
        "run_id": f"real-bmv2-{os.environ.get('REAL_RUN_ID', 'manual')}-agentless-vlan-probe",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "record_type": "backend_smoke",
        "measurement_mode": "bmv2_p4runtime_agentless_vlan_dataplane",
        "timestamp_domain": "host_monotonic_ns",
        "p4runtime_path": "simple_switch_grpc",
        "protocol_status": "real_bmv2_functional_smoke",
        "identity_on_wire": False,
        "fingerprint_tag_server_side": fingerprint_tag_server_side,
        "assigned_vlan": args.assigned_vlan,
        "allowed_vlans": list(allowed_vlans),
        "tested_disallowed_trunk_vlan": blocked_trunk_vlan,
        "source_mac_authorized_by_controller": _mac_text(source_mac),
        "source_interface": args.source_interface,
        "access_observation_interface": args.observation_interface,
        "trunk_observation_interface": args.trunk_interface,
        "repetitions": args.repetitions,
        "valid_forwarded_count": len(access_latencies_ns),
        "valid_forward_rate": round(len(access_latencies_ns) / args.repetitions, 6),
        "valid_forward_latency": _summary_ms(access_latencies_ns),
        "access_untagged_forwarded_count": len(access_latencies_ns),
        "access_untagged_forward_rate": round(len(access_latencies_ns) / args.repetitions, 6),
        "trunk_tagged_forwarded_count": len(trunk_latencies_ns),
        "trunk_tagged_forward_rate": round(len(trunk_latencies_ns) / args.repetitions, 6),
        "trunk_tagged_forward_latency": _summary_ms(trunk_latencies_ns),
        "trunk_to_access_untagged_forwarded_count": len(trunk_to_access_latencies_ns),
        "trunk_to_access_untagged_forward_rate": round(len(trunk_to_access_latencies_ns) / args.repetitions, 6),
        "trunk_to_access_untagged_forward_latency": _summary_ms(trunk_to_access_latencies_ns),
        "broadcast_access_forwarded_count": broadcast_access_forwarded_count,
        "broadcast_trunk_forwarded_count": broadcast_trunk_forwarded_count,
        "unknown_mac_forwarded_count": unknown_forwarded_count,
        "unknown_mac_false_acceptance_rate": round(unknown_forwarded_count / args.repetitions, 6),
        "wrong_port_forwarded_count": wrong_port_forwarded_count,
        "wrong_port_false_acceptance_rate": round(wrong_port_forwarded_count / args.repetitions, 6),
        "tagged_access_forwarded_count": tagged_access_forwarded_count,
        "tagged_access_false_acceptance_rate": round(tagged_access_forwarded_count / args.repetitions, 6),
        "cross_vlan_forwarded_count": cross_vlan_forwarded_count,
        "cross_vlan_false_acceptance_rate": round(cross_vlan_forwarded_count / args.repetitions, 6),
        "disallowed_trunk_forwarded_count": disallowed_trunk_forwarded_count,
        "disallowed_trunk_false_acceptance_rate": round(disallowed_trunk_forwarded_count / args.repetitions, 6),
        "security_properties": [
            "ordinary Ethernet frame is assigned to a controller-approved VLAN",
            "access egress is untagged, trunk egress carries the assigned 802.1Q VID and tagged trunk ingress is stripped for access",
            "ARP/broadcast is replicated only to same-VLAN ports",
            "unknown source MAC, wrong ingress port, tagged access injection, disallowed trunk VLAN and cross-VLAN FDB lookup are dropped",
        ],
        "passed": passed,
    }
    _write_output(result, args.output)
    print(json.dumps(result, ensure_ascii=False))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
