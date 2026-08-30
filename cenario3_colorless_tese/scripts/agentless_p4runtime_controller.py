#!/usr/bin/env python3
"""Controlador P4Runtime da variante C3-agentless zero-touch.

O endpoint não envia ``device_id`` e não possui ``Kd``. Antes do Write
P4Runtime, esta ferramenta reproduz a decisão central por fingerprints que,
em uma implantação, seriam coletados por DHCP snooping, inventário e
telemetria de tráfego. O ``fingerprint_tag`` opaco permanece no controlador;
o switch recebe somente ``(ingress_port, source_mac)``. Com ``--inventory-db``,
perfis aprovados, conflitos e histórico seletivo ficam no SQLite privado da
controladora; ``K_servidor`` continua fora do banco.

Além da decisão positiva, este smoke instala a malha VLAN 802.1Q completa:
roles access/trunk, allow-list, FDB isolada por VLAN, grupo multicast e
membership de egress. A contenção de duplicidade fica no
``AgentlessIdentityEngine`` e é exercitada na matriz E15 e no demo script,
pois depende de manter estado de múltiplos eventos de porta.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Mapping


PROJECT_DIR = Path(__file__).resolve().parents[1]
ROOT = PROJECT_DIR.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common.agentless import (
    AgentlessIdentityEngine,
    FingerprintObservation,
    lab_fingerprint_tag,
    observation_for,
    profiles_from_devices,
)
from common.agentless_store import AgentlessStoreError, SQLiteIdentityStore
from common.schema import sha256_file
from common.simulators import provision_devices


IDENTITY_TABLE = "C3AgentlessIngress.observed_identity_policy"
IDENTITY_ACTION = "C3AgentlessIngress.authorize_access_vlan"
PORT_ROLE_TABLE = "C3AgentlessIngress.ingress_port_role"
VLAN_ALLOW_TABLE = "C3AgentlessIngress.vlan_allow"
L2_FORWARD_TABLE = "C3AgentlessIngress.l2_forward"
BROADCAST_FLOOD_TABLE = "C3AgentlessIngress.broadcast_flood"
EGRESS_MEMBERSHIP_TABLE = "C3AgentlessEgress.egress_vlan_membership"
TABLE_NAME = IDENTITY_TABLE
ACTION_NAME = IDENTITY_ACTION
OBSERVATION_FIELDS = ("source_mac", "dhcp_fingerprint", "manufacturer", "traffic_profile")
MIN_VLAN_ID = 1
MAX_VLAN_ID = 4094
DEFAULT_BROADCAST_GROUP_BASE = 1000


@dataclass(frozen=True)
class TableOperation:
    """Operação declarativa, sem depender do cliente P4Runtime concreto."""

    table: str
    action: str
    match: Mapping[str, str]
    action_params: Mapping[str, str]
    purpose: str

    def as_dict(self) -> dict[str, object]:
        return {
            "table": self.table,
            "action": self.action,
            "match": dict(self.match),
            "action_params": dict(self.action_params),
            "purpose": self.purpose,
        }


def _wait_tcp(address: str, timeout_s: float) -> None:
    host, separator, port_text = address.rpartition(":")
    if not separator:
        raise ValueError(f"endereço gRPC inválido: {address}")
    host = host.strip("[]") or "127.0.0.1"
    port = int(port_text)
    deadline = time.monotonic() + timeout_s
    last_error: OSError | None = None
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.25):
                return
        except OSError as exc:
            last_error = exc
            time.sleep(0.1)
    raise TimeoutError(f"P4Runtime não respondeu em {address}: {last_error}")


def _mac_to_p4(value: str) -> str:
    compact = value.replace(":", "").replace("-", "").lower()
    if len(compact) != 12 or any(char not in "0123456789abcdef" for char in compact):
        raise ValueError(f"MAC inválido: {value}")
    return "0x" + compact


def _validate_port(value: int, *, field: str) -> int:
    if not 0 < value < 511:
        raise ValueError(f"{field} deve estar entre 1 e 510")
    return value


def _validate_vlan(value: int, *, field: str) -> int:
    if not MIN_VLAN_ID <= value <= MAX_VLAN_ID:
        raise ValueError(f"{field} deve estar entre {MIN_VLAN_ID} e {MAX_VLAN_ID}")
    return value


def _table_operation(
    table: str,
    action: str,
    match: Mapping[str, str],
    action_params: Mapping[str, str],
    purpose: str,
) -> TableOperation:
    return TableOperation(
        table=table,
        action=action,
        match=dict(match),
        action_params=dict(action_params),
        purpose=purpose,
    )


def _build_vlan_dataplane_plan(
    *,
    ingress_port: int,
    access_egress_port: int,
    trunk_port: int,
    source_mac: str,
    access_destination_mac: str,
    trunk_destination_mac: str,
    isolated_vlan: int,
    isolated_destination_mac: str,
    allowed_vlans: Iterable[int],
    multicast_group: int | None,
) -> dict[str, object]:
    """Monta a política VLAN P4 sem abrir uma conexão gRPC.

    A separação deixa a decisão auditável e testável: a identidade fornece
    somente ``source_mac`` e ``assigned_vlan``; esta função traduz a política
    de rede para tabelas P4 e valida que access/trunk não compartilhem porta.
    """

    ingress_port = _validate_port(ingress_port, field="ingress-port")
    access_egress_port = _validate_port(access_egress_port, field="egress-port")
    trunk_port = _validate_port(trunk_port, field="trunk-port")
    if len({ingress_port, access_egress_port, trunk_port}) != 3:
        raise ValueError("ingress-port, egress-port e trunk-port devem ser distintos")

    source_mac_p4 = _mac_to_p4(source_mac)
    access_destination_p4 = _mac_to_p4(access_destination_mac)
    trunk_destination_p4 = _mac_to_p4(trunk_destination_mac)
    isolated_destination_p4 = _mac_to_p4(isolated_destination_mac)
    # ``allowed_vlans`` pode ser um gerador; materialize uma única vez.
    supplied_vlans = tuple(int(value) for value in allowed_vlans)
    if not supplied_vlans:
        raise ValueError("ao menos a VLAN atribuída deve ser permitida")
    # A primeira VLAN é a atribuída pelo perfil; as seguintes são permitidas
    # apenas no trunk para demonstrar isolamento entre segmentos.
    assigned_vlan = _validate_vlan(supplied_vlans[0], field="VLAN atribuída")
    isolated_vlan = _validate_vlan(isolated_vlan, field="isolation-vlan")
    permitted_vlans = tuple(sorted({_validate_vlan(value, field="allowed-vlan") for value in supplied_vlans} | {isolated_vlan}))

    if multicast_group is None:
        multicast_group = DEFAULT_BROADCAST_GROUP_BASE + assigned_vlan
    if not 1 <= multicast_group <= 65_535:
        raise ValueError("multicast-group deve estar entre 1 e 65535")

    operations: list[TableOperation] = [
        _table_operation(
            PORT_ROLE_TABLE,
            "C3AgentlessIngress.access_port",
            {"standard_metadata.ingress_port": str(ingress_port)},
            {},
            "porta access do endpoint com lease agentless",
        ),
        _table_operation(
            PORT_ROLE_TABLE,
            "C3AgentlessIngress.access_port",
            {"standard_metadata.ingress_port": str(access_egress_port)},
            {},
            "porta access do destino local",
        ),
        _table_operation(
            PORT_ROLE_TABLE,
            "C3AgentlessIngress.trunk_port",
            {"standard_metadata.ingress_port": str(trunk_port)},
            {},
            "trunk 802.1Q sem VLAN nativa",
        ),
    ]
    operations.extend(
        _table_operation(
            VLAN_ALLOW_TABLE,
            "C3AgentlessIngress.permit_vlan",
            {
                "standard_metadata.ingress_port": str(trunk_port),
                "meta.assigned_vlan": str(vlan_id),
            },
            {},
            "VLAN permitida no trunk configurado",
        )
        for vlan_id in permitted_vlans
    )
    operations.extend(
        (
            _table_operation(
                L2_FORWARD_TABLE,
                "C3AgentlessIngress.forward",
                {"meta.assigned_vlan": str(assigned_vlan), "hdr.ethernet.dst_addr": source_mac_p4},
                {"egress_port": str(ingress_port)},
                "FDB do endpoint aprovado",
            ),
            _table_operation(
                L2_FORWARD_TABLE,
                "C3AgentlessIngress.forward",
                {"meta.assigned_vlan": str(assigned_vlan), "hdr.ethernet.dst_addr": access_destination_p4},
                {"egress_port": str(access_egress_port)},
                "FDB do destino access na mesma VLAN",
            ),
            _table_operation(
                L2_FORWARD_TABLE,
                "C3AgentlessIngress.forward",
                {"meta.assigned_vlan": str(assigned_vlan), "hdr.ethernet.dst_addr": trunk_destination_p4},
                {"egress_port": str(trunk_port)},
                "FDB de teste para egress trunk tagueado",
            ),
            _table_operation(
                L2_FORWARD_TABLE,
                "C3AgentlessIngress.forward",
                {"meta.assigned_vlan": str(isolated_vlan), "hdr.ethernet.dst_addr": isolated_destination_p4},
                {"egress_port": str(trunk_port)},
                "FDB de outra VLAN, inacessível a partir da VLAN atribuída",
            ),
            _table_operation(
                BROADCAST_FLOOD_TABLE,
                "C3AgentlessIngress.flood_vlan",
                {
                    "meta.assigned_vlan": str(assigned_vlan),
                    "standard_metadata.ingress_port": str(ingress_port),
                },
                {"multicast_group": str(multicast_group)},
                "ARP/broadcast limitado à VLAN e sem hairpin",
            ),
        )
    )
    for port, vlan_id, action, purpose in (
        (ingress_port, assigned_vlan, "C3AgentlessEgress.emit_access", "entrega untagged ao endpoint"),
        (access_egress_port, assigned_vlan, "C3AgentlessEgress.emit_access", "entrega untagged ao destino access"),
    ):
        operations.append(
            _table_operation(
                EGRESS_MEMBERSHIP_TABLE,
                action,
                {"standard_metadata.egress_port": str(port), "meta.assigned_vlan": str(vlan_id)},
                {},
                purpose,
            )
        )
    for vlan_id in permitted_vlans:
        operations.append(
            _table_operation(
                EGRESS_MEMBERSHIP_TABLE,
                "C3AgentlessEgress.emit_trunk",
                {"standard_metadata.egress_port": str(trunk_port), "meta.assigned_vlan": str(vlan_id)},
                {},
                "entrega 802.1Q no trunk permitido",
            )
        )
    # A lease entra por último: até toda a topologia estar pronta, o switch
    # continua em default drop.
    operations.append(
        _table_operation(
            IDENTITY_TABLE,
            IDENTITY_ACTION,
            {
                "standard_metadata.ingress_port": str(ingress_port),
                "hdr.ethernet.src_addr": source_mac_p4,
            },
            {"vlan_id": str(assigned_vlan)},
            "lease de identidade aprovada",
        )
    )
    return {
        "assigned_vlan": assigned_vlan,
        "allowed_vlans": list(permitted_vlans),
        "access_ports": [ingress_port, access_egress_port],
        "trunk_port": trunk_port,
        "identity_match": {"ingress_port": ingress_port, "source_mac": source_mac_p4},
        "fdb": [
            {"vlan": assigned_vlan, "destination_mac": source_mac_p4, "egress_port": ingress_port},
            {"vlan": assigned_vlan, "destination_mac": access_destination_p4, "egress_port": access_egress_port},
            {"vlan": assigned_vlan, "destination_mac": trunk_destination_p4, "egress_port": trunk_port},
            {"vlan": isolated_vlan, "destination_mac": isolated_destination_p4, "egress_port": trunk_port},
        ],
        "probe_destinations": {
            "access": access_destination_p4,
            "trunk": trunk_destination_p4,
            "cross_vlan": isolated_destination_p4,
        },
        "broadcast_group": {
            "group_id": multicast_group,
            "vlan": assigned_vlan,
            "ingress_port": ingress_port,
            "replicas": [access_egress_port, trunk_port],
        },
        "tag_policy": {
            "ingress_access": "drop_tagged_frames",
            "ingress_trunk": "require_8021q_and_vlan_allow_list",
            "egress_access": "strip_8021q",
            "egress_trunk": "insert_or_preserve_8021q",
            "unknown_unicast": "drop",
        },
        "table_operations": [operation.as_dict() for operation in operations],
        "_operations": operations,
    }


def _insert_table_operation(shell: object, operation: TableOperation) -> None:
    entry = shell.TableEntry(operation.table)(action=operation.action)
    for field, value in operation.match.items():
        entry.match[field] = value
    for field, value in operation.action_params.items():
        entry.action[field] = value
    entry.insert()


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
        "max_ms": round(max(values) / 1_000_000, 6) if values else None,
    }


def _write_output(value: dict[str, object], destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f".{destination.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, destination)


def _load_observation_file(path: Path) -> dict[str, str]:
    """Lê uma observação já coletada por DHCP snooping/telemetria.

    O arquivo é a fronteira explícita entre este smoke e um coletor de
    produção. Exigir todos os sinais impede completar evidência ausente com o
    perfil esperado do inventário.
    """

    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise ValueError("observation-file deve conter um objeto JSON")
    observation: dict[str, str] = {}
    for field in OBSERVATION_FIELDS:
        value = document.get(field)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"observation-file exige {field} como string não vazia")
        observation[field] = value
    return observation


def _classify(
    lab_profile: str,
    observed_mac: str | None,
    dhcp_fingerprint: str | None,
    manufacturer: str | None,
    traffic_profile: str | None,
    *,
    ingress_port: int,
    inventory_seed: int,
    now_ns: int,
    history_log: Path | None = None,
    inventory_db: Path | None = None,
    bootstrap_lab_inventory: bool = False,
) -> tuple[object, dict[str, object], int]:
    """Aplica o perfil de inventário apenas no controlador, sem Kd."""

    store = SQLiteIdentityStore(inventory_db) if inventory_db is not None else None
    profiles = None
    if store is None or bootstrap_lab_inventory:
        inventory = provision_devices(inventory_seed)
        profiles = profiles_from_devices(inventory.values())
    engine = AgentlessIdentityEngine(
        profiles,
        audit_log_path=history_log,
        identity_store=store,
    )
    supplied = (observed_mac, dhcp_fingerprint, manufacturer, traffic_profile)
    if any(value is not None for value in supplied):
        if not all(isinstance(value, str) and value.strip() for value in supplied):
            raise ValueError("uma observação externa exige MAC, DHCP, fabricante e perfil de tráfego completos")
        observation = FingerprintObservation(
            source_mac=str(observed_mac),
            dhcp_fingerprint=str(dhcp_fingerprint),
            manufacturer=str(manufacturer),
            traffic_profile=str(traffic_profile),
        ).normalized()
    else:
        profile = engine.profile(lab_fingerprint_tag(lab_profile))
        observation = observation_for(profile)
    started_ns = time.monotonic_ns()
    decision = engine.observe(observation, port=ingress_port, now_ns=now_ns)
    elapsed_ns = time.monotonic_ns() - started_ns
    if not bool(decision.get("accepted")):
        raise RuntimeError(f"fingerprint recusado: {decision.get('failure_reason')}")
    return observation, decision, elapsed_ns


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Instala uma lease C3-agentless e uma malha VLAN 802.1Q via P4Runtime")
    parser.add_argument("--grpc-addr", default=os.environ.get("P4RUNTIME_ADDR", "127.0.0.1:9559"))
    parser.add_argument("--device-id", type=int, default=0, help="device-id P4Runtime do switch")
    parser.add_argument("--ingress-port", type=int, default=1, help="porta access onde a identidade foi observada")
    parser.add_argument("--egress-port", type=int, default=2, help="porta access do destino local na mesma VLAN")
    parser.add_argument("--trunk-port", type=int, default=3, help="porta 802.1Q usada para validar inserção/preservação de tag")
    parser.add_argument("--access-destination-mac", default="02:00:00:00:02:02", help="MAC FDB do destino access")
    parser.add_argument("--trunk-destination-mac", default="02:00:00:00:03:03", help="MAC FDB do destino alcançado pelo trunk")
    parser.add_argument("--isolation-vlan", type=int, default=20, help="VLAN adicional usada para provar isolamento do FDB")
    parser.add_argument("--isolation-destination-mac", default="02:00:00:00:20:02", help="MAC conhecido somente na isolation-vlan")
    parser.add_argument(
        "--allow-vlan",
        type=int,
        action="append",
        default=[],
        help="VLAN adicional permitida no trunk; pode ser repetida",
    )
    parser.add_argument("--multicast-group", type=int, help="grupo PRE para ARP/broadcast; padrão deriva da VLAN atribuída")
    parser.add_argument(
        "--lab-profile",
        dest="lab_profile",
        default="pc-01",
        help="fallback de smoke no inventário; ignorado quando os quatro sinais observados são fornecidos",
    )
    parser.add_argument("--observed-mac", help="MAC observado; os quatro sinais devem ser fornecidos juntos")
    parser.add_argument("--dhcp-fingerprint", help="fingerprint DHCP observado; requer os demais sinais")
    parser.add_argument("--manufacturer", help="fabricante/OUI observado; requer os demais sinais")
    parser.add_argument("--traffic-profile", help="perfil de tráfego observado; requer os demais sinais")
    parser.add_argument("--observation-file", type=Path, help="JSON com source_mac, dhcp_fingerprint, manufacturer e traffic_profile")
    parser.add_argument(
        "--history-log",
        type=Path,
        help="export JSONL opcional de mudanças/colisões; com --inventory-db, SQLite é a trilha canônica",
    )
    parser.add_argument(
        "--inventory-db",
        type=Path,
        help="SQLite privado da controladora; exige enrollment prévio, salvo com --bootstrap-lab-inventory",
    )
    parser.add_argument(
        "--bootstrap-lab-inventory",
        action="store_true",
        help="insere perfis didáticos no SQLite; use apenas no laboratório, nunca para ativos reais",
    )
    parser.add_argument("--vlan-id", type=int, help="sobrescreve a VLAN do perfil para o smoke")
    parser.add_argument("--inventory-seed", type=int, default=20260829)
    parser.add_argument("--repetitions", type=int, default=1, help="o smoke agentless usa uma lease por ativo")
    parser.add_argument(
        "--p4info",
        type=Path,
        default=PROJECT_DIR / "p4/build/colorless_agentless.p4info.txt",
    )
    parser.add_argument(
        "--device-config",
        type=Path,
        default=PROJECT_DIR / "p4/build/colorless_agentless.json",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "results/real_bmv2/agentless_p4runtime_controller.json",
    )
    args = parser.parse_args(argv)

    if not args.p4info.exists() or not args.device_config.exists():
        print("[erro] P4Info/JSON agentless ausente; execute compile_bmv2.py primeiro", file=sys.stderr)
        return 2
    if args.repetitions != 1:
        print("[erro] o smoke agentless aceita exatamente uma lease por execução", file=sys.stderr)
        return 2
    if args.bootstrap_lab_inventory and args.inventory_db is None:
        print("[erro] --bootstrap-lab-inventory exige --inventory-db", file=sys.stderr)
        return 2

    if args.observation_file is not None:
        try:
            observed = _load_observation_file(args.observation_file)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"[erro] observation-file inválido: {exc}", file=sys.stderr)
            return 2
        args.observed_mac = observed["source_mac"]
        args.dhcp_fingerprint = observed["dhcp_fingerprint"]
        args.manufacturer = observed["manufacturer"]
        args.traffic_profile = observed["traffic_profile"]

    try:
        observation, decision, classification_ns = _classify(
            args.lab_profile,
            args.observed_mac,
            args.dhcp_fingerprint,
            args.manufacturer,
            args.traffic_profile,
            ingress_port=args.ingress_port,
            inventory_seed=args.inventory_seed,
            now_ns=time.monotonic_ns(),
            history_log=args.history_log,
            inventory_db=args.inventory_db,
            bootstrap_lab_inventory=args.bootstrap_lab_inventory,
        )
        source_mac = str(getattr(observation, "source_mac"))
        profile_vlan = int(decision["assigned_vlan"])
        vlan_id = profile_vlan if args.vlan_id is None else args.vlan_id
        vlan_programming = _build_vlan_dataplane_plan(
            ingress_port=args.ingress_port,
            access_egress_port=args.egress_port,
            trunk_port=args.trunk_port,
            source_mac=source_mac,
            access_destination_mac=args.access_destination_mac,
            trunk_destination_mac=args.trunk_destination_mac,
            isolated_vlan=args.isolation_vlan,
            isolated_destination_mac=args.isolation_destination_mac,
            allowed_vlans=(vlan_id, *args.allow_vlan),
            multicast_group=args.multicast_group,
        )
        vlan_id = int(vlan_programming["assigned_vlan"])
        mac_match = str(vlan_programming["identity_match"]["source_mac"])
    except (AgentlessStoreError, KeyError, RuntimeError, ValueError) as exc:
        print(f"[erro] classificação agentless falhou: {exc}", file=sys.stderr)
        return 1

    try:
        import p4runtime_sh.shell as sh  # type: ignore
    except ImportError:
        print("[erro] p4runtime-shell não encontrado; use p4lang/p4runtime-sh", file=sys.stderr)
        return 2
    try:
        _wait_tcp(args.grpc_addr, timeout_s=30.0)
    except (OSError, ValueError, TimeoutError) as exc:
        print(f"[erro] simple_switch_grpc indisponível em {args.grpc_addr}: {exc}", file=sys.stderr)
        return 1

    started_ns = time.monotonic_ns()
    configured_ns: int | None = None
    installed_ns: int | None = None
    read_ns: int | None = None
    install_latencies_ns: list[int] = []
    read_evidence: dict[str, list[str]] = {}
    table_operations = vlan_programming.get("_operations", [])
    if not isinstance(table_operations, list) or not all(isinstance(item, TableOperation) for item in table_operations):
        print("[erro] plano VLAN interno inválido", file=sys.stderr)
        return 1
    broadcast_group = vlan_programming.get("broadcast_group", {})
    if not isinstance(broadcast_group, dict):
        print("[erro] grupo multicast VLAN inválido", file=sys.stderr)
        return 1
    try:
        try:
            sh.setup(
                device_id=args.device_id,
                grpc_addr=args.grpc_addr,
                election_id=(0, 1),
                config=sh.FwdPipeConfig(str(args.p4info), str(args.device_config)),
                verbose=False,
            )
        except SystemExit as exc:
            raise RuntimeError("p4runtime-shell falhou ao carregar o pipeline agentless") from exc
        configured_ns = time.monotonic_ns()

        multicast_entry = sh.MulticastGroupEntry(int(broadcast_group["group_id"]))
        replicas = broadcast_group.get("replicas", [])
        if not isinstance(replicas, list) or not replicas:
            raise RuntimeError("grupo multicast VLAN não possui réplicas")
        for instance, port in enumerate(replicas, start=1):
            multicast_entry.add(int(port), instance)
        insert_started_ns = time.monotonic_ns()
        multicast_entry.insert()
        install_latencies_ns.append(time.monotonic_ns() - insert_started_ns)

        for operation in table_operations:
            insert_started_ns = time.monotonic_ns()
            _insert_table_operation(sh, operation)
            install_latencies_ns.append(time.monotonic_ns() - insert_started_ns)
        installed_ns = time.monotonic_ns()
        for table_name in dict.fromkeys(operation.table for operation in table_operations):
            wildcard = sh.TableEntry(table_name)
            read_evidence[table_name] = [str(item.msg()) for item in wildcard.read()]
        multicast_wildcard = sh.MulticastGroupEntry()
        read_evidence["multicast_groups"] = [str(item.msg()) for item in multicast_wildcard.read()]
        read_ns = time.monotonic_ns()
    except Exception as exc:
        print(f"[erro] operação P4Runtime agentless falhou: {exc}", file=sys.stderr)
        return 1
    finally:
        try:
            sh.teardown()
        except Exception:
            pass

    vlan_dataplane = {key: value for key, value in vlan_programming.items() if key != "_operations"}
    table_entries_read = sum(len(entries) for table, entries in read_evidence.items() if table != "multicast_groups")
    read_evidence_text = json.dumps(read_evidence, ensure_ascii=False, sort_keys=True)
    result = {
        "schema_version": "1.2",
        "run_id": f"real-bmv2-{os.environ.get('REAL_RUN_ID', 'manual')}-agentless-controller",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "record_type": "backend_smoke",
        "measurement_mode": "bmv2_p4runtime_agentless",
        "timestamp_domain": "host_monotonic_ns",
        "p4runtime_path": "simple_switch_grpc",
        "protocol_status": "real_bmv2_functional_smoke",
        "auth_mode": "server_side_agentless_fingerprint",
        "inventory_backend": "sqlite_private_controller_inventory" if args.inventory_db is not None else "in_memory_lab_inventory",
        "inventory_database": str(args.inventory_db) if args.inventory_db is not None else None,
        "inventory_lab_bootstrap": bool(args.bootstrap_lab_inventory),
        "endpoint_credentials_required": False,
        "fingerprint_tag_server_side": decision["fingerprint_tag"],
        "fingerprint_confidence": decision["confidence"],
        "fingerprint_digest": decision["fingerprint_digest"],
        "fingerprint_signal_matches": decision["signal_matches"],
        "p4_operations_requested": decision["p4_operations"],
        "p4_enforcement_intent": decision["p4_enforcement"],
        "identity_history_scope": "port_changes_and_identity_collisions_only",
        "identity_history_events": decision.get("history_events", []),
        "security_limit": "clone sequencial com todos os sinais reproduzidos permanece risco residual",
        "grpc_addr": args.grpc_addr,
        "table": TABLE_NAME,
        "action": ACTION_NAME,
        "match": {
            "standard_metadata.ingress_port": args.ingress_port,
            "hdr.ethernet.src_addr": mac_match,
        },
        "action_params": {"vlan_id": vlan_id},
        "vlan_dataplane": vlan_dataplane,
        "p4runtime_operations": [
            "SetForwardingPipelineConfig",
            "Write INSERT multicast VLAN",
            f"Write INSERT {len(table_operations)} entradas de tabela",
            "Read tabelas e grupo multicast",
        ],
        "p4info": str(args.p4info),
        "device_config": str(args.device_config),
        "p4info_sha256": sha256_file(args.p4info),
        "device_config_sha256": sha256_file(args.device_config),
        "t_fingerprint_classification_ns": classification_ns,
        "t_connect_to_pipeline_ns": (configured_ns - started_ns) if configured_ns else None,
        "t_pipeline_to_insert_ns": (installed_ns - configured_ns) if installed_ns and configured_ns else None,
        "t_insert_to_read_ns": (read_ns - installed_ns) if read_ns and installed_ns else None,
        "insert_latencies": _summary_ms(install_latencies_ns),
        "t_p4runtime_install_ns": round(_percentile(install_latencies_ns, 0.50)) if install_latencies_ns else None,
        "table_entries_requested": len(table_operations),
        "table_entries_read": table_entries_read,
        "multicast_groups_read": len(read_evidence.get("multicast_groups", [])),
        "table_read_evidence_sha256": hashlib.sha256(read_evidence_text.encode("utf-8")).hexdigest(),
        "secrets_in_data_plane": False,
    }
    _write_output(result, args.output)
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
