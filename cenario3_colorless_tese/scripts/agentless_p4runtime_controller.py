#!/usr/bin/env python3
"""Controlador P4Runtime da variante C3-agentless zero-touch.

O endpoint não envia ``device_id`` e não possui ``Kd``. Antes do Write
P4Runtime, esta ferramenta reproduz a decisão central por fingerprints que,
em uma implantação, seriam coletados por DHCP snooping, inventário e
telemetria de tráfego. O ``fingerprint_tag`` opaco permanece no controlador;
o switch recebe somente ``(ingress_port, source_mac)``. Com ``--inventory-db``,
perfis aprovados, conflitos e histórico seletivo ficam no SQLite privado da
controladora; ``K_servidor`` continua fora do banco.

Este é um smoke backend de decisão positiva. A contenção de duplicidade fica
no ``AgentlessIdentityEngine`` e é exercitada na matriz E15 e no demo script,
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
from datetime import datetime, timezone
from pathlib import Path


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


TABLE_NAME = "C3AgentlessIngress.observed_identity_policy"
ACTION_NAME = "C3AgentlessIngress.forward"
OBSERVATION_FIELDS = ("source_mac", "dhcp_fingerprint", "manufacturer", "traffic_profile")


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
    parser = argparse.ArgumentParser(description="Instala uma lease C3-agentless via P4Runtime")
    parser.add_argument("--grpc-addr", default=os.environ.get("P4RUNTIME_ADDR", "127.0.0.1:9559"))
    parser.add_argument("--device-id", type=int, default=0, help="device-id P4Runtime do switch")
    parser.add_argument("--ingress-port", type=int, default=1)
    parser.add_argument("--egress-port", type=int, default=2)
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
    if not 0 < args.ingress_port < 511 or not 0 < args.egress_port < 511:
        print("[erro] portas devem estar entre 1 e 510", file=sys.stderr)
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
        if not 0 <= vlan_id < 4096:
            raise ValueError("VLAN fora de bitwidth 12")
        mac_match = _mac_to_p4(source_mac)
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
    read_evidence: list[str] = []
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
        entry = sh.TableEntry(TABLE_NAME)(action=ACTION_NAME)
        entry.match["standard_metadata.ingress_port"] = str(args.ingress_port)
        entry.match["hdr.ethernet.src_addr"] = mac_match
        entry.action["egress_port"] = str(args.egress_port)
        entry.action["vlan_id"] = str(vlan_id)
        insert_started_ns = time.monotonic_ns()
        entry.insert()
        install_latencies_ns.append(time.monotonic_ns() - insert_started_ns)
        installed_ns = time.monotonic_ns()
        wildcard = sh.TableEntry(TABLE_NAME)
        read_evidence = [str(item.msg()) for item in wildcard.read()]
        read_ns = time.monotonic_ns()
    except Exception as exc:
        print(f"[erro] operação P4Runtime agentless falhou: {exc}", file=sys.stderr)
        return 1
    finally:
        try:
            sh.teardown()
        except Exception:
            pass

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
        "action_params": {"egress_port": args.egress_port, "vlan_id": vlan_id},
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
        "table_entries_read": len(read_evidence),
        "table_read_evidence_sha256": hashlib.sha256("\n".join(read_evidence).encode("utf-8")).hexdigest(),
        "secrets_in_data_plane": False,
    }
    _write_output(result, args.output)
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
