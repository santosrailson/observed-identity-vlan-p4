#!/usr/bin/env python3
"""Demonstra os fluxos C3-agentless sem configurar o endpoint.

O script representa a parte central da proposta zero-touch. O host envia
somente tráfego normal; a controladora usa sinais que a rede já observa e
mantém o ``fingerprint_tag`` apenas no inventário. Ele é útil para demonstrar, de
forma legível, reattach, caminho rápido, quarentena e colisão simultânea.

Não é uma prova criptográfica: o caso ``sequential-clone`` é executado de
propósito para deixar visível a limitação de um fingerprint passivo quando o
ativo legítimo já saiu da rede.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable


PROJECT_DIR = Path(__file__).resolve().parents[1]
ROOT = PROJECT_DIR.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common.agentless import (  # noqa: E402
    AgentlessIdentityEngine,
    FingerprintObservation,
    lab_fingerprint_tag,
    observation_for,
    profiles_from_devices,
)
from common.agentless_catalog import provision_lab_devices  # noqa: E402


SignalDemo = dict[str, object]
NOW_NS = 10_000_000_000


def _setup(seed: int, history_log: Path | None = None) -> tuple[AgentlessIdentityEngine, object, object]:
    devices = provision_lab_devices(seed)
    engine = AgentlessIdentityEngine(profiles_from_devices(devices.values()), audit_log_path=history_log)
    profile = engine.profile(lab_fingerprint_tag("pc-01"))
    return engine, profile, devices["attacker-01"]


def _contract() -> dict[str, object]:
    return {
        "endpoint_credentials_required": False,
        "endpoint_sends_fingerprint_tag": False,
        "fingerprint_tag_lifecycle": "HMAC de registro privado, gerado e mantido somente no servidor",
        "server_side_signals": [
            "mac_address",
            "dhcp_option_fingerprint",
            "manufacturer_or_oui_inventory",
            "traffic_behavior_profile",
        ],
        "p4_enforcement_key_after_allow": "(ingress_port, source_mac)",
        "default_for_unknown": "quarantine recommendation (VLAN 999) or P4 default drop",
        "history_scope": "only port changes and identity/MAC collisions",
    }


def _reattach(seed: int, history_log: Path | None = None) -> SignalDemo:
    engine, profile, _ = _setup(seed, history_log)
    observation = observation_for(profile)
    first = engine.observe(observation, port=1, now_ns=NOW_NS)
    revoked = engine.link_down(1, now_ns=NOW_NS + 500_000)
    renewed = engine.observe(observation, port=3, now_ns=NOW_NS + 1_000_000)
    return {
        "case": "reattach",
        "fingerprint_tag_server_side": profile.fingerprint_tag,
        "first_observation": first,
        "link_down": {"port": 1, "revoked_leases": revoked, "p4_operations": engine.last_link_down_operations},
        "new_port_observation": renewed,
        "active_ports_after": engine.active_ports(profile.fingerprint_tag),
        "controller_history": engine.history_report(),
        "passed": bool(renewed["accepted"]) and engine.active_ports(profile.fingerprint_tag) == [3],
    }


def _fast_path(seed: int, history_log: Path | None = None) -> SignalDemo:
    engine, profile, _ = _setup(seed, history_log)
    observation = observation_for(profile)
    decision = engine.observe(observation, port=3, now_ns=NOW_NS)
    fast = engine.fast_path(3, observation.source_mac, NOW_NS + 1_000_000)
    return {
        "case": "fast_path",
        "fingerprint_tag_server_side": profile.fingerprint_tag,
        "classification": decision,
        "p4_fast_path": fast,
        "passed": bool(decision["accepted"]) and bool(fast["accepted"]),
    }


def _duplicate(seed: int, history_log: Path | None = None) -> SignalDemo:
    engine, profile, _ = _setup(seed, history_log)
    observation = observation_for(profile)
    original = engine.observe(observation, port=1, now_ns=NOW_NS)
    contender = engine.observe(observation, port=3, now_ns=NOW_NS + 1_000_000)
    original_path = engine.fast_path(1, observation.source_mac, NOW_NS + 2_000_000)
    contender_path = engine.fast_path(3, observation.source_mac, NOW_NS + 2_000_000)
    conflicts = engine.conflict_report()
    ports = list(contender.get("blocked_ports", []))
    return {
        "case": "duplicate_identity",
        "fingerprint_tag_server_side": profile.fingerprint_tag,
        "first_port_observation": original,
        "second_port_observation": contender,
        "ports_reported_to_operator": ports,
        "original_port_after_lockdown": original_path,
        "second_port_after_lockdown": contender_path,
        "controller_conflicts": conflicts,
        "controller_history": engine.history_report(),
        "operator_action_required": "investigate both ports, resolve conflict, then collect a new observation",
        "passed": (
            contender.get("failure_reason") == "duplicate_fingerprint_tag_active_on_multiple_ports"
            and ports == [1, 3]
            and not bool(original_path.get("accepted"))
            and not bool(contender_path.get("accepted"))
            and len(conflicts) == 1
        ),
    }


def _duplicate_mac(seed: int, history_log: Path | None = None) -> SignalDemo:
    """Mostra contenção mesmo quando os sinais restantes não resolvem um perfil."""

    engine, profile, _ = _setup(seed, history_log)
    original_observation = observation_for(profile)
    original = engine.observe(original_observation, port=1, now_ns=NOW_NS)
    different_profile_same_mac = FingerprintObservation(
        source_mac=original_observation.source_mac,
        dhcp_fingerprint="different-dhcp-client",
        manufacturer="different-manufacturer",
        traffic_profile="different-traffic",
    ).normalized()
    contender = engine.observe(different_profile_same_mac, port=3, now_ns=NOW_NS + 1_000_000)
    return {
        "case": "duplicate_mac",
        "fingerprint_tag_server_side": profile.fingerprint_tag,
        "first_port_observation": original,
        "second_port_observation": contender,
        "ports_reported_to_operator": list(contender.get("blocked_ports", [])),
        "controller_conflicts": engine.conflict_report(),
        "controller_history": engine.history_report(source_mac=original_observation.source_mac),
        "operator_action_required": "keep both ports blocked; inspect the oldest active connection before approving a new observation",
        "passed": (
            contender.get("failure_reason") == "duplicate_source_mac_active_on_multiple_ports"
            and contender.get("blocked_ports") == [1, 3]
            and not bool(engine.fast_path(1, original_observation.source_mac, NOW_NS + 2_000_000).get("accepted"))
            and len(engine.history_report(source_mac=original_observation.source_mac)) == 1
        ),
    }


def _unknown(seed: int, history_log: Path | None = None) -> SignalDemo:
    engine, _, attacker = _setup(seed, history_log)
    observation = FingerprintObservation(
        source_mac=attacker.mac,
        dhcp_fingerprint="1,3,6,15,28",
        manufacturer="unrecognized-device",
        traffic_profile="scanning-burst",
    ).normalized()
    decision = engine.observe(observation, port=4, now_ns=NOW_NS)
    return {
        "case": "unknown_fingerprint",
        "observation": {
            "source_mac": observation.source_mac,
            "fingerprint_digest": observation.digest(),
        },
        "decision": decision,
        "passed": (
            decision.get("failure_reason") == "fingerprint_below_threshold"
            and decision.get("action") == "quarantine"
            and decision.get("recommended_quarantine_vlan") == 999
        ),
    }


def _sequential_clone(seed: int, history_log: Path | None = None) -> SignalDemo:
    engine, profile, _ = _setup(seed, history_log)
    cloned_observation = observation_for(profile)
    original = engine.observe(cloned_observation, port=1, now_ns=NOW_NS)
    revoked = engine.link_down(1, now_ns=NOW_NS + 500_000)
    clone = engine.observe(cloned_observation, port=3, now_ns=NOW_NS + 1_000_000)
    return {
        "case": "sequential_clone",
        "fingerprint_tag_server_side": profile.fingerprint_tag,
        "original_observation": original,
        "link_down": {"port": 1, "revoked_leases": revoked, "p4_operations": engine.last_link_down_operations},
        "clone_observation": clone,
        "security_result": "false_acceptance_expected_in_agentless_mode",
        "why": "o clone reproduziu todos os sinais observáveis após a lease legítima ser revogada",
        "controller_history": engine.history_report(),
        "passed": bool(clone.get("accepted")),
    }


CASES: dict[str, Callable[[int, Path | None], SignalDemo]] = {
    "reattach": _reattach,
    "fast-path": _fast_path,
    "duplicate": _duplicate,
    "duplicate-mac": _duplicate_mac,
    "unknown": _unknown,
    "sequential-clone": _sequential_clone,
}


def run_demo(case: str, *, seed: int, history_log: Path | None = None) -> dict[str, object]:
    selected = CASES if case == "all" else {case: CASES[case]}
    demonstrations = {name: factory(seed, history_log) for name, factory in selected.items()}
    return {
        "schema_version": "1.2",
        "record_type": "agentless_identity_demo",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "mode": "server_side_agentless_fingerprint",
        "contract": _contract(),
        "demonstrations": demonstrations,
        "passed": all(bool(item["passed"]) for item in demonstrations.values()),
    }


def _write_output(document: dict[str, object], destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f".{destination.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, destination)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Demonstra decisão C3-agentless somente no controlador")
    parser.add_argument("--case", choices=("all", *CASES), default="all")
    parser.add_argument("--seed", type=int, default=20260829)
    parser.add_argument("--history-log", type=Path, help="JSONL opcional de mudanças de porta e colisões de tag/MAC")
    parser.add_argument("--output", type=Path, help="JSON opcional; sem ele, escreve somente stdout")
    args = parser.parse_args(argv)
    document = run_demo(args.case, seed=args.seed, history_log=args.history_log)
    if args.output is not None:
        _write_output(document, args.output)
    print(json.dumps(document, ensure_ascii=False, indent=2))
    return 0 if document["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
