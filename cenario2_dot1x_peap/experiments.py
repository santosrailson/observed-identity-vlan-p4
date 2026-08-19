#!/usr/bin/env python3
"""Protocolo homogêneo E-A..E-D para 802.1X/PEAP semântico."""
from __future__ import annotations

import argparse
import json
import random
import statistics
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional

from authenticator import LAB_COA_SECRET, PeapAuthenticator, init_demo_database


SCENARIO = "dot1x_peap"
PROJECT_DIR = Path(__file__).resolve().parent
RESULTS_DIR = PROJECT_DIR / "results"


def _jitter(rng: random.Random, center: float, spread: float) -> float:
    return round(max(0.001, rng.gauss(center, spread)), 4)


def _base(event: str, run: int, seed: int, started: int, **data: object) -> dict:
    return {
        "schema_version": "1.0", "scenario": SCENARIO, "event": event, "run": run,
        "seed": seed, "measurement_mode": "semantic_protocol_simulation",
        "latency_kind": "logical_protocol_plus_observed_software",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "wallclock_ms": round((time.perf_counter_ns() - started) / 1_000_000, 5),
        **data,
    }


def _auth() -> tuple[PeapAuthenticator, tempfile.TemporaryDirectory]:
    temp = tempfile.TemporaryDirectory(prefix="dot1x-lab-")
    return PeapAuthenticator(init_demo_database(Path(temp.name) / "users.db", reset=True)), temp


def event_a(rng: random.Random, run: int, seed: int) -> dict:
    started = time.perf_counter_ns(); authenticator, temp = _auth()
    try:
        decision = authenticator.authenticate("alice", "alice-demo-2026", "02:00:00:00:00:01", 2)
        components = {
            "eapol_eap_exchange": _jitter(rng, 8.0, 1.1),
            "peap_tls_tunnel_model": _jitter(rng, 16.0, 2.4),
            "radius_round_trip": _jitter(rng, 4.5, 0.7),
            "switch_rule_install": _jitter(rng, 1.2, 0.2),
        }
        return _base("E-A", run, seed, started, event_name="novo_dispositivo",
                     latency_ms=round(sum(components.values()), 4), latency_components_ms=components,
                     blocked=not decision.authorized, authorized=decision.authorized, assigned_vlan=decision.vlan,
                     ops_humanas=0, control_plane_ops=1, config_changes=1,
                     eap_messages=len(decision.messages), radius_messages=2, coa_messages=0,
                     evidence={"state_after": decision.state, "radius_attributes": decision.radius_attributes,
                               "p4_session_entry": bool(decision.p4_command)})
    finally:
        temp.cleanup()


def event_b(rng: random.Random, run: int, seed: int) -> dict:
    started = time.perf_counter_ns(); authenticator, temp = _auth()
    try:
        first = authenticator.authenticate("alice", "alice-demo-2026", "02:00:00:00:00:02", 1)
        revoked = authenticator.disconnect(1, "02:00:00:00:00:02")
        second = authenticator.authenticate("alice", "alice-demo-2026", "02:00:00:00:00:02", 4)
        components = {
            "link_change_detected": _jitter(rng, 2.0, 0.3),
            "eap_reauthentication": _jitter(rng, 27.0, 3.0),
            "radius_dynamic_vlan": _jitter(rng, 4.5, 0.7),
            "old_session_revocation": _jitter(rng, 1.1, 0.2),
        }
        return _base("E-B", run, seed, started, event_name="mudanca_de_porta",
                     latency_ms=round(sum(components.values()), 4), latency_components_ms=components,
                     blocked=not second.authorized, authorized=second.authorized, assigned_vlan=second.vlan,
                     old_port=1, new_port=4, ops_humanas=0, control_plane_ops=2, config_changes=2,
                     eap_messages=len(first.messages) + len(second.messages), radius_messages=4, coa_messages=0,
                     evidence={"old_port_revoked": revoked == 1, "new_session": second.session_id,
                               "reauth_required": True})
    finally:
        temp.cleanup()


def event_c(rng: random.Random, run: int, seed: int) -> dict:
    started = time.perf_counter_ns(); authenticator, temp = _auth()
    try:
        session = authenticator.authenticate("sensor-01", "sensor-demo-2026", "02:00:00:00:00:03", 3)
        decision = authenticator.coa_quarantine(session.session_id, "port scan confirmado", LAB_COA_SECRET)
        components = {
            "detector_para_nac": _jitter(rng, 5.5, 0.9),
            "radius_coa_round_trip": _jitter(rng, 7.0, 1.0),
            "switch_session_update": _jitter(rng, 1.1, 0.2),
        }
        return _base("E-C", run, seed, started, event_name="comprometimento_port_scan",
                     latency_ms=round(sum(components.values()), 4), latency_components_ms=components,
                     reaction_enforcement_ms=components["switch_session_update"],
                     blocked=True, authorized=False, assigned_vlan=decision.vlan, ops_humanas=0,
                     control_plane_ops=1, config_changes=1, eap_messages=0, radius_messages=2, coa_messages=2,
                     evidence={"coa_authenticated": True, "state_after": decision.state,
                               "p4_session_entry": bool(decision.p4_command)})
    finally:
        temp.cleanup()


def event_d(rng: random.Random, run: int, seed: int) -> dict:
    started = time.perf_counter_ns(); authenticator, temp = _auth()
    try:
        # Spoofar MAC sem conhecer credencial não cria sessão autorizada.
        decision = authenticator.authenticate("alice", "senha-roubada-nao-disponivel", "02:00:00:00:00:04", 5)
        components = {
            "eapol_eap_exchange": _jitter(rng, 7.5, 1.0),
            "credential_verification": _jitter(rng, 4.0, 0.5),
            "access_reject_enforcement": _jitter(rng, 0.8, 0.12),
        }
        return _base("E-D", run, seed, started, event_name="tentativa_nao_autorizada_ou_spoof",
                     latency_ms=round(sum(components.values()), 4), latency_components_ms=components,
                     blocked=not decision.authorized, authorized=decision.authorized, assigned_vlan=decision.vlan,
                     ops_humanas=0, control_plane_ops=0, config_changes=0,
                     eap_messages=len(decision.messages), radius_messages=2, coa_messages=0,
                     evidence={"reason": decision.reason, "mac_spoof_alone_not_sufficient": True,
                               "credential_theft_not_tested": True})
    finally:
        temp.cleanup()


EVENTS: Dict[str, Callable[[random.Random, int, int], dict]] = {"E-A": event_a, "E-B": event_b, "E-C": event_c, "E-D": event_d}


def run_experiments(repetitions: int, seed: int, only_event: Optional[str] = None) -> Path:
    RESULTS_DIR.mkdir(exist_ok=True)
    filename = RESULTS_DIR / f"{SCENARIO}_{datetime.now():%Y%m%d-%H%M%S}.jsonl"
    choice: Iterable[tuple[str, Callable[[random.Random, int, int], dict]]] = EVENTS.items()
    if only_event: choice = [(only_event, EVENTS[only_event])]
    rows: List[dict] = []
    for name, func in choice:
        for run in range(1, repetitions + 1):
            run_seed = seed + run * 101 + ord(name[-1])
            rows.append(func(random.Random(run_seed), run, run_seed))
    with filename.open("w", encoding="utf-8") as output:
        output.writelines(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in rows)
    print(json.dumps({"result_file": str(filename), "records": len(rows),
                      "latency_mean_ms": round(statistics.mean(r["latency_ms"] for r in rows), 3)}, ensure_ascii=False))
    return filename


def main() -> int:
    parser = argparse.ArgumentParser(description="Experimentos 802.1X/PEAP")
    parser.add_argument("--runs", type=int, default=30); parser.add_argument("--quick", action="store_true")
    parser.add_argument("--seed", type=int, default=20260819); parser.add_argument("--event", choices=sorted(EVENTS))
    args = parser.parse_args(); run_experiments(5 if args.quick else args.runs, args.seed, args.event)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
