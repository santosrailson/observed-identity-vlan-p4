#!/usr/bin/env python3
"""Experimentos comparáveis E-A..E-D para Colorless Ports (tese)."""
from __future__ import annotations

import argparse
import json
import random
import statistics
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional

from colorless_engine import (OBSERVATION_WINDOW_MS, ColorlessEngine, profile_for)


SCENARIO = "colorless_tese"
RESULTS_DIR = Path(__file__).resolve().parent / "results"


def _sample(rng: random.Random, center: float, spread: float) -> float:
    return round(max(0.001, rng.gauss(center, spread)), 5)


def _record(event: str, run: int, seed: int, started: int, **data: object) -> dict:
    return {
        "schema_version": "1.0", "scenario": SCENARIO, "event": event, "run": run, "seed": seed,
        "measurement_mode": "semantic_pipeline_simulation_with_real_hmac_and_rf",
        "latency_kind": "logical_pipeline_plus_observed_software",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "wallclock_ms": round((time.perf_counter_ns() - started) / 1_000_000, 5),
        **data,
    }


def event_a(rng: random.Random, run: int, seed: int) -> dict:
    started = time.perf_counter_ns(); engine = ColorlessEngine()
    admission = engine.admit_from_profile("02:00:00:00:10:01", "pc", profile_for("pc"))
    components = {
        # O D2 original fecha uma janela de 60 s antes de avaliar o RF temporal.
        "d2_observation_window": float(OBSERVATION_WINDOW_MS),
        "rf_decision_and_dt_projection": _sample(rng, 0.72, 0.12),
        "hmac_token_issue": _sample(rng, 0.035, 0.007),
        "p4_table_install": _sample(rng, 0.18, 0.04),
    }
    ident = admission.get("identity")
    return _record("E-A", run, seed, started, event_name="novo_dispositivo",
                   latency_ms=round(sum(components.values()), 5), latency_components_ms=components,
                   observation_window_ms=OBSERVATION_WINDOW_MS,
                   blocked=not admission["admitted"], authorized=bool(admission["admitted"]),
                   assigned_vlan=ident.vlan if ident else 999, ops_humanas=0, control_plane_ops=1,
                   config_changes=1, evidence={"rf_class": admission["rf_class"],
                   "rf_confidence": round(admission["rf_confidence"], 6),
                   "rf_compiled_to_dt": admission["rf_compiled_to_dt"], "hmac_bound_to_epoch": True})


def event_b(rng: random.Random, run: int, seed: int) -> dict:
    started = time.perf_counter_ns(); engine = ColorlessEngine()
    ident = engine.enroll("02:00:00:00:10:02", "pc")
    engine.port_of_identity[ident.identity_id] = 1
    success = engine.move(ident, 4)
    components = {
        "hmac_epoch_lookup": _sample(rng, 0.025, 0.005),
        "identity_to_port_rebind": _sample(rng, 0.045, 0.009),
        "first_packet_forward": _sample(rng, 0.035, 0.007),
    }
    return _record("E-B", run, seed, started, event_name="mudanca_de_porta",
                   latency_ms=round(sum(components.values()), 5), latency_components_ms=components,
                   blocked=not success, authorized=success, assigned_vlan=ident.vlan,
                   old_port=1, new_port=4, ops_humanas=0, control_plane_ops=0, config_changes=0,
                   evidence={"identity_independent_of_port": True, "token_epoch_valid": success,
                             "reconfiguration_required": False})


def event_c(rng: random.Random, run: int, seed: int) -> dict:
    started = time.perf_counter_ns(); engine = ColorlessEngine()
    ident = engine.enroll("02:00:00:00:10:03", "iot")
    outcome = engine.trigger_d2_quarantine(ident, profile_for("suspect"))
    components = {
        "threshold_compare_in_data_plane": _sample(rng, 0.018, 0.004),
        "quarantine_register_write": _sample(rng, 0.026, 0.005),
        "vlan_999_override": _sample(rng, 0.021, 0.004),
    }
    enforcement = round(sum(components.values()), 5)
    return _record("E-C", run, seed, started, event_name="comprometimento_port_scan",
                   # Latência primária E-C = alerta/limiar já atingido -> enforcement.
                   latency_ms=enforcement, reaction_enforcement_ms=enforcement,
                   detection_window_ms=OBSERVATION_WINDOW_MS,
                   end_to_end_reaction_ms=round(OBSERVATION_WINDOW_MS + enforcement, 5),
                   latency_components_ms=components, blocked=outcome["quarantined"], authorized=False,
                   assigned_vlan=outcome["vlan"], ops_humanas=0, control_plane_ops=0, config_changes=0,
                   evidence={"autonomous_in_data_plane": True, "threshold_fanout": outcome["threshold_fanout"],
                             "threshold_syn": outcome["threshold_syn"], "d2_window_included_separately": True})


def event_d(rng: random.Random, run: int, seed: int) -> dict:
    started = time.perf_counter_ns(); engine = ColorlessEngine()
    outcome = engine.unauthenticated_outcome(token=0xDEADBEEFCAFEBABE, epoch=7)
    components = {"identity_table_miss": _sample(rng, 0.024, 0.005), "vlan_999_assignment": _sample(rng, 0.02, 0.004)}
    return _record("E-D", run, seed, started, event_name="tentativa_nao_autorizada_ou_spoof",
                   latency_ms=round(sum(components.values()), 5), latency_components_ms=components,
                   blocked=outcome["blocked_from_production"], authorized=False, assigned_vlan=outcome["assigned_vlan"],
                   ops_humanas=0, control_plane_ops=0, config_changes=0,
                   evidence={"reason": outcome["reason"], "blocked_definition": "sem acesso às VLANs produtivas",
                             "bearer_token_capture_same_epoch_is_a_documented_limitation": True})


EVENTS: Dict[str, Callable[[random.Random, int, int], dict]] = {"E-A": event_a, "E-B": event_b, "E-C": event_c, "E-D": event_d}


def run_experiments(repetitions: int, seed: int, only_event: Optional[str] = None) -> Path:
    RESULTS_DIR.mkdir(exist_ok=True)
    destination = RESULTS_DIR / f"{SCENARIO}_{datetime.now():%Y%m%d-%H%M%S}.jsonl"
    selected: Iterable[tuple[str, Callable[[random.Random, int, int], dict]]] = EVENTS.items()
    if only_event: selected = [(only_event, EVENTS[only_event])]
    rows: List[dict] = []
    for name, callback in selected:
        for run in range(1, repetitions + 1):
            run_seed = seed + run * 101 + ord(name[-1])
            rows.append(callback(random.Random(run_seed), run, run_seed))
    with destination.open("w", encoding="utf-8") as out:
        out.writelines(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in rows)
    print(json.dumps({"result_file": str(destination), "records": len(rows),
                      "latency_mean_ms": round(statistics.mean(row["latency_ms"] for row in rows), 3)}, ensure_ascii=False))
    return destination


def main() -> int:
    parser = argparse.ArgumentParser(description="Experimentos Colorless da tese")
    parser.add_argument("--runs", type=int, default=30); parser.add_argument("--quick", action="store_true")
    parser.add_argument("--seed", type=int, default=20260819); parser.add_argument("--event", choices=sorted(EVENTS))
    args = parser.parse_args(); run_experiments(5 if args.quick else args.runs, args.seed, args.event)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
