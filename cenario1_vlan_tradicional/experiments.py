#!/usr/bin/env python3
"""E-A..E-D para a arquitetura VLAN tradicional.

``latency_ms`` é uma estimativa de tempo operacional discreto, construída a
partir de etapas do processo e uma fonte pseudoaleatória com semente.  Ela não
é apresentada como benchmark físico de um switch; ``wallclock_ms`` registra o
custo real do simulador Python para separar as duas coisas.
"""
from __future__ import annotations

import argparse
import json
import random
import statistics
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional

from admin_cli import StaticVlanAdmin


SCENARIO = "vlan_tradicional"
PROJECT_DIR = Path(__file__).resolve().parent
RESULTS_DIR = PROJECT_DIR / "results"
SCHEMA_VERSION = "1.0"


def _sample(rng: random.Random, center: float, spread: float, floor: float = 0.001) -> float:
    return round(max(floor, rng.gauss(center, spread)), 4)


def _record(event: str, run: int, seed: int, started_ns: int, **payload: object) -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "scenario": SCENARIO,
        "event": event,
        "run": run,
        "seed": seed,
        "measurement_mode": "deterministic_discrete_event_simulation",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "wallclock_ms": round((time.perf_counter_ns() - started_ns) / 1_000_000, 5),
        **payload,
    }


def event_a_new_device(rng: random.Random, run: int, seed: int) -> dict:
    started = time.perf_counter_ns()
    admin = StaticVlanAdmin()
    op = admin.configure_access_port(1, 20, "novo IoT exige reconfiguração da porta 1")
    components = {
        "identificacao_manual": _sample(rng, 1750, 230),
        "alteracao_cli": _sample(rng, 180, 35),
        "validacao_conectividade": _sample(rng, 420, 75),
    }
    return _record(
        "E-A", run, seed, started,
        event_name="novo_dispositivo",
        latency_ms=round(sum(components.values()), 4),
        latency_components_ms=components,
        blocked=False, authorized=True, ops_humanas=1, config_changes=1,
        assigned_vlan=20, required_vlan=20, port=1,
        evidence={"manual_command": op.command, "identity_bound_to_port": False},
    )


def event_b_move_device(rng: random.Random, run: int, seed: int) -> dict:
    started = time.perf_counter_ns()
    admin = StaticVlanAdmin()
    old = admin.disable_port(1, "equipamento removido da porta antiga")
    new = admin.configure_access_port(5, 10, "equipamento de VLAN 10 chegou à porta 5")
    components = {
        "chamado_e_identificacao": _sample(rng, 1850, 280),
        "limpeza_porta_antiga": _sample(rng, 160, 30),
        "configuracao_nova_porta": _sample(rng, 190, 35),
        "teste_de_reconvergencia": _sample(rng, 470, 85),
    }
    return _record(
        "E-B", run, seed, started,
        event_name="mudanca_de_porta",
        latency_ms=round(sum(components.values()), 4),
        latency_components_ms=components,
        blocked=False, authorized=True, ops_humanas=2, config_changes=2,
        old_port=1, new_port=5, assigned_vlan=10,
        evidence={"manual_commands": [old.command, new.command], "identity_bound_to_port": True},
    )


def event_c_compromise(rng: random.Random, run: int, seed: int) -> dict:
    started = time.perf_counter_ns()
    admin = StaticVlanAdmin()
    op = admin.quarantine_with_acl(2, "port scan detectado; ACL/VLAN de isolamento manual")
    components = {
        "deteccao_e_triagem_manual": _sample(rng, 3900, 620),
        "aprovacao_operador": _sample(rng, 760, 160),
        "aplicacao_acl": _sample(rng, 210, 45),
        "confirmacao": _sample(rng, 350, 75),
    }
    return _record(
        "E-C", run, seed, started,
        event_name="comprometimento_port_scan",
        latency_ms=round(sum(components.values()), 4),
        latency_components_ms=components,
        reaction_enforcement_ms=components["aplicacao_acl"],
        blocked=True, authorized=False, ops_humanas=1, config_changes=1,
        assigned_vlan=999, port=2,
        evidence={"manual_command": op.command, "quarantine_method": "ACL/VLAN manual"},
    )


def event_d_unauthorized(rng: random.Random, run: int, seed: int) -> dict:
    started = time.perf_counter_ns()
    admin = StaticVlanAdmin()
    outcome = admin.unknown_access(3)
    components = {"classificacao_por_porta": _sample(rng, 0.035, 0.008)}
    return _record(
        "E-D", run, seed, started,
        event_name="tentativa_nao_autorizada_ou_spoof",
        latency_ms=round(sum(components.values()), 4),
        latency_components_ms=components,
        blocked=outcome["blocked"], authorized=outcome["authorized"],
        ops_humanas=0, config_changes=0, assigned_vlan=outcome["assigned_vlan"], port=3,
        evidence={"security_outcome": outcome["reason"], "security_failure_expected": True},
    )


EVENTS: Dict[str, Callable[[random.Random, int, int], dict]] = {
    "E-A": event_a_new_device,
    "E-B": event_b_move_device,
    "E-C": event_c_compromise,
    "E-D": event_d_unauthorized,
}


def run_experiments(repetitions: int, seed: int, only_event: Optional[str] = None) -> Path:
    if repetitions < 1:
        raise ValueError("repetitions deve ser >= 1")
    RESULTS_DIR.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    result_file = RESULTS_DIR / f"{SCENARIO}_{stamp}.jsonl"
    selected: Iterable[tuple[str, Callable[[random.Random, int, int], dict]]] = EVENTS.items()
    if only_event:
        selected = [(only_event, EVENTS[only_event])]

    rows: List[dict] = []
    for event_name, fn in selected:
        for run in range(1, repetitions + 1):
            run_seed = seed + run * 101 + ord(event_name[-1])
            rows.append(fn(random.Random(run_seed), run, run_seed))
    with result_file.open("w", encoding="utf-8") as output:
        for row in rows:
            output.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")

    print(json.dumps({
        "result_file": str(result_file), "records": len(rows),
        "latency_mean_ms": round(statistics.mean(r["latency_ms"] for r in rows), 3),
    }, ensure_ascii=False))
    return result_file


def main() -> int:
    parser = argparse.ArgumentParser(description="Experimentos VLAN tradicional E-A..E-D")
    parser.add_argument("--runs", type=int, default=30, help="repetições por evento")
    parser.add_argument("--quick", action="store_true", help="equivale a --runs 5")
    parser.add_argument("--seed", type=int, default=20260819)
    parser.add_argument("--event", choices=sorted(EVENTS))
    args = parser.parse_args()
    run_experiments(5 if args.quick else args.runs, args.seed, args.event)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
