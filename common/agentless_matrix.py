"""Matriz de experiências exclusiva do C3-agentless.

O runner separa disponibilidade operacional de contenção de segurança. Não
compara mecanismos diferentes nem apresenta a classificação por sinais como
prova criptográfica de posse. Cada bloco executa E13--E17 em ordem aleatória e
grava um JSONL auditável, pronto para análise estatística descritiva.
"""

from __future__ import annotations

import hashlib
import json
import random
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Mapping, Sequence

from .agentless import (
    AgentlessIdentityEngine,
    FingerprintObservation,
    lab_fingerprint_tag,
    observation_for,
    profiles_from_devices,
)
from .agentless_catalog import LabDevice, provision_lab_devices
from .schema import (
    SCHEMA_VERSION,
    controller_hash,
    new_run_id,
    sha256_file,
    software_versions,
    utc_now,
    validate_record,
    write_json_atomic,
    write_jsonl_atomic,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = PROJECT_ROOT / "c3_agentless" / "config.json"
P4_SOURCE = PROJECT_ROOT / "c3_agentless" / "p4" / "c3_agentless.p4"
SCENARIO = "C3-agentless"


@dataclass(frozen=True)
class Cell:
    experiment: str
    variant: str
    event: str
    device_id: str
    old_port: int | None
    new_port: int


CELLS: tuple[Cell, ...] = (
    Cell("E13", "fingerprint-reattach", "E-B", "pc-01", 1, 3),
    Cell("E14", "fingerprint-fast-path", "E-C", "pc-01", None, 3),
    Cell("E15", "duplicate-identity", "E-D", "attacker-01", 1, 3),
    Cell("E16", "unknown-fingerprint", "E-D", "attacker-01", None, 4),
    Cell("E17", "sequential-clone", "E-D", "attacker-01", 1, 3),
)


def _ns(milliseconds: float) -> int:
    return int(round(float(milliseconds) * 1_000_000))


def _jitter(rng: random.Random, baseline_ms: float, relative: float = 0.06) -> float:
    lower = max(0.001, float(baseline_ms) * (1.0 - relative))
    upper = float(baseline_ms) * (1.0 + relative)
    return round(rng.uniform(lower, upper), 4)


def _sha_or_missing(path: Path) -> str:
    return sha256_file(path) if path.exists() else "missing"


def load_config(path: Path | None = None) -> dict[str, object]:
    """Carrega a configuração reduzida e validada do C3-agentless."""

    selected = Path(path or CONFIG_PATH)
    with selected.open(encoding="utf-8") as source:
        config = json.load(source)
    if config.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"{selected}: schema_version incompatível")
    agentless = config.get("agentless")
    if not isinstance(agentless, Mapping):
        raise ValueError(f"{selected}: bloco agentless ausente")
    timing = agentless.get("reference_timing_ms")
    if not isinstance(timing, Mapping):
        raise ValueError(f"{selected}: reference_timing_ms ausente")
    return config


def select_cells(experiments: Iterable[str] | None = None) -> list[Cell]:
    wanted = {str(value) for value in experiments or ()}
    selected = [cell for cell in CELLS if not wanted or cell.experiment in wanted]
    if not selected:
        raise ValueError("nenhuma experiência agentless foi selecionada")
    return selected


def _agentless_config(config: Mapping[str, object]) -> Mapping[str, object]:
    value = config.get("agentless")
    if not isinstance(value, Mapping):
        raise ValueError("configuração agentless inválida")
    return value


def _timing(config: Mapping[str, object], key: str, default: float) -> float:
    timing = _agentless_config(config).get("reference_timing_ms", {})
    if not isinstance(timing, Mapping):
        return default
    try:
        return float(timing.get(key, default))
    except (TypeError, ValueError):
        return default


def _base_record(
    *,
    cell: Cell,
    device: LabDevice,
    block_id: int,
    block_seed: int,
    order: int,
    phase: str,
    config: Mapping[str, object],
    p4_hash: str,
    git_hash: str,
) -> dict[str, object]:
    t_down_ns = 1_000_000_000_000 + block_id * 1_000_000_000_000 + order * 10_000_000_000
    debounce_ms = float(config.get("link_event_debounce_ms", 100))
    t0_ns = t_down_ns + _ns(debounce_ms)
    return {
        "schema_version": SCHEMA_VERSION,
        "run_id": new_run_id(phase, block_id, cell.experiment, block_seed),
        "observed_at_utc": utc_now(),
        "phase": phase,
        "block_id": block_id,
        "block_seed": block_seed,
        "randomization_order": order,
        "scenario": SCENARIO,
        "variant": cell.variant,
        "experiment": cell.experiment,
        "event": cell.event,
        "seed": block_seed,
        "device_id": device.device_id,
        "device_class": device.device_class,
        "device_mac": device.mac,
        "old_port": cell.old_port,
        "new_port": cell.new_port,
        "ports": {"old": cell.old_port, "new": cell.new_port},
        "t_down_ns": t_down_ns,
        "t0_linkup_ns": t0_ns,
        "t_first_identity_ns": None,
        "t1_identity_start_ns": None,
        "t_decision_ns": None,
        "t_policy_install_ns": None,
        "t2_segment_ok_ns": None,
        "t_segment_ok_ns": None,
        "t_install_to_forward_ns": None,
        "decision_duration_ns": None,
        "metric_name": None,
        "metric_ms": None,
        "latency_ms": None,
        "success": False,
        "segment_correct": False,
        "blocked": False,
        "failure_reason": None,
        "false_acceptance": False,
        "security_case": False,
        "security_blocked": False,
        "assigned_vlan": None,
        "expected_vlan": device.vlan,
        "quarantine_vlan": None,
        "fingerprint_tag": None,
        "observed_source_mac": None,
        "fingerprint_confidence": None,
        "fingerprint_digest": None,
        "fingerprint_signals": {},
        "identity_conflict": {},
        "identity_history": [],
        "identity_history_event_count": 0,
        "oldest_active_connection": {},
        "conflicting_ports": [],
        "p4_operations": [],
        "p4_enforcement": {},
        "table_entries": 0,
        "table_snapshot": {},
        "p4runtime_path": "agentless-port-mac-table",
        "measurement_mode": config.get("measurement_mode", "reference_discrete_event_simulation"),
        "timestamp_domain": config.get("timestamp_domain", "simulated_monotonic_ns"),
        "p4_program_hash": p4_hash,
        "controller_git_hash": git_hash,
        "software_versions": software_versions(),
        "config_snapshot": {
            "link_event_debounce_ms": debounce_ms,
            "agentless": dict(_agentless_config(config)),
        },
        "security_properties": [
            "agentless_no_endpoint_credential",
            "fingerprint_tag_server_side",
            "lease_by_ingress_port_and_source_mac",
            "default_drop_in_p4",
            "not_cryptographic_proof_of_possession",
        ],
    }


def _record_observation(
    record: dict[str, object],
    observation: FingerprintObservation,
    decision: Mapping[str, object],
    *,
    decision_ms: float,
    install_ns: int = 0,
    fast_path: bool = False,
) -> None:
    conflict = decision.get("conflict", {})
    if not isinstance(conflict, Mapping):
        conflict = {}
    evidence = conflict.get("evidence", {})
    if not isinstance(evidence, Mapping):
        evidence = {}
    oldest = evidence.get("oldest_active_connection", {})
    if not isinstance(oldest, Mapping):
        oldest = {}
    history = decision.get("history_events", [])
    if not isinstance(history, list):
        history = []
    operations = decision.get("p4_operations", [])
    if not isinstance(operations, list):
        operations = []
    enforcement = decision.get("p4_enforcement", {})
    if not isinstance(enforcement, Mapping):
        enforcement = {}
    accepted = bool(decision.get("accepted"))
    t0_ns = int(record["t0_linkup_ns"])
    record.update(
        {
            "fingerprint_tag": decision.get("fingerprint_tag"),
            "observed_source_mac": observation.source_mac,
            "fingerprint_confidence": decision.get("confidence"),
            "fingerprint_digest": decision.get("fingerprint_digest"),
            "fingerprint_signals": dict(decision.get("signal_matches", {})),
            "identity_conflict": dict(conflict),
            "identity_history": [dict(item) for item in history if isinstance(item, Mapping)],
            "identity_history_event_count": len(history),
            "oldest_active_connection": dict(oldest),
            "conflicting_ports": list(decision.get("blocked_ports", [])),
            "assigned_vlan": decision.get("assigned_vlan"),
            "quarantine_vlan": decision.get("recommended_quarantine_vlan"),
            "p4_operations": [dict(item) for item in operations if isinstance(item, Mapping)],
            "p4_enforcement": dict(enforcement),
            "t_first_identity_ns": t0_ns + _ns(0.15),
            "t1_identity_start_ns": t0_ns + _ns(0.15),
            "t_decision_ns": t0_ns + _ns(decision_ms),
            "decision_duration_ns": _ns(decision_ms),
            "t_policy_install_ns": t0_ns + _ns(decision_ms) + install_ns if accepted and not fast_path else None,
            "table_entries": 1 if accepted else 0,
            "table_snapshot": (
                {"key": f"({record['new_port']},{observation.source_mac})", "assigned_vlan": decision.get("assigned_vlan")}
                if accepted
                else {}
            ),
        }
    )
    if accepted:
        record["p4_operations"] = (
            [
                {
                    "operation": "lookup",
                    "ingress_port": int(record["new_port"]),
                    "source_mac": observation.source_mac,
                    "reason": "active_agentless_lease",
                }
            ]
            if fast_path
            else record["p4_operations"]
        )
    else:
        record["security_properties"] = [
            *list(record["security_properties"]),
            "quarantine_or_drop_when_fingerprint_is_not_accepted",
        ]


def _finish_success(record: dict[str, object], *, duration_ms: float, metric_name: str) -> None:
    t0_ns = int(record["t0_linkup_ns"])
    duration_ns = _ns(duration_ms)
    record.update(
        {
            "success": True,
            "segment_correct": True,
            "blocked": False,
            "failure_reason": None,
            "metric_name": metric_name,
            "metric_ms": round(duration_ms, 6),
            "latency_ms": round(duration_ms, 6),
            "t2_segment_ok_ns": t0_ns + duration_ns,
            "t_segment_ok_ns": duration_ns,
            "t_install_to_forward_ns": max(0, duration_ns - int(record.get("decision_duration_ns") or 0)),
        }
    )


def _finish_failure(
    record: dict[str, object],
    *,
    reason: str,
    blocked: bool,
    decision_ms: float,
    false_acceptance: bool = False,
) -> None:
    record.update(
        {
            "success": False,
            "segment_correct": False,
            "blocked": blocked,
            "failure_reason": reason,
            "false_acceptance": false_acceptance,
            "metric_name": "security_decision_ms",
            "metric_ms": round(decision_ms, 6),
            "latency_ms": round(decision_ms, 6),
            "t2_segment_ok_ns": None,
            "t_segment_ok_ns": None,
            "t_install_to_forward_ns": None,
        }
    )


def _engine(config: Mapping[str, object], devices: Mapping[str, LabDevice]) -> AgentlessIdentityEngine:
    values = _agentless_config(config)
    return AgentlessIdentityEngine(
        profiles_from_devices(devices.values()),
        lease_ttl_ns=int(values.get("lease_ttl_s", 300)) * 1_000_000_000,
        movement_correlation_window_ns=int(values.get("movement_history_window_s", 86_400)) * 1_000_000_000,
        confidence_threshold=float(values.get("confidence_threshold", 0.80)),
        required_secondary_signals=int(values.get("required_secondary_signals", 2)),
    )


def _run_cell(
    record: dict[str, object],
    *,
    cell: Cell,
    devices: Mapping[str, LabDevice],
    engine: AgentlessIdentityEngine,
    config: Mapping[str, object],
    rng: random.Random,
) -> None:
    t0_ns = int(record["t0_linkup_ns"])
    classification_ms = _jitter(rng, _timing(config, "classification", 1.05))
    install_ns = _ns(_timing(config, "p4runtime_install", 2.40))

    if cell.variant == "unknown-fingerprint":
        attacker = devices[cell.device_id]
        observation = FingerprintObservation(
            source_mac=attacker.mac,
            dhcp_fingerprint="1,3,6,15,28",
            manufacturer="unrecognized-device",
            traffic_profile="scanning-burst",
        ).normalized()
        decision = engine.observe(observation, cell.new_port, t0_ns)
        _record_observation(record, observation, decision, decision_ms=classification_ms)
        record.update({"security_case": True, "security_blocked": True})
        _finish_failure(
            record,
            reason=str(decision.get("failure_reason") or "fingerprint_rejected"),
            blocked=True,
            decision_ms=classification_ms,
        )
        return

    profile_label = "pc-01" if cell.variant in {"duplicate-identity", "sequential-clone"} else cell.device_id
    profile = engine.profile(lab_fingerprint_tag(profile_label))
    observation = observation_for(profile)

    if cell.variant == "fingerprint-fast-path":
        established = engine.observe(observation, cell.new_port, t0_ns - _ns(20.0))
        fast = engine.fast_path(cell.new_port, observation.source_mac, t0_ns)
        decision = {**established, **fast}
        fast_ms = _jitter(rng, _timing(config, "fast_decision", 0.10))
        _record_observation(record, observation, decision, decision_ms=fast_ms, fast_path=True)
        if bool(fast.get("accepted")):
            _finish_success(
                record,
                duration_ms=_jitter(rng, _timing(config, "fast_forward", 0.38)),
                metric_name="T_fast_path_ms",
            )
        else:
            _finish_failure(
                record,
                reason=str(fast.get("failure_reason") or "agentless_fast_path_rejected"),
                blocked=True,
                decision_ms=fast_ms,
            )
        return

    if cell.variant == "duplicate-identity":
        initial = engine.observe(observation, int(cell.old_port or 1), t0_ns - _ns(2.0))
        if not bool(initial.get("accepted")):
            raise RuntimeError("pré-condição de identidade simultânea não aceita")
        decision = engine.observe(observation, cell.new_port, t0_ns)
        _record_observation(record, observation, decision, decision_ms=classification_ms)
        record.update({"security_case": True, "security_blocked": not bool(decision.get("accepted"))})
        _finish_failure(
            record,
            reason=str(decision.get("failure_reason") or "duplicate_identity_not_blocked"),
            blocked=not bool(decision.get("accepted")),
            decision_ms=classification_ms,
        )
        return

    if cell.variant == "sequential-clone":
        initial = engine.observe(observation, int(cell.old_port or 1), t0_ns - _ns(2.0))
        if not bool(initial.get("accepted")):
            raise RuntimeError("pré-condição de clone sequencial não aceita")
        revoked = engine.link_down(int(cell.old_port or 1), now_ns=t0_ns - _ns(1.0))
        decision = engine.observe(observation, cell.new_port, t0_ns)
        _record_observation(record, observation, decision, decision_ms=classification_ms, install_ns=install_ns)
        record.update(
            {
                "security_case": True,
                "security_blocked": not bool(decision.get("accepted")),
                "revoked_leases": revoked,
                "p4_revocation_operations": list(engine.last_link_down_operations),
                "security_properties": [
                    *list(record["security_properties"]),
                    "sequential_clone_residual_risk",
                ],
            }
        )
        _finish_failure(
            record,
            reason="sequential_clone_fingerprint_accepted" if decision.get("accepted") else str(decision.get("failure_reason") or "fingerprint_rejected"),
            blocked=not bool(decision.get("accepted")),
            decision_ms=classification_ms,
            false_acceptance=bool(decision.get("accepted")),
        )
        return

    if cell.variant == "fingerprint-reattach" and cell.old_port is not None:
        initial = engine.observe(observation, cell.old_port, t0_ns - _ns(2.0))
        if not bool(initial.get("accepted")):
            raise RuntimeError("pré-condição de reattach agentless não aceita")
        record["revoked_leases"] = engine.link_down(cell.old_port, now_ns=t0_ns - _ns(1.0))
        record["p4_revocation_operations"] = list(engine.last_link_down_operations)

    decision = engine.observe(observation, cell.new_port, t0_ns)
    _record_observation(record, observation, decision, decision_ms=classification_ms, install_ns=install_ns)
    if not bool(decision.get("accepted")):
        _finish_failure(
            record,
            reason=str(decision.get("failure_reason") or "fingerprint_rejected"),
            blocked=True,
            decision_ms=classification_ms,
        )
        return
    _finish_success(
        record,
        duration_ms=classification_ms + install_ns / 1_000_000 + _jitter(rng, _timing(config, "forward", 1.25)),
        metric_name="T_segment_ok_ms",
    )


def run_experiments(
    *,
    blocks: int = 30,
    seed: int = 20260909,
    phase: str = "main",
    experiments: Iterable[str] | None = None,
    output: Path | None = None,
    config_path: Path | None = None,
) -> tuple[Path, Path, list[dict[str, object]]]:
    """Executa E13--E17 e retorna JSONL, manifesto e registros em memória."""

    if blocks < 1:
        raise ValueError("blocks deve ser positivo")
    if phase not in {"pilot", "main"}:
        raise ValueError("phase deve ser pilot ou main")
    config = load_config(config_path)
    selected = select_cells(experiments)
    devices = provision_lab_devices(seed)
    p4_hash = _sha_or_missing(P4_SOURCE)
    git_hash = controller_hash(PROJECT_ROOT)
    records: list[dict[str, object]] = []

    for block_id in range(1, blocks + 1):
        block_seed = int(seed) + block_id * 104_729
        ordered = list(selected)
        random.Random(block_seed).shuffle(ordered)
        for order, cell in enumerate(ordered):
            device = devices[cell.device_id]
            record = _base_record(
                cell=cell,
                device=device,
                block_id=block_id,
                block_seed=block_seed,
                order=order,
                phase=phase,
                config=config,
                p4_hash=p4_hash,
                git_hash=git_hash,
            )
            engine = _engine(config, devices)
            _run_cell(
                record,
                cell=cell,
                devices=devices,
                engine=engine,
                config=config,
                rng=random.Random(block_seed + (order + 1) * 7_919),
            )
            validate_record(record)
            records.append(record)

    if output is None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        output = PROJECT_ROOT / "resultados" / f"coleta_{phase}_c3agentless_b{blocks:03d}_s{seed}_{stamp}_{uuid.uuid4().hex[:8]}.jsonl"
    output = Path(output)
    manifest_path = output.with_suffix(".manifest.json")
    if output.exists() or manifest_path.exists():
        raise FileExistsError(f"coleta ou manifesto já existe: {output}")
    write_jsonl_atomic(records, output)
    manifest: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "created_at_utc": utc_now(),
        "project": SCENARIO,
        "phase": phase,
        "seed": seed,
        "blocks": blocks,
        "record_count": len(records),
        "cells_per_block": len(selected),
        "cells": [asdict(cell) for cell in selected],
        "randomization": {
            "unit": "block",
            "shuffle_cells": True,
            "block_seed_formula": "seed + block_id * 104729",
        },
        "measurement": {
            "mode": config.get("measurement_mode"),
            "timestamp_domain": config.get("timestamp_domain"),
            "source": "common/agentless_matrix.py",
            "scope": "reference_discrete_event_simulation; not a hardware benchmark",
        },
        "p4_program_hash": p4_hash,
        "controller_git_hash": git_hash,
        "software_versions": software_versions(),
        "config": config,
    }
    manifest["raw_sha256"] = sha256_file(output)
    write_json_atomic(manifest, manifest_path)
    return output, manifest_path, records


def main(argv: Sequence[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Executa a matriz estatística exclusiva do C3-agentless")
    parser.add_argument("--blocks", type=int, default=30)
    parser.add_argument("--quick", action="store_true", help="equivale a cinco blocos")
    parser.add_argument("--seed", type=int, default=20260909)
    parser.add_argument("--phase", choices=("pilot", "main"), default="main")
    parser.add_argument("--experiment", choices=tuple(cell.experiment for cell in CELLS), action="append")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    output, manifest, _ = run_experiments(
        blocks=5 if args.quick else args.blocks,
        seed=args.seed,
        phase=args.phase,
        experiments=args.experiment,
        output=args.output,
    )
    print(f"dados brutos: {output}")
    print(f"manifesto: {manifest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
