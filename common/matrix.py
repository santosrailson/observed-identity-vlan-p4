"""Matriz bloqueada e executável dos cenários descritos no SDD 1.2.

O runner é uma referência discreta de eventos. Ele mede decisões e tempos
com um relógio monotônico virtual, mantém os mesmos dispositivos dentro de
cada bloco e embaralha as células por bloco. A camada de política é a mesma
que os testes unitários exercitam; um adaptador P4Runtime/BMv2 pode substituí-
la sem alterar o schema ou o plano estatístico.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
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
from .simulators import (
    Device,
    NacPolicy,
    SecureIdentityEngine,
    StaticPortPolicy,
    bounded_jitter,
    provision_devices,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG_PATH = Path(__file__).with_name("config.json")


@dataclass(frozen=True)
class Cell:
    """Uma célula independente da matriz experimental."""

    experiment: str
    scenario: str
    variant: str
    event: str
    device_id: str
    old_port: int | None
    new_port: int
    kind: str


CELLS: tuple[Cell, ...] = (
    Cell("E1", "C1", "port-incompatible", "E-B", "pc-01", 1, 2, "c1"),
    Cell("E1b", "C1", "port-compatible", "E-B", "pc-01", 1, 4, "c1"),
    Cell("E2", "C2", "peap", "E-A", "pc-01", 1, 2, "c2"),
    Cell("E3", "C2", "tls-full", "E-A", "pc-01", 1, 2, "c2"),
    Cell("E4", "C2", "tls-resume", "E-A", "pc-01", 1, 2, "c2"),
    Cell("E5", "C2", "mab", "E-A", "iot-01", 1, 3, "c2"),
    Cell("E6", "C3-v1", "secure-reattach", "E-B", "pc-01", 1, 3, "c3-v1"),
    Cell("E7", "C3-v1", "fast-path", "E-B", "pc-01", None, 3, "c3-v1"),
    Cell("E8", "C3-v0", "fast-token", "E-B", "pc-01", 1, 3, "c3-v0"),
    Cell("E9", "C2", "mab-clone", "E-D", "attacker-01", 1, 3, "c2"),
    Cell("E10", "C3-v0", "replay", "E-D", "pc-01", 1, 3, "c3-v0"),
    Cell("E11", "C3-v1", "replay", "E-D", "pc-01", 1, 3, "c3-v1"),
    Cell("E12", "C3-v1", "secure-reattach-load", "E-B", "pc-01", 1, 4, "c3-v1"),
    Cell("E13", "C3-agentless", "fingerprint-reattach", "E-B", "pc-01", 1, 3, "c3-agentless"),
    Cell("E14", "C3-agentless", "fingerprint-fast-path", "E-B", "pc-01", None, 3, "c3-agentless"),
    Cell("E15", "C3-agentless", "duplicate-identity", "E-D", "attacker-01", 1, 3, "c3-agentless"),
    Cell("E16", "C3-agentless", "unknown-fingerprint", "E-D", "attacker-01", None, 4, "c3-agentless"),
    Cell("E17", "C3-agentless", "sequential-clone", "E-D", "attacker-01", 1, 3, "c3-agentless"),
    Cell("E18", "C3-v1", "same-port-session-hijack", "E-D", "pc-01", None, 1, "c3-v1"),
)


P4_PATHS = {
    "C1": PROJECT_ROOT / "cenario1_vlan_tradicional/p4/static_vlan.p4",
    "C2": PROJECT_ROOT / "cenario2_dot1x_peap/p4/dot1x.p4",
    "C3-v0": PROJECT_ROOT / "cenario3_colorless_tese/p4/colorless.p4",
    "C3-v1": PROJECT_ROOT / "cenario3_colorless_tese/p4/colorless_v1.p4",
    "C3-agentless": PROJECT_ROOT / "cenario3_colorless_tese/p4/colorless_agentless.p4",
}


def load_config(path: Path | None = None) -> dict[str, object]:
    """Lê a configuração versionada do runner."""

    config_path = path or DEFAULT_CONFIG_PATH
    with config_path.open("r", encoding="utf-8") as source:
        config = json.load(source)
    if config.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("configuração não está no schema 1.2")
    return config


def select_cells(
    scenarios: Iterable[str] | None = None,
    experiments: Iterable[str] | None = None,
) -> list[Cell]:
    """Seleciona células por cenário e/ou experimento, sem alterar a ordem base."""

    scenario_set = {item for item in scenarios or ()}
    experiment_set = {item for item in experiments or ()}
    selected = []
    for cell in CELLS:
        scenario_ok = not scenario_set or cell.scenario in scenario_set
        experiment_ok = not experiment_set or cell.experiment in experiment_set
        if scenario_ok and experiment_ok:
            selected.append(cell)
    if not selected:
        raise ValueError("nenhuma célula selecionada")
    return selected


def _ns(milliseconds: float) -> int:
    return int(round(milliseconds * 1_000_000))


def _nonce_factory(seed: int):
    seed_bytes = str(seed).encode("ascii")

    def make(label: str, counter: int) -> bytes:
        return hmac.new(seed_bytes, f"{label}:{counter}".encode("utf-8"), hashlib.sha256).digest()[:16]

    return make


def _hash_or_missing(path: Path) -> str:
    return sha256_file(path) if path.exists() else "missing"


def _timing(config: Mapping[str, object], family: str, key: str, default: float) -> float:
    timing_root = config.get("reference_timing_ms", {})
    if not isinstance(timing_root, Mapping):
        return default
    family_values = timing_root.get(family, {})
    if not isinstance(family_values, Mapping):
        return default
    try:
        return float(family_values.get(key, default))
    except (TypeError, ValueError):
        return default


def _base_record(
    cell: Cell,
    device: Device,
    *,
    block_id: int,
    block_seed: int,
    phase: str,
    order: int,
    config: Mapping[str, object],
    p4_hash: str,
    git_hash: str,
) -> dict[str, object]:
    t_down_ns = 1_000_000_000_000 + block_id * 1_000_000_000_000 + order * 10_000_000_000
    debounce_ns = _ns(float(config.get("link_event_debounce_ms", 100)))
    t0_ns = t_down_ns + debounce_ns
    network_delay = float(config.get("netem_delay_ms", 0))
    return {
        "schema_version": SCHEMA_VERSION,
        "run_id": new_run_id(phase, block_id, cell.experiment, block_seed),
        "observed_at_utc": utc_now(),
        "phase": phase,
        "block_id": block_id,
        "block_seed": block_seed,
        "randomization_order": order,
        "scenario": cell.scenario,
        "variant": cell.variant,
        "experiment": cell.experiment,
        "event": cell.event,
        "kind": cell.kind,
        "seed": block_seed,
        "device_id": device.device_id,
        "device_class": device.device_class,
        "device_mac": device.mac,
        "identity_device_id": device.device_id,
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
        "quarantine_vlan": None,
        "old_port": cell.old_port,
        "new_port": cell.new_port,
        "ports": {"old": cell.old_port, "new": cell.new_port},
        "t_down_ns": t_down_ns,
        "t0_linkup_ns": t0_ns,
        "t_first_identity_ns": None,
        "t1_identity_start_ns": None,
        "t_challenge_ns": None,
        "t_proof_ns": None,
        "t_decision_ns": None,
        "t_policy_install_ns": None,
        "t2_segment_ok_ns": None,
        "t_app_ok_ns": None,
        "t_install_to_forward_ns": None,
        "t_segment_ok_ns": None,
        "decision_duration_ns": None,
        "success": False,
        "segment_correct": False,
        "blocked": False,
        "failure_reason": None,
        "expected_vlan": device.vlan,
        "assigned_vlan": None,
        "arp_state": config.get("arp_state", "warm"),
        "background_load_pct": config.get("background_load_pct", 0),
        "netem_ms": network_delay,
        "measurement_mode": config.get("measurement_mode", "reference_discrete_event_simulation"),
        "timestamp_domain": config.get("timestamp_domain", "simulated_monotonic_ns"),
        "clock_calibration_offset_ns": 0,
        "metric_name": None,
        "metric_ms": None,
        "latency_ms": None,
        "auth_messages": 0,
        "auth_method": None,
        "tls_version": None,
        "protocol_status": "reference_semantic_model",
        "mab_timeout_ms": None,
        "control_bytes": 0,
        "radius_requests": 0,
        "radius_messages": 0,
        "coa_messages": 0,
        "radius_retransmissions": 0,
        "retransmissions": 0,
        "packets_lost": 0,
        "radius_attributes": {},
        "table_entries": 0,
        "table_snapshot": {},
        "control_plane_ops": [],
        "control_plane_op_count": 0,
        "ops_humanas": 0,
        "config_changes": 0,
        "t_crypto_verify_ns": 0,
        "t_p4runtime_install_ns": 0,
        "t_p4runtime_install_duration_ns": 0,
        "t_install_ns": 0,
        "session_id": None,
        "revoked_sessions": 0,
        "token_epoch": None,
        "client_nonce_hash": None,
        "server_nonce_hash": None,
        "proof_hash": None,
        "replay_attempts": 0,
        "replay_accepted": False,
        "false_acceptance": False,
        "rate_limited": 0,
        "security_case": False,
        "security_blocked": False,
        "security_properties": [],
        "p4runtime_path": "reference-model",
        "versions": software_versions(),
        "software_versions": software_versions(),
        "p4_program_hash": p4_hash,
        "controller_git_hash": git_hash,
        "config_snapshot": {
            "link_event_debounce_ms": config.get("link_event_debounce_ms"),
            "arp_state": config.get("arp_state"),
            "background_load_pct": config.get("background_load_pct"),
            "netem_delay_ms": config.get("netem_delay_ms"),
        },
    }


def _set_decision(record: dict[str, object], duration_ms: float) -> None:
    duration_ns = _ns(duration_ms)
    record["decision_duration_ns"] = duration_ns
    record["t_decision_ns"] = int(record["t0_linkup_ns"]) + duration_ns


def _finish_success(
    record: dict[str, object],
    duration_ms: float,
    *,
    metric_name: str = "T_segment_ok_ms",
    metric_ms: float | None = None,
) -> None:
    duration = round(duration_ms, 4)
    t2_ns = int(record["t0_linkup_ns"]) + _ns(duration)
    record.update(
        {
            "success": True,
            "segment_correct": True,
            "blocked": False,
            "failure_reason": None,
            "t2_segment_ok_ns": t2_ns,
            "t_app_ok_ns": t2_ns + _ns(0.25),
            "t_install_to_forward_ns": _ns(0.25),
            "t_segment_ok_ns": _ns(duration),
            "metric_name": metric_name,
            "metric_ms": round(metric_ms if metric_ms is not None else duration, 4),
            "latency_ms": duration,
        }
    )


def _finish_failure(
    record: dict[str, object],
    reason: str,
    *,
    blocked: bool,
    segment_correct: bool = False,
    metric_name: str | None = None,
    metric_ms: float | None = None,
) -> None:
    record.update(
        {
            "success": False,
            "segment_correct": segment_correct,
            "blocked": blocked,
            "failure_reason": reason,
            "t2_segment_ok_ns": None,
            "t_segment_ok_ns": None,
            "metric_name": metric_name,
            "metric_ms": round(metric_ms, 4) if metric_ms is not None else None,
            "latency_ms": None,
        }
    )


def _run_c1(record: dict[str, object], cell: Cell, device: Device, policy: StaticPortPolicy, config, rng) -> None:
    result = policy.evaluate(device, cell.new_port)
    record["assigned_vlan"] = result["assigned_vlan"]
    record["policy"] = result["policy"]
    decision_ms = bounded_jitter(rng, _timing(config, "c1", "decision", 0.15))
    _set_decision(record, decision_ms)
    if bool(result["correct"]):
        record["control_plane_ops"] = ["static_table_lookup"]
        record["control_plane_op_count"] = 1
        _finish_success(record, bounded_jitter(rng, _timing(config, "c1", "compatible_forward", 0.24)))
        return

    recovery_ms = bounded_jitter(rng, _timing(config, "c1", "operator_recovery", 3_200.0))
    record["ops_humanas"] = 1
    record["config_changes"] = 1
    record["control_plane_ops"] = ["operator_vlan_reconfiguration"]
    record["control_plane_op_count"] = 1
    _finish_failure(
        record,
        "port_policy_mismatch",
        blocked=True,
        metric_name="operator_recovery_ms",
        metric_ms=recovery_ms,
    )
    record["operator_recovery_ms"] = recovery_ms


def _run_c2(record: dict[str, object], cell: Cell, devices: Mapping[str, Device], nac: NacPolicy, config, rng) -> None:
    device = devices[cell.device_id]
    auth_variant = "mab" if cell.variant == "mab-clone" else cell.variant
    presented_mac = devices["pc-01"].mac if cell.variant == "mab-clone" else device.mac
    result = nac.authenticate(device, auth_variant, cell.new_port, mac=presented_mac)
    record.update(
        {
            "auth_method": auth_variant,
            "tls_version": "not_negotiated_reference" if auth_variant in {"peap", "tls-full", "tls-resume"} else None,
            "mab_timeout_ms": config.get("mab_timeout_ms") if auth_variant == "mab" else None,
            "identity_device_id": result["identity_device_id"],
            "assigned_vlan": result["assigned_vlan"],
            "radius_attributes": result["radius_attributes"],
            "radius_requests": result["radius_requests"],
            "radius_messages": int(result["radius_requests"]) * 2,
            "auth_messages": result["auth_messages"],
            "control_bytes": result["control_bytes"],
            "control_plane_ops": ["radius_access_request", "radius_access_accept"],
            "control_plane_op_count": 2,
        "radius_server": "reference-radius-policy",
        }
    )
    base_ms = _timing(config, "c2", auth_variant, float(config.get("mab_timeout_ms", 3000)))
    if auth_variant == "mab":
        base_ms = float(config.get("mab_timeout_ms", base_ms))
    load_factor = 1.0 + float(record["background_load_pct"]) / 100.0 * 0.4
    decision_ms = bounded_jitter(rng, base_ms * load_factor)
    _set_decision(record, decision_ms)
    record["t_first_identity_ns"] = int(record["t0_linkup_ns"]) + _ns(min(decision_ms, 0.5))
    record["t1_identity_start_ns"] = record["t_first_identity_ns"]
    record["t_policy_install_ns"] = int(record["t_decision_ns"]) + _ns(0.35)

    authorized = bool(result["authorized"])
    correct_segment = authorized and result["assigned_vlan"] == device.vlan
    if cell.variant == "mab-clone" and authorized:
        record["security_case"] = True
        record["false_acceptance"] = True
        record["security_properties"] = ["mab_mac_only", "clone_not_detected"]
        record["replay_attempts"] = 1
        _finish_failure(
            record,
            "mab_accepts_cloned_mac",
            blocked=False,
            metric_name="security_decision_ms",
            metric_ms=decision_ms,
        )
        return
    if not authorized:
        _finish_failure(
            record,
            str(result["failure_reason"] or "authentication_rejected"),
            blocked=True,
            metric_name="security_decision_ms" if cell.variant == "mab-clone" else "authentication_decision_ms",
            metric_ms=decision_ms,
        )
        return
    if not correct_segment:
        _finish_failure(record, "assigned_vlan_mismatch", blocked=True, metric_name="authentication_decision_ms", metric_ms=decision_ms)
        return

    duration_ms = decision_ms + bounded_jitter(rng, _timing(config, "c2", "forward", 1.4) + float(record["netem_ms"]))
    _finish_success(record, duration_ms)


def _secure_exchange(engine: SecureIdentityEngine, device: Device, port: int, now_ns: int, seed: int, label: str, timings: Mapping[str, object] | None = None):
    timings = timings or {}
    nonce = hmac.new(str(seed).encode("ascii"), f"client:{label}".encode("utf-8"), hashlib.sha256).digest()[:16]
    challenge = engine.request(
        device.device_id,
        port,
        now_ns,
        source_mac=device.mac,
        client_nonce=nonce,
    )
    if not bool(challenge.get("accepted")):
        return challenge, b"", {"decision_ms": 0.0, "crypto_ns": 0, "install_ns": 0}
    proof = engine.proof_for(challenge)
    decision_ms = float(timings.get("decision", 2.1))
    result = engine.prove(
        str(challenge["challenge_id"]),
        proof,
        now_ns + _ns(decision_ms),
        device_id=device.device_id,
        port=port,
        source_mac=device.mac,
    )
    return challenge, proof, {
        "result": result,
        "decision_ms": decision_ms,
        "crypto_ns": _ns(float(timings.get("crypto_verify", 0.32))),
        "install_ns": _ns(float(timings.get("p4runtime_install", 2.4))),
        "challenge_ttl_ns": engine.challenge_ttl_ns,
        "session_ttl_ns": engine.session_ttl_ns,
    }


def _record_secure_exchange(record: dict[str, object], challenge: Mapping[str, object], proof: bytes, details: Mapping[str, object]) -> None:
    result = details.get("result", {})
    session_id = result.get("session_id") if isinstance(result, Mapping) else None
    decision_ns = int(details.get("decision_ms", 0.0) * 1_000_000)
    install_ns = int(details.get("install_ns", 0))
    record.update(
        {
            "identity_device_id": challenge.get("device_id"),
            "observed_source_mac": challenge.get("source_mac"),
            "session_id": session_id,
            "client_nonce_hash": "sha256:" + hashlib.sha256(bytes(challenge["client_nonce"])).hexdigest(),
            "server_nonce_hash": "sha256:" + hashlib.sha256(bytes(challenge["server_nonce"])).hexdigest(),
            "proof_hash": "sha256:" + hashlib.sha256(proof).hexdigest(),
            "auth_messages": 3,
            "control_bytes": 160,
            "t_first_identity_ns": int(record["t0_linkup_ns"]) + _ns(0.2),
            "t1_identity_start_ns": int(record["t0_linkup_ns"]) + _ns(0.2),
            "t_challenge_ns": int(record["t0_linkup_ns"]) + _ns(0.7),
            "t_proof_ns": int(record["t0_linkup_ns"]) + decision_ns,
            "t_policy_install_ns": int(record["t0_linkup_ns"]) + decision_ns + install_ns,
            "t_crypto_verify_ns": int(details.get("crypto_ns", 0)),
            "t_p4runtime_install_ns": int(record["t0_linkup_ns"]) + decision_ns + install_ns,
            "t_p4runtime_install_duration_ns": install_ns,
            "t_install_ns": install_ns,
            "table_entries": 1,
            "table_snapshot": {
                "key": f"({record['new_port']},{challenge.get('source_mac')},{challenge.get('device_id')},{session_id})",
                "session_ttl_ns": int(details.get("session_ttl_ns", 0)),
                "challenge_ttl_ns": int(details.get("challenge_ttl_ns", 0)),
            },
            "control_plane_ops": ["p4runtime_session_upsert"],
            "control_plane_op_count": 1,
            "p4runtime_path": "reference-session-table;adapter=p4runtime-optional",
        }
    )
    _set_decision(record, float(details.get("decision_ms", 0.0)))


def _run_c3_v1(record: dict[str, object], cell: Cell, device: Device, engine: SecureIdentityEngine, config, rng) -> None:
    timing_root = config.get("reference_timing_ms", {})
    timings = timing_root.get("c3", {}) if isinstance(timing_root, Mapping) and isinstance(timing_root.get("c3", {}), Mapping) else {}
    record["security_properties"] = [
        "per_device_kd",
        "client_server_nonce",
        "challenge_response",
        "session_id",
        "port_binding",
        "source_mac_hmac_binding",
        "source_mac_session_binding",
        "anti_replay",
        "link_down_revocation",
        "trusted_point_to_point_access_link_required",
    ]
    if cell.variant == "secure-reattach" and cell.old_port is not None:
        record["revoked_sessions"] = engine.link_down(cell.old_port)
    if cell.variant == "fast-path":
        challenge, proof, details = _secure_exchange(engine, device, cell.new_port, int(record["t0_linkup_ns"]) - _ns(20), int(record["seed"]), "fast-setup", timings)
        established = details.get("result", {})
        session_id = established.get("session_id") if isinstance(established, Mapping) else None
        result = (
            engine.fast_path(
                cell.new_port,
                device.device_id,
                str(session_id),
                int(record["t0_linkup_ns"]),
                source_mac=device.mac,
            )
            if session_id
            else {"accepted": False, "failure_reason": "setup_failed"}
        )
        record.update(
            {
                "session_id": session_id,
                "table_entries": 1 if session_id else 0,
                "table_snapshot": {"key": f"({cell.new_port},{device.mac},{device.device_id},{session_id})"} if session_id else {},
                "control_bytes": 48,
                "control_plane_ops": ["session_table_lookup"],
                "control_plane_op_count": 1,
                "p4runtime_path": "reference-session-table;fast-path",
                "t_crypto_verify_ns": 0,
                "t_p4runtime_install_ns": 0,
                "t_install_ns": 0,
                "auth_messages": 0,
            }
        )
        _set_decision(record, bounded_jitter(rng, float(timings.get("fast_decision", 0.12))))
        if bool(result.get("accepted")):
            _finish_success(record, bounded_jitter(rng, float(timings.get("fast_forward", 0.45))))
        else:
            _finish_failure(record, str(result.get("failure_reason", "fast_path_rejected")), blocked=True, metric_name="security_decision_ms", metric_ms=0.12)
        return

    if cell.variant == "secure-reattach-load":
        load_config = config.get("load_variant", {})
        if not isinstance(load_config, Mapping):
            load_config = {}
        load_attempts = int(load_config.get("miss_attempts", 100))
        load_pct = int(load_config.get("background_load_pct", 70))
        load_netem = float(load_config.get("netem_delay_ms", 5))
        load = engine.miss_flood(load_attempts, int(record["t0_linkup_ns"]) - 100_000_000)
        record["rate_limited"] = load["rate_limited"]
        record["background_load_pct"] = load_pct
        record["netem_ms"] = load_netem
        record["config_snapshot"] = {
            **record["config_snapshot"],
            "background_load_pct": load_pct,
            "netem_delay_ms": load_netem,
            "miss_attempts": load_attempts,
        }
        record["security_properties"] = [*record["security_properties"], "miss_rate_limit", "load_resilience"]

    challenge, proof, details = _secure_exchange(engine, device, cell.new_port, int(record["t0_linkup_ns"]), int(record["seed"]), cell.experiment, timings)
    if not bool(challenge.get("accepted")):
        _finish_failure(record, str(challenge.get("failure_reason", "challenge_rejected")), blocked=True, metric_name="security_decision_ms", metric_ms=0.0)
        return
    _record_secure_exchange(record, challenge, proof, details)
    first = details.get("result", {})
    if cell.variant == "replay":
        replay = engine.prove(
            str(challenge["challenge_id"]),
            proof,
            int(record["t0_linkup_ns"]) + _ns(3.0),
            device_id=device.device_id,
            port=cell.new_port,
            source_mac=device.mac,
        )
        record["security_case"] = True
        record["replay_attempts"] = 2
        record["replay_accepted"] = bool(replay.get("accepted"))
        record["security_blocked"] = not bool(replay.get("accepted"))
        replay_ms = bounded_jitter(rng, 0.08)
        _finish_failure(
            record,
            "challenge_replay_blocked" if not replay.get("accepted") else "challenge_replay_accepted",
            blocked=not bool(replay.get("accepted")),
            metric_name="security_decision_ms",
            metric_ms=replay_ms,
        )
        return

    if cell.variant == "same-port-session-hijack":
        if not bool(first.get("accepted")):
            _finish_failure(
                record,
                str(first.get("failure_reason", "proof_rejected")),
                blocked=True,
                metric_name="security_decision_ms",
                metric_ms=float(details.get("decision_ms", 0.0)),
            )
            return
        session_id = str(first.get("session_id"))
        attacker = engine.devices["attacker-01"]
        copied_with_attacker_mac = engine.fast_path(
            cell.new_port,
            device.device_id,
            session_id,
            int(record["t0_linkup_ns"]) + _ns(3.0),
            source_mac=attacker.mac,
        )
        copied_with_spoofed_mac = engine.fast_path(
            cell.new_port,
            device.device_id,
            session_id,
            int(record["t0_linkup_ns"]) + _ns(3.1),
            source_mac=device.mac,
        )
        distinct_mac_blocked = not bool(copied_with_attacker_mac.get("accepted"))
        spoofed_mac_accepted = bool(copied_with_spoofed_mac.get("accepted"))
        record.update(
            {
                "security_case": True,
                "attacker_device_id": attacker.device_id,
                "attacker_source_mac": attacker.mac,
                "victim_source_mac": device.mac,
                "attack_attempts": 2,
                "same_ingress_different_mac_blocked": distinct_mac_blocked,
                "same_ingress_spoofed_mac_accepted": spoofed_mac_accepted,
                "attack_subcases": {
                    "copied_identifiers_with_attacker_mac": {
                        "source_mac": attacker.mac,
                        "accepted": bool(copied_with_attacker_mac.get("accepted")),
                        "failure_reason": copied_with_attacker_mac.get("failure_reason"),
                    },
                    "copied_identifiers_with_spoofed_victim_mac": {
                        "source_mac": device.mac,
                        "accepted": spoofed_mac_accepted,
                        "failure_reason": copied_with_spoofed_mac.get("failure_reason"),
                    },
                },
                "security_properties": [
                    *record["security_properties"],
                    "same_ingress_identifier_copy_rejected_when_mac_differs",
                    "mac_spoof_residual_risk",
                ],
            }
        )
        attack_ms = bounded_jitter(rng, 0.08)
        if not distinct_mac_blocked:
            record["false_acceptance"] = True
            _finish_failure(
                record,
                "same_port_session_hijack_with_distinct_mac_accepted",
                blocked=False,
                metric_name="security_decision_ms",
                metric_ms=attack_ms,
            )
        elif spoofed_mac_accepted:
            # A entrada P4 agora distingue MACs diferentes, mas não consegue
            # distinguir o endpoint legítimo de um emissor que falsifique o
            # mesmo MAC no mesmo domínio Ethernet.
            record["false_acceptance"] = True
            _finish_failure(
                record,
                "same_port_session_hijack_with_spoofed_mac_accepted",
                blocked=False,
                metric_name="security_decision_ms",
                metric_ms=attack_ms,
            )
        else:
            _finish_failure(
                record,
                "same_port_session_hijack_blocked",
                blocked=True,
                metric_name="security_decision_ms",
                metric_ms=attack_ms,
            )
        return

    if not bool(first.get("accepted")):
        _finish_failure(record, str(first.get("failure_reason", "proof_rejected")), blocked=True, metric_name="security_decision_ms", metric_ms=float(details.get("decision_ms", 0.0)))
        return
    record["security_case"] = True
    record["security_blocked"] = True if cell.variant == "secure-reattach-load" and record["rate_limited"] else False
    load_penalty_ms = float(record["background_load_pct"]) * 0.015
    duration_ms = float(details["decision_ms"]) + float(details["install_ns"]) / 1_000_000 + bounded_jitter(rng, float(timings.get("forward", 1.7)) + float(record["netem_ms"])) + load_penalty_ms
    _finish_success(record, duration_ms)


def _record_agentless_observation(
    record: dict[str, object],
    observation: FingerprintObservation,
    result: Mapping[str, object],
    *,
    decision_ms: float,
    install_ns: int = 0,
    fast_path: bool = False,
) -> None:
    """Materializa somente evidência auditável da classificação central."""

    accepted = bool(result.get("accepted"))
    fingerprint_tag = result.get("fingerprint_tag")
    conflict = result.get("conflict", {})
    history_events = result.get("history_events", [])
    p4_key = result.get("p4_key", {})
    p4_operations = result.get("p4_operations", [])
    p4_enforcement = result.get("p4_enforcement", {})
    if not isinstance(conflict, Mapping):
        conflict = {}
    if not isinstance(history_events, list):
        history_events = []
    if not isinstance(p4_key, Mapping):
        p4_key = {}
    if not isinstance(p4_operations, list):
        p4_operations = []
    if not isinstance(p4_enforcement, Mapping):
        p4_enforcement = {}
    evidence = conflict.get("evidence", {})
    if not isinstance(evidence, Mapping):
        evidence = {}
    oldest_connection = evidence.get("oldest_active_connection", {})
    if not isinstance(oldest_connection, Mapping):
        oldest_connection = {}
    record.update(
        {
            "auth_method": "agentless_fingerprint",
            # ``identity_device_id`` continua existindo por compatibilidade do
            # schema, mas representa o fingerprint_tag resolvido no servidor;
            # ele não veio do pacote do endpoint.
            "identity_device_id": fingerprint_tag,
            "fingerprint_tag": fingerprint_tag,
            "observed_source_mac": observation.source_mac,
            "fingerprint_confidence": result.get("confidence"),
            "fingerprint_digest": result.get("fingerprint_digest"),
            "fingerprint_signals": dict(result.get("signal_matches", {})),
            "identity_conflict": dict(conflict),
            "identity_history": [dict(event) for event in history_events if isinstance(event, Mapping)],
            "identity_history_event_count": len([event for event in history_events if isinstance(event, Mapping)]),
            "oldest_active_connection": dict(oldest_connection),
            "conflicting_ports": list(result.get("blocked_ports", [])),
            "p4_operations": [dict(operation) for operation in p4_operations if isinstance(operation, Mapping)],
            "p4_enforcement": dict(p4_enforcement),
            "quarantine_vlan": result.get("recommended_quarantine_vlan"),
            "assigned_vlan": result.get("assigned_vlan"),
            "auth_messages": 0,
            "control_bytes": 0,
            "t_first_identity_ns": int(record["t0_linkup_ns"]) + _ns(0.15),
            "t1_identity_start_ns": int(record["t0_linkup_ns"]) + _ns(0.15),
            "t_policy_install_ns": (
                int(record["t0_linkup_ns"]) + _ns(decision_ms) + install_ns
                if accepted and not fast_path
                else None
            ),
            "t_p4runtime_install_ns": install_ns if accepted and not fast_path else 0,
            "t_p4runtime_install_duration_ns": install_ns if accepted and not fast_path else 0,
            "t_install_ns": install_ns if accepted and not fast_path else 0,
            "p4runtime_path": "agentless-port-mac-table",
            "security_properties": [
                "agentless_no_endpoint_credential",
                "server_side_fingerprint_tag",
                "mac_dhcp_manufacturer_traffic_fingerprint",
                "confidence_threshold",
                "default_quarantine",
                "not_cryptographic_identity",
                "active_duplicate_lockdown",
                "duplicate_source_mac_lockdown",
                "event_history_only_for_port_change_or_collision",
            ],
        }
    )
    _set_decision(record, decision_ms)
    if accepted:
        record["table_entries"] = 1
        record["table_snapshot"] = {
            "key": f"({p4_key.get('ingress_port')},{p4_key.get('source_mac')})",
            "fingerprint_tag_server_side": fingerprint_tag,
        }
        record["control_plane_ops"] = (
            ["p4runtime_agentless_port_mac_lookup"]
            if fast_path
            else ["fingerprint_observation", "p4runtime_agentless_port_mac_upsert"]
        )
    else:
        removed = int(result.get("table_entries_removed", 0) or 0)
        record["table_entries"] = 0
        record["table_snapshot"] = {}
        record["control_plane_ops"] = (
            ["fingerprint_observation", "p4runtime_agentless_port_mac_delete", "security_alert_identity_or_mac_collision"]
            if result.get("failure_reason")
            in {"duplicate_fingerprint_tag_active_on_multiple_ports", "duplicate_source_mac_active_on_multiple_ports"}
            else ["fingerprint_observation", "quarantine_or_default_deny"]
        )
        if removed:
            record["control_plane_ops"].append(f"removed_leases:{removed}")
    record["control_plane_op_count"] = len(record["control_plane_ops"])


def _run_c3_agentless(
    record: dict[str, object],
    cell: Cell,
    device: Device,
    engine: AgentlessIdentityEngine,
    config,
    rng,
) -> None:
    """Executa C3-agentless sem atribuir identidade ou chave ao endpoint.

    O fingerprint_tag é consultado unicamente no inventário do motor. Nos
    ataques de clone, o atacante reproduz sinais observáveis de ``pc-01``; a
    diferença entre clone simultâneo e sequencial fica registrada de propósito.
    """

    timing_root = config.get("reference_timing_ms", {})
    timings = (
        timing_root.get("agentless", {})
        if isinstance(timing_root, Mapping) and isinstance(timing_root.get("agentless", {}), Mapping)
        else {}
    )
    t0_ns = int(record["t0_linkup_ns"])
    classification_ms = bounded_jitter(rng, float(timings.get("classification", 1.05)))
    install_ns = _ns(float(timings.get("p4runtime_install", 2.4)))

    if cell.variant == "unknown-fingerprint":
        observation = FingerprintObservation(
            source_mac=device.mac,
            dhcp_fingerprint="1,3,6,15,28",
            manufacturer="unrecognized-device",
            traffic_profile="scanning-burst",
        ).normalized()
        result = engine.observe(observation, cell.new_port, t0_ns)
        _record_agentless_observation(record, observation, result, decision_ms=classification_ms)
        record["security_case"] = True
        record["security_blocked"] = bool(result.get("action") in {"quarantine", "drop"})
        _finish_failure(
            record,
            str(result.get("failure_reason", "fingerprint_rejected")),
            blocked=True,
            metric_name="security_decision_ms",
            metric_ms=classification_ms,
        )
        return

    # O atacante não anuncia um device_id. Para testar clone, ele imita todos
    # os sinais do ativo pc-01 que a rede consegue observar.
    profile_label = "pc-01" if cell.variant in {"duplicate-identity", "sequential-clone"} else device.device_id
    profile = engine.profile(lab_fingerprint_tag(profile_label))
    observation = observation_for(profile)

    if cell.variant == "fingerprint-fast-path":
        established = engine.observe(observation, cell.new_port, t0_ns - _ns(20))
        fast = engine.fast_path(cell.new_port, observation.source_mac, t0_ns)
        result = {**established, **fast}
        fast_ms = bounded_jitter(rng, float(timings.get("fast_decision", 0.10)))
        _record_agentless_observation(record, observation, result, decision_ms=fast_ms, fast_path=True)
        if bool(fast.get("accepted")):
            _finish_success(record, bounded_jitter(rng, float(timings.get("fast_forward", 0.38))))
        else:
            _finish_failure(
                record,
                str(fast.get("failure_reason", "agentless_fast_path_rejected")),
                blocked=True,
                metric_name="security_decision_ms",
                metric_ms=fast_ms,
            )
        return

    if cell.variant == "duplicate-identity":
        initial = engine.observe(observation, int(cell.old_port or 1), t0_ns - _ns(2.0))
        if not bool(initial.get("accepted")):
            raise RuntimeError("pré-condição de clone simultâneo não foi aceita")
        result = engine.observe(observation, cell.new_port, t0_ns)
        _record_agentless_observation(record, observation, result, decision_ms=classification_ms)
        record["security_case"] = True
        record["security_blocked"] = not bool(result.get("accepted"))
        record["replay_attempts"] = 2
        record["replay_accepted"] = bool(result.get("accepted"))
        _finish_failure(
            record,
            str(result.get("failure_reason", "duplicate_identity_not_blocked")),
            blocked=not bool(result.get("accepted")),
            metric_name="security_decision_ms",
            metric_ms=classification_ms,
        )
        return

    if cell.variant == "sequential-clone":
        initial = engine.observe(observation, int(cell.old_port or 1), t0_ns - _ns(2.0))
        if not bool(initial.get("accepted")):
            raise RuntimeError("pré-condição de clone sequencial não foi aceita")
        record["revoked_sessions"] = engine.link_down(int(cell.old_port or 1), now_ns=t0_ns - _ns(1.0))
        record["p4_revocation_operations"] = list(engine.last_link_down_operations)
        result = engine.observe(observation, cell.new_port, t0_ns)
        _record_agentless_observation(record, observation, result, decision_ms=classification_ms, install_ns=install_ns)
        record["security_case"] = True
        record["false_acceptance"] = bool(result.get("accepted"))
        record["replay_attempts"] = 1
        record["replay_accepted"] = bool(result.get("accepted"))
        record["security_properties"] = [*record["security_properties"], "sequential_clone_residual_risk"]
        _finish_failure(
            record,
            "sequential_clone_fingerprint_accepted" if result.get("accepted") else str(result.get("failure_reason")),
            blocked=not bool(result.get("accepted")),
            metric_name="security_decision_ms",
            metric_ms=classification_ms,
        )
        return

    if cell.variant == "fingerprint-reattach" and cell.old_port is not None:
        initial = engine.observe(observation, cell.old_port, t0_ns - _ns(2.0))
        if not bool(initial.get("accepted")):
            raise RuntimeError("pré-condição de reattach agentless não foi aceita")
        record["revoked_sessions"] = engine.link_down(cell.old_port, now_ns=t0_ns - _ns(1.0))
        record["p4_revocation_operations"] = list(engine.last_link_down_operations)

    result = engine.observe(observation, cell.new_port, t0_ns)
    _record_agentless_observation(record, observation, result, decision_ms=classification_ms, install_ns=install_ns)
    if not bool(result.get("accepted")):
        _finish_failure(
            record,
            str(result.get("failure_reason", "fingerprint_rejected")),
            blocked=True,
            metric_name="security_decision_ms",
            metric_ms=classification_ms,
        )
        return
    duration_ms = (
        classification_ms
        + install_ns / 1_000_000
        + bounded_jitter(rng, float(timings.get("forward", 1.25)) + float(record["netem_ms"]))
    )
    _finish_success(record, duration_ms)


def _run_c3_v0(record: dict[str, object], cell: Cell, device: Device, engine: SecureIdentityEngine, config, rng) -> None:
    epoch = 1
    token = engine.issue_v0_token(device, epoch)
    first = engine.accept_v0(token, epoch, cell.new_port)
    record.update(
        {
            "token_epoch": epoch,
            "token_hash": "sha256:" + hashlib.sha256(token.encode("ascii")).hexdigest(),
            "auth_messages": 1,
            "control_bytes": 48,
            "control_plane_ops": ["identity_token_lookup"],
            "control_plane_op_count": 1,
            "table_entries": 1,
            "table_snapshot": {"key": f"(token,epoch={epoch})"},
            "p4runtime_path": "legacy-token-table",
            "security_properties": ["hmac_token", "epoch_only", "no_session_binding"],
        }
    )
    decision_ms = bounded_jitter(rng, _timing(config, "c3", "token_decision", 0.18))
    _set_decision(record, decision_ms)
    if cell.variant == "replay":
        replay = engine.accept_v0(token, epoch, cell.new_port + 1)
        record["security_case"] = True
        record["replay_attempts"] = 2
        record["replay_accepted"] = bool(replay.get("accepted"))
        record["false_acceptance"] = bool(replay.get("accepted"))
        _finish_failure(
            record,
            "token_replay_accepted" if replay.get("accepted") else "token_replay_blocked",
            blocked=not bool(replay.get("accepted")),
            metric_name="security_decision_ms",
            metric_ms=decision_ms,
        )
        return
    if not bool(first.get("accepted")):
        _finish_failure(record, str(first.get("failure_reason", "token_rejected")), blocked=True, metric_name="security_decision_ms", metric_ms=decision_ms)
        return
    record["security_case"] = True
    _finish_success(record, bounded_jitter(rng, _timing(config, "c3", "token_forward", 0.7)))


def _dispatch(
    record: dict[str, object],
    cell: Cell,
    devices,
    static_policy,
    nac,
    engine,
    agentless_engine,
    config,
    rng,
) -> None:
    device = devices[cell.device_id]
    if cell.kind == "c1":
        _run_c1(record, cell, device, static_policy, config, rng)
    elif cell.kind == "c2":
        _run_c2(record, cell, devices, nac, config, rng)
    elif cell.kind == "c3-v1":
        _run_c3_v1(record, cell, device, engine, config, rng)
    elif cell.kind == "c3-v0":
        _run_c3_v0(record, cell, device, engine, config, rng)
    elif cell.kind == "c3-agentless":
        _run_c3_agentless(record, cell, device, agentless_engine, config, rng)
    else:
        raise ValueError(f"tipo de célula desconhecido: {cell.kind}")


def run_matrix(
    *,
    blocks: int = 20,
    seed: int = 20260829,
    phase: str = "pilot",
    scenarios: Iterable[str] | None = None,
    experiments: Iterable[str] | None = None,
    output: Path | None = None,
    config_path: Path | None = None,
) -> tuple[Path, Path, list[dict[str, object]]]:
    """Executa a matriz e retorna JSONL, manifesto e registros em memória."""

    if blocks < 1:
        raise ValueError("blocks deve ser positivo")
    if phase not in {"pilot", "main"}:
        raise ValueError("phase deve ser pilot ou main")
    config = load_config(config_path)
    selected = select_cells(scenarios, experiments)
    devices = provision_devices(seed)
    agentless_profiles = profiles_from_devices(devices.values())
    p4_hashes = {scenario: _hash_or_missing(path) for scenario, path in P4_PATHS.items()}
    git_hash = controller_hash(PROJECT_ROOT)
    records: list[dict[str, object]] = []

    for block_id in range(1, blocks + 1):
        block_seed = seed + block_id * 104_729
        order = list(selected)
        block_rng = random.Random(block_seed)
        block_rng.shuffle(order)
        engine = SecureIdentityEngine(
            devices,
            session_ttl_ns=int(config.get("session_duration_min", 30)) * 60 * 1_000_000_000_000,
            nonce_factory=_nonce_factory(block_seed),
        )
        static_policy = StaticPortPolicy()
        nac = NacPolicy(devices.values())
        for index, cell in enumerate(order):
            device = devices[cell.device_id]
            record = _base_record(
                cell,
                device,
                block_id=block_id,
                block_seed=block_seed,
                phase=phase,
                order=index,
                config=config,
                p4_hash=p4_hashes[cell.scenario],
                git_hash=git_hash,
            )
            cell_rng = random.Random(block_seed + (index + 1) * 7_919)
            # Cada célula agentless contém sua própria pré-condição. Isolar o
            # motor evita que a ordem randomizada de outras células transforme
            # uma lease residual em conflito artificial.
            agentless_engine = AgentlessIdentityEngine(
                agentless_profiles,
                lease_ttl_ns=int(config.get("agentless_lease_ttl_s", 300)) * 1_000_000_000,
                movement_correlation_window_ns=int(config.get("agentless_movement_history_window_s", 86_400)) * 1_000_000_000,
                confidence_threshold=float(config.get("agentless_confidence_threshold", 0.80)),
                required_secondary_signals=int(config.get("agentless_required_secondary_signals", 2)),
            )
            _dispatch(record, cell, devices, static_policy, nac, engine, agentless_engine, config, cell_rng)
            validate_record(record)
            records.append(record)

    if output is None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        selection_tag = "-".join(sorted({cell.scenario for cell in selected})).lower().replace("-", "")
        output = PROJECT_ROOT / "resultados" / f"coleta_{phase}_{selection_tag}_b{blocks:03d}_s{seed}_{stamp}_{uuid.uuid4().hex[:8]}.jsonl"
    output = Path(output)
    manifest_path = output.with_suffix(".manifest.json")
    if output.exists() or manifest_path.exists():
        raise FileExistsError(f"coleta ou manifesto já existe: {output}")
    write_jsonl_atomic(records, output)
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "created_at_utc": utc_now(),
        "phase": phase,
        "seed": seed,
        "blocks": blocks,
        "record_count": len(records),
        "cells_per_block": len(selected),
        "cells": [asdict(cell) for cell in selected],
        "randomization": {
            "unit": "block",
            "same_devices_per_block": True,
            "shuffle_cells": True,
            "block_seed_formula": "seed + block_id * 104729",
        },
        "measurement": {
            "mode": config.get("measurement_mode"),
            "timestamp_domain": config.get("timestamp_domain"),
            "link_event_debounce_ms": config.get("link_event_debounce_ms"),
            "source": "common/matrix.py + common/simulators.py",
        },
        "p4_program_hashes": p4_hashes,
        "controller_git_hash": git_hash,
        "software_versions": software_versions(),
        "statistical_plan": config.get("statistics", {}),
        "config": config,
    }
    manifest["raw_sha256"] = sha256_file(output)
    write_json_atomic(manifest, manifest_path)
    return output, manifest_path, records


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Executa a matriz bloqueada SDD 1.2")
    parser.add_argument("--blocks", type=int, default=20)
    parser.add_argument("--seed", type=int, default=20260829)
    parser.add_argument("--phase", choices=("pilot", "main"), default="pilot")
    parser.add_argument(
        "--scenario",
        choices=("all", "C1", "C2", "C3", "C3-v0", "C3-v1", "C3-agentless"),
        default="all",
    )
    parser.add_argument("--experiment", action="append", help="restringe a E1, E2, ...")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--config", type=Path)
    args = parser.parse_args(argv)

    scenario_map = {
        "all": None,
        "C1": ["C1"],
        "C2": ["C2"],
        "C3": ["C3-v0", "C3-v1", "C3-agentless"],
        "C3-v0": ["C3-v0"],
        "C3-v1": ["C3-v1"],
        "C3-agentless": ["C3-agentless"],
    }
    output, manifest, records = run_matrix(
        blocks=args.blocks,
        seed=args.seed,
        phase=args.phase,
        scenarios=scenario_map[args.scenario],
        experiments=args.experiment,
        output=args.output,
        config_path=args.config,
    )
    print(json.dumps({"output": str(output), "manifest": str(manifest), "records": len(records)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
