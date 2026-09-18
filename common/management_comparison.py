"""Matriz comparativa de gestão: C3 × C2 (Juniper 802.1X/RADIUS).

O objetivo é comparar o mesmo enlace de acesso sob dois modelos de gestão:

* ``c3_agentless`` — a implementação P4 do repositório, com classificação por
  sinais observáveis e lease efêmera por porta/MAC;
* ``juniper_colorless_8021x_radius`` — referência semântica de Dynamic VLAN
  Assignment for Colorless Ports, baseada em 802.1X/RADIUS documentado pela
  Juniper.

Os tempos são parâmetros do fluxo lógico, não resultados de switch Juniper,
RADIUS, BMv2 ou ASIC. O comparativo mede também itens de gestão que não devem
ser confundidos com latência: mensagens de controle, pré-requisitos no endpoint,
trilha de auditoria e intervenção de operador.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Mapping, Sequence

from .agentless import AgentlessIdentityEngine, lab_fingerprint_tag, observation_for, profiles_from_devices
from .agentless_catalog import LabDevice, provision_lab_devices
from .juniper_colorless import JuniperColorlessRadiusModel
from .schema import controller_hash, sha256_file, software_versions, utc_now


PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = PROJECT_ROOT / "c3_agentless" / "management_comparison.json"
P4_SOURCE = PROJECT_ROOT / "c3_agentless" / "p4" / "c3_agentless.p4"
SCHEMA_VERSION = "management-comparison-v1"
SCENARIO = "management-comparison"

C3_VARIANT = "c3_agentless"
JUNIPER_VARIANT = "juniper_colorless_8021x_radius"
VARIANTS = (C3_VARIANT, JUNIPER_VARIANT)

# C2/C3 são os nomes arquiteturais expostos nos relatórios. As variantes
# técnicas preservam os identificadores de implementação nos JSONLs e hashes.
ARCHITECTURE_BY_VARIANT = {
    C3_VARIANT: "C3",
    JUNIPER_VARIANT: "C2",
}
ARCHITECTURE_LABEL_BY_VARIANT = {
    C3_VARIANT: "C3 · identidade observada (P4)",
    JUNIPER_VARIANT: "C2 · Juniper Colorless (802.1X/RADIUS)",
}


@dataclass(frozen=True)
class ManagementCell:
    """Um caso de gestão executado para ambas as abordagens."""

    experiment: str
    title: str
    focus: str


CELLS: tuple[ManagementCell, ...] = (
    ManagementCell("G01", "Reentrada em nova porta", "reentry_management"),
    ManagementCell("G02", "Clone simultâneo", "concurrent_clone_containment"),
    ManagementCell("G03", "Clone sequencial sem credencial", "sequential_clone_residual_risk"),
    ManagementCell("G04", "Revogação pós-incidente", "lifecycle_revocation"),
)


def _sha_or_missing(path: Path) -> str:
    return sha256_file(path) if path.exists() else "missing"


def _load_config(path: Path | None = None) -> dict[str, object]:
    selected = Path(path or CONFIG_PATH)
    with selected.open(encoding="utf-8") as source:
        config = json.load(source)
    if config.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"{selected}: schema_version incompatível")
    timings = config.get("reference_timing_ms")
    if not isinstance(timings, Mapping):
        raise ValueError(f"{selected}: reference_timing_ms ausente")
    for variant in VARIANTS:
        if not isinstance(timings.get(variant), Mapping):
            raise ValueError(f"{selected}: timing ausente para {variant}")
    return config


def _timing(config: Mapping[str, object], variant: str, key: str) -> float:
    values = config["reference_timing_ms"]
    if not isinstance(values, Mapping):
        raise ValueError("reference_timing_ms inválido")
    per_variant = values.get(variant)
    if not isinstance(per_variant, Mapping):
        raise ValueError(f"timing inválido para {variant}")
    try:
        value = float(per_variant[key])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"timing {variant}.{key} ausente ou inválido") from exc
    if value < 0:
        raise ValueError(f"timing {variant}.{key} não pode ser negativo")
    return value


def _access_ports(config: Mapping[str, object]) -> tuple[int, int]:
    """Lê as duas portas access sem permitir que o trunk vire alvo de reentrada."""

    topology = config.get("topology")
    if not isinstance(topology, Mapping):
        raise ValueError("topology inválida")
    try:
        source = int(topology["source_access_port"])
        target = int(topology["target_access_port"])
        trunk = int(topology["trunk_port"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("portas access/trunk ausentes ou inválidas na topology") from exc
    if min(source, target, trunk) <= 0 or len({source, target, trunk}) != 3:
        raise ValueError("as portas source, target e trunk devem ser positivas e distintas")
    return source, target


def _duration(config: Mapping[str, object], variant: str, keys: Iterable[str], rng: random.Random) -> float:
    """Soma etapas do modelo com jitter pequeno, estável e declarado."""

    total = 0.0
    for key in keys:
        base = _timing(config, variant, key)
        total += base * rng.uniform(0.97, 1.03)
    return round(total, 6)


def _new_run_id(phase: str, block: int, experiment: str, variant: str, seed: int) -> str:
    return f"{phase}-b{block:04d}-{experiment.lower()}-{variant}-{seed}-{uuid.uuid4().hex[:10]}"


def _record(
    *,
    cell: ManagementCell,
    variant: str,
    block_id: int,
    block_seed: int,
    order: int,
    phase: str,
    config: Mapping[str, object],
    p4_hash: str,
    source_hash: str,
) -> dict[str, object]:
    return {
        "schema_version": SCHEMA_VERSION,
        "run_id": _new_run_id(phase, block_id, cell.experiment, variant, block_seed),
        "observed_at_utc": utc_now(),
        "phase": phase,
        "scenario": SCENARIO,
        "variant": variant,
        "architecture": ARCHITECTURE_BY_VARIANT[variant],
        "architecture_label": ARCHITECTURE_LABEL_BY_VARIANT[variant],
        "baseline_kind": "implementation_reference" if variant == C3_VARIANT else "juniper_semantic_reference_model",
        "experiment": cell.experiment,
        "experiment_title": cell.title,
        "management_focus": cell.focus,
        "block_id": block_id,
        "block_seed": block_seed,
        "randomization_order": order,
        "metric_name": "",
        "metric_ms": 0.0,
        "workflow_time_ms": 0.0,
        "objective_achieved": False,
        "access_authorized": False,
        "access_blocked": False,
        "false_acceptance": False,
        "outcome": "",
        "failure_reason": None,
        "operator_actions_during_event": 0,
        "operator_actions_after_event": 0,
        "automated_control_steps": 0,
        "control_plane_messages": 0,
        "switch_policy_operations": 0,
        "endpoint_prerequisites": 0,
        "persistent_audit_records": 0,
        "identity_evidence": "",
        "clone_scope": "not_applicable",
        "containment_scope": "",
        "management_evidence": [],
        "security_assumptions": [],
        "topology": config.get("topology", {}),
        "measurement_mode": config.get("measurement_mode"),
        "timestamp_domain": config.get("timestamp_domain"),
        "p4_program_hash": p4_hash,
        "controller_git_hash": source_hash,
        "software_versions": software_versions(),
    }


def _finalize(
    record: dict[str, object],
    *,
    metric_name: str,
    duration_ms: float,
    objective_achieved: bool,
    access_authorized: bool,
    access_blocked: bool,
    false_acceptance: bool,
    outcome: str,
    failure_reason: str | None,
    operator_actions_during_event: int,
    operator_actions_after_event: int,
    automated_control_steps: int,
    control_plane_messages: int,
    switch_policy_operations: int,
    endpoint_prerequisites: int,
    persistent_audit_records: int,
    identity_evidence: str,
    clone_scope: str,
    containment_scope: str,
    management_evidence: Iterable[Mapping[str, object] | str],
    security_assumptions: Iterable[str],
) -> None:
    if duration_ms < 0:
        raise ValueError("métrica de gestão não pode ser negativa")
    record.update(
        {
            "metric_name": metric_name,
            "metric_ms": round(float(duration_ms), 6),
            "workflow_time_ms": round(float(duration_ms), 6),
            "objective_achieved": bool(objective_achieved),
            "access_authorized": bool(access_authorized),
            "access_blocked": bool(access_blocked),
            "false_acceptance": bool(false_acceptance),
            "outcome": outcome,
            "failure_reason": failure_reason,
            "operator_actions_during_event": int(operator_actions_during_event),
            "operator_actions_after_event": int(operator_actions_after_event),
            "automated_control_steps": int(automated_control_steps),
            "control_plane_messages": int(control_plane_messages),
            "switch_policy_operations": int(switch_policy_operations),
            "endpoint_prerequisites": int(endpoint_prerequisites),
            "persistent_audit_records": int(persistent_audit_records),
            "identity_evidence": identity_evidence,
            "clone_scope": clone_scope,
            "containment_scope": containment_scope,
            "management_evidence": [dict(item) if isinstance(item, Mapping) else str(item) for item in management_evidence],
            "security_assumptions": list(security_assumptions),
        }
    )


def validate_record(record: Mapping[str, object]) -> None:
    required = (
        "schema_version", "run_id", "scenario", "variant", "experiment", "block_id", "metric_ms",
        "objective_achieved", "access_authorized", "access_blocked", "false_acceptance", "outcome",
        "operator_actions_during_event", "automated_control_steps", "control_plane_messages",
        "switch_policy_operations", "endpoint_prerequisites", "persistent_audit_records",
    )
    missing = [field for field in required if field not in record]
    if missing:
        raise ValueError(f"registro de gestão sem campos: {missing}")
    if record["schema_version"] != SCHEMA_VERSION:
        raise ValueError("schema de gestão incompatível")
    if record["scenario"] != SCENARIO:
        raise ValueError("cenário de gestão inválido")
    if record["variant"] not in VARIANTS:
        raise ValueError("variant de gestão inválido")
    # Campos incluídos a partir da publicação C3 × C2. Mantemos a leitura de
    # JSONLs v1 anteriores possível, mas qualquer registro que os declare deve
    # manter o mapeamento arquitetural auditável.
    if "architecture" in record and record["architecture"] != ARCHITECTURE_BY_VARIANT[str(record["variant"])]:
        raise ValueError("architecture de gestão incompatível com variant")
    if "architecture_label" in record and record["architecture_label"] != ARCHITECTURE_LABEL_BY_VARIANT[str(record["variant"])]:
        raise ValueError("architecture_label de gestão incompatível com variant")
    if record["experiment"] not in {cell.experiment for cell in CELLS}:
        raise ValueError("experimento de gestão inválido")
    if not isinstance(record["block_id"], int) or int(record["block_id"]) < 1:
        raise ValueError("block_id inválido")
    if float(record["metric_ms"]) < 0:
        raise ValueError("metric_ms inválido")
    for field in ("objective_achieved", "access_authorized", "access_blocked", "false_acceptance"):
        if not isinstance(record[field], bool):
            raise ValueError(f"{field} deve ser bool")
    for field in (
        "operator_actions_during_event", "operator_actions_after_event", "automated_control_steps",
        "control_plane_messages", "switch_policy_operations", "endpoint_prerequisites", "persistent_audit_records",
    ):
        if not isinstance(record[field], int) or int(record[field]) < 0:
            raise ValueError(f"{field} deve ser inteiro não negativo")


def _write_jsonl_atomic(records: Iterable[Mapping[str, object]], destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        raise FileExistsError(f"resultado já existe: {destination}")
    temporary = destination.with_name(f".{destination.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("w", encoding="utf-8") as output:
            for item in records:
                validate_record(item)
                output.write(json.dumps(dict(item), ensure_ascii=False, sort_keys=True) + "\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, destination)
    finally:
        if temporary.exists():
            temporary.unlink()


def _write_json_atomic(value: Mapping[str, object], destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        raise FileExistsError(f"manifesto já existe: {destination}")
    temporary = destination.with_name(f".{destination.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("w", encoding="utf-8") as output:
            json.dump(dict(value), output, ensure_ascii=False, indent=2, sort_keys=True)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, destination)
    finally:
        if temporary.exists():
            temporary.unlink()


def _c3_engine(config: Mapping[str, object], devices: Mapping[str, LabDevice]) -> AgentlessIdentityEngine:
    values = config.get("c3_agentless", {})
    if not isinstance(values, Mapping):
        raise ValueError("bloco c3_agentless inválido")
    return AgentlessIdentityEngine(
        profiles_from_devices(devices.values()),
        lease_ttl_ns=300_000_000_000,
        movement_correlation_window_ns=86_400_000_000_000,
    )


def _run_c3(
    record: dict[str, object],
    cell: ManagementCell,
    config: Mapping[str, object],
    devices: Mapping[str, LabDevice],
    rng: random.Random,
    now_ns: int,
) -> None:
    engine = _c3_engine(config, devices)
    profile = engine.profile(lab_fingerprint_tag("pc-01"))
    observation = observation_for(profile)
    source_port, target_port = _access_ports(config)

    if cell.experiment == "G01":
        if not engine.observe(observation, source_port, now_ns - 2_000_000)["accepted"]:
            raise RuntimeError("pré-condição C3 de reentrada não autorizada")
        removed = engine.link_down(source_port, now_ns=now_ns - 1_000_000)
        moved = engine.observe(observation, target_port, now_ns)
        if removed != 1 or not moved["accepted"]:
            raise RuntimeError("reentrada C3 deveria reinstalar a lease")
        _finalize(
            record,
            metric_name="T_reentry_authorized_ms",
            duration_ms=_duration(config, C3_VARIANT, ("observation_ingest", "classification", "p4runtime_install", "forward_confirmation"), rng),
            objective_achieved=True,
            access_authorized=True,
            access_blocked=False,
            false_acceptance=False,
            outcome="authorized_reentry",
            failure_reason=None,
            operator_actions_during_event=0,
            operator_actions_after_event=0,
            automated_control_steps=3,
            control_plane_messages=2,
            switch_policy_operations=len(engine.last_link_down_operations) + len(moved["p4_operations"]),
            endpoint_prerequisites=0,
            persistent_audit_records=len(moved["history_events"]),
            identity_evidence="observed_network_signals_not_proof_of_possession",
            clone_scope="not_applicable",
            containment_scope="lease_revoked_on_link_down_then_reinstalled_on_new_port",
            management_evidence=[*engine.last_link_down_operations, *moved["history_events"]],
            security_assumptions=["Nenhuma credencial é enviada pelo endpoint.", "A reentrada é uma correlação de sinais observados."],
        )
        return

    if cell.experiment == "G02":
        first = engine.observe(observation, source_port, now_ns - 2_000_000)
        duplicate = engine.observe(observation, target_port, now_ns)
        if not first["accepted"] or duplicate["accepted"]:
            raise RuntimeError("clone simultâneo C3 deveria gerar bloqueio")
        _finalize(
            record,
            metric_name="T_clone_containment_ms",
            duration_ms=_duration(config, C3_VARIANT, ("observation_ingest", "classification", "conflict_containment", "p4runtime_delete"), rng),
            objective_achieved=True,
            access_authorized=False,
            access_blocked=True,
            false_acceptance=False,
            outcome="blocked_fail_closed",
            failure_reason=str(duplicate["failure_reason"]),
            operator_actions_during_event=0,
            operator_actions_after_event=1,
            automated_control_steps=3,
            control_plane_messages=2,
            switch_policy_operations=len(duplicate["p4_operations"]),
            endpoint_prerequisites=0,
            persistent_audit_records=len(duplicate["history_events"]),
            identity_evidence="observed_network_signals_not_proof_of_possession",
            clone_scope="same_observed_fingerprint_tag_on_two_active_ports",
            containment_scope="both_ports_fail_closed_pending_operator_review",
            management_evidence=[dict(duplicate["conflict"]), *duplicate["history_events"]],
            security_assumptions=["A contenção simultânea remove leases existentes e não programa a porta nova."],
        )
        return

    if cell.experiment == "G03":
        first = engine.observe(observation, source_port, now_ns - 2_000_000)
        engine.link_down(source_port, now_ns=now_ns - 1_000_000)
        clone = engine.observe(observation, target_port, now_ns)
        if not first["accepted"] or not clone["accepted"]:
            raise RuntimeError("o risco residual C3 deve permanecer explicitamente demonstrável")
        _finalize(
            record,
            metric_name="T_sequential_clone_decision_ms",
            duration_ms=_duration(config, C3_VARIANT, ("observation_ingest", "classification", "p4runtime_install"), rng),
            objective_achieved=False,
            access_authorized=True,
            access_blocked=False,
            false_acceptance=True,
            outcome="residual_false_acceptance",
            failure_reason="sequential_clone_observed_as_legitimate_move",
            operator_actions_during_event=0,
            operator_actions_after_event=1,
            automated_control_steps=3,
            control_plane_messages=2,
            switch_policy_operations=len(engine.last_link_down_operations) + len(clone["p4_operations"]),
            endpoint_prerequisites=0,
            persistent_audit_records=len(clone["history_events"]),
            identity_evidence="observed_network_signals_not_proof_of_possession",
            clone_scope="all_observed_signals_reproduced_after_link_down",
            containment_scope="not_contained_without_additional_signal_or_operator_review",
            management_evidence=[*clone["history_events"]],
            security_assumptions=["O C3 não distingue movimento legítimo de clone sequencial que reproduz todos os sinais observáveis."],
        )
        return

    if cell.experiment == "G04":
        first = engine.observe(observation, source_port, now_ns - 1_000_000)
        revoked = engine.revoke_profile(profile.fingerprint_tag, reason="operator_incident_revocation")
        if not first["accepted"] or int(revoked["removed_leases"]) != 1:
            raise RuntimeError("revogação C3 deveria remover a lease ativa")
        _finalize(
            record,
            metric_name="T_management_revocation_ms",
            duration_ms=_duration(config, C3_VARIANT, ("inventory_revocation", "p4runtime_delete"), rng),
            objective_achieved=True,
            access_authorized=False,
            access_blocked=True,
            false_acceptance=False,
            outcome="revoked",
            failure_reason=None,
            operator_actions_during_event=1,
            operator_actions_after_event=0,
            automated_control_steps=2,
            control_plane_messages=1,
            switch_policy_operations=len(revoked["p4_operations"]),
            endpoint_prerequisites=0,
            persistent_audit_records=1,
            identity_evidence="inventory_status_plus_observed_network_signals",
            clone_scope="not_applicable",
            containment_scope="inventory_status_change_removes_active_p4_lease",
            management_evidence=revoked["p4_operations"],
            security_assumptions=["A revogação depende de uma ação autorizada no inventário da controladora."],
        )
        return

    raise ValueError(f"experimento C3 desconhecido: {cell.experiment}")


def _run_juniper(
    record: dict[str, object],
    cell: ManagementCell,
    config: Mapping[str, object],
    devices: Mapping[str, LabDevice],
    rng: random.Random,
    now_ns: int,
) -> None:
    reference = config.get("juniper_reference", {})
    if not isinstance(reference, Mapping):
        raise ValueError("juniper_reference inválido")
    model = JuniperColorlessRadiusModel(
        {"pc-01@lab.example": 10},
        single_session_policy=str(reference.get("single_session_policy", "deny_new")),
    )
    device = devices["pc-01"]
    principal = "pc-01@lab.example"
    source_port, target_port = _access_ports(config)

    if cell.experiment == "G01":
        first = model.authenticate(principal=principal, port=source_port, source_mac=device.mac, now_ns=now_ns - 2_000_000, credential_valid=True)
        stopped = model.link_down(source_port, now_ns=now_ns - 1_000_000)
        moved = model.authenticate(principal=principal, port=target_port, source_mac=device.mac, now_ns=now_ns, credential_valid=True)
        if not first["accepted"] or not stopped or not moved["accepted"]:
            raise RuntimeError("reentrada RADIUS deveria gerar nova sessão autorizada")
        _finalize(
            record,
            metric_name="T_reentry_authorized_ms",
            duration_ms=_duration(config, JUNIPER_VARIANT, ("eapol_start", "eap_identity_exchange", "radius_access", "dynamic_vlan_apply", "accounting_start"), rng),
            objective_achieved=True,
            access_authorized=True,
            access_blocked=False,
            false_acceptance=False,
            outcome="authorized_reentry",
            failure_reason=None,
            operator_actions_during_event=0,
            operator_actions_after_event=0,
            automated_control_steps=3,
            control_plane_messages=len(moved["messages"]),
            switch_policy_operations=1,
            endpoint_prerequisites=2,
            persistent_audit_records=len(stopped) + len(moved["audit_events"]),
            identity_evidence="8021x_credential_validated_by_radius",
            clone_scope="not_applicable",
            containment_scope="new_8021x_session_dynamic_vlan_on_new_port",
            management_evidence=[*stopped, *moved["audit_events"], {"radius_attributes": moved["radius_attributes"]}],
            security_assumptions=["O endpoint possui supplicant e credencial válida.", "A VLAN devolvida pelo RADIUS existe no switch."],
        )
        return

    if cell.experiment == "G02":
        first = model.authenticate(principal=principal, port=source_port, source_mac=device.mac, now_ns=now_ns - 2_000_000, credential_valid=True)
        duplicate = model.authenticate(principal=principal, port=target_port, source_mac=device.mac, now_ns=now_ns, credential_valid=True)
        if not first["accepted"] or duplicate["accepted"]:
            raise RuntimeError("a política RADIUS deny_new deveria conter a sessão concorrente")
        _finalize(
            record,
            metric_name="T_clone_containment_ms",
            duration_ms=_duration(config, JUNIPER_VARIANT, ("eapol_start", "eap_identity_exchange", "radius_reject"), rng),
            objective_achieved=True,
            access_authorized=False,
            access_blocked=True,
            false_acceptance=False,
            outcome="blocked_new_session",
            failure_reason=str(duplicate["failure_reason"]),
            operator_actions_during_event=0,
            operator_actions_after_event=1,
            automated_control_steps=2,
            control_plane_messages=len(duplicate["messages"]),
            switch_policy_operations=0,
            endpoint_prerequisites=2,
            persistent_audit_records=len(duplicate["audit_events"]),
            identity_evidence="8021x_credential_validated_by_radius",
            clone_scope="same_radius_principal_on_two_active_ports",
            containment_scope="new_session_denied_existing_session_preserved",
            management_evidence=[*duplicate["audit_events"], {"existing_active_ports": duplicate["existing_sessions"]}],
            security_assumptions=[str(reference.get("single_session_policy_scope", "RADIUS single-session policy modeled"))],
        )
        return

    if cell.experiment == "G03":
        first = model.authenticate(principal=principal, port=source_port, source_mac=device.mac, now_ns=now_ns - 2_000_000, credential_valid=True)
        stopped = model.link_down(source_port, now_ns=now_ns - 1_000_000)
        clone = model.authenticate(principal=principal, port=target_port, source_mac=device.mac, now_ns=now_ns, credential_valid=False)
        if not first["accepted"] or clone["accepted"]:
            raise RuntimeError("clone L2 sem credencial 802.1X deveria ser rejeitado")
        _finalize(
            record,
            metric_name="T_sequential_clone_decision_ms",
            duration_ms=_duration(config, JUNIPER_VARIANT, ("eapol_start", "eap_identity_exchange", "radius_reject"), rng),
            objective_achieved=True,
            access_authorized=False,
            access_blocked=True,
            false_acceptance=False,
            outcome="blocked_without_valid_credential",
            failure_reason=str(clone["failure_reason"]),
            operator_actions_during_event=0,
            operator_actions_after_event=0,
            automated_control_steps=2,
            control_plane_messages=len(clone["messages"]),
            switch_policy_operations=0,
            endpoint_prerequisites=2,
            persistent_audit_records=len(stopped) + len(clone["audit_events"]),
            identity_evidence="8021x_credential_validated_by_radius",
            clone_scope="l2_signal_clone_without_valid_credential_after_link_down",
            containment_scope="pre_auth_port_gate_kept_closed",
            management_evidence=[*stopped, *clone["audit_events"]],
            security_assumptions=["Este caso não cobre roubo de credencial ou chave privada; esses materiais devem ser protegidos e revogados no AAA/PKI."],
        )
        return

    if cell.experiment == "G04":
        first = model.authenticate(principal=principal, port=source_port, source_mac=device.mac, now_ns=now_ns - 1_000_000, credential_valid=True)
        revoked = model.revoke_principal(principal, now_ns=now_ns)
        if not first["accepted"] or not revoked["removed_ports"]:
            raise RuntimeError("revogação RADIUS deveria terminar a sessão ativa")
        _finalize(
            record,
            metric_name="T_management_revocation_ms",
            duration_ms=_duration(config, JUNIPER_VARIANT, ("credential_revocation", "radius_disconnect"), rng),
            objective_achieved=True,
            access_authorized=False,
            access_blocked=True,
            false_acceptance=False,
            outcome="revoked",
            failure_reason=None,
            operator_actions_during_event=1,
            operator_actions_after_event=0,
            automated_control_steps=2,
            control_plane_messages=len(revoked["messages"]),
            switch_policy_operations=1,
            endpoint_prerequisites=2,
            persistent_audit_records=len(revoked["audit_events"]),
            identity_evidence="8021x_credential_validated_by_radius",
            clone_scope="not_applicable",
            containment_scope="aaa_revocation_plus_radius_disconnect",
            management_evidence=revoked["audit_events"],
            security_assumptions=["Disconnect/CoA depende de conectividade e segredo compartilhado entre AAA e switch."],
        )
        return

    raise ValueError(f"experimento Juniper desconhecido: {cell.experiment}")


def run_comparison(
    *,
    blocks: int = 30,
    seed: int = 20260917,
    phase: str = "main",
    experiments: Iterable[str] | None = None,
    output: Path | None = None,
    config_path: Path | None = None,
) -> tuple[Path, Path, list[dict[str, object]]]:
    """Executa G01--G04 para as duas abordagens e persiste JSONL auditável."""

    if blocks < 1:
        raise ValueError("blocks deve ser positivo")
    if phase not in {"pilot", "main"}:
        raise ValueError("phase deve ser pilot ou main")
    config = _load_config(config_path)
    requested = {str(item) for item in experiments or ()}
    selected = [cell for cell in CELLS if not requested or cell.experiment in requested]
    if not selected:
        raise ValueError("nenhum experimento de gestão selecionado")

    devices = provision_lab_devices(seed)
    p4_hash = _sha_or_missing(P4_SOURCE)
    source_hash = controller_hash(PROJECT_ROOT)
    records: list[dict[str, object]] = []
    for block_id in range(1, blocks + 1):
        block_seed = int(seed) + block_id * 104_729
        sequence = [(cell, variant) for cell in selected for variant in VARIANTS]
        random.Random(block_seed).shuffle(sequence)
        for order, (cell, variant) in enumerate(sequence):
            record = _record(
                cell=cell,
                variant=variant,
                block_id=block_id,
                block_seed=block_seed,
                order=order,
                phase=phase,
                config=config,
                p4_hash=p4_hash,
                source_hash=source_hash,
            )
            now_ns = 1_000_000_000_000 + block_id * 100_000_000_000 + order * 10_000_000
            rng = random.Random(block_seed + (order + 1) * 7_919)
            if variant == C3_VARIANT:
                _run_c3(record, cell, config, devices, rng, now_ns)
            else:
                _run_juniper(record, cell, config, devices, rng, now_ns)
            validate_record(record)
            records.append(record)

    if output is None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        output = PROJECT_ROOT / "resultados" / "gestao" / f"coleta_{phase}_g{blocks:03d}_s{seed}_{stamp}_{uuid.uuid4().hex[:8]}.jsonl"
    target = Path(output)
    manifest = target.with_suffix(".manifest.json")
    _write_jsonl_atomic(records, target)
    _write_json_atomic(
        {
            "schema_version": SCHEMA_VERSION,
            "created_at_utc": utc_now(),
            "scenario": SCENARIO,
            "phase": phase,
            "seed": seed,
            "blocks": blocks,
            "record_count": len(records),
            "variants": list(VARIANTS),
            "architectures": [ARCHITECTURE_BY_VARIANT[variant] for variant in VARIANTS],
            "architecture_labels": [ARCHITECTURE_LABEL_BY_VARIANT[variant] for variant in VARIANTS],
            "cells": [asdict(cell) for cell in selected],
            "randomization": {"unit": "block", "shuffle_cases_and_variants": True, "block_seed_formula": "seed + block_id * 104729"},
            "measurement": {
                "mode": config.get("measurement_mode"),
                "timestamp_domain": config.get("timestamp_domain"),
                "scope": "reference management workflow model; not a Junos, RADIUS, BMv2, P4Runtime, or hardware benchmark",
            },
            "config": config,
            "p4_program_hash": p4_hash,
            "controller_git_hash": source_hash,
            "raw_sha256": sha256_file(target),
            "software_versions": software_versions(),
        },
        manifest,
    )
    return target, manifest, records


def main(argv: Sequence[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Compara gestão C3 com C2 (Juniper Colorless 802.1X/RADIUS)")
    parser.add_argument("--blocks", type=int, default=30)
    parser.add_argument("--quick", action="store_true", help="equivale a cinco blocos")
    parser.add_argument("--seed", type=int, default=20260917)
    parser.add_argument("--phase", choices=("pilot", "main"), default="main")
    parser.add_argument("--experiment", choices=tuple(cell.experiment for cell in CELLS), action="append")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--config", type=Path)
    args = parser.parse_args(argv)
    raw, manifest, _ = run_comparison(
        blocks=5 if args.quick else args.blocks,
        seed=args.seed,
        phase=args.phase,
        experiments=args.experiment,
        output=args.output,
        config_path=args.config,
    )
    print(f"dados brutos: {raw}")
    print(f"manifesto: {manifest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
