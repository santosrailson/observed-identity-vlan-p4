"""Identidade agentless observada exclusivamente pela controladora.

Este módulo modela a variante ``C3-agentless``.  Nenhum ``asset_id`` ou
segredo é enviado pelo endpoint: a controladora correlaciona sinais de rede e
mantém o identificador canônico somente no seu inventário.  O resultado é uma
decisão de risco, *não* uma prova criptográfica de posse.

O contrato importante para o plano de dados é curto: depois de uma decisão
positiva, o controlador instala uma permissão efêmera por
``(ingress_port, source_mac)``.  Se a mesma identidade de inventário aparecer
ativa em duas portas, as permissões das duas portas são removidas e o ativo é
travado até revisão explícita do operador.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Iterable, Mapping

from .simulators import Device


QUARANTINE_VLAN = 999


def _normalized_text(value: str) -> str:
    return " ".join(str(value).strip().casefold().split())


def normalize_mac(value: str) -> str:
    """Normaliza um MAC sem aceitar valores ambíguos no inventário."""

    compact = str(value).replace(":", "").replace("-", "").lower()
    if len(compact) != 12 or any(char not in "0123456789abcdef" for char in compact):
        raise ValueError(f"MAC inválido: {value}")
    return ":".join(compact[index : index + 2] for index in range(0, 12, 2))


@dataclass(frozen=True)
class AssetProfile:
    """Perfil mantido no inventário da controladora, nunca no endpoint."""

    asset_id: str
    device_class: str
    vlan: int
    source_mac: str
    dhcp_fingerprint: str
    manufacturer: str
    traffic_profile: str

    def normalized(self) -> "AssetProfile":
        return AssetProfile(
            asset_id=self.asset_id,
            device_class=self.device_class,
            vlan=self.vlan,
            source_mac=normalize_mac(self.source_mac),
            dhcp_fingerprint=_normalized_text(self.dhcp_fingerprint),
            manufacturer=_normalized_text(self.manufacturer),
            traffic_profile=_normalized_text(self.traffic_profile),
        )


@dataclass(frozen=True)
class FingerprintObservation:
    """Sinais coletados na rede, sem agente ou campo de identidade do host."""

    source_mac: str
    dhcp_fingerprint: str
    manufacturer: str
    traffic_profile: str

    def normalized(self) -> "FingerprintObservation":
        return FingerprintObservation(
            source_mac=normalize_mac(self.source_mac),
            dhcp_fingerprint=_normalized_text(self.dhcp_fingerprint),
            manufacturer=_normalized_text(self.manufacturer),
            traffic_profile=_normalized_text(self.traffic_profile),
        )

    def digest(self) -> str:
        canonical = json.dumps(
            {
                "dhcp_fingerprint": self.dhcp_fingerprint,
                "manufacturer": self.manufacturer,
                "source_mac": self.source_mac,
                "traffic_profile": self.traffic_profile,
            },
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return "sha256:" + hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True)
class FingerprintMatch:
    asset_id: str | None
    confidence: float
    signal_matches: Mapping[str, bool]
    failure_reason: str | None


def profiles_from_devices(devices: Iterable[Device]) -> dict[str, AssetProfile]:
    """Constrói perfis de inventário de laboratório sem usar ``Kd``.

    Os fingerprints são deliberadamente simples e determinísticos para o
    testbed. Em implantação, DHCP, fabricante e telemetria devem ser coletados
    de fontes observadas (DHCP snooping, inventário e fluxo), não inferidos de
    uma chave ou de dados declarados pelo endpoint.
    """

    class_signals = {
        "pc": ("1,3,6,15,31,33,43,44,46,47,119,121,249,252", "corp-notebook", "interactive-office"),
        "iot": ("1,3,6,15,28,42,51,58,59", "lab-iot", "periodic-iot"),
    }
    profiles: dict[str, AssetProfile] = {}
    for device in devices:
        signals = class_signals.get(device.device_class)
        if signals is None:
            # O atacante propositalmente não é um ativo inscrito no inventário
            # agentless. Isso torna o caminho de quarentena demonstrável.
            continue
        dhcp_fingerprint, manufacturer, traffic_profile = signals
        profile = AssetProfile(
            asset_id=device.device_id,
            device_class=device.device_class,
            vlan=device.vlan,
            source_mac=device.mac,
            dhcp_fingerprint=dhcp_fingerprint,
            manufacturer=manufacturer,
            traffic_profile=traffic_profile,
        ).normalized()
        profiles[profile.asset_id] = profile
    return profiles


def observation_for(
    profile: AssetProfile,
    *,
    source_mac: str | None = None,
    dhcp_fingerprint: str | None = None,
    manufacturer: str | None = None,
    traffic_profile: str | None = None,
) -> FingerprintObservation:
    """Monta uma observação de teste; o ativo não fornece ``asset_id``."""

    return FingerprintObservation(
        source_mac=source_mac or profile.source_mac,
        dhcp_fingerprint=dhcp_fingerprint or profile.dhcp_fingerprint,
        manufacturer=manufacturer or profile.manufacturer,
        traffic_profile=traffic_profile or profile.traffic_profile,
    ).normalized()


class AgentlessIdentityEngine:
    """Decisão centralizada por fingerprint e contenção de identidade duplicada.

    O mecanismo bloqueia conflito de presença simultânea: se observações que
    correspondem ao mesmo ``asset_id`` aparecem em duas portas ativas, remove
    as duas leases e mantém o ativo em ``blocked_pending_review``.  Ele não
    tenta alegar que impede um clone sequencial, pois o ativo legítimo pode
    estar desligado quando o clone aparece.
    """

    WEIGHTS = {
        "mac": 0.45,
        "dhcp": 0.20,
        "manufacturer": 0.15,
        "traffic": 0.20,
    }

    def __init__(
        self,
        profiles: Mapping[str, AssetProfile],
        *,
        confidence_threshold: float = 0.80,
        required_secondary_signals: int = 2,
        lease_ttl_ns: int = 300_000_000_000,
        quarantine_vlan: int = QUARANTINE_VLAN,
    ) -> None:
        if not 0 < confidence_threshold <= 1:
            raise ValueError("confidence_threshold deve estar entre 0 e 1")
        if required_secondary_signals < 0:
            raise ValueError("required_secondary_signals não pode ser negativo")
        if lease_ttl_ns <= 0:
            raise ValueError("lease_ttl_ns deve ser positivo")
        self.profiles = {asset_id: profile.normalized() for asset_id, profile in profiles.items()}
        self.confidence_threshold = confidence_threshold
        self.required_secondary_signals = required_secondary_signals
        self.lease_ttl_ns = lease_ttl_ns
        self.quarantine_vlan = quarantine_vlan
        self.leases: dict[tuple[int, str], dict[str, object]] = {}
        self.conflicts: dict[str, dict[str, object]] = {}
        self._conflict_counter = 0
        self.last_link_down_operations: list[dict[str, object]] = []

    def profile(self, asset_id: str) -> AssetProfile:
        try:
            return self.profiles[asset_id]
        except KeyError as exc:
            raise KeyError(f"ativo agentless não inscrito: {asset_id}") from exc

    def classify(self, observation: FingerprintObservation) -> FingerprintMatch:
        observed = observation.normalized()
        candidates: list[tuple[float, AssetProfile, dict[str, bool]]] = []
        for profile in self.profiles.values():
            matches = {
                "mac": observed.source_mac == profile.source_mac,
                "dhcp": observed.dhcp_fingerprint == profile.dhcp_fingerprint,
                "manufacturer": observed.manufacturer == profile.manufacturer,
                "traffic": observed.traffic_profile == profile.traffic_profile,
            }
            confidence = round(sum(self.WEIGHTS[name] for name, matched in matches.items() if matched), 4)
            candidates.append((confidence, profile, matches))
        if not candidates:
            return FingerprintMatch(None, 0.0, {}, "inventory_empty")
        candidates.sort(key=lambda item: (-item[0], item[1].asset_id))
        confidence, profile, matches = candidates[0]
        secondary = sum(1 for name in ("dhcp", "manufacturer", "traffic") if matches[name])
        if confidence < self.confidence_threshold or secondary < self.required_secondary_signals:
            return FingerprintMatch(None, confidence, matches, "fingerprint_below_threshold")
        if len(candidates) > 1 and candidates[1][0] == confidence:
            return FingerprintMatch(None, confidence, matches, "ambiguous_fingerprint")
        return FingerprintMatch(profile.asset_id, confidence, matches, None)

    def _expire(self, now_ns: int) -> int:
        expired = 0
        for key, lease in list(self.leases.items()):
            if now_ns > int(lease["expires_ns"]):
                del self.leases[key]
                expired += 1
        return expired

    def _active_leases(self, asset_id: str) -> list[dict[str, object]]:
        return sorted(
            (lease.copy() for lease in self.leases.values() if lease["asset_id"] == asset_id),
            key=lambda lease: int(lease["port"]),
        )

    def active_ports(self, asset_id: str, now_ns: int | None = None) -> list[int]:
        if now_ns is not None:
            self._expire(now_ns)
        return [int(lease["port"]) for lease in self._active_leases(asset_id)]

    def _blocked_result(
        self,
        *,
        reason: str,
        observation: FingerprintObservation,
        match: FingerprintMatch,
        asset_id: str | None = None,
        ports: Iterable[int] = (),
        conflict: Mapping[str, object] | None = None,
    ) -> dict[str, object]:
        blocked_ports = sorted({int(port) for port in ports})
        return {
            "accepted": False,
            "action": "quarantine" if reason in {"fingerprint_below_threshold", "ambiguous_fingerprint", "inventory_empty"} else "drop",
            "asset_id": asset_id,
            "assigned_vlan": None,
            "recommended_quarantine_vlan": self.quarantine_vlan,
            "confidence": match.confidence,
            "signal_matches": dict(match.signal_matches),
            "fingerprint_digest": observation.digest(),
            "failure_reason": reason,
            "blocked_ports": blocked_ports,
            "conflict": dict(conflict or {}),
            "table_entries_removed": 0,
            # O motor não fala diretamente com o switch. Ele devolve a
            # intenção de controle para que o adaptador P4Runtime possa
            # aplicar a mesma decisão que aparece na trilha de auditoria.
            "p4_operations": [],
            "p4_enforcement": {
                "default_action": "drop",
                "ports_without_allow_lease": blocked_ports,
            },
        }

    def _declare_conflict(
        self,
        *,
        asset_id: str,
        observation: FingerprintObservation,
        match: FingerprintMatch,
        port: int,
        now_ns: int,
    ) -> dict[str, object]:
        existing = self._active_leases(asset_id)
        ports = sorted({port, *(int(lease["port"]) for lease in existing)})
        removed = 0
        for key, lease in list(self.leases.items()):
            if lease["asset_id"] == asset_id:
                del self.leases[key]
                removed += 1
        self._conflict_counter += 1
        conflict = {
            "conflict_id": f"collision-{asset_id}-{self._conflict_counter:04d}",
            "asset_id": asset_id,
            "ports": ports,
            "detected_ns": now_ns,
            "status": "blocked_pending_operator_review",
            "fingerprint_digest": observation.digest(),
            "evidence": {
                "active_leases_before_lockdown": [
                    {
                        "port": int(lease["port"]),
                        "source_mac": str(lease["source_mac"]),
                        "fingerprint_digest": str(lease["fingerprint_digest"]),
                    }
                    for lease in existing
                ],
                "new_observation_port": port,
            },
        }
        self.conflicts[asset_id] = conflict
        result = self._blocked_result(
            reason="duplicate_asset_active_on_multiple_ports",
            observation=observation,
            match=match,
            asset_id=asset_id,
            ports=ports,
            conflict=conflict,
        )
        result["table_entries_removed"] = removed
        result["p4_operations"] = [
            {
                "operation": "delete",
                "ingress_port": int(lease["port"]),
                "source_mac": str(lease["source_mac"]),
                "asset_id_server_side": asset_id,
                "reason": "duplicate_asset_active_on_multiple_ports",
            }
            for lease in existing
        ]
        result["p4_enforcement"] = {
            "default_action": "drop",
            "ports_without_allow_lease": ports,
            "removed_active_leases": removed,
            "new_port_not_programmed": port,
        }
        return result

    def observe(self, observation: FingerprintObservation, port: int, now_ns: int) -> dict[str, object]:
        """Classifica uma observação e cria ou recusa uma lease de acesso."""

        if port <= 0:
            raise ValueError("porta deve ser positiva")
        self._expire(now_ns)
        observed = observation.normalized()
        match = self.classify(observed)
        if match.asset_id is None:
            return self._blocked_result(
                reason=match.failure_reason or "fingerprint_rejected",
                observation=observed,
                match=match,
                ports=(port,),
            )
        asset_id = match.asset_id
        if asset_id in self.conflicts:
            conflict = self.conflicts[asset_id]
            return self._blocked_result(
                reason="asset_conflict_lockdown",
                observation=observed,
                match=match,
                asset_id=asset_id,
                ports=conflict.get("ports", (port,)),
                conflict=conflict,
            )

        key = (port, observed.source_mac)
        active = self._active_leases(asset_id)
        other_ports = [lease for lease in active if int(lease["port"]) != port]
        if other_ports:
            return self._declare_conflict(
                asset_id=asset_id,
                observation=observed,
                match=match,
                port=port,
                now_ns=now_ns,
            )

        profile = self.profile(asset_id)
        self.leases[key] = {
            "asset_id": asset_id,
            "port": port,
            "source_mac": observed.source_mac,
            "vlan": profile.vlan,
            "created_ns": now_ns,
            "expires_ns": now_ns + self.lease_ttl_ns,
            "fingerprint_digest": observed.digest(),
        }
        return {
            "accepted": True,
            "action": "allow",
            "asset_id": asset_id,
            "assigned_vlan": profile.vlan,
            "recommended_quarantine_vlan": None,
            "confidence": match.confidence,
            "signal_matches": dict(match.signal_matches),
            "fingerprint_digest": observed.digest(),
            "failure_reason": None,
            "blocked_ports": [],
            "conflict": {},
            "table_entries_removed": 0,
            "p4_key": {"ingress_port": port, "source_mac": observed.source_mac},
            "p4_operations": [
                {
                    "operation": "upsert",
                    "ingress_port": port,
                    "source_mac": observed.source_mac,
                    "asset_id_server_side": asset_id,
                    "vlan": profile.vlan,
                }
            ],
            "p4_enforcement": {
                "default_action": "drop",
                "ports_with_allow_lease": [port],
            },
        }

    def fast_path(self, port: int, source_mac: str, now_ns: int) -> dict[str, object]:
        """Representa o match P4 efêmero após a decisão do controlador."""

        self._expire(now_ns)
        key = (port, normalize_mac(source_mac))
        lease = self.leases.get(key)
        if lease is None:
            return {"accepted": False, "failure_reason": "agentless_lease_not_found"}
        return {
            "accepted": True,
            "failure_reason": None,
            "asset_id": lease["asset_id"],
            "assigned_vlan": lease["vlan"],
            "p4_operations": [],
            "p4_enforcement": {"lookup": "matched_active_lease"},
        }

    def link_down(self, port: int) -> int:
        """Revoga leases da porta ao observar perda de carrier."""

        removed = 0
        self.last_link_down_operations = []
        for key, lease in list(self.leases.items()):
            if int(lease["port"]) == port:
                self.last_link_down_operations.append(
                    {
                        "operation": "delete",
                        "ingress_port": int(lease["port"]),
                        "source_mac": str(lease["source_mac"]),
                        "asset_id_server_side": str(lease["asset_id"]),
                        "reason": "link_down_revocation",
                    }
                )
                del self.leases[key]
                removed += 1
        return removed

    def resolve_conflict(self, asset_id: str) -> dict[str, object]:
        """Encerra o lock após revisão; uma nova observação ainda é exigida."""

        conflict = self.conflicts.pop(asset_id, None)
        if conflict is None:
            return {"resolved": False, "failure_reason": "unknown_conflict"}
        return {
            "resolved": True,
            "asset_id": asset_id,
            "ports": conflict["ports"],
            "required_next_step": "collect_new_observation_before_reallow",
        }

    def conflict_report(self) -> list[dict[str, object]]:
        """Retorna evidência serializável para alerta, SIEM ou relatório."""

        return [self.conflicts[key].copy() for key in sorted(self.conflicts)]
