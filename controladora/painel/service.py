"""Camada de aplicação do painel da controladora.

O navegador nunca conversa com SQLite ou P4Runtime diretamente. Esta camada
orquestra o inventário persistente, o motor de identidade e a visão segura do
plano de dados. As leases permanecem efêmeras por projeto: após reinício da
controladora, uma nova observação deve classificá-las novamente antes de uma
regra voltar ao switch.
"""

from __future__ import annotations

import socket
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Mapping

from controladora.motor import (
    ObservedIdentityEngine,
    FingerprintObservation,
    FingerprintProfile,
    LAB_FINGERPRINT_TAG_KEY,
    HALF_LIFE_NS,
    MINIMUM_HISTORY_NS,
    PROBATION_NS,
    profiles_from_devices,
)
from controladora.laboratorio import provision_lab_devices
from .remoto import RemoteEngine
from controladora.inventario import (
    InventoryError,
    SQLiteIdentityStore,
    load_server_key_from_environment,
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATABASE = PROJECT_ROOT / "state" / "controladora.sqlite3"
DEFAULT_P4INFO = PROJECT_ROOT / "p4" / "build" / "identidade_observada.p4info.txt"
DEFAULT_DEVICE_CONFIG = PROJECT_ROOT / "p4" / "build" / "identidade_observada.json"
SIMULATOR_ACCESS_PORTS = tuple(range(1, 25))
SIMULATOR_TRUNK_PORTS = (25, 26)


@dataclass(frozen=True)
class ControllerSettings:
    """Configuração não sensível do processo da controladora web."""

    database_path: Path = DEFAULT_DATABASE
    server_key_environment: str = "CONTROLADORA_SERVER_KEY"
    lease_ttl_s: int = 300
    minimum_history_s: int = MINIMUM_HISTORY_NS // 1_000_000_000
    probation_s: int = PROBATION_NS // 1_000_000_000
    half_life_s: int = HALF_LIFE_NS // 1_000_000_000
    p4runtime_address: str = "127.0.0.1:9559"
    p4info_path: Path = DEFAULT_P4INFO
    device_config_path: Path = DEFAULT_DEVICE_CONFIG
    bootstrap_demo_inventory: bool = False
    demo_inventory_seed: int = 20260829
    # Endereço do serviço que escreve no switch. Sem ele, o painel usa o próprio
    # motor e o switch virtual.
    controller_address: str | None = None

    def normalized(self) -> "ControllerSettings":
        if self.lease_ttl_s <= 0:
            raise ValueError("lease_ttl_s deve ser positivo")
        if min(self.minimum_history_s, self.probation_s, self.half_life_s) <= 0:
            raise ValueError("os tempos do histórico devem ser positivos")
        if not str(self.server_key_environment).strip():
            raise ValueError("server_key_environment não pode ser vazio")
        return ControllerSettings(
            database_path=Path(self.database_path).expanduser(),
            server_key_environment=str(self.server_key_environment).strip(),
            lease_ttl_s=int(self.lease_ttl_s),
            minimum_history_s=int(self.minimum_history_s),
            probation_s=int(self.probation_s),
            half_life_s=int(self.half_life_s),
            p4runtime_address=str(self.p4runtime_address).strip(),
            p4info_path=Path(self.p4info_path).expanduser(),
            device_config_path=Path(self.device_config_path).expanduser(),
            bootstrap_demo_inventory=bool(self.bootstrap_demo_inventory),
            demo_inventory_seed=int(self.demo_inventory_seed),
            controller_address=str(self.controller_address).strip() if self.controller_address else None,
        )


class ControllerService:
    """Fachada segura entre a API web e a lógica de controle existente."""

    def __init__(self, settings: ControllerSettings) -> None:
        self.settings = settings.normalized()
        self._lock = threading.RLock()
        self._started_at_monotonic_ns = time.monotonic_ns()
        self._store = SQLiteIdentityStore(self.settings.database_path)
        if self.settings.bootstrap_demo_inventory:
            self._bootstrap_demo_inventory()
        self._remote = (
            RemoteEngine(self._parse_runtime_address(self.settings.controller_address)) if self.settings.controller_address else None
        )
        self._engine = self._remote or self._new_engine()
        # O simulador representa cabos conectados. IDs pendentes ficam apenas
        # em memória porque, após reinício da controladora, a própria simulação
        # deve ser reobservada antes de reinstalar regras P4.
        self._simulator_pending_observations: set[str] = set()

    @property
    def store(self) -> SQLiteIdentityStore:
        return self._store

    @property
    def connected(self) -> bool:
        """Diz se as decisões do painel chegam a um switch."""

        return self._remote is not None

    def _require_simulation(self) -> None:
        if self.connected:
            raise InventoryError("com o switch ligado, conexões e quedas de enlace vêm dele, não do painel")

    def _activate(self, profile: FingerprintProfile) -> None:
        if self._remote is not None:
            self._remote.reload_profiles()
        else:
            self._engine.profiles[profile.fingerprint_tag] = profile

    def _new_engine(self) -> ObservedIdentityEngine:
        return ObservedIdentityEngine(
            identity_store=self._store,
            lease_ttl_ns=self.settings.lease_ttl_s * 1_000_000_000,
            minimum_history_ns=self.settings.minimum_history_s * 1_000_000_000,
            probation_ns=self.settings.probation_s * 1_000_000_000,
            half_life_ns=self.settings.half_life_s * 1_000_000_000,
        )

    def _bootstrap_demo_inventory(self) -> None:
        devices = provision_lab_devices(self.settings.demo_inventory_seed)
        self._store.bootstrap_profiles(profiles_from_devices(devices.values()).values())

    def _server_key_for_enrollment(self) -> bytes:
        """Obtém o segredo real ou a chave didática, exclusivamente em demo."""

        try:
            return load_server_key_from_environment(self.settings.server_key_environment)
        except InventoryError:
            if self.settings.bootstrap_demo_inventory:
                return LAB_FINGERPRINT_TAG_KEY
            raise

    @staticmethod
    def _short_tag(value: object) -> str | None:
        if not isinstance(value, str) or not value:
            return None
        if len(value) <= 22:
            return value
        return f"{value[:13]}…{value[-8:]}"

    @staticmethod
    def _relative_path(path: Path) -> str:
        try:
            return path.resolve().relative_to(PROJECT_ROOT.resolve()).as_posix()
        except (OSError, ValueError):
            return path.name

    @staticmethod
    def _status_label(status: str) -> str:
        labels = {
            "approved": "Aprovado",
            "suspended": "Suspenso",
            "revoked": "Revogado",
        }
        return labels.get(status, status)

    @staticmethod
    def _parse_runtime_address(address: str) -> tuple[str, int]:
        host, separator, port_text = str(address).strip().rpartition(":")
        if not separator:
            raise ValueError("endereço P4Runtime deve seguir host:porta")
        host = host.strip().strip("[]") or "127.0.0.1"
        port = int(port_text)
        if not 1 <= port <= 65535:
            raise ValueError("porta P4Runtime deve estar entre 1 e 65535")
        return host, port

    def _p4runtime_status(self) -> dict[str, object]:
        compiled = self.settings.p4info_path.is_file() and self.settings.device_config_path.is_file()
        status: dict[str, object] = {
            "address": self.settings.p4runtime_address,
            "compiled_pipeline": compiled,
            "p4info": self._relative_path(self.settings.p4info_path),
            "device_config": self._relative_path(self.settings.device_config_path),
            "connection": "unavailable",
            "label": "P4Runtime indisponível",
            "detail": "O painel mantém o plano de aplicação; inicie BMv2/simple_switch_grpc para conectar.",
        }
        try:
            host, port = self._parse_runtime_address(self.settings.p4runtime_address)
            with socket.create_connection((host, port), timeout=0.15):
                status.update(
                    {
                        "connection": "reachable",
                        "label": "P4Runtime alcançável",
                        "detail": "O endpoint gRPC respondeu; a aplicação de regras continua sob controle do backend.",
                    }
                )
        except (OSError, ValueError):
            pass
        if not compiled:
            status["detail"] = "Pipeline P4 ainda não compilado. Execute a compilação antes de aplicar regras no switch."
        return status

    @staticmethod
    def _lease_public(lease: Mapping[str, object], now_ns: int) -> dict[str, object]:
        expires_ns = int(lease["expires_ns"])
        link_bound = bool(lease.get("link_bound", False))
        ttl_seconds = None if link_bound else max(0, round((expires_ns - now_ns) / 1_000_000_000))
        tag = str(lease["fingerprint_tag"])
        return {
            "fingerprint_tag": tag,
            "fingerprint_tag_short": ControllerService._short_tag(tag),
            "port": int(lease["port"]),
            "source_mac": str(lease["source_mac"]),
            "vlan": int(lease["vlan"]),
            "access": str(lease["access"]),
            "yields_to": lease.get("yields_to"),
            "connected_at_utc": str(lease["connected_at_utc"]),
            "ttl_seconds": ttl_seconds,
            "state": "active" if link_bound or ttl_seconds > 0 else "expired",
            "retention": "link_down" if link_bound else "ttl",
            "p4_match": {
                "ingress_port": int(lease["port"]),
                "source_mac": str(lease["source_mac"]),
            },
        }

    def _active_leases(self, now_ns: int | None = None) -> list[dict[str, object]]:
        current = now_ns if now_ns is not None else time.monotonic_ns()
        return [self._lease_public(lease, current) for lease in self._engine.lease_report(now_ns=current)]

    @staticmethod
    def _event_public(event: Mapping[str, object]) -> dict[str, object]:
        copied = dict(event)
        tag = copied.get("fingerprint_tag")
        if isinstance(tag, str):
            copied["fingerprint_tag_short"] = ControllerService._short_tag(tag)
        tags = copied.get("fingerprint_tags")
        if isinstance(tags, list):
            copied["fingerprint_tags_short"] = [ControllerService._short_tag(tag) for tag in tags]
        return copied

    @staticmethod
    def _conflict_public(conflict: Mapping[str, object]) -> dict[str, object]:
        copied = dict(conflict)
        tag = copied.get("fingerprint_tag")
        if isinstance(tag, str):
            copied["fingerprint_tag_short"] = ControllerService._short_tag(tag)
        tags = copied.get("fingerprint_tags")
        if isinstance(tags, list):
            copied["fingerprint_tags_short"] = [ControllerService._short_tag(tag) for tag in tags]
        return copied

    @staticmethod
    def _pending_public(observation: Mapping[str, object]) -> dict[str, object]:
        """Exibe a evidência necessária ao operador, sem dados privados."""

        return {
            "pending_observation_id": str(observation["pending_observation_id"]),
            "status": str(observation["status"]),
            "port": int(observation["ingress_port"]),
            "source_mac": str(observation["source_mac"]),
            "dhcp_fingerprint": str(observation["dhcp_fingerprint"]),
            "manufacturer": str(observation["manufacturer"]),
            "traffic_profile": str(observation["traffic_profile"]),
            "reason": str(observation["reason"]),
            "confidence": float(observation["confidence"]),
            "first_observed_at_utc": str(observation["first_observed_at_utc"]),
            "last_observed_at_utc": str(observation["last_observed_at_utc"]),
            "repeat_count": int(observation.get("repeat_count", 1)),
        }

    def _pending_observations(self) -> list[dict[str, object]]:
        known = {profile.source_mac for profile in self._store.load_profiles(include_inactive=True).values()}
        return [
            # O operador precisa saber que o MAC já é de um ativo: pode ser um
            # clone parcial ou o próprio ativo depois de uma atualização.
            {**self._pending_public(item), "known_mac": str(item["source_mac"]) in known}
            for item in self._store.list_pending_observations()
        ]

    def _remember_simulator_pending(self, decision: Mapping[str, object]) -> None:
        """Marca uma descoberta do painel físico para aprová-la com vínculo de enlace."""

        pending = decision.get("pending_observation")
        if not isinstance(pending, Mapping):
            return
        pending_id = str(pending.get("pending_observation_id", "")).strip()
        if pending_id:
            self._simulator_pending_observations.add(pending_id)

    def _profiles(self) -> list[dict[str, object]]:
        leases = self._active_leases()
        active_by_tag: dict[str, list[dict[str, object]]] = {}
        for lease in leases:
            active_by_tag.setdefault(str(lease["fingerprint_tag"]), []).append(lease)
        profiles: list[dict[str, object]] = []
        for row in self._store.list_profile_summaries():
            tag = str(row["fingerprint_tag"])
            active = active_by_tag.get(tag, [])
            profiles.append(
                {
                    **row,
                    "fingerprint_tag_short": self._short_tag(tag),
                    "status_label": self._status_label(str(row["status"])),
                    "active_leases": len(active),
                    "active_ports": [int(item["port"]) for item in active],
                }
            )
        return profiles

    @staticmethod
    def _stats(
        profiles: Iterable[Mapping[str, object]],
        leases: Iterable[Mapping[str, object]],
        conflicts: Iterable[Mapping[str, object]],
        pending_observations: Iterable[Mapping[str, object]],
    ) -> dict[str, int]:
        profile_rows = list(profiles)
        lease_rows = list(leases)
        conflict_rows = list(conflicts)
        pending_rows = list(pending_observations)
        return {
            "approved_assets": sum(1 for profile in profile_rows if profile.get("status") == "approved"),
            "total_assets": len(profile_rows),
            "active_leases": len(lease_rows),
            "blocked_conflicts": len(conflict_rows),
            "pending_approval": len(pending_rows),
            "quarantine_vlan": 999,
        }

    def dashboard(self) -> dict[str, object]:
        with self._lock:
            leases = self._active_leases()
            profiles = self._profiles()
            conflicts = [self._conflict_public(item) for item in self._engine.conflict_report()]
            pending_observations = self._pending_observations()
            history = [self._event_public(item) for item in self._engine.history_report()][-8:]
            history.reverse()
            simulator = self._simulator_state_locked()
            return {
                "project_title": "Segmentação de VLANs por Identidade Observada em P4",
                "started_seconds_ago": round((time.monotonic_ns() - self._started_at_monotonic_ns) / 1_000_000_000),
                "stats": self._stats(profiles, leases, conflicts, pending_observations),
                "profiles": profiles,
                "leases": leases,
                "conflicts": conflicts,
                "pending_observations": pending_observations,
                "history": history,
                "simulator": {
                    "switch": simulator["switch"],
                    "summary": simulator["summary"],
                },
                "connected": self.connected,
                "p4runtime": self._p4runtime_status(),
                "controller": {
                    "inventory": self._relative_path(self._store.path),
                    "lease_ttl_seconds": self.settings.lease_ttl_s,
                    "endpoint_credentials_required": False,
                    "history_scope": "conexões, mudanças de porta, acessos provisórios, clones recusados, colisões e suas resoluções",
                    "p4_enforcement": "leases aplicadas no switch pelo serviço da controladora"
                    if self.connected
                    else "demonstração: o painel não escreve no switch",
                },
            }

    def inventory(self) -> dict[str, object]:
        with self._lock:
            return {"profiles": self._profiles(), "inventory": self._relative_path(self._store.path)}

    def leases(self) -> dict[str, object]:
        with self._lock:
            return {"leases": self._active_leases(), "lease_ttl_seconds": self.settings.lease_ttl_s}

    def events(self) -> dict[str, object]:
        with self._lock:
            return {
                "conflicts": [self._conflict_public(item) for item in self._engine.conflict_report()],
                "history": [self._event_public(item) for item in reversed(self._engine.history_report())],
                "connections": [self._event_public(item) for item in self._engine.connection_report()],
            }

    def pending_observations(self) -> dict[str, object]:
        with self._lock:
            return {"pending_observations": self._pending_observations(), "quarantine_vlan": 999}

    @staticmethod
    def _simulator_access_port(port: int) -> int:
        """Valida uma porta de endpoint no switch virtual de laboratório."""

        candidate = int(port)
        if candidate not in SIMULATOR_ACCESS_PORTS:
            first, last = SIMULATOR_ACCESS_PORTS[0], SIMULATOR_ACCESS_PORTS[-1]
            raise ValueError(f"o simulador aceita endpoints somente nas portas p{first} a p{last}")
        return candidate

    def _simulator_state_locked(self) -> dict[str, object]:
        """Monta a visão física a partir da fonte de verdade da controladora.

        Não existe um segundo banco de "conexões virtuais": uma porta ocupada
        é sempre uma lease ativa ou uma observação ainda em quarentena. As
        leases criadas pelo simulador são vinculadas ao enlace: permanecem
        visíveis até um link-down explícito ou uma colisão de identidade.
        """

        access_ports = tuple(self._remote.call("report")["access_ports"]) if self._remote is not None else SIMULATOR_ACCESS_PORTS
        now_ns = time.monotonic_ns()
        leases = self._active_leases(now_ns=now_ns)
        summaries = {
            str(profile["fingerprint_tag"]): profile
            for profile in self._store.list_profile_summaries()
        }
        pending = self._pending_observations()
        connections: dict[int, dict[str, object]] = {}
        active_by_tag: dict[str, list[int]] = {}
        for lease in leases:
            active_by_tag.setdefault(str(lease["fingerprint_tag"]), []).append(int(lease["port"]))

        for lease in leases:
            port = int(lease["port"])
            if port not in access_ports:
                continue
            summary = summaries.get(str(lease["fingerprint_tag"]), {})
            connections[port] = {
                "kind": "lease",
                "state_label": "lease ativa",
                "port": port,
                "source_mac": str(lease["source_mac"]),
                "device_class": str(summary.get("device_class", "ativo aprovado")),
                "vlan": int(lease["vlan"]),
                "fingerprint_tag": str(lease["fingerprint_tag"]),
                "fingerprint_tag_short": str(lease["fingerprint_tag_short"]),
                "connected_at_utc": str(lease["connected_at_utc"]),
                "ttl_seconds": lease["ttl_seconds"],
                "retention": str(lease["retention"]),
            }

        for observation in pending:
            port = int(observation["port"])
            if port not in access_ports or port in connections:
                continue
            connections[port] = {
                "kind": "pending",
                "state_label": "aguardando aprovação",
                "port": port,
                "source_mac": str(observation["source_mac"]),
                "dhcp_fingerprint": str(observation["dhcp_fingerprint"]),
                "manufacturer": str(observation["manufacturer"]),
                "traffic_profile": str(observation["traffic_profile"]),
                "pending_observation_id": str(observation["pending_observation_id"]),
                "first_observed_at_utc": str(observation["first_observed_at_utc"]),
                "repeat_count": int(observation.get("repeat_count", 1)),
            }

        for conflict in self._engine.conflict_report():
            ports_in_conflict = [int(port) for port in conflict.get("ports", [])]
            for port in ports_in_conflict:
                if port not in access_ports:
                    continue
                connections[port] = {
                    "kind": "blocked",
                    "state_label": "bloqueio por possível clone",
                    "port": port,
                    "conflict_id": str(conflict["conflict_id"]),
                    "conflict_type": str(conflict["conflict_type"]),
                    "source_macs": [str(mac) for mac in conflict.get("source_macs", [])],
                    "detected_at_utc": str(conflict["detected_at_utc"]),
                }

        ports = [
            {
                "port": port,
                "role": "access",
                "state": "free" if port not in connections else str(connections[port]["kind"]),
                "connection": connections.get(port),
            }
            for port in access_ports
        ]
        known_profiles = []
        for profile in self._store.load_profiles().values():
            known_profiles.append(
                {
                    "fingerprint_tag": profile.fingerprint_tag,
                    "fingerprint_tag_short": self._short_tag(profile.fingerprint_tag),
                    "device_class": profile.device_class,
                    "vlan": profile.vlan,
                    "source_mac": profile.source_mac,
                    "dhcp_fingerprint": profile.dhcp_fingerprint,
                    "manufacturer": profile.manufacturer,
                    "traffic_profile": profile.traffic_profile,
                    "active_ports": sorted(active_by_tag.get(profile.fingerprint_tag, [])),
                }
            )
        return {
            "switch": {
                "name": "SW-P4-EDGE-01",
                "model": "Switch P4 virtual de acesso",
                "access_ports": list(access_ports),
                "trunk_ports": [
                    {"port": SIMULATOR_TRUNK_PORTS[0], "label": "Uplink firewall / VLANs"},
                    {"port": SIMULATOR_TRUNK_PORTS[1], "label": "Downlink rede gerenciável"},
                ],
            },
            "ports": ports,
            "known_profiles": known_profiles,
            "summary": {
                "active_leases": sum(1 for item in ports if item["state"] == "lease"),
                "pending_approval": sum(1 for item in ports if item["state"] == "pending"),
                "blocked_ports": sum(1 for item in ports if item["state"] == "blocked"),
                "free_ports": sum(1 for item in ports if item["state"] == "free"),
            },
        }

    def simulator_state(self) -> dict[str, object]:
        """Retorna o switch virtual para a interface de laboratório."""

        with self._lock:
            return self._simulator_state_locked()

    def simulator_connect(
        self,
        *,
        port: int,
        source_mac: str,
        dhcp_fingerprint: str,
        manufacturer: str,
        traffic_profile: str,
    ) -> dict[str, object]:
        """Conecta uma identidade à porta virtual e notifica a controladora."""

        with self._lock:
            self._require_simulation()
            target_port = self._simulator_access_port(port)
            target = next(item for item in self._simulator_state_locked()["ports"] if item["port"] == target_port)
            if target["state"] != "free":
                raise InventoryError(f"porta p{target_port} já está ocupada; mova ou desconecte o dispositivo atual")
            decision = self.observe(
                port=target_port,
                source_mac=source_mac,
                dhcp_fingerprint=dhcp_fingerprint,
                manufacturer=manufacturer,
                traffic_profile=traffic_profile,
                link_bound=True,
            )
            self._remember_simulator_pending(decision)
            return {
                **decision,
                "simulator_operation": "connect",
                "port": target_port,
                "switch": self._simulator_state_locked(),
            }

    def simulator_disconnect(self, *, port: int) -> dict[str, object]:
        """Representa a retirada física de um cabo na porta virtual."""

        with self._lock:
            self._require_simulation()
            source_port = self._simulator_access_port(port)
            source = next(item for item in self._simulator_state_locked()["ports"] if item["port"] == source_port)
            connection = source.get("connection")
            if source["state"] == "free" or not isinstance(connection, Mapping):
                raise InventoryError(f"não há dispositivo conectado na porta p{source_port}")
            if connection["kind"] == "blocked":
                raise InventoryError("a porta está bloqueada por colisão; revise o evento na controladora antes de operar")
            if connection["kind"] == "pending":
                dismissed = self._store.resolve_pending_observation(
                    str(connection["pending_observation_id"]),
                    status="dismissed",
                )
                if not dismissed:
                    raise InventoryError("a observação pendente não pôde ser encerrada")
                self._simulator_pending_observations.discard(str(connection["pending_observation_id"]))
                result: dict[str, object] = {
                    "port": source_port,
                    "removed_leases": 0,
                    "dismissed_pending_observation": True,
                    "p4_operations": [],
                    "message": "Dispositivo desconhecido removido antes da aprovação.",
                }
            else:
                result = self.link_down(source_port)
                result["dismissed_pending_observation"] = False
            result["simulator_operation"] = "disconnect"
            result["switch"] = self._simulator_state_locked()
            return result

    def simulator_move(self, *, source_port: int, target_port: int) -> dict[str, object]:
        """Move um cabo virtual preservando a semântica de mobilidade real."""

        with self._lock:
            self._require_simulation()
            source = self._simulator_access_port(source_port)
            target = self._simulator_access_port(target_port)
            if source == target:
                raise ValueError("a porta de destino deve ser diferente da porta de origem")
            state = self._simulator_state_locked()
            source_state = next(item for item in state["ports"] if item["port"] == source)
            target_state = next(item for item in state["ports"] if item["port"] == target)
            connection = source_state.get("connection")
            if source_state["state"] == "free" or not isinstance(connection, Mapping):
                raise InventoryError(f"não há dispositivo conectado na porta p{source}")
            if connection["kind"] == "blocked":
                raise InventoryError("a porta está bloqueada por colisão; resolva o evento na controladora antes de mover")
            if target_state["state"] != "free":
                raise InventoryError(f"a porta p{target} já está ocupada")

            if connection["kind"] == "pending":
                if not self._store.resolve_pending_observation(
                    str(connection["pending_observation_id"]),
                    status="dismissed",
                ):
                    raise InventoryError("a observação pendente não pôde ser movida")
                self._simulator_pending_observations.discard(str(connection["pending_observation_id"]))
                decision = self.observe(
                    port=target,
                    source_mac=str(connection["source_mac"]),
                    dhcp_fingerprint=str(connection["dhcp_fingerprint"]),
                    manufacturer=str(connection["manufacturer"]),
                    traffic_profile=str(connection["traffic_profile"]),
                    link_bound=True,
                )
                self._remember_simulator_pending(decision)
                decision["simulator_operation"] = "move_pending"
                decision["source_port"] = source
                decision["target_port"] = target
                decision["switch"] = self._simulator_state_locked()
                return decision

            profile = self._engine.profiles.get(str(connection["fingerprint_tag"]))
            if profile is None:
                profile = self._store.load_profiles().get(str(connection["fingerprint_tag"]))
            if profile is None:
                raise InventoryError("perfil aprovado não está disponível para a movimentação")
            removed = self._engine.link_down(source, now_ns=time.monotonic_ns())
            removal_operations = list(self._engine.last_link_down_operations)
            decision = self.observe(
                port=target,
                source_mac=profile.source_mac,
                dhcp_fingerprint=profile.dhcp_fingerprint,
                manufacturer=profile.manufacturer,
                traffic_profile=profile.traffic_profile,
                link_bound=True,
            )
            if not bool(decision.get("accepted")):
                raise InventoryError(
                    f"a conexão foi removida de p{source}, mas recusada em p{target}: {decision.get('failure_reason')}"
                )
            decision["p4_operations"] = removal_operations + list(decision.get("p4_operations", []))
            decision["simulator_operation"] = "move"
            decision["source_port"] = source
            decision["target_port"] = target
            decision["removed_leases"] = removed
            decision["switch"] = self._simulator_state_locked()
            return decision

    def p4_policy(self) -> dict[str, object]:
        with self._lock:
            return {
                "p4runtime": self._p4runtime_status(),
                "tables": [
                    {
                        "name": "observed_identity_policy",
                        "match": "ingress_port + ethernet.src_addr",
                        "action": "authorize_access_vlan | authorize_provisional_vlan",
                        "default": "drop",
                        "purpose": "Lease efêmera para a identidade observada.",
                    },
                    {
                        "name": "essential_destination",
                        "match": "VLAN + MAC de destino",
                        "action": "permit_essential",
                        "default": "drop",
                        "purpose": "Destinos que uma lease provisória pode alcançar.",
                    },
                    {
                        "name": "ingress_port_role",
                        "match": "ingress_port",
                        "action": "access_port | trunk_port",
                        "default": "drop",
                        "purpose": "Portas sem função configurada não encaminham tráfego.",
                    },
                    {
                        "name": "vlan_allow + egress_vlan_membership",
                        "match": "porta + VLAN",
                        "action": "permitir/emitir access ou trunk",
                        "default": "drop",
                        "purpose": "Trunk usa allow-list 802.1Q; access não recebe tag do endpoint.",
                    },
                    {
                        "name": "l2_forward + broadcast_flood",
                        "match": "VLAN + MAC/porta",
                        "action": "forward | flood_vlan",
                        "default": "drop",
                        "purpose": "FDB e broadcast permanecem isolados por VLAN.",
                    },
                ],
                "active_leases": self._active_leases(),
                "note": "O painel envia as decisões do operador ao serviço da controladora, que instala e remove as regras no switch."
                if self.connected
                else "O painel demonstra as decisões do motor e não escreve no switch. Com a opção --controller, elas são aplicadas no switch pelo serviço da controladora.",
            }

    def enroll(self, *, device_class: str, vlan: int, source_mac: str, dhcp_fingerprint: str, manufacturer: str, traffic_profile: str) -> dict[str, object]:
        with self._lock:
            server_key = self._server_key_for_enrollment()
            profile = self._store.enroll(
                server_key=server_key,
                device_class=device_class,
                vlan=vlan,
                source_mac=source_mac,
                dhcp_fingerprint=dhcp_fingerprint,
                manufacturer=manufacturer,
                traffic_profile=traffic_profile,
            )
            self._activate(profile)
            return self._profile_public(profile, status="approved")

    def _profile_public(self, profile: FingerprintProfile, *, status: str) -> dict[str, object]:
        return {
            "fingerprint_tag": profile.fingerprint_tag,
            "fingerprint_tag_short": self._short_tag(profile.fingerprint_tag),
            "device_class": profile.device_class,
            "vlan": profile.vlan,
            "source_mac": profile.source_mac,
            "status": status,
            "status_label": self._status_label(status),
            "active_leases": 0,
            "active_ports": [],
        }

    def set_profile_status(self, fingerprint_tag: str, status: str) -> dict[str, object]:
        normalized_status = str(status).strip().casefold()
        with self._lock:
            if not self._store.set_profile_status(fingerprint_tag, normalized_status):
                raise InventoryError("fingerprint_tag não encontrado no inventário")
            enforcement: dict[str, object] = {"p4_operations": [], "removed_leases": 0}
            if normalized_status == "approved":
                approved = self._store.load_profiles()
                profile = approved.get(fingerprint_tag)
                if profile is None:
                    raise InventoryError("perfil aprovado não pôde ser recarregado")
                self._activate(profile)
            else:
                enforcement = self._engine.revoke_profile(
                    fingerprint_tag,
                    reason=f"inventory_status_{normalized_status}",
                )
                if self._remote is None:
                    self._engine.profiles.pop(fingerprint_tag, None)
            return {
                "fingerprint_tag": fingerprint_tag,
                "fingerprint_tag_short": self._short_tag(fingerprint_tag),
                "status": normalized_status,
                "status_label": self._status_label(normalized_status),
                "enforcement": enforcement,
            }

    def observe(
        self,
        *,
        port: int,
        source_mac: str,
        dhcp_fingerprint: str,
        manufacturer: str,
        traffic_profile: str,
        link_bound: bool = False,
    ) -> dict[str, object]:
        with self._lock:
            self._require_simulation()
            observation = FingerprintObservation(
                source_mac=source_mac,
                dhcp_fingerprint=dhcp_fingerprint,
                manufacturer=manufacturer,
                traffic_profile=traffic_profile,
            ).normalized()
            decision = self._engine.observe(
                observation,
                port=int(port),
                now_ns=time.monotonic_ns(),
                link_bound=link_bound,
            )
            result = dict(decision)
            tag = result.get("fingerprint_tag")
            if isinstance(tag, str):
                result["fingerprint_tag_short"] = self._short_tag(tag)
            result["p4_application"] = {
                "mode": "declarative_backend_plan",
                "message": "A decisão foi produzida pelo motor de identidade. O painel não escreve no switch.",
            }
            if not bool(result.get("accepted")) and result.get("action") == "quarantine":
                pending = self._store.record_pending_observation(
                    ingress_port=int(port),
                    source_mac=observation.source_mac,
                    dhcp_fingerprint=observation.dhcp_fingerprint,
                    manufacturer=observation.manufacturer,
                    traffic_profile=observation.traffic_profile,
                    fingerprint_digest=str(result["fingerprint_digest"]),
                    reason=str(result["failure_reason"]),
                    confidence=float(result["confidence"]),
                    observed_at_utc=datetime.now(timezone.utc).isoformat(),
                )
                result["pending_observation"] = self._pending_public(pending)
                result["operator_next_step"] = "approve_or_dismiss_pending_observation"
            return result

    def approve_pending_observation(
        self,
        pending_observation_id: str,
        *,
        device_class: str,
        vlan: int,
    ) -> dict[str, object]:
        """Aprova uma descoberta e instala sua primeira lease lógica.

        A transição exige ação humana: não há promoção automática de um MAC
        desconhecido para uma VLAN de produção.
        """

        with self._lock:
            pending = self._store.get_pending_observation(pending_observation_id)
            if pending is None:
                raise InventoryError("observação pendente não encontrada ou já tratada")
            if self._remote is not None:
                result = self._remote.approve_pending(pending_observation_id, device_class=device_class, vlan=int(vlan))
                if not result["accepted"]:
                    raise InventoryError(f"ativo aprovado, mas a primeira lease foi recusada: {result['reason']}")
                return {
                    **result,
                    "assigned_vlan": result["vlan"],
                    "profile": self._profile_public(self._store.load_profiles()[str(result["tag"])], status="approved"),
                    "approved_pending_observation_id": pending_observation_id,
                    "p4_application": {
                        "mode": "switch",
                        "message": "Ativo aprovado pelo operador; a lease foi instalada no switch.",
                    },
                }
            link_bound = pending_observation_id in self._simulator_pending_observations
            server_key = self._server_key_for_enrollment()
            profile = self._store.enroll(
                server_key=server_key,
                device_class=device_class,
                vlan=int(vlan),
                source_mac=str(pending["source_mac"]),
                dhcp_fingerprint=str(pending["dhcp_fingerprint"]),
                manufacturer=str(pending["manufacturer"]),
                traffic_profile=str(pending["traffic_profile"]),
            )
            self._engine.profiles[profile.fingerprint_tag] = profile
            observation = FingerprintObservation(
                source_mac=str(pending["source_mac"]),
                dhcp_fingerprint=str(pending["dhcp_fingerprint"]),
                manufacturer=str(pending["manufacturer"]),
                traffic_profile=str(pending["traffic_profile"]),
            ).normalized()
            decision = self._engine.observe(
                observation,
                port=int(pending["ingress_port"]),
                now_ns=time.monotonic_ns(),
                link_bound=link_bound,
            )
            if not bool(decision.get("accepted")):
                raise InventoryError(
                    f"ativo aprovado, mas a primeira lease foi recusada: {decision.get('failure_reason')}"
                )
            if not self._store.resolve_pending_observation(pending_observation_id, status="approved"):
                raise InventoryError("observação pendente não pôde ser encerrada")
            self._simulator_pending_observations.discard(pending_observation_id)
            result = dict(decision)
            result["profile"] = self._profile_public(profile, status="approved")
            result["approved_pending_observation_id"] = pending_observation_id
            result["p4_application"] = {
                "mode": "declarative_backend_plan",
                "message": "Ativo aprovado pelo operador; a lease foi criada no motor de identidade. O painel não escreve no switch.",
            }
            return result

    def link_down(self, port: int) -> dict[str, object]:
        with self._lock:
            self._require_simulation()
            removed = self._engine.link_down(int(port), now_ns=time.monotonic_ns())
            return {
                "port": int(port),
                "removed_leases": removed,
                "p4_operations": list(self._engine.last_link_down_operations),
                "message": "As leases foram revogadas na controladora; uma nova observação será necessária para reentrada.",
            }

    def approve_port(self, fingerprint_tag: str) -> dict[str, object]:
        """O operador confirma a mudança de porta e libera o acesso completo."""

        with self._lock:
            return self._event_public(self._engine.approve_port(fingerprint_tag, time.monotonic_ns()))

    def resolve_conflict(self, conflict_id: str) -> dict[str, object]:
        with self._lock:
            return self._engine.resolve_conflict(conflict_id)
