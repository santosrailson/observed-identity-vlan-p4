"""Motor de identidade observada, executado somente na controladora.

O dispositivo não envia credencial. A controladora
correlaciona sinais observáveis e associa a decisão a um ``fingerprint_tag``
opaco, estável e criado no inventário. O tag é um HMAC de um identificador de
registro que fica somente no servidor; ele não é um HMAC calculado a partir dos
sinais observáveis. Portanto, o tag não muda quando um dispositivo muda de
porta e não revela o identificador de cadastro.

O plano de dados recebe somente uma lease efêmera por
``(ingress_port, source_mac)``. A controladora guarda dois registros: as
conexões aceitas (dispositivo, porta, início e fim) e os eventos de identidade
(mudanças de porta, clones recusados, colisões e suas resoluções). O tráfego dos
dispositivos não é registrado.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import socket
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Mapping

from .inventario import SQLiteIdentityStore
from .laboratorio import LabDevice


QUARANTINE_VLAN = 999
# Uma porta só vence a disputa pelo histórico se somar este tempo de conexão e
# ao menos este múltiplo do tempo da outra porta.
MINIMUM_HISTORY_NS = 300_000_000_000
HISTORY_FACTOR = 2
# O tempo de conexão perde metade do peso a cada sete dias.
HALF_LIFE_NS = 7 * 86_400_000_000_000
# Tempo de conexão, sem conflito, que libera o acesso completo em uma porta
# incomum sem a ação do operador.
PROBATION_NS = 86_400_000_000_000
FULL, PROVISIONAL = "full", "provisional"
# Valor do perfil de tráfego quando a coleta ocorre antes da admissão. Ele nunca
# conta como sinal coincidente.
UNOBSERVED = "não observado"
FINGERPRINT_TAG_VERSION = "v1"
# Chave determinística e exclusivamente didática. Uma implantação deve receber
# a chave de um gerenciador de segredos durante o enrollment, nunca reutilizar
# esta constante de laboratório.
LAB_FINGERPRINT_TAG_KEY = b"observed-identity-vlan-p4/lab-fingerprint-tag/v1"


def _normalized_text(value: str) -> str:
    return " ".join(str(value).strip().casefold().split())


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_mac(value: str) -> str:
    """Normaliza um MAC sem aceitar valores ambíguos no inventário."""

    compact = str(value).replace(":", "").replace("-", "").lower()
    if len(compact) != 12 or any(char not in "0123456789abcdef" for char in compact):
        raise ValueError(f"MAC inválido: {value}")
    return ":".join(compact[index : index + 2] for index in range(0, 12, 2))


def fingerprint_tag_for_record(
    record_id: str,
    *,
    server_key: bytes = LAB_FINGERPRINT_TAG_KEY,
    version: str = FINGERPRINT_TAG_VERSION,
) -> str:
    """Cria o pseudônimo estável de um registro privado de inventário.

    ``record_id`` nunca é enviado ao endpoint, ao P4 ou ao histórico de
    eventos. Em produção ele deve ser um UUID/CSPRNG do cadastro e ``server_key``
    deve vir de um cofre de segredos. O HMAC garante um tag opaco e com colisão
    computacionalmente desprezível para registros distintos; não transforma os
    sinais observáveis em prova criptográfica de posse.
    """

    normalized_record = str(record_id).strip()
    if not normalized_record:
        raise ValueError("record_id não pode ser vazio")
    if not isinstance(server_key, bytes) or not server_key:
        raise ValueError("server_key deve ser bytes não vazio")
    normalized_version = str(version).strip()
    if not normalized_version:
        raise ValueError("versão do fingerprint_tag não pode ser vazia")
    material = f"observed-identity/fingerprint-tag/{normalized_version}\x00{normalized_record}".encode("utf-8")
    digest = hmac.new(server_key, material, hashlib.sha256).hexdigest()
    return f"ft:{normalized_version}:{digest}"


def lab_record_uuid(device_label: str) -> str:
    """UUID privado determinístico usado somente pelo inventário didático."""

    return uuid.uuid5(uuid.NAMESPACE_URL, f"observed-identity-vlan-p4/lab/{device_label}").hex


def lab_fingerprint_tag(
    device_label: str,
    *,
    server_key: bytes = LAB_FINGERPRINT_TAG_KEY,
) -> str:
    """Resolve o tag didático por UUID de registro, sem expor o rótulo.

    O UUIDv5 serve apenas para tornar o inventário de laboratório reproduzível.
    No enrollment operacional, o ``record_id`` deve ser um UUIDv4/CSPRNG já
    existente no banco privado da controladora.
    """

    return fingerprint_tag_for_record(lab_record_uuid(device_label), server_key=server_key)


@dataclass(frozen=True)
class FingerprintProfile:
    """Perfil mantido no inventário da controladora, nunca no endpoint."""

    fingerprint_tag: str
    device_class: str
    vlan: int
    source_mac: str
    dhcp_fingerprint: str
    manufacturer: str
    traffic_profile: str
    # O UUID é metadado privado da controladora. Não deve sair do repositório
    # SQLite, nem ser enviado ao P4, endpoint ou histórico de eventos.
    record_uuid: str | None = field(default=None, repr=False, compare=False)

    def normalized(self) -> "FingerprintProfile":
        tag = str(self.fingerprint_tag).strip()
        if not tag.startswith("ft:"):
            raise ValueError("fingerprint_tag do inventário deve começar com ft:")
        record_uuid = str(self.record_uuid).strip() if self.record_uuid is not None else None
        if record_uuid:
            try:
                uuid.UUID(record_uuid)
            except (AttributeError, ValueError) as exc:
                raise ValueError("record_uuid privado deve ser um UUID válido") from exc
        return FingerprintProfile(
            fingerprint_tag=tag,
            device_class=_normalized_text(self.device_class),
            vlan=int(self.vlan),
            source_mac=normalize_mac(self.source_mac),
            dhcp_fingerprint=_normalized_text(self.dhcp_fingerprint),
            manufacturer=_normalized_text(self.manufacturer),
            traffic_profile=_normalized_text(self.traffic_profile),
            record_uuid=record_uuid,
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
    fingerprint_tag: str | None
    confidence: float
    signal_matches: Mapping[str, bool]
    failure_reason: str | None


def profiles_from_devices(
    devices: Iterable[LabDevice],
    *,
    server_tag_key: bytes = LAB_FINGERPRINT_TAG_KEY,
) -> dict[str, FingerprintProfile]:
    """Monta perfis de laboratório sem usar ``Kd`` ou ID no endpoint.

    A função representa o enrollment central: para cada registro de inventário
    cria um ``fingerprint_tag`` HMAC estável. DHCP, fabricante e telemetria
    devem ser coletados de fontes observadas em produção, e não declarados pelo
    endpoint como se fossem uma prova de posse.
    """

    class_signals = {
        "pc": ("1,3,6,15,31,33,43,44,46,47,119,121,249,252", "corp-notebook", "interactive-office"),
        "iot": ("1,3,6,15,28,42,51,58,59", "lab-iot", "periodic-iot"),
    }
    profiles: dict[str, FingerprintProfile] = {}
    for device in devices:
        signals = class_signals.get(device.device_class)
        if signals is None:
            # O atacante propositalmente não é inscrito no inventário
            # de laboratório. Isso torna o caminho de quarentena demonstrável.
            continue
        dhcp_fingerprint, manufacturer, traffic_profile = signals
        tag = lab_fingerprint_tag(device.device_id, server_key=server_tag_key)
        profile = FingerprintProfile(
            fingerprint_tag=tag,
            device_class=device.device_class,
            vlan=device.vlan,
            source_mac=device.mac,
            dhcp_fingerprint=dhcp_fingerprint,
            manufacturer=manufacturer,
            traffic_profile=traffic_profile,
            record_uuid=lab_record_uuid(device.device_id),
        ).normalized()
        if profile.fingerprint_tag in profiles:
            raise ValueError("fingerprint_tag duplicado no inventário")
        profiles[profile.fingerprint_tag] = profile
    return profiles


def observation_for(
    profile: FingerprintProfile,
    *,
    source_mac: str | None = None,
    dhcp_fingerprint: str | None = None,
    manufacturer: str | None = None,
    traffic_profile: str | None = None,
) -> FingerprintObservation:
    """Monta uma observação de teste; o ativo não fornece identidade alguma."""

    return FingerprintObservation(
        source_mac=source_mac or profile.source_mac,
        dhcp_fingerprint=dhcp_fingerprint or profile.dhcp_fingerprint,
        manufacturer=manufacturer or profile.manufacturer,
        traffic_profile=traffic_profile or profile.traffic_profile,
    ).normalized()


class ObservedIdentityEngine:
    """Classificação central, contenção de duplicidade e histórico de conexões.

    Se o mesmo ``fingerprint_tag`` ou o mesmo MAC aparecer em duas portas ao
    mesmo tempo, o motor compara o tempo de conexão que o dispositivo acumulou
    em cada uma. A porta habitual fica com o acesso e a outra é recusada como
    clone (``clone_refused``). Se o histórico não decidir, as duas ficam
    bloqueadas até a revisão do operador (``identity_collision``).

    Um dispositivo com porta habitual que aparece em outra recebe uma lease
    provisória, limitada aos destinos essenciais. O acesso completo depende da
    aprovação do operador ou de um período de conexão sem conflito. O tempo
    provisório não vira histórico antes disso, e o histórico recente pesa mais.

    O histórico mostra o hábito do dispositivo e não prova quem ele é. Uma
    mudança com a porta antiga desligada também continua sendo uma inferência:
    pode ser mobilidade legítima ou clone sequencial, e é marcada como tal.
    """

    WEIGHTS = {
        "mac": 0.45,
        "dhcp": 0.20,
        "manufacturer": 0.15,
        "traffic": 0.20,
    }

    def __init__(
        self,
        profiles: Mapping[str, FingerprintProfile] | None = None,
        *,
        confidence_threshold: float = 0.80,
        required_secondary_signals: int = 2,
        lease_ttl_ns: int = 300_000_000_000,
        movement_correlation_window_ns: int = 86_400_000_000_000,
        quarantine_vlan: int = QUARANTINE_VLAN,
        audit_log_path: Path | None = None,
        identity_store: SQLiteIdentityStore | None = None,
        minimum_history_ns: int = MINIMUM_HISTORY_NS,
        history_factor: float = HISTORY_FACTOR,
        half_life_ns: int = HALF_LIFE_NS,
        probation_ns: int = PROBATION_NS,
    ) -> None:
        if not 0 < confidence_threshold <= 1:
            raise ValueError("confidence_threshold deve estar entre 0 e 1")
        if required_secondary_signals < 0:
            raise ValueError("required_secondary_signals não pode ser negativo")
        if lease_ttl_ns <= 0:
            raise ValueError("lease_ttl_ns deve ser positivo")
        if movement_correlation_window_ns <= 0:
            raise ValueError("movement_correlation_window_ns deve ser positivo")
        if min(minimum_history_ns, half_life_ns, probation_ns) <= 0 or history_factor <= 1:
            raise ValueError("o histórico exige tempos positivos e fator maior que 1")

        # A base é a fonte de verdade para um controlador persistente. Perfis
        # fornecidos junto ao store são somente bootstrap explícito do
        # laboratório; status suspenso/revogado no banco nunca é reativado por
        # esse caminho.
        if profiles is None and identity_store is None:
            raise ValueError("informe perfis em memória ou um identity_store SQLite")
        if identity_store is not None and profiles is not None:
            identity_store.bootstrap_profiles(profiles.values())
        source_profiles = identity_store.load_profiles() if identity_store is not None else (profiles or {})

        normalized_profiles: dict[str, FingerprintProfile] = {}
        for key, profile in source_profiles.items():
            normalized = profile.normalized()
            if key != normalized.fingerprint_tag:
                raise ValueError("a chave do inventário deve ser o fingerprint_tag do perfil")
            if key in normalized_profiles:
                raise ValueError("fingerprint_tag duplicado no inventário")
            normalized_profiles[key] = normalized
        self.profiles = normalized_profiles
        self.confidence_threshold = confidence_threshold
        self.required_secondary_signals = required_secondary_signals
        self.lease_ttl_ns = lease_ttl_ns
        self.movement_correlation_window_ns = movement_correlation_window_ns
        self.quarantine_vlan = quarantine_vlan
        self.audit_log_path = Path(audit_log_path) if audit_log_path is not None else None
        self.identity_store = identity_store

        # Leases P4 são deliberadamente efêmeras. Após reinício da
        # controladora, o adaptador deve reconciliar/remover a tabela P4 e a
        # primeira observação é classificada de novo (sem nova aprovação
        # humana). Restaurar uma lease antiga seria menos seguro porque o
        # estado do switch pode não coincidir com o banco.
        self.leases: dict[tuple[int, str], dict[str, object]] = {}
        self.conflicts = identity_store.load_active_conflicts() if identity_store is not None else {}
        self._conflicts_by_tag: dict[str, str] = {}
        self._conflicts_by_mac: dict[str, str] = {}
        self._pending_departures: dict[str, list[dict[str, object]]] = {}
        self.history = identity_store.load_history() if identity_store is not None else []
        counters = identity_store.counters() if identity_store is not None else None
        self._conflict_counter = counters.conflict if counters is not None else 0
        self._history_counter = counters.history if counters is not None else 0
        self.last_link_down_operations: list[dict[str, object]] = []
        self.minimum_history_ns = int(minimum_history_ns)
        self.history_factor = float(history_factor)
        self.half_life_ns = int(half_life_ns)
        self.probation_ns = int(probation_ns)
        # Conexões abertas e tempo já encerrado por dispositivo e porta. O que
        # estava aberto quando a controladora parou não soma tempo.
        self._open_connections: dict[tuple[int, str], dict[str, object]] = {}
        # Tempo ponderado e instante em que ele foi calculado. O instante fica
        # vazio até o primeiro uso, pois o relógio monotônico muda no reinício.
        self._habit: dict[tuple[str, int], tuple[float, int | None]] = {}
        self._probation: dict[tuple[str, int], int] = {}
        # Tempo já liberado por porta, na ordem da primeira entrada. Esse tempo
        # não perde peso: serve para saber qual porta é a mais antiga.
        self._entries: dict[tuple[str, int], int] = {}
        self._recent_connections: deque[dict[str, object]] = deque(maxlen=200)
        if identity_store is not None:
            identity_store.close_interrupted_connections()
            habit, self._probation, self._entries = identity_store.load_port_time(weight=self._weighted_ns)
            self._habit = {place: (value, None) for place, value in habit.items()}
            self._recent_connections.extend(identity_store.load_connections(limit=200))
        # Um clone que insiste gera um único evento até a porta cair ou a
        # conexão mantida terminar.
        self._refused: set[tuple[str, int, str]] = set()
        # Com um switch real, a gravação em disco espera a retirada da lease.
        self.defer_writes = False
        self._pending_writes: list[Callable[[], None]] = []
        self._rebuild_conflict_indexes()

    def _rebuild_conflict_indexes(self) -> None:
        """Reconstrói locks de tag/MAC ao reabrir o banco da controladora."""

        self._conflicts_by_tag = {}
        self._conflicts_by_mac = {}
        for conflict_id, conflict in self.conflicts.items():
            tags = list(conflict.get("fingerprint_tags", []))
            if not tags and conflict.get("fingerprint_tag"):
                tags = [conflict["fingerprint_tag"]]
            for tag in tags:
                if isinstance(tag, str) and tag:
                    self._conflicts_by_tag[tag] = conflict_id
            for mac in conflict.get("source_macs", []):
                if isinstance(mac, str) and mac:
                    self._conflicts_by_mac[mac] = conflict_id

    def profile(self, fingerprint_tag: str) -> FingerprintProfile:
        try:
            return self.profiles[fingerprint_tag]
        except KeyError as exc:
            raise KeyError(f"fingerprint_tag não inscrito: {fingerprint_tag}") from exc

    def classify(self, observation: FingerprintObservation) -> FingerprintMatch:
        observed = observation.normalized()
        candidates: list[tuple[float, FingerprintProfile, dict[str, bool]]] = []
        for profile in self.profiles.values():
            matches = {
                "mac": observed.source_mac == profile.source_mac,
                "dhcp": observed.dhcp_fingerprint == profile.dhcp_fingerprint,
                "manufacturer": observed.manufacturer == profile.manufacturer,
                "traffic": observed.traffic_profile == profile.traffic_profile != UNOBSERVED,
            }
            confidence = round(sum(self.WEIGHTS[name] for name, matched in matches.items() if matched), 4)
            candidates.append((confidence, profile, matches))
        if not candidates:
            return FingerprintMatch(None, 0.0, {}, "inventory_empty")
        candidates.sort(key=lambda item: (-item[0], item[1].fingerprint_tag))
        confidence, profile, matches = candidates[0]
        secondary = sum(1 for name in ("dhcp", "manufacturer", "traffic") if matches[name])
        if confidence < self.confidence_threshold or secondary < self.required_secondary_signals:
            return FingerprintMatch(None, confidence, matches, "fingerprint_below_threshold")
        if len(candidates) > 1 and candidates[1][0] == confidence:
            return FingerprintMatch(None, confidence, matches, "ambiguous_fingerprint")
        return FingerprintMatch(profile.fingerprint_tag, confidence, matches, None)

    @staticmethod
    def _copy(value: Mapping[str, object]) -> dict[str, object]:
        return json.loads(json.dumps(value, ensure_ascii=False))

    @staticmethod
    def _lease_evidence(lease: Mapping[str, object]) -> dict[str, object]:
        return {
            "fingerprint_tag": str(lease["fingerprint_tag"]),
            "port": int(lease["port"]),
            "source_mac": str(lease["source_mac"]),
            "connected_at_ns": int(lease["connected_at_ns"]),
            "connected_at_utc": str(lease["connected_at_utc"]),
            "fingerprint_digest": str(lease["fingerprint_digest"]),
        }

    def _write_audit_jsonl(self, event: Mapping[str, object]) -> None:
        """Replica o evento já persistido para um export JSONL opcional."""

        if self.audit_log_path is None:
            return
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.audit_log_path.open("a", encoding="utf-8") as destination:
            destination.write(json.dumps(dict(event), ensure_ascii=False, sort_keys=True) + "\n")
            destination.flush()
            os.fsync(destination.fileno())

    def _persist(self, write: Callable[[], None]) -> None:
        if self.defer_writes:
            self._pending_writes.append(write)
        else:
            write()

    def flush_writes(self) -> None:
        """Grava o que foi adiado, depois que o switch já foi atualizado."""

        while self._pending_writes:
            self._pending_writes[0]()
            self._pending_writes.pop(0)

    def _persist_history_event(self, event: Mapping[str, object]) -> None:
        def write() -> None:
            if self.identity_store is not None:
                self.identity_store.record_history_event(event)
            self._write_audit_jsonl(event)

        self._persist(write)

    def _open_connection(self, lease: Mapping[str, object]) -> None:
        """Registra o início do acesso; uma renovação mantém a conexão aberta."""

        key = (int(lease["port"]), str(lease["source_mac"]))
        current = self._open_connections.get(key)
        if current is not None:
            if current["fingerprint_tag"] == lease["fingerprint_tag"]:
                return
            self._close_connection(key, int(lease["connected_at_ns"]), "replaced")
        connection = {
            "connection_id": uuid.uuid4().hex,
            "fingerprint_tag": str(lease["fingerprint_tag"]),
            "port": key[0],
            "source_mac": key[1],
            "vlan": int(lease["vlan"]),
            "counts_as": "probation" if lease["access"] == PROVISIONAL else "habit",
            "connected_at_ns": int(lease["connected_at_ns"]),
            "connected_at_utc": str(lease["connected_at_utc"]),
            "disconnected_at_utc": None,
            "duration_ns": None,
            "end_reason": None,
        }
        self._open_connections[key] = connection
        self._entries.setdefault((str(lease["fingerprint_tag"]), key[0]), 0)
        self._recent_connections.append(connection)
        if self.identity_store is not None:
            store, opened = self.identity_store, dict(connection)
            self._persist(lambda: store.open_connection(opened))

    def _close_connection(self, key: tuple[int, str], ended_ns: int, reason: str) -> None:
        connection = self._open_connections.pop(key, None)
        if connection is None:
            return
        duration_ns = max(0, ended_ns - int(connection["connected_at_ns"]))
        connection.update(disconnected_at_utc=_utc_now(), duration_ns=duration_ns, end_reason=reason)
        place = (str(connection["fingerprint_tag"]), key[0])
        if reason == "clone_refused":
            # O tempo de um clone não vira hábito nem adianta a liberação.
            connection["counts_as"] = "none"
            self._probation.pop(place, None)
            if not self._entries.get(place):
                self._entries.pop(place, None)
        elif connection["counts_as"] == "probation":
            self._probation[place] = self._probation.get(place, 0) + duration_ns
        else:
            self._add_habit(place, self._weighted_ns(duration_ns), ended_ns)
            self._entries[place] = self._entries.get(place, 0) + duration_ns
        if self.identity_store is not None:
            store, closed = self.identity_store, dict(connection)
            self._persist(lambda: store.close_connection(closed))

    def _end_lease(self, key: tuple[int, str], ended_ns: int, reason: str) -> dict[str, object]:
        """Retira a lease e encerra a conexão correspondente."""

        lease = self.leases.pop(key)
        self._close_connection(key, ended_ns, reason)
        tag = str(lease["fingerprint_tag"])
        self._refused = {item for item in self._refused if item[0] != tag}
        return lease

    def _weighted_ns(self, duration_ns: float, age_ns: float = 0) -> float:
        """Tempo de uma conexão encerrada há ``age_ns``, com mais peso no recente."""

        half_life = self.half_life_ns
        return half_life / math.log(2) * -math.expm1(-math.log(2) * duration_ns / half_life) * 0.5 ** (max(0, age_ns) / half_life)

    def _closed_habit(self, place: tuple[str, int], now_ns: int) -> float:
        value, moment = self._habit.get(place, (0.0, None))
        if moment is None:
            self._habit[place] = (value, now_ns)
            return value
        return value * 0.5 ** (max(0, now_ns - moment) / self.half_life_ns)

    def _add_habit(self, place: tuple[str, int], value: float, now_ns: int) -> None:
        self._habit[place] = (self._closed_habit(place, now_ns) + value, now_ns)

    def _open_time_ns(self, place: tuple[str, int], counts_as: str, now_ns: int) -> int:
        return sum(
            max(0, now_ns - int(connection["connected_at_ns"]))
            for key, connection in self._open_connections.items()
            if (connection["fingerprint_tag"], key[0]) == place and connection["counts_as"] == counts_as
        )

    def port_time_ns(self, fingerprint_tag: str, port: int, now_ns: int) -> float:
        """Tempo ponderado do dispositivo na porta, com a conexão atual."""

        place = (fingerprint_tag, port)
        return self._closed_habit(place, now_ns) + self._weighted_ns(self._open_time_ns(place, "habit", now_ns))

    def _access_for(self, fingerprint_tag: str, port: int, now_ns: int) -> tuple[str, int | None]:
        """Tipo de acesso na porta e a porta habitual que justifica a restrição."""

        others = {place[1] for place in self._habit if place[0] == fingerprint_tag} - {port}
        if (fingerprint_tag, port) in self._probation:
            # Desconectar e voltar não encerra um período provisório em curso.
            return PROVISIONAL, max(others, key=lambda other: self.port_time_ns(fingerprint_tag, other, now_ns), default=None)
        if not others:
            return FULL, None
        longest, habitual = max((self.port_time_ns(fingerprint_tag, other, now_ns), other) for other in others)
        own = self.port_time_ns(fingerprint_tag, port, now_ns)
        if longest < self.minimum_history_ns or longest < self.history_factor * own:
            return FULL, None
        # Uma porta já liberada continua conhecida enquanto o histórico dela
        # tiver o peso do período provisório ou do tempo mínimo.
        if own >= min(self.probation_ns, self.minimum_history_ns):
            return FULL, None
        return PROVISIONAL, habitual

    def _promotion_deadline_ns(self, key: tuple[int, str], connection: Mapping[str, object]) -> int:
        spent = self._probation.get((str(connection["fingerprint_tag"]), key[0]), 0)
        return int(connection["connected_at_ns"]) + max(0, self.probation_ns - spent)

    def next_promotion_ns(self) -> int | None:
        """Instante em que a próxima lease provisória ganha acesso completo."""

        return min(
            (
                self._promotion_deadline_ns(key, connection)
                for key, connection in self._open_connections.items()
                if connection["counts_as"] == "probation"
            ),
            default=None,
        )

    def _promote(self, key: tuple[int, str], now_ns: int, decision: str) -> dict[str, object]:
        """Libera o acesso completo e converte o tempo provisório em histórico."""

        connection = self._open_connections[key]
        tag, port = str(connection["fingerprint_tag"]), key[0]
        approved = decision == "operator_approval"
        if approved:
            # O operador confirmou a mudança: o hábito nas outras portas acabou.
            for place in [place for place in self._habit if place[0] == tag and place[1] != port]:
                del self._habit[place]
            for place in [place for place in self._entries if place[0] == tag and place[1] != port]:
                del self._entries[place]
        released_ns = self._probation.pop((tag, port), 0)
        self._add_habit((tag, port), self._weighted_ns(released_ns), now_ns)
        self._entries[(tag, port)] = self._entries.get((tag, port), 0) + released_ns
        connection["counts_as"] = "habit"
        self.leases[key]["access"] = FULL
        if self.identity_store is not None:
            store = self.identity_store
            self._persist(lambda: store.release_port(tag, port, forget_others=approved))
        return self._append_history(
            {
                "event_type": "access_released",
                "severity": "informational",
                "fingerprint_tag": tag,
                "source_mac": key[1],
                "port": port,
                "decision": decision,
                "observed_at_ns": now_ns,
                "observed_at_utc": _utc_now(),
            }
        )

    def _promote_due(self, now_ns: int) -> None:
        for key, connection in list(self._open_connections.items()):
            if connection["counts_as"] == "probation" and now_ns > self._promotion_deadline_ns(key, connection):
                self._promote(key, now_ns, "probation_completed")

    def approve_port(self, fingerprint_tag: str, now_ns: int) -> dict[str, object]:
        """O operador confirma que o dispositivo mudou mesmo de porta.

        Vale também para uma porta já liberada por prazo, que continua cedendo
        à mais antiga até ser confirmada.
        """

        self._expire(now_ns)
        for key, connection in self._open_connections.items():
            if connection["fingerprint_tag"] == fingerprint_tag and (
                connection["counts_as"] == "probation" or self._yields_to(fingerprint_tag, key[0], now_ns) is not None
            ):
                return self._promote(key, now_ns, "operator_approval")
        raise ValueError("o dispositivo não tem uma porta a confirmar")

    def _oldest_port(self, fingerprint_tag: str, ports: Iterable[int], now_ns: int) -> int | None:
        """Porta de entrada mais antiga entre as que já somam o tempo mínimo."""

        candidates = set(ports)
        for place, released_ns in self._entries.items():
            if place[0] != fingerprint_tag or place[1] not in candidates:
                continue
            if released_ns + self._open_time_ns(place, "habit", now_ns) >= self.minimum_history_ns:
                return place[1]
        return None

    def _yields_to(self, fingerprint_tag: str, port: int, now_ns: int) -> int | None:
        """Porta mais antiga à qual ``port`` ainda cede em uma duplicidade."""

        oldest = self._oldest_port(fingerprint_tag, [place[1] for place in self._entries if place[0] == fingerprint_tag], now_ns)
        return None if oldest == port else oldest

    def _habitual_port(self, fingerprint_tag: str, ports: Iterable[int], now_ns: int) -> int | None:
        """Porta que o histórico favorece, ou ``None`` quando ele não decide."""

        times = sorted(((self.port_time_ns(fingerprint_tag, port, now_ns), port) for port in set(ports)), reverse=True)
        longest, port = times[0]
        if longest < self.minimum_history_ns or longest < self.history_factor * times[1][0]:
            return None
        return port

    def _clone_refused(
        self, *, fingerprint_tag: str, source_mac: str, kept_port: int, refused_port: int, now_ns: int, decision: str
    ) -> dict[str, object] | None:
        """Registra o alerta uma única vez por tentativa."""

        attempt = (fingerprint_tag, refused_port, source_mac)
        if attempt in self._refused:
            return None
        self._refused.add(attempt)
        return self._append_history(
            {
                "event_type": "clone_refused",
                "severity": "high",
                "fingerprint_tag": fingerprint_tag,
                "source_mac": source_mac,
                "decision": decision,
                "kept_port": kept_port,
                "refused_port": refused_port,
                "connected_time_s": {
                    str(port): round(self.port_time_ns(fingerprint_tag, port, now_ns) / 1e9, 3)
                    for port in (kept_port, refused_port)
                },
                "observed_at_ns": now_ns,
                "observed_at_utc": _utc_now(),
                "verification": "port_history_shows_habit_not_proof_of_identity",
                "operator_action": "inspect the refused port",
            }
        )

    def connection_report(self, *, limit: int = 50) -> list[dict[str, object]]:
        """Conexões mais recentes primeiro."""

        return [self._copy(connection) for connection in list(self._recent_connections)[::-1][:limit]]

    def _append_history(
        self,
        event: Mapping[str, object],
        *,
        persist: bool = True,
    ) -> dict[str, object]:
        """Adiciona um evento de identidade à trilha.

        As conexões ficam em um registro próprio. Em colisões, a chamada
        usa ``persist=False`` e o lock + evento são gravados em uma única
        transação SQLite logo depois de o conflito ser montado.
        """

        self._history_counter += 1
        item = {
            "history_event_id": f"history-{self._history_counter:06d}",
            "recorded_at_utc": _utc_now(),
            "controller_host": socket.gethostname(),
            "timestamp_domain": "controller_monotonic_ns",
            "history_scope": "identity_events_only",
            **dict(event),
        }
        copied = self._copy(item)
        self.history.append(copied)
        if persist:
            self._persist_history_event(copied)
        return copied

    def _expire_pending_departures(self, now_ns: int) -> None:
        for tag, departures in list(self._pending_departures.items()):
            recent = [
                departure
                for departure in departures
                if now_ns - int(departure["disconnected_at_ns"]) <= self.movement_correlation_window_ns
            ]
            if recent:
                self._pending_departures[tag] = recent
            else:
                del self._pending_departures[tag]

    def _expire(self, now_ns: int) -> int:
        expired = 0
        for key, lease in list(self.leases.items()):
            # Uma fonte de evento de enlace confiável pode optar por manter a
            # autorização enquanto o carrier estiver ativo. Isso é usado pelo
            # switch virtual: o cabo continua conectado mesmo quando não há
            # tráfego didático suficiente para renovar um TTL convencional.
            if bool(lease.get("link_bound", False)):
                continue
            if now_ns > int(lease["expires_ns"]):
                self._end_lease(key, int(lease["expires_ns"]), "expiry")
                expired += 1
        self._promote_due(now_ns)
        self._expire_pending_departures(now_ns)
        return expired

    def _active_leases(self, fingerprint_tag: str) -> list[dict[str, object]]:
        return sorted(
            (lease.copy() for lease in self.leases.values() if lease["fingerprint_tag"] == fingerprint_tag),
            key=lambda lease: (int(lease["connected_at_ns"]), int(lease["port"])),
        )

    def _active_leases_for_mac(self, source_mac: str) -> list[dict[str, object]]:
        return sorted(
            (lease.copy() for lease in self.leases.values() if lease["source_mac"] == source_mac),
            key=lambda lease: (int(lease["connected_at_ns"]), int(lease["port"])),
        )

    def active_ports(self, fingerprint_tag: str, now_ns: int | None = None) -> list[int]:
        if now_ns is not None:
            self._expire(now_ns)
        return [int(lease["port"]) for lease in self._active_leases(fingerprint_tag)]

    def next_expiry_ns(self) -> int | None:
        """Instante da próxima expiração, para o serviço acordar na hora certa."""

        deadlines = [int(lease["expires_ns"]) for lease in self.leases.values() if not lease.get("link_bound", False)]
        return min(deadlines, default=None)

    def lease_report(self, *, now_ns: int | None = None) -> list[dict[str, object]]:
        """Expõe leases efêmeras para um adaptador administrativo confiável.

        A consulta não devolve UUID privado nem segredo da controladora. Ela é
        útil para um painel de operações observar exatamente o estado que deve
        existir no switch P4, sem permitir que o navegador consulte ou altere
        a tabela P4 diretamente.
        """

        if now_ns is not None:
            self._expire(now_ns)
        return sorted(
            (
                {
                    **self._copy(lease),
                    "yields_to": self._yields_to(str(lease["fingerprint_tag"]), int(lease["port"]), now_ns)
                    if now_ns is not None and lease["access"] == FULL
                    else None,
                }
                for lease in self.leases.values()
            ),
            key=lambda lease: (int(lease["port"]), str(lease["source_mac"])),
        )

    def _active_conflict(self, fingerprint_tag: str | None, source_mac: str) -> dict[str, object] | None:
        conflict_ids: list[str] = []
        if fingerprint_tag is not None and fingerprint_tag in self._conflicts_by_tag:
            conflict_ids.append(self._conflicts_by_tag[fingerprint_tag])
        if source_mac in self._conflicts_by_mac:
            conflict_ids.append(self._conflicts_by_mac[source_mac])
        for conflict_id in conflict_ids:
            conflict = self.conflicts.get(conflict_id)
            if conflict is not None:
                return conflict
        return None

    def _blocked_result(
        self,
        *,
        reason: str,
        observation: FingerprintObservation,
        match: FingerprintMatch,
        fingerprint_tag: str | None = None,
        ports: Iterable[int] = (),
        conflict: Mapping[str, object] | None = None,
        history_events: Iterable[Mapping[str, object]] = (),
    ) -> dict[str, object]:
        blocked_ports = sorted({int(port) for port in ports})
        quarantine_reasons = {"fingerprint_below_threshold", "ambiguous_fingerprint", "inventory_empty"}
        return {
            "accepted": False,
            "action": "quarantine" if reason in quarantine_reasons else "drop",
            "fingerprint_tag": fingerprint_tag,
            "assigned_vlan": None,
            "recommended_quarantine_vlan": self.quarantine_vlan,
            "confidence": match.confidence,
            "signal_matches": dict(match.signal_matches),
            "fingerprint_digest": observation.digest(),
            "failure_reason": reason,
            "blocked_ports": blocked_ports,
            "conflict": self._copy(conflict or {}),
            "history_events": [self._copy(item) for item in history_events],
            "table_entries_removed": 0,
            # O motor não fala diretamente com o switch. Ele devolve a
            # intenção de controle para o adaptador P4Runtime aplicar a mesma
            # decisão que aparece na trilha de auditoria.
            "p4_operations": [],
            "p4_enforcement": {
                "default_action": "drop",
                "ports_without_allow_lease": blocked_ports,
            },
        }

    def _declare_conflict(
        self,
        *,
        reason: str,
        fingerprint_tag: str | None,
        observation: FingerprintObservation,
        match: FingerprintMatch,
        port: int,
        now_ns: int,
        existing: Iterable[Mapping[str, object]],
    ) -> dict[str, object]:
        affected: dict[tuple[int, str], dict[str, object]] = {}
        for lease in existing:
            key = (int(lease["port"]), str(lease["source_mac"]))
            affected[key] = dict(lease)
        active_leases = sorted(
            affected.values(),
            key=lambda lease: (int(lease["connected_at_ns"]), int(lease["port"])),
        )
        ports = sorted({port, *(int(lease["port"]) for lease in active_leases)})
        tags = sorted(
            {
                *(str(lease["fingerprint_tag"]) for lease in active_leases),
                *([fingerprint_tag] if fingerprint_tag is not None else []),
            }
        )
        macs = sorted({observation.source_mac, *(str(lease["source_mac"]) for lease in active_leases)})
        oldest = self._lease_evidence(active_leases[0]) if active_leases else None

        removed = 0
        for key in affected:
            if key in self.leases:
                self._end_lease(key, now_ns, "identity_collision")
                removed += 1

        self._conflict_counter += 1
        conflict_id = f"collision-{self._conflict_counter:06d}"
        observed_at_utc = _utc_now()
        evidence = {
            "active_leases_before_lockdown": [self._lease_evidence(lease) for lease in active_leases],
            "new_observation": {
                "port": port,
                "source_mac": observation.source_mac,
                "fingerprint_tag": fingerprint_tag,
                "observed_at_ns": now_ns,
                "observed_at_utc": observed_at_utc,
                "fingerprint_digest": observation.digest(),
            },
            "oldest_active_connection": oldest,
        }
        conflict = {
            "conflict_id": conflict_id,
            "conflict_type": reason,
            "fingerprint_tag": fingerprint_tag or (tags[0] if tags else None),
            "fingerprint_tags": tags,
            "source_macs": macs,
            "ports": ports,
            "detected_at_ns": now_ns,
            "detected_at_utc": observed_at_utc,
            "status": "blocked_pending_operator_review",
            "evidence": evidence,
        }
        history_event = self._append_history(
            {
                "event_type": "identity_collision",
                "severity": "high",
                "conflict_id": conflict_id,
                "collision_type": reason,
                "fingerprint_tags": tags,
                "source_macs": macs,
                "ports": ports,
                "detected_at_ns": now_ns,
                "detected_at_utc": observed_at_utc,
                "oldest_active_connection": oldest,
                "new_observation": evidence["new_observation"],
                "operator_action": "keep both ports blocked, investigate the oldest active connection and approve a new observation only after review",
            },
            persist=False,
        )
        conflict["history_event_id"] = history_event["history_event_id"]
        if self.identity_store is not None:
            # O lock e seu evento entram juntos no banco. Assim uma queda do
            # processo não produz uma evidência de colisão sem o bloqueio que
            # deveria sobreviver ao reinício.
            self.identity_store.record_conflict(conflict, history_event)
        self.conflicts[conflict_id] = conflict
        for tag in tags:
            self._conflicts_by_tag[tag] = conflict_id
        for mac in macs:
            self._conflicts_by_mac[mac] = conflict_id
        self._write_audit_jsonl(history_event)

        result = self._blocked_result(
            reason=reason,
            observation=observation,
            match=match,
            fingerprint_tag=fingerprint_tag or (tags[0] if tags else None),
            ports=ports,
            conflict=conflict,
            history_events=(history_event,),
        )
        result["table_entries_removed"] = removed
        result["p4_operations"] = [
            {
                "operation": "delete",
                "ingress_port": int(lease["port"]),
                "source_mac": str(lease["source_mac"]),
                "fingerprint_tag_server_side": str(lease["fingerprint_tag"]),
                "reason": reason,
            }
            for lease in active_leases
        ]
        result["p4_enforcement"] = {
            "default_action": "drop",
            "ports_without_allow_lease": ports,
            "removed_active_leases": removed,
            "new_port_not_programmed": port,
        }
        return result

    def _refuse_clone(
        self,
        fingerprint_tag: str,
        observation: FingerprintObservation,
        match: FingerprintMatch,
        port: int,
        kept_port: int,
        now_ns: int,
    ) -> dict[str, object]:
        """Recusa a porta nova e mantém a conexão da porta mais antiga."""

        event = self._clone_refused(
            fingerprint_tag=fingerprint_tag,
            source_mac=observation.source_mac,
            kept_port=kept_port,
            refused_port=port,
            now_ns=now_ns,
            decision="active_connection_kept",
        )
        return self._blocked_result(
            reason="clone_refused_by_port_history",
            observation=observation,
            match=match,
            fingerprint_tag=fingerprint_tag,
            ports=(port,),
            history_events=(event,) if event is not None else (),
        )

    def _consume_port_change(
        self,
        *,
        fingerprint_tag: str,
        lease: Mapping[str, object],
        now_ns: int,
    ) -> list[dict[str, object]]:
        departures = self._pending_departures.get(fingerprint_tag, [])
        if not departures:
            return []
        departure = departures.pop()
        if departures:
            self._pending_departures[fingerprint_tag] = departures
        else:
            self._pending_departures.pop(fingerprint_tag, None)
        previous_port = int(departure["port"])
        if previous_port == int(lease["port"]):
            return []

        previous_connection = {
            "port": previous_port,
            "source_mac": str(departure["source_mac"]),
            "connected_at_ns": int(departure["connected_at_ns"]),
            "connected_at_utc": str(departure["connected_at_utc"]),
            "disconnected_at_ns": int(departure["disconnected_at_ns"]),
            "disconnected_at_utc": str(departure["disconnected_at_utc"]),
        }
        new_connection = self._lease_evidence(lease)
        event = self._append_history(
            {
                "event_type": "port_change",
                "severity": "informational",
                "fingerprint_tag": fingerprint_tag,
                "source_mac": str(lease["source_mac"]),
                "previous_connection": previous_connection,
                "new_connection": new_connection,
                "observed_at_ns": now_ns,
                "observed_at_utc": str(lease["connected_at_utc"]),
                "oldest_connection": previous_connection,
                "verification": "observed_signals_not_cryptographic_proof; a controller cannot distinguish a legitimate move from a sequential clone that reproduces all signals",
            }
        )
        return [event]

    def observe(
        self,
        observation: FingerprintObservation,
        port: int,
        now_ns: int,
        *,
        link_bound: bool = False,
        lease_ttl_ns: int | None = None,
    ) -> dict[str, object]:
        """Classifica uma observação e cria ou recusa uma lease de acesso.

        ``link_bound`` é reservado para uma fonte confiável de estado físico
        da porta. Nessa modalidade, a regra permanece ativa até um ``link_down``
        explícito ou até uma contenção de identidade; o TTL continua sendo
        aplicado às observações normais. ``lease_ttl_ns`` substitui o prazo
        padrão somente nesta observação.
        """

        if port <= 0:
            raise ValueError("porta deve ser positiva")
        ttl_ns = self.lease_ttl_ns if lease_ttl_ns is None else int(lease_ttl_ns)
        if ttl_ns <= 0:
            raise ValueError("lease_ttl_ns deve ser positivo")
        self._expire(now_ns)
        observed = observation.normalized()
        match = self.classify(observed)
        fingerprint_tag = match.fingerprint_tag

        active_conflict = self._active_conflict(fingerprint_tag, observed.source_mac)
        if active_conflict is not None:
            return self._blocked_result(
                reason="fingerprint_tag_or_mac_conflict_lockdown",
                observation=observed,
                match=match,
                fingerprint_tag=fingerprint_tag,
                ports=active_conflict.get("ports", (port,)),
                conflict=active_conflict,
            )

        # Leases que perdem para a porta mais antiga, se a observação for aceita.
        displaced: list[dict[str, object]] = []
        history_agrees = True
        if fingerprint_tag is not None:
            active_for_tag = self._active_leases(fingerprint_tag)
            other_tag_ports = [lease for lease in active_for_tag if int(lease["port"]) != port]
            if other_tag_ports:
                ports = [port, *(int(item["port"]) for item in other_tag_ports)]
                oldest = self._oldest_port(fingerprint_tag, ports, now_ns)
                if oldest == port:
                    displaced = other_tag_ports
                    history_agrees = self._habitual_port(fingerprint_tag, ports, now_ns) == port
                elif oldest is not None:
                    return self._refuse_clone(fingerprint_tag, observed, match, port, oldest, now_ns)
            if other_tag_ports and not displaced:
                return self._declare_conflict(
                    reason="duplicate_fingerprint_tag_active_on_multiple_ports",
                    fingerprint_tag=fingerprint_tag,
                    observation=observed,
                    match=match,
                    port=port,
                    now_ns=now_ns,
                    existing=active_for_tag,
                )

        active_for_mac = [lease for lease in self._active_leases_for_mac(observed.source_mac) if lease not in displaced]
        other_mac_ports = [lease for lease in active_for_mac if int(lease["port"]) != port]
        if other_mac_ports:
            # Só o MAC coincide: a porta nova pode ser recusada, nunca favorecida.
            owner = str(other_mac_ports[0]["fingerprint_tag"])
            ports = [port, *(int(item["port"]) for item in other_mac_ports)]
            for kept in (self._oldest_port(owner, ports, now_ns), self._habitual_port(owner, ports, now_ns)):
                if kept is not None and kept != port:
                    return self._refuse_clone(owner, observed, match, port, kept, now_ns)
            return self._declare_conflict(
                reason="duplicate_source_mac_active_on_multiple_ports",
                fingerprint_tag=fingerprint_tag,
                observation=observed,
                match=match,
                port=port,
                now_ns=now_ns,
                existing=active_for_mac,
            )

        if fingerprint_tag is None:
            return self._blocked_result(
                reason=match.failure_reason or "fingerprint_rejected",
                observation=observed,
                match=match,
                ports=(port,),
            )

        profile = self.profile(fingerprint_tag)
        history_events: list[dict[str, object]] = []
        for item in displaced:
            event = self._clone_refused(
                fingerprint_tag=fingerprint_tag,
                source_mac=str(item["source_mac"]),
                kept_port=port,
                refused_port=int(item["port"]),
                now_ns=now_ns,
                decision="habitual_port_restored" if history_agrees else "oldest_port_restored",
            )
            self._end_lease((int(item["port"]), str(item["source_mac"])), now_ns, "clone_refused")
            self._refused.add((fingerprint_tag, int(item["port"]), str(item["source_mac"])))
            if event is not None:
                history_events.append(event)
        key = (port, observed.source_mac)
        existing_same_key = self.leases.get(key)
        connected_at_ns = now_ns
        connected_at_utc = _utc_now()
        if existing_same_key is not None and existing_same_key["fingerprint_tag"] == fingerprint_tag:
            connected_at_ns = int(existing_same_key["connected_at_ns"])
            connected_at_utc = str(existing_same_key["connected_at_utc"])
            access, habitual_port = str(existing_same_key["access"]), None
        else:
            access, habitual_port = self._access_for(fingerprint_tag, port, now_ns)
        if not history_agrees:
            # A porta mais antiga prevalece, mas o histórico recente aponta a
            # outra. Até o operador decidir, só os destinos essenciais.
            access, habitual_port = PROVISIONAL, int(displaced[0]["port"])
        retain_while_link_up = bool(link_bound) or bool(existing_same_key and existing_same_key.get("link_bound", False))
        lease = {
            "fingerprint_tag": fingerprint_tag,
            "port": port,
            "source_mac": observed.source_mac,
            "vlan": profile.vlan,
            "access": access,
            "connected_at_ns": connected_at_ns,
            "connected_at_utc": connected_at_utc,
            "expires_ns": now_ns + ttl_ns,
            "link_bound": retain_while_link_up,
            "fingerprint_digest": observed.digest(),
        }
        self.leases[key] = lease
        self._open_connection(lease)
        if habitual_port is not None:
            history_events.append(
                self._append_history(
                    {
                        "event_type": "provisional_access",
                        "severity": "high",
                        "fingerprint_tag": fingerprint_tag,
                        "source_mac": observed.source_mac,
                        "port": port,
                        "habitual_port": habitual_port,
                        "observed_at_ns": now_ns,
                        "observed_at_utc": connected_at_utc,
                        "verification": "port_history_shows_habit_not_proof_of_identity",
                        "operator_action": "approve the new port or inspect it",
                    }
                )
            )
        history_events += self._consume_port_change(
            fingerprint_tag=fingerprint_tag,
            lease=lease,
            now_ns=now_ns,
        )
        return {
            "accepted": True,
            "action": "allow",
            "fingerprint_tag": fingerprint_tag,
            "assigned_vlan": profile.vlan,
            "access": access,
            "recommended_quarantine_vlan": None,
            "confidence": match.confidence,
            "signal_matches": dict(match.signal_matches),
            "fingerprint_digest": observed.digest(),
            "failure_reason": None,
            "blocked_ports": [],
            "conflict": {},
            "history_events": history_events,
            "table_entries_removed": len(displaced),
            "p4_key": {"ingress_port": port, "source_mac": observed.source_mac},
            "p4_operations": [
                *(
                    {
                        "operation": "delete",
                        "ingress_port": int(item["port"]),
                        "source_mac": str(item["source_mac"]),
                        "fingerprint_tag_server_side": fingerprint_tag,
                        "reason": "clone_refused_by_port_history",
                    }
                    for item in displaced
                ),
                {
                    "operation": "upsert",
                    "ingress_port": port,
                    "source_mac": observed.source_mac,
                    "fingerprint_tag_server_side": fingerprint_tag,
                    "vlan": profile.vlan,
                    "access": access,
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
            return {"accepted": False, "failure_reason": "lease_not_found"}
        return {
            "accepted": True,
            "failure_reason": None,
            "fingerprint_tag": lease["fingerprint_tag"],
            "assigned_vlan": lease["vlan"],
            "p4_operations": [],
            "p4_enforcement": {"lookup": "matched_active_lease"},
        }

    def link_down(self, port: int, now_ns: int | None = None) -> int:
        """Revoga leases ao observar perda de carrier e prepara correlação.

        A perda de carrier encerra a conexão no registro. Ela só gera um evento
        de mudança de porta se a mesma identidade reaparecer em outra porta
        dentro da janela configurada.
        """

        if port <= 0:
            raise ValueError("porta deve ser positiva")
        if now_ns is None:
            now_ns = time.monotonic_ns()
        self._expire(now_ns)
        disconnected_at_utc = _utc_now()
        removed = 0
        self.last_link_down_operations = []
        for key, lease in list(self.leases.items()):
            if int(lease["port"]) != port:
                continue
            tag = str(lease["fingerprint_tag"])
            self._pending_departures.setdefault(tag, []).append(
                {
                    "fingerprint_tag": tag,
                    "port": port,
                    "source_mac": str(lease["source_mac"]),
                    "connected_at_ns": int(lease["connected_at_ns"]),
                    "connected_at_utc": str(lease["connected_at_utc"]),
                    "disconnected_at_ns": now_ns,
                    "disconnected_at_utc": disconnected_at_utc,
                }
            )
            self.last_link_down_operations.append(
                {
                    "operation": "delete",
                    "ingress_port": int(lease["port"]),
                    "source_mac": str(lease["source_mac"]),
                    "fingerprint_tag_server_side": tag,
                    "reason": "link_down_revocation",
                }
            )
            self._end_lease(key, now_ns, "link_down")
            removed += 1
        self._refused = {item for item in self._refused if item[1] != port}
        return removed

    def revoke_profile(self, fingerprint_tag: str, *, reason: str, now_ns: int | None = None) -> dict[str, object]:
        """Remove as leases de um ativo suspenso ou revogado pelo operador.

        O status administrativo fica no inventário SQLite; este método trata
        apenas a parcela efêmera do controlador e retorna deletes declarativos
        para o adaptador P4Runtime.
        """

        tag = str(fingerprint_tag).strip()
        if not tag.startswith("ft:"):
            raise ValueError("fingerprint_tag inválido")
        normalized_reason = str(reason).strip() or "inventory_status_changed"
        now_ns = time.monotonic_ns() if now_ns is None else now_ns
        self._expire(now_ns)
        removed_leases: list[dict[str, object]] = []
        for key, lease in list(self.leases.items()):
            if str(lease["fingerprint_tag"]) != tag:
                continue
            removed_leases.append(self._copy(lease))
            self._end_lease(key, now_ns, "revocation")
        self._pending_departures.pop(tag, None)
        return {
            "fingerprint_tag": tag,
            "removed_leases": len(removed_leases),
            "p4_operations": [
                {
                    "operation": "delete",
                    "ingress_port": int(lease["port"]),
                    "source_mac": str(lease["source_mac"]),
                    "fingerprint_tag_server_side": tag,
                    "reason": normalized_reason,
                }
                for lease in removed_leases
            ],
        }

    def resolve_conflict(self, fingerprint_tag_or_conflict_id: str) -> dict[str, object]:
        """Encerra o lock após revisão; uma nova observação ainda é exigida."""

        candidate = str(fingerprint_tag_or_conflict_id)
        conflict_id = candidate if candidate in self.conflicts else self._conflicts_by_tag.get(candidate)
        if conflict_id is None:
            compact = candidate.replace(":", "").replace("-", "")
            if len(compact) == 12:
                conflict_id = self._conflicts_by_mac.get(normalize_mac(candidate))
        if conflict_id is None:
            return {"resolved": False, "failure_reason": "unknown_conflict"}
        conflict = self.conflicts.get(conflict_id)
        if conflict is None:
            return {"resolved": False, "failure_reason": "unknown_conflict"}
        resolved_at_ns = time.monotonic_ns()
        resolution = self._append_history(
            {
                "event_type": "identity_collision_resolved",
                "severity": "informational",
                "conflict_id": conflict_id,
                "fingerprint_tags": list(conflict.get("fingerprint_tags", [])),
                "source_macs": list(conflict.get("source_macs", [])),
                "ports": list(conflict.get("ports", [])),
                "resolved_at_ns": resolved_at_ns,
                "required_next_step": "collect_new_observation_before_reallow",
            },
            persist=False,
        )
        if self.identity_store is not None and not self.identity_store.resolve_conflict(conflict_id, resolution):
            self.history.pop()
            self._history_counter -= 1
            return {"resolved": False, "failure_reason": "persistent_conflict_not_found"}
        self.conflicts.pop(conflict_id, None)
        for tag in conflict.get("fingerprint_tags", []):
            if self._conflicts_by_tag.get(str(tag)) == conflict_id:
                del self._conflicts_by_tag[str(tag)]
        for mac in conflict.get("source_macs", []):
            if self._conflicts_by_mac.get(str(mac)) == conflict_id:
                del self._conflicts_by_mac[str(mac)]
        self._write_audit_jsonl(resolution)
        return {
            "resolved": True,
            "conflict_id": conflict_id,
            "fingerprint_tags": list(conflict.get("fingerprint_tags", [])),
            "ports": list(conflict.get("ports", [])),
            "required_next_step": "collect_new_observation_before_reallow",
            "history_event": resolution,
        }

    def conflict_report(self) -> list[dict[str, object]]:
        """Retorna somente conflitos ativos para alerta, SIEM ou relatório."""

        return [self._copy(conflict) for _, conflict in sorted(self.conflicts.items())]

    def history_report(
        self,
        *,
        fingerprint_tag: str | None = None,
        source_mac: str | None = None,
    ) -> list[dict[str, object]]:
        """Retorna os eventos de identidade, com filtro opcional."""

        normalized_mac = normalize_mac(source_mac) if source_mac is not None else None
        selected: list[dict[str, object]] = []
        for event in self.history:
            tags = set(event.get("fingerprint_tags", []))
            if event.get("fingerprint_tag"):
                tags.add(str(event["fingerprint_tag"]))
            macs = set(event.get("source_macs", []))
            if event.get("source_mac"):
                macs.add(str(event["source_mac"]))
            if fingerprint_tag is not None and fingerprint_tag not in tags:
                continue
            if normalized_mac is not None and normalized_mac not in macs:
                continue
            selected.append(self._copy(event))
        return selected
