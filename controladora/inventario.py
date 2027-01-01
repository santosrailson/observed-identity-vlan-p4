"""Persistência SQLite privada para a controladora.

A controladora precisa conservar a aprovação administrativa de um ativo sem
gravar uma credencial no endpoint. Este adaptador é o inventário local da
controladora: guarda perfis aprovados, conexões aceitas, conflitos ativos e os
eventos de identidade. O segredo ``K_servidor`` nunca é aceito, serializado ou
gravado aqui; ele deve vir de uma variável de ambiente ou de um cofre de
segredos no processo que executa o enrollment.

SQLite é intencionalmente usado como banco embarcado de controlador único. A
implementação usa consultas parametrizadas, transações ``BEGIN IMMEDIATE``,
WAL, ``synchronous=FULL``, chaves estrangeiras e permissões locais restritas.
Isso protege a confidencialidade operacional no host da controladora, mas não
substitui criptografia de disco/SQLCipher quando houver requisito de
criptografia em repouso.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import sqlite3
import stat
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Iterable, Mapping, TypeVar


if TYPE_CHECKING:
    from .motor import FingerprintProfile


T = TypeVar("T")


class InventoryError(RuntimeError):
    """Falha de integridade, acesso ou persistência do inventário local."""


@dataclass(frozen=True)
class StoreCounters:
    """Contadores necessários para IDs legíveis após reinício do processo."""

    history: int
    conflict: int


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_server_key_from_environment(variable: str = "CONTROLADORA_SERVER_KEY") -> bytes:
    """Lê uma chave HMAC base64 sem persistir ou imprimir seu conteúdo.

    O segredo pertence ao gerenciador de segredos/ambiente da controladora. A
    exigência de pelo menos 32 bytes evita uma chave curta para HMAC-SHA-256.
    """

    name = str(variable).strip()
    if not name:
        raise ValueError("nome da variável de segredo não pode ser vazio")
    encoded = os.environ.get(name, "").strip()
    if not encoded:
        raise InventoryError(f"variável de ambiente {name} ausente")
    try:
        key = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise InventoryError(f"{name} deve conter uma chave base64 válida") from exc
    if len(key) < 32:
        raise InventoryError(f"{name} deve decodificar para ao menos 32 bytes")
    return key


class SQLiteIdentityStore:
    """Repositório local, transacional e de escritor único da controladora.

    A classe abre uma conexão curta por operação. Assim não compartilha uma
    conexão SQLite entre threads e mantém o lock de escrita limitado à
    transação que muda o inventário ou uma trilha de auditoria.
    """

    SCHEMA_VERSION = "4"
    _ID_SUFFIX = re.compile(r"-(\d+)$")
    _FORBIDDEN_AUDIT_KEYS = {
        "server_key",
        "k_servidor",
        "secret",
        "private_key",
        "record_uuid",
        "record_id",
        "kd",
    }

    _SCHEMA = """
    CREATE TABLE IF NOT EXISTS controller_metadata (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS fingerprint_profiles (
        fingerprint_tag TEXT PRIMARY KEY,
        record_uuid TEXT NOT NULL UNIQUE,
        device_class TEXT NOT NULL,
        vlan INTEGER NOT NULL CHECK (vlan BETWEEN 1 AND 4094),
        source_mac TEXT NOT NULL UNIQUE,
        dhcp_fingerprint TEXT NOT NULL,
        manufacturer TEXT NOT NULL,
        traffic_profile TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('approved', 'suspended', 'revoked')),
        created_at_utc TEXT NOT NULL,
        updated_at_utc TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS fingerprint_profiles_status_idx
        ON fingerprint_profiles(status);

    CREATE TABLE IF NOT EXISTS identity_history_events (
        event_seq INTEGER PRIMARY KEY AUTOINCREMENT,
        history_event_id TEXT NOT NULL UNIQUE,
        event_type TEXT NOT NULL,
        severity TEXT NOT NULL,
        fingerprint_tag TEXT REFERENCES fingerprint_profiles(fingerprint_tag)
            ON UPDATE CASCADE ON DELETE RESTRICT,
        source_mac TEXT,
        recorded_at_utc TEXT NOT NULL,
        payload_json TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS identity_history_tag_idx
        ON identity_history_events(fingerprint_tag, event_seq);
    CREATE INDEX IF NOT EXISTS identity_history_mac_idx
        ON identity_history_events(source_mac, event_seq);

    CREATE TABLE IF NOT EXISTS identity_conflicts (
        conflict_id TEXT PRIMARY KEY,
        status TEXT NOT NULL CHECK (status IN ('blocked_pending_operator_review', 'resolved')),
        fingerprint_tag TEXT REFERENCES fingerprint_profiles(fingerprint_tag)
            ON UPDATE CASCADE ON DELETE RESTRICT,
        source_mac TEXT,
        detected_at_utc TEXT NOT NULL,
        resolved_at_utc TEXT,
        payload_json TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS identity_conflicts_status_idx
        ON identity_conflicts(status, detected_at_utc);

    CREATE TABLE IF NOT EXISTS device_connections (
        connection_seq INTEGER PRIMARY KEY AUTOINCREMENT,
        connection_id TEXT NOT NULL UNIQUE,
        fingerprint_tag TEXT NOT NULL REFERENCES fingerprint_profiles(fingerprint_tag)
            ON UPDATE CASCADE ON DELETE RESTRICT,
        ingress_port INTEGER NOT NULL CHECK (ingress_port BETWEEN 1 AND 510),
        source_mac TEXT NOT NULL,
        vlan INTEGER NOT NULL,
        connected_at_utc TEXT NOT NULL,
        disconnected_at_utc TEXT,
        duration_ns INTEGER,
        end_reason TEXT,
        counts_as TEXT NOT NULL DEFAULT 'habit' CHECK (counts_as IN ('habit', 'probation', 'none'))
    );

    CREATE INDEX IF NOT EXISTS device_connections_place_idx
        ON device_connections(fingerprint_tag, ingress_port);

    CREATE TABLE IF NOT EXISTS pending_identity_observations (
        pending_observation_id TEXT PRIMARY KEY,
        status TEXT NOT NULL CHECK (status IN ('pending_operator_approval', 'approved', 'dismissed')),
        ingress_port INTEGER NOT NULL CHECK (ingress_port BETWEEN 1 AND 510),
        source_mac TEXT NOT NULL,
        first_observed_at_utc TEXT NOT NULL,
        last_observed_at_utc TEXT NOT NULL,
        resolved_at_utc TEXT,
        payload_json TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS pending_identity_observations_status_idx
        ON pending_identity_observations(status, last_observed_at_utc);
    """

    def __init__(self, database_path: Path | str, *, timeout_s: float = 5.0) -> None:
        path = Path(database_path).expanduser()
        if not path.name:
            raise ValueError("database_path deve apontar para um arquivo SQLite")
        if timeout_s <= 0:
            raise ValueError("timeout_s deve ser positivo")
        self.path = path
        self.timeout_s = float(timeout_s)
        self.initialize()

    def _ensure_private_location(self) -> None:
        parent = self.path.parent
        if not parent.exists():
            parent.mkdir(parents=True, mode=0o700)
        if not parent.is_dir():
            raise InventoryError(f"diretório do inventário não existe: {parent}")
        if os.name != "nt":
            parent_mode = stat.S_IMODE(parent.stat().st_mode)
            if parent_mode & 0o022:
                raise InventoryError(
                    f"diretório do inventário é gravável por grupo/outros: {parent}; use um diretório privado"
                )
        if self.path.exists():
            mode = self.path.lstat().st_mode
            if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
                raise InventoryError("o arquivo SQLite deve ser regular e não pode ser um link simbólico")

    def _harden_file_permissions(self) -> None:
        if os.name == "nt":
            return
        for candidate in (self.path, self.path.with_name(self.path.name + "-wal"), self.path.with_name(self.path.name + "-shm")):
            if candidate.exists():
                os.chmod(candidate, 0o600)

    def _connect(self) -> sqlite3.Connection:
        self._ensure_private_location()
        try:
            connection = sqlite3.connect(
                str(self.path),
                timeout=self.timeout_s,
                isolation_level=None,
            )
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA trusted_schema = OFF")
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("PRAGMA synchronous = FULL")
            connection.execute("PRAGMA secure_delete = ON")
            connection.execute("PRAGMA temp_store = MEMORY")
            connection.execute(f"PRAGMA busy_timeout = {int(self.timeout_s * 1000)}")
            self._harden_file_permissions()
            return connection
        except sqlite3.Error as exc:
            raise InventoryError(f"não foi possível abrir o inventário SQLite: {exc}") from exc

    def _read(self, operation: Callable[[sqlite3.Connection], T]) -> T:
        connection = self._connect()
        try:
            return operation(connection)
        except sqlite3.Error as exc:
            raise InventoryError(f"falha ao ler o inventário SQLite: {exc}") from exc
        finally:
            connection.close()
            self._harden_file_permissions()

    def _write(self, operation: Callable[[sqlite3.Connection], T]) -> T:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            result = operation(connection)
            connection.execute("COMMIT")
            return result
        except Exception as exc:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            if isinstance(exc, InventoryError):
                raise
            if isinstance(exc, sqlite3.Error):
                raise InventoryError(f"falha ao gravar o inventário SQLite: {exc}") from exc
            raise
        finally:
            connection.close()
            self._harden_file_permissions()

    def initialize(self) -> None:
        """Cria e valida o esquema sem inserir segredos de controlador."""

        connection = self._connect()
        try:
            connection.executescript(self._SCHEMA)
            row = connection.execute(
                "SELECT value FROM controller_metadata WHERE key = 'schema_version'"
            ).fetchone()
            if row is None:
                connection.execute(
                    "INSERT INTO controller_metadata(key, value) VALUES('schema_version', ?)",
                    (self.SCHEMA_VERSION,),
                )
            else:
                current_version = str(row["value"])
                if current_version not in {"1", "2", "3", self.SCHEMA_VERSION}:
                    raise InventoryError(
                        f"schema SQLite incompatível: {current_version} (esperado {self.SCHEMA_VERSION})"
                    )
                if current_version == "3":
                    connection.execute(
                        "ALTER TABLE device_connections ADD COLUMN counts_as TEXT NOT NULL DEFAULT 'habit' "
                        "CHECK (counts_as IN ('habit', 'probation', 'none'))"
                    )
                    connection.execute("UPDATE device_connections SET counts_as = 'none' WHERE end_reason = 'clone_refused'")
                if current_version != self.SCHEMA_VERSION:
                    connection.execute(
                        "UPDATE controller_metadata SET value = ? WHERE key = 'schema_version'",
                        (self.SCHEMA_VERSION,),
                    )
        except sqlite3.Error as exc:
            raise InventoryError(f"falha ao inicializar o inventário SQLite: {exc}") from exc
        finally:
            connection.close()
            self._harden_file_permissions()

    @staticmethod
    def _profile_values(profile: "FingerprintProfile") -> tuple[object, ...]:
        normalized = profile.normalized()
        record_uuid = normalized.record_uuid or uuid.uuid4().hex
        return (
            normalized.fingerprint_tag,
            record_uuid,
            normalized.device_class,
            int(normalized.vlan),
            normalized.source_mac,
            normalized.dhcp_fingerprint,
            normalized.manufacturer,
            normalized.traffic_profile,
        )

    def bootstrap_profiles(self, profiles: Iterable["FingerprintProfile"]) -> None:
        """Insere/atualiza perfis já aprovados sem reativar perfil suspenso.

        O caminho é útil para o inventário determinístico de laboratório. Uma
        implantação operacional deve preferir :meth:`enroll`, que gera o UUID
        privado e o tag a partir do segredo externo da controladora.
        """

        values = [self._profile_values(profile) for profile in profiles]
        if not values:
            return
        now = _utc_now()

        def operation(connection: sqlite3.Connection) -> None:
            for value in values:
                connection.execute(
                    """
                    INSERT INTO fingerprint_profiles(
                        fingerprint_tag, record_uuid, device_class, vlan, source_mac,
                        dhcp_fingerprint, manufacturer, traffic_profile, status,
                        created_at_utc, updated_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'approved', ?, ?)
                    ON CONFLICT(fingerprint_tag) DO UPDATE SET
                        device_class = excluded.device_class,
                        vlan = excluded.vlan,
                        source_mac = excluded.source_mac,
                        dhcp_fingerprint = excluded.dhcp_fingerprint,
                        manufacturer = excluded.manufacturer,
                        traffic_profile = excluded.traffic_profile,
                        updated_at_utc = excluded.updated_at_utc
                    """,
                    (*value, now, now),
                )

        try:
            self._write(operation)
        except InventoryError:
            raise
        except sqlite3.IntegrityError as exc:
            raise InventoryError("MAC ou UUID privado já pertence a outro perfil do inventário") from exc

    def enroll(
        self,
        *,
        server_key: bytes,
        device_class: str,
        vlan: int,
        source_mac: str,
        dhcp_fingerprint: str,
        manufacturer: str,
        traffic_profile: str,
        record_uuid: str | None = None,
    ) -> "FingerprintProfile":
        """Aprova um novo ativo e gera seu tag sem usar sinais como segredo."""

        from .motor import FingerprintProfile, fingerprint_tag_for_record

        private_record = record_uuid or uuid.uuid4().hex
        profile = FingerprintProfile(
            fingerprint_tag=fingerprint_tag_for_record(private_record, server_key=server_key),
            device_class=device_class,
            vlan=vlan,
            source_mac=source_mac,
            dhcp_fingerprint=dhcp_fingerprint,
            manufacturer=manufacturer,
            traffic_profile=traffic_profile,
            record_uuid=private_record,
        ).normalized()
        self.bootstrap_profiles((profile,))
        return profile

    def load_profiles(self, *, include_inactive: bool = False) -> dict[str, "FingerprintProfile"]:
        """Carrega somente os perfis que o motor pode usar na classificação."""

        from .motor import FingerprintProfile

        query = (
            "SELECT fingerprint_tag, record_uuid, device_class, vlan, source_mac, "
            "dhcp_fingerprint, manufacturer, traffic_profile FROM fingerprint_profiles"
        )
        if not include_inactive:
            query += " WHERE status = 'approved'"
        query += " ORDER BY fingerprint_tag"

        def operation(connection: sqlite3.Connection) -> list[sqlite3.Row]:
            return list(connection.execute(query))

        profiles: dict[str, FingerprintProfile] = {}
        for row in self._read(operation):
            profile = FingerprintProfile(
                fingerprint_tag=str(row["fingerprint_tag"]),
                device_class=str(row["device_class"]),
                vlan=int(row["vlan"]),
                source_mac=str(row["source_mac"]),
                dhcp_fingerprint=str(row["dhcp_fingerprint"]),
                manufacturer=str(row["manufacturer"]),
                traffic_profile=str(row["traffic_profile"]),
                record_uuid=str(row["record_uuid"]),
            ).normalized()
            profiles[profile.fingerprint_tag] = profile
        return profiles

    def list_profile_summaries(self) -> list[dict[str, object]]:
        """Lista o inventário administrativo sem expor UUID privado ou segredo."""

        def operation(connection: sqlite3.Connection) -> list[sqlite3.Row]:
            return list(
                connection.execute(
                    """
                    SELECT fingerprint_tag, device_class, vlan, source_mac, status,
                           created_at_utc, updated_at_utc
                    FROM fingerprint_profiles
                    ORDER BY created_at_utc, fingerprint_tag
                    """
                )
            )

        return [dict(row) for row in self._read(operation)]

    def set_profile_status(self, fingerprint_tag: str, status: str) -> bool:
        """Suspende/revoga um ativo sem apagar sua evidência histórica."""

        normalized_status = str(status).strip().casefold()
        if normalized_status not in {"approved", "suspended", "revoked"}:
            raise ValueError("status deve ser approved, suspended ou revoked")
        tag = str(fingerprint_tag).strip()
        if not tag.startswith("ft:"):
            raise ValueError("fingerprint_tag inválido")

        def operation(connection: sqlite3.Connection) -> bool:
            cursor = connection.execute(
                "UPDATE fingerprint_profiles SET status = ?, updated_at_utc = ? WHERE fingerprint_tag = ?",
                (normalized_status, _utc_now(), tag),
            )
            return cursor.rowcount == 1

        return self._write(operation)

    @staticmethod
    def _pending_payload(
        *,
        pending_observation_id: str,
        ingress_port: int,
        source_mac: str,
        dhcp_fingerprint: str,
        manufacturer: str,
        traffic_profile: str,
        fingerprint_digest: str,
        reason: str,
        confidence: float,
        observed_at_utc: str,
    ) -> dict[str, object]:
        """Monta uma observação pendente sem aceitar campos secretos."""

        if not 1 <= int(ingress_port) <= 510:
            raise ValueError("porta pendente deve estar entre 1 e 510")
        compact_mac = str(source_mac).replace(":", "").replace("-", "").casefold()
        if len(compact_mac) != 12 or any(char not in "0123456789abcdef" for char in compact_mac):
            raise ValueError("MAC pendente inválido")
        values = {
            "dhcp_fingerprint": str(dhcp_fingerprint).strip(),
            "manufacturer": str(manufacturer).strip(),
            "traffic_profile": str(traffic_profile).strip(),
            "fingerprint_digest": str(fingerprint_digest).strip(),
            "reason": str(reason).strip(),
            "observed_at_utc": str(observed_at_utc).strip(),
        }
        if not all(values.values()):
            raise ValueError("observação pendente incompleta")
        return {
            "pending_observation_id": str(pending_observation_id),
            "status": "pending_operator_approval",
            "ingress_port": int(ingress_port),
            "source_mac": ":".join(compact_mac[index : index + 2] for index in range(0, 12, 2)),
            "dhcp_fingerprint": values["dhcp_fingerprint"],
            "manufacturer": values["manufacturer"],
            "traffic_profile": values["traffic_profile"],
            "fingerprint_digest": values["fingerprint_digest"],
            "reason": values["reason"],
            "confidence": round(float(confidence), 4),
            "first_observed_at_utc": values["observed_at_utc"],
            "last_observed_at_utc": values["observed_at_utc"],
            "repeat_count": 1,
        }

    def record_pending_observation(
        self,
        *,
        ingress_port: int,
        source_mac: str,
        dhcp_fingerprint: str,
        manufacturer: str,
        traffic_profile: str,
        fingerprint_digest: str,
        reason: str,
        confidence: float,
        observed_at_utc: str | None = None,
    ) -> dict[str, object]:
        """Persiste uma descoberta não aprovada para decisão posterior.

        Repetições do mesmo MAC na mesma porta são coalescidas. A observação
        continua em quarentena/default drop até uma aprovação explícita; ela
        não cria profile nem lease por conta própria.
        """

        payload = self._pending_payload(
            pending_observation_id=f"pending-{uuid.uuid4().hex}",
            ingress_port=ingress_port,
            source_mac=source_mac,
            dhcp_fingerprint=dhcp_fingerprint,
            manufacturer=manufacturer,
            traffic_profile=traffic_profile,
            fingerprint_digest=fingerprint_digest,
            reason=reason,
            confidence=confidence,
            observed_at_utc=observed_at_utc or _utc_now(),
        )
        self._assert_audit_safe(payload)

        def operation(connection: sqlite3.Connection) -> dict[str, object]:
            existing = connection.execute(
                """
                SELECT pending_observation_id, payload_json
                FROM pending_identity_observations
                WHERE status = 'pending_operator_approval'
                  AND ingress_port = ? AND source_mac = ?
                ORDER BY last_observed_at_utc DESC, pending_observation_id
                LIMIT 1
                """,
                (payload["ingress_port"], payload["source_mac"]),
            ).fetchone()
            if existing is not None:
                current = self._json_object(str(existing["payload_json"]), kind="observação pendente")
                current["last_observed_at_utc"] = payload["last_observed_at_utc"]
                current["repeat_count"] = int(current.get("repeat_count", 1)) + 1
                current["reason"] = payload["reason"]
                current["confidence"] = payload["confidence"]
                current["fingerprint_digest"] = payload["fingerprint_digest"]
                connection.execute(
                    """
                    UPDATE pending_identity_observations
                    SET last_observed_at_utc = ?, payload_json = ?
                    WHERE pending_observation_id = ?
                    """,
                    (
                        current["last_observed_at_utc"],
                        json.dumps(current, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
                        str(existing["pending_observation_id"]),
                    ),
                )
                return current
            connection.execute(
                """
                INSERT INTO pending_identity_observations(
                    pending_observation_id, status, ingress_port, source_mac,
                    first_observed_at_utc, last_observed_at_utc, resolved_at_utc, payload_json
                ) VALUES (?, 'pending_operator_approval', ?, ?, ?, ?, NULL, ?)
                """,
                (
                    payload["pending_observation_id"],
                    payload["ingress_port"],
                    payload["source_mac"],
                    payload["first_observed_at_utc"],
                    payload["last_observed_at_utc"],
                    json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
                ),
            )
            return payload

        return self._write(operation)

    def get_pending_observation(self, pending_observation_id: str) -> dict[str, object] | None:
        """Busca uma descoberta ainda aguardando o operador."""

        candidate = str(pending_observation_id).strip()
        if not candidate.startswith("pending-"):
            raise ValueError("ID de observação pendente inválido")

        def operation(connection: sqlite3.Connection) -> sqlite3.Row | None:
            return connection.execute(
                """
                SELECT payload_json FROM pending_identity_observations
                WHERE pending_observation_id = ? AND status = 'pending_operator_approval'
                """,
                (candidate,),
            ).fetchone()

        row = self._read(operation)
        return self._json_object(str(row["payload_json"]), kind="observação pendente") if row is not None else None

    def list_pending_observations(self) -> list[dict[str, object]]:
        """Lista somente dispositivos ainda em quarentena aguardando aprovação."""

        def operation(connection: sqlite3.Connection) -> list[sqlite3.Row]:
            return list(
                connection.execute(
                    """
                    SELECT payload_json FROM pending_identity_observations
                    WHERE status = 'pending_operator_approval'
                    ORDER BY first_observed_at_utc, pending_observation_id
                    """
                )
            )

        return [self._json_object(str(row["payload_json"]), kind="observação pendente") for row in self._read(operation)]

    def resolve_pending_observation(self, pending_observation_id: str, *, status: str) -> bool:
        """Fecha a descoberta após aprovação ou descarte administrativo."""

        candidate = str(pending_observation_id).strip()
        normalized_status = str(status).strip().casefold()
        if not candidate.startswith("pending-"):
            raise ValueError("ID de observação pendente inválido")
        if normalized_status not in {"approved", "dismissed"}:
            raise ValueError("status pendente deve ser approved ou dismissed")

        def operation(connection: sqlite3.Connection) -> bool:
            cursor = connection.execute(
                """
                UPDATE pending_identity_observations
                SET status = ?, resolved_at_utc = ?
                WHERE pending_observation_id = ? AND status = 'pending_operator_approval'
                """,
                (normalized_status, _utc_now(), candidate),
            )
            return cursor.rowcount == 1

        return self._write(operation)

    @classmethod
    def _assert_audit_safe(cls, value: object) -> None:
        if isinstance(value, Mapping):
            for key, nested in value.items():
                normalized_key = str(key).strip().casefold()
                if normalized_key in cls._FORBIDDEN_AUDIT_KEYS or normalized_key.endswith("_secret"):
                    raise InventoryError(f"campo sensível proibido em trilha de auditoria: {key}")
                cls._assert_audit_safe(nested)
        elif isinstance(value, (list, tuple)):
            for nested in value:
                cls._assert_audit_safe(nested)

    @staticmethod
    def _event_identity(event: Mapping[str, object]) -> tuple[str | None, str | None]:
        tag = event.get("fingerprint_tag")
        if not isinstance(tag, str):
            tags = event.get("fingerprint_tags", [])
            tag = str(tags[0]) if isinstance(tags, list) and tags else None
        mac = event.get("source_mac")
        if not isinstance(mac, str):
            macs = event.get("source_macs", [])
            mac = str(macs[0]) if isinstance(macs, list) and macs else None
        return tag, mac

    @classmethod
    def _history_row(cls, event: Mapping[str, object]) -> tuple[object, ...]:
        cls._assert_audit_safe(event)
        event_id = event.get("history_event_id")
        event_type = event.get("event_type")
        severity = event.get("severity")
        recorded_at = event.get("recorded_at_utc")
        if not all(isinstance(value, str) and value for value in (event_id, event_type, severity, recorded_at)):
            raise InventoryError("evento de auditoria incompleto")
        tag, mac = cls._event_identity(event)
        return (
            event_id,
            event_type,
            severity,
            tag,
            mac,
            recorded_at,
            json.dumps(dict(event), ensure_ascii=False, sort_keys=True, separators=(",", ":")),
        )

    @staticmethod
    def _json_object(raw: str, *, kind: str) -> dict[str, object]:
        try:
            value = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise InventoryError(f"{kind} corrompido no inventário SQLite") from exc
        if not isinstance(value, dict):
            raise InventoryError(f"{kind} inválido no inventário SQLite")
        return value

    @staticmethod
    def _insert_history(connection: sqlite3.Connection, event: Mapping[str, object]) -> None:
        row = SQLiteIdentityStore._history_row(event)
        connection.execute(
            """
            INSERT INTO identity_history_events(
                history_event_id, event_type, severity, fingerprint_tag, source_mac,
                recorded_at_utc, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(history_event_id) DO NOTHING
            """,
            row,
        )

    def record_history_event(self, event: Mapping[str, object]) -> None:
        """Persiste um evento de identidade."""

        self._write(lambda connection: self._insert_history(connection, event))

    def open_connection(self, connection_record: Mapping[str, object]) -> None:
        """Registra o início de uma conexão aceita."""

        fields = ("connection_id", "fingerprint_tag", "port", "source_mac", "vlan", "connected_at_utc", "counts_as")
        self._write(
            lambda connection: connection.execute(
                """
                INSERT INTO device_connections(
                    connection_id, fingerprint_tag, ingress_port, source_mac, vlan, connected_at_utc, counts_as
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(connection_id) DO NOTHING
                """,
                tuple(connection_record[name] for name in fields),
            )
        )

    def close_connection(self, connection_record: Mapping[str, object]) -> None:
        """Registra o fim, a duração e a causa do encerramento."""

        fields = ("disconnected_at_utc", "duration_ns", "end_reason", "counts_as", "connection_id")

        def operation(connection: sqlite3.Connection) -> None:
            connection.execute(
                """
                UPDATE device_connections
                SET disconnected_at_utc = ?, duration_ns = ?, end_reason = ?, counts_as = ?
                WHERE connection_id = ? AND end_reason IS NULL
                """,
                tuple(connection_record[name] for name in fields),
            )
            if connection_record["end_reason"] == "clone_refused":
                connection.execute(
                    """
                    UPDATE device_connections SET counts_as = 'none'
                    WHERE fingerprint_tag = ? AND ingress_port = ? AND counts_as = 'probation'
                    """,
                    (connection_record["fingerprint_tag"], connection_record["port"]),
                )

        self._write(operation)

    def release_port(self, fingerprint_tag: str, port: int, *, forget_others: bool) -> None:
        """Converte o tempo provisório em histórico e, se for o caso, encerra o hábito antigo."""

        def operation(connection: sqlite3.Connection) -> None:
            connection.execute(
                """
                UPDATE device_connections SET counts_as = 'habit'
                WHERE fingerprint_tag = ? AND ingress_port = ? AND counts_as = 'probation'
                """,
                (fingerprint_tag, port),
            )
            if forget_others:
                connection.execute(
                    "UPDATE device_connections SET counts_as = 'none' WHERE fingerprint_tag = ? AND ingress_port <> ?",
                    (fingerprint_tag, port),
                )

        self._write(operation)

    def close_interrupted_connections(self) -> None:
        """Encerra, sem somar tempo, o que ficou aberto na parada da controladora."""

        self._write(
            lambda connection: connection.execute(
                "UPDATE device_connections SET end_reason = 'controller_restart' WHERE end_reason IS NULL"
            )
        )

    def load_port_time(
        self, *, weight: Callable[[float, float], float]
    ) -> tuple[dict[tuple[str, int], float], dict[tuple[str, int], int], dict[tuple[str, int], int]]:
        """Histórico ponderado, tempo provisório e tempo liberado, por porta.

        O tempo liberado não tem peso e segue a ordem da primeira entrada.
        """

        rows = self._read(
            lambda connection: list(
                connection.execute(
                    """
                    SELECT fingerprint_tag, ingress_port, duration_ns, disconnected_at_utc, counts_as
                    FROM device_connections
                    WHERE duration_ns IS NOT NULL AND counts_as <> 'none'
                    ORDER BY connection_seq
                    """
                )
            )
        )
        now = datetime.now(timezone.utc)
        habit: dict[tuple[str, int], float] = {}
        probation: dict[tuple[str, int], int] = {}
        entries: dict[tuple[str, int], int] = {}
        for row in rows:
            place = (str(row["fingerprint_tag"]), int(row["ingress_port"]))
            entries.setdefault(place, 0)
            if row["counts_as"] == "probation":
                probation[place] = probation.get(place, 0) + int(row["duration_ns"])
            else:
                age = (now - datetime.fromisoformat(str(row["disconnected_at_utc"]))).total_seconds() * 1e9
                habit[place] = habit.get(place, 0.0) + weight(int(row["duration_ns"]), age)
                entries[place] += int(row["duration_ns"])
        return habit, probation, entries

    def load_connections(self, *, limit: int) -> list[dict[str, object]]:
        """As últimas conexões, da mais antiga para a mais recente."""

        rows = self._read(
            lambda connection: list(
                connection.execute(
                    """
                    SELECT connection_id, fingerprint_tag, ingress_port AS port, source_mac, vlan,
                           connected_at_utc, disconnected_at_utc, duration_ns, end_reason, counts_as
                    FROM device_connections ORDER BY connection_seq DESC LIMIT ?
                    """,
                    (int(limit),),
                )
            )
        )
        return [dict(row) for row in reversed(rows)]

    def record_conflict(self, conflict: Mapping[str, object], history_event: Mapping[str, object]) -> None:
        """Grava lock e evidência de colisão na mesma transação."""

        self._assert_audit_safe(conflict)
        conflict_id = conflict.get("conflict_id")
        status = conflict.get("status")
        detected_at = conflict.get("detected_at_utc")
        if not all(isinstance(value, str) and value for value in (conflict_id, status, detected_at)):
            raise InventoryError("conflito de identidade incompleto")
        tag, mac = self._event_identity(conflict)
        payload = json.dumps(dict(conflict), ensure_ascii=False, sort_keys=True, separators=(",", ":"))

        def operation(connection: sqlite3.Connection) -> None:
            self._insert_history(connection, history_event)
            connection.execute(
                """
                INSERT INTO identity_conflicts(
                    conflict_id, status, fingerprint_tag, source_mac, detected_at_utc,
                    resolved_at_utc, payload_json
                ) VALUES (?, ?, ?, ?, ?, NULL, ?)
                ON CONFLICT(conflict_id) DO UPDATE SET
                    status = excluded.status,
                    fingerprint_tag = excluded.fingerprint_tag,
                    source_mac = excluded.source_mac,
                    detected_at_utc = excluded.detected_at_utc,
                    resolved_at_utc = NULL,
                    payload_json = excluded.payload_json
                """,
                (conflict_id, status, tag, mac, detected_at, payload),
            )

        self._write(operation)

    def resolve_conflict(self, conflict_id: str, history_event: Mapping[str, object]) -> bool:
        """Fecha o lock e registra a resolução atomicamente."""

        def operation(connection: sqlite3.Connection) -> bool:
            cursor = connection.execute(
                """
                UPDATE identity_conflicts
                SET status = 'resolved', resolved_at_utc = ?
                WHERE conflict_id = ? AND status = 'blocked_pending_operator_review'
                """,
                (_utc_now(), conflict_id),
            )
            if cursor.rowcount != 1:
                return False
            self._insert_history(connection, history_event)
            return True

        return self._write(operation)

    def load_active_conflicts(self) -> dict[str, dict[str, object]]:
        """Restaura somente locks ainda pendentes de revisão humana."""

        def operation(connection: sqlite3.Connection) -> list[sqlite3.Row]:
            return list(
                connection.execute(
                    """
                    SELECT conflict_id, payload_json
                    FROM identity_conflicts
                    WHERE status = 'blocked_pending_operator_review'
                    ORDER BY detected_at_utc, conflict_id
                    """
                )
            )

        conflicts: dict[str, dict[str, object]] = {}
        for row in self._read(operation):
            conflict = self._json_object(str(row["payload_json"]), kind="conflito")
            conflict_id = str(row["conflict_id"])
            if conflict.get("conflict_id") != conflict_id:
                raise InventoryError("conflict_id inconsistente no inventário SQLite")
            conflicts[conflict_id] = conflict
        return conflicts

    def load_history(self) -> list[dict[str, object]]:
        """Carrega os eventos de identidade em ordem de inserção."""

        def operation(connection: sqlite3.Connection) -> list[sqlite3.Row]:
            return list(connection.execute("SELECT payload_json FROM identity_history_events ORDER BY event_seq"))

        return [self._json_object(str(row["payload_json"]), kind="evento de histórico") for row in self._read(operation)]

    def counters(self) -> StoreCounters:
        """Deriva os próximos IDs legíveis sem reusar IDs após reinício."""

        def operation(connection: sqlite3.Connection) -> tuple[list[str], list[str]]:
            histories = [str(row["history_event_id"]) for row in connection.execute("SELECT history_event_id FROM identity_history_events")]
            conflicts = [str(row["conflict_id"]) for row in connection.execute("SELECT conflict_id FROM identity_conflicts")]
            return histories, conflicts

        history_ids, conflict_ids = self._read(operation)

        def maximum(values: Iterable[str]) -> int:
            found = []
            for value in values:
                match = self._ID_SUFFIX.search(value)
                if match is not None:
                    found.append(int(match.group(1)))
            return max(found, default=0)

        return StoreCounters(history=maximum(history_ids), conflict=maximum(conflict_ids))
