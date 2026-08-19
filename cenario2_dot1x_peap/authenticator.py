#!/usr/bin/env python3
"""Authenticator semântico EAP/PEAP-MSCHAPv2 + RADIUS para o laboratório.

Não é uma implementação TLS/MSCHAPv2 interoperável nem substitui FreeRADIUS.
Ele preserva a máquina de estados, os atributos RADIUS e as garantias de
enforcement necessárias para comparar arquiteturas de forma repetível.
Senhas nunca são persistidas: a base SQLite usa PBKDF2-SHA256 e consultas
parametrizadas; hashes/respostas/segredos não entram no log de auditoria.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sqlite3
import subprocess
import time
import uuid
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Iterable, Optional


PROJECT_DIR = Path(__file__).resolve().parent
DEFAULT_DB = PROJECT_DIR / "users.db"
KDF_ITERATIONS = 200_000
QUARANTINE_VLAN = 999
LAB_COA_SECRET = b"dot1x-peap-lab-coa-secret-not-for-production"


class SessionState(str, Enum):
    UNAUTHORIZED = "UNAUTHORIZED"
    IDENTITY = "IDENTITY"
    PEAP_TLS = "PEAP_TLS"
    MSCHAP_CHALLENGE = "MSCHAP_CHALLENGE"
    AUTHORIZED = "AUTHORIZED"
    REJECTED = "REJECTED"
    QUARANTINED = "QUARANTINED"
    DISCONNECTED = "DISCONNECTED"


@dataclass(frozen=True)
class AuthDecision:
    session_id: str
    state: str
    authorized: bool
    vlan: int
    messages: tuple[str, ...]
    radius_attributes: dict
    p4_command: Optional[str]
    reason: str


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    password_salt BLOB NOT NULL,
    password_hash BLOB NOT NULL,
    kdf TEXT NOT NULL,
    iterations INTEGER NOT NULL,
    role TEXT NOT NULL,
    vlan INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    allowed_mac TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    username TEXT,
    calling_station_id TEXT NOT NULL,
    nas_id TEXT NOT NULL,
    nas_port INTEGER NOT NULL,
    vlan INTEGER NOT NULL,
    state TEXT NOT NULL,
    started_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    event TEXT NOT NULL,
    session_id TEXT,
    actor TEXT NOT NULL,
    detail TEXT
);
CREATE TABLE IF NOT EXISTS coa_requests (
    request_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at REAL NOT NULL
);
"""


def normalize_mac(mac: str) -> str:
    value = mac.lower()
    if len(value.split(":")) != 6 or any(len(part) != 2 for part in value.split(":")):
        raise ValueError("MAC deve ter o formato aa:bb:cc:dd:ee:ff")
    int(value.replace(":", ""), 16)
    return value


class UserStore:
    def __init__(self, path: Path = DEFAULT_DB) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.executescript(SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        return conn

    def add_user(self, username: str, password: str, vlan: int, role: str = "employee",
                 allowed_mac: Optional[str] = None, enabled: bool = True) -> None:
        if not username or not password or not 1 <= vlan <= 4094:
            raise ValueError("usuário, senha e VLAN válida são obrigatórios")
        salt = os.urandom(16)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, KDF_ITERATIONS)
        with self._connect() as conn:
            conn.execute(
                """INSERT INTO users(username, password_salt, password_hash, kdf, iterations,
                                     role, vlan, enabled, allowed_mac)
                   VALUES (?, ?, ?, 'PBKDF2-SHA256', ?, ?, ?, ?, ?)
                   ON CONFLICT(username) DO UPDATE SET
                     password_salt=excluded.password_salt, password_hash=excluded.password_hash,
                     kdf=excluded.kdf, iterations=excluded.iterations, role=excluded.role,
                     vlan=excluded.vlan, enabled=excluded.enabled, allowed_mac=excluded.allowed_mac""",
                (username, salt, digest, KDF_ITERATIONS, role, vlan, int(enabled), allowed_mac),
            )
            conn.commit()

    def verify(self, username: str, password: str, mac: str) -> tuple[bool, Optional[sqlite3.Row], str]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if row is None or not row["enabled"]:
            return False, None, "usuário inexistente ou desabilitado"
        computed = hashlib.pbkdf2_hmac("sha256", password.encode(), row["password_salt"], row["iterations"])
        if not hmac.compare_digest(computed, row["password_hash"]):
            return False, None, "credencial inválida"
        if row["allowed_mac"] and normalize_mac(mac) != normalize_mac(row["allowed_mac"]):
            return False, None, "MAC não permitido para a identidade"
        return True, row, "ok"

    def create_session(self, session_id: str, username: Optional[str], mac: str, port: int,
                       vlan: int, state: SessionState) -> None:
        now = time.time()
        with self._connect() as conn:
            conn.execute(
                """INSERT INTO sessions(session_id, username, calling_station_id, nas_id, nas_port,
                                        vlan, state, started_at, updated_at)
                   VALUES (?, ?, ?, 'bmv2-lab', ?, ?, ?, ?, ?)""",
                (session_id, username, normalize_mac(mac), port, vlan, state.value, now, now),
            )
            conn.commit()

    def update_session(self, session_id: str, state: SessionState, vlan: Optional[int] = None) -> bool:
        with self._connect() as conn:
            if vlan is None:
                cur = conn.execute("UPDATE sessions SET state=?, updated_at=? WHERE session_id=?",
                                   (state.value, time.time(), session_id))
            else:
                cur = conn.execute("UPDATE sessions SET state=?, vlan=?, updated_at=? WHERE session_id=?",
                                   (state.value, vlan, time.time(), session_id))
            conn.commit()
            return cur.rowcount == 1

    def get_session(self, session_id: str) -> Optional[sqlite3.Row]:
        with self._connect() as conn:
            return conn.execute("SELECT * FROM sessions WHERE session_id=?", (session_id,)).fetchone()

    def revoke_port(self, port: int, mac: str) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """UPDATE sessions SET state=?, updated_at=?
                   WHERE nas_port=? AND calling_station_id=? AND state=?""",
                (SessionState.DISCONNECTED.value, time.time(), port, normalize_mac(mac),
                 SessionState.AUTHORIZED.value),
            )
            conn.commit()
            return cur.rowcount

    def audit(self, event: str, session_id: Optional[str], actor: str, detail: str) -> None:
        with self._connect() as conn:
            conn.execute("INSERT INTO audit_events(ts, event, session_id, actor, detail) VALUES (?, ?, ?, ?, ?)",
                         (time.time(), event, session_id, actor, detail))
            conn.commit()


def radius_vlan_attributes(vlan: int) -> dict:
    return {
        "Tunnel-Type": "VLAN (13)",
        "Tunnel-Medium-Type": "IEEE-802 (6)",
        "Tunnel-Private-Group-ID": str(vlan),
    }


class PeapAuthenticator:
    def __init__(self, store: UserStore, coa_secret: bytes = LAB_COA_SECRET) -> None:
        self.store = store
        self._coa_secret = coa_secret

    @staticmethod
    def _command(port: int, mac: str, vlan: int, action: str = "authorize") -> str:
        if action == "quarantine":
            return f"table_add session_policy quarantine {port} {normalize_mac(mac)}"
        return f"table_add session_policy {action} {port} {normalize_mac(mac)} => {vlan}"

    def authenticate(self, username: str, password: str, mac: str, port: int) -> AuthDecision:
        mac = normalize_mac(mac)
        session_id = uuid.uuid4().hex
        messages = (
            "EAPOL-Start", "EAP-Request/Identity", "EAP-Response/Identity",
            "EAP-Request/PEAP(Start)", "EAP-Response/PEAP(TLS tunnel)",
            "EAP-Request/MSCHAPv2-Challenge", "EAP-Response/MSCHAPv2-Response",
            "RADIUS Access-Request",
        )
        valid, user, reason = self.store.verify(username, password, mac)
        if not valid:
            self.store.create_session(session_id, username, mac, port, QUARANTINE_VLAN, SessionState.REJECTED)
            self.store.audit("Access-Reject", session_id, "radius", reason)
            return AuthDecision(session_id, SessionState.REJECTED.value, False, QUARANTINE_VLAN,
                                messages + ("RADIUS Access-Reject",), {}, None, reason)

        vlan = int(user["vlan"])
        self.store.create_session(session_id, username, mac, port, vlan, SessionState.AUTHORIZED)
        self.store.audit("Access-Accept", session_id, "radius", f"vlan={vlan}")
        return AuthDecision(session_id, SessionState.AUTHORIZED.value, True, vlan,
                            messages + ("RADIUS Access-Accept", "EAP-Success"),
                            radius_vlan_attributes(vlan), self._command(port, mac, vlan), "ok")

    def disconnect(self, port: int, mac: str) -> int:
        count = self.store.revoke_port(port, mac)
        self.store.audit("disconnect", None, "authenticator", f"port={port}; sessions={count}")
        return count

    def coa_quarantine(self, session_id: str, reason: str, authenticator: bytes) -> AuthDecision:
        if not hmac.compare_digest(authenticator, self._coa_secret):
            self.store.audit("CoA-NAK", session_id, "radius", "autenticador de CoA inválido")
            raise PermissionError("CoA autenticado recusado")
        session = self.store.get_session(session_id)
        if session is None or session["state"] != SessionState.AUTHORIZED.value:
            raise LookupError("sessão autorizada não encontrada")
        self.store.update_session(session_id, SessionState.QUARANTINED, QUARANTINE_VLAN)
        request_id = uuid.uuid4().hex
        with self.store._connect() as conn:
            conn.execute("INSERT INTO coa_requests VALUES (?, ?, ?, 'ACK', ?)",
                         (request_id, session_id, reason, time.time()))
            conn.commit()
        self.store.audit("CoA-ACK", session_id, "radius", reason)
        command = self._command(int(session["nas_port"]), session["calling_station_id"], QUARANTINE_VLAN,
                                action="quarantine")
        return AuthDecision(session_id, SessionState.QUARANTINED.value, False, QUARANTINE_VLAN,
                            ("RADIUS CoA-Request", "Authenticator session update", "RADIUS CoA-ACK"),
                            radius_vlan_attributes(QUARANTINE_VLAN), command, reason)


def push_to_bmv2(commands: Iterable[str], thrift_port: int = 9090) -> str:
    proc = subprocess.run(["simple_switch_CLI", "--thrift-port", str(thrift_port)],
                          input="\n".join(commands) + "\n", text=True,
                          capture_output=True, check=False)
    if proc.returncode:
        raise RuntimeError(proc.stderr.strip() or proc.stdout.strip())
    return proc.stdout


def init_demo_database(path: Path, reset: bool = False) -> UserStore:
    if reset and path.exists():
        path.unlink()
    store = UserStore(path)
    # Credenciais didáticas; não são usadas fora deste laboratório.
    store.add_user("alice", "alice-demo-2026", vlan=10, role="employee")
    store.add_user("sensor-01", "sensor-demo-2026", vlan=20, role="iot")
    store.add_user("printer-01", "printer-demo-2026", vlan=30, role="printer")
    return store


def main() -> int:
    parser = argparse.ArgumentParser(description="Authenticator PEAP semântico")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init-db"); init.add_argument("--reset", action="store_true")
    auth = sub.add_parser("authenticate")
    auth.add_argument("--user", required=True); auth.add_argument("--password", required=True)
    auth.add_argument("--mac", required=True); auth.add_argument("--port", type=int, required=True)
    auth.add_argument("--push", action="store_true"); auth.add_argument("--thrift-port", type=int, default=9090)
    coa = sub.add_parser("coa-quarantine")
    coa.add_argument("--session-id", required=True); coa.add_argument("--reason", default="evento de segurança")
    args = parser.parse_args()
    if args.command == "init-db":
        init_demo_database(args.db, args.reset)
        print(f"base criada em {args.db}")
        return 0
    store = UserStore(args.db)
    authenticator = PeapAuthenticator(store)
    if args.command == "authenticate":
        decision = authenticator.authenticate(args.user, args.password, args.mac, args.port)
        print(json.dumps(asdict(decision), ensure_ascii=False, indent=2))
        if args.push and decision.p4_command:
            print(push_to_bmv2([decision.p4_command], args.thrift_port))
    else:
        decision = authenticator.coa_quarantine(args.session_id, args.reason, LAB_COA_SECRET)
        print(json.dumps(asdict(decision), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
