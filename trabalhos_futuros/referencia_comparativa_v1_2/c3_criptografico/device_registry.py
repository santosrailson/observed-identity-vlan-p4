#!/usr/bin/env python3
"""device_registry.py — pré-cadastro de dispositivos.

O admin popula este banco ANTES de conectar os dispositivos.
O registrar.py consulta este banco quando detecta um MAC novo.

A master_key e os tokens NUNCA entram aqui — vivem em secrets.json.

CLI:
    add       Cadastra ou atualiza um dispositivo
    list      Lista todos os dispositivos
    lookup    Consulta um MAC específico
    remove    Remove / desativa um dispositivo
    audit     Exibe o log de auditoria
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import time
from pathlib import Path
from typing import Optional

DB_PATH = Path(__file__).resolve().parent / "device_registry.db"

CLASS_NAMES = ("unknown", "pc", "iot", "printer", "suspect", "accesspoint")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    mac             TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    owner           TEXT,
    department      TEXT,
    model           TEXT,
    location        TEXT,
    intended_class  TEXT NOT NULL,
    approved        INTEGER NOT NULL DEFAULT 1,
    expires_at      INTEGER,
    notes           TEXT,
    bypass_mode     INTEGER NOT NULL DEFAULT 0,
    registered_at   INTEGER NOT NULL,
    registered_by   TEXT NOT NULL DEFAULT 'admin'
);

CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         INTEGER NOT NULL,
    action     TEXT NOT NULL,
    mac        TEXT,
    actor      TEXT NOT NULL DEFAULT 'system',
    detail     TEXT
);
"""


# --------------------------------------------------------------------------- #
#  Conexão
# --------------------------------------------------------------------------- #

def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.executescript(_SCHEMA)
    try:
        conn.execute(
            "ALTER TABLE devices ADD COLUMN bypass_mode INTEGER NOT NULL DEFAULT 0"
        )
        conn.commit()
    except sqlite3.OperationalError:
        pass  # coluna já existe (banco criado antes desta versão)
    return conn


# --------------------------------------------------------------------------- #
#  API pública (usada pelo registrar.py)
# --------------------------------------------------------------------------- #

def lookup(mac: str) -> Optional[dict]:
    """Retorna o registro do dispositivo ou None."""
    with _connect() as conn:
        row = conn.execute(
            "SELECT * FROM devices WHERE mac = ?", (mac.lower(),)
        ).fetchone()
    return dict(row) if row else None


def is_valid(device: dict) -> tuple[bool, str]:
    """Verifica aprovação e validade temporal."""
    if not device.get("approved"):
        return False, "não aprovado"
    exp = device.get("expires_at")
    if exp and int(time.time()) > exp:
        from datetime import datetime
        exp_str = datetime.fromtimestamp(exp).strftime("%Y-%m-%d %H:%M")
        return False, f"expirado em {exp_str}"
    return True, "ok"


def log_action(action: str, mac: str = None,
               actor: str = "registrar", detail: str = None):
    with _connect() as conn:
        conn.execute(
            "INSERT INTO audit_log (ts, action, mac, actor, detail) "
            "VALUES (?, ?, ?, ?, ?)",
            (int(time.time()), action, mac, actor, detail),
        )
        conn.commit()


# --------------------------------------------------------------------------- #
#  Comandos CLI
# --------------------------------------------------------------------------- #

def cmd_add(args):
    expires_at = None
    if args.expires_days:
        expires_at = int(time.time()) + args.expires_days * 86400

    bypass_mode = 1 if getattr(args, "bypass", False) else 0
    with _connect() as conn:
        conn.execute("""
            INSERT INTO devices
                (mac, name, owner, department, model, location,
                 intended_class, approved, expires_at, notes,
                 bypass_mode, registered_at, registered_by)
            VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)
            ON CONFLICT(mac) DO UPDATE SET
                name=excluded.name, owner=excluded.owner,
                department=excluded.department, model=excluded.model,
                location=excluded.location,
                intended_class=excluded.intended_class,
                expires_at=excluded.expires_at, notes=excluded.notes,
                bypass_mode=excluded.bypass_mode,
                registered_by=excluded.registered_by
        """, (
            args.mac.lower(), args.name, args.owner, args.department,
            args.model, args.location, args.klass, expires_at,
            args.notes, bypass_mode, int(time.time()), args.by,
        ))
        conn.commit()
    bypass_str = " [BYPASS]" if bypass_mode else ""
    log_action("registered", mac=args.mac.lower(), actor=args.by,
               detail=f"class={args.klass}{bypass_str}")
    print(f"[ok] {args.mac.lower()} cadastrado como '{args.klass}'{bypass_str}")


def cmd_list(args):
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM devices ORDER BY registered_at DESC"
        ).fetchall()

    now = int(time.time())
    print(f"{'MAC':<20} {'NOME':<20} {'CLASSE':<10} {'DEPT':<14} "
          f"{'VALIDADE':<22} {'STATUS'}")
    print("-" * 100)
    for r in rows:
        exp = r["expires_at"]
        if exp is None:
            val_str = "sem expiração"
        else:
            from datetime import datetime
            val_str = datetime.fromtimestamp(exp).strftime("%Y-%m-%d")
        status = "✓ ativo" if r["approved"] and (not exp or now < exp) else "✗ inativo"
        bypass_tag = " [bypass]" if r["bypass_mode"] else ""
        klass_col = r["intended_class"] + bypass_tag
        print(f"{r['mac']:<20} {(r['name'] or ''):<20} {klass_col:<20} "
              f"{(r['department'] or ''):<14} {val_str:<22} {status}")
    print(f"\n{len(rows)} dispositivo(s) cadastrado(s)")


def cmd_lookup(args):
    dev = lookup(args.mac)
    if dev is None:
        print(f"MAC {args.mac} não encontrado no registro")
        return
    print(json.dumps(dev, indent=2, ensure_ascii=False))
    valid, reason = is_valid(dev)
    print(f"\nValidade: {'OK' if valid else 'NEGADO — ' + reason}")


def cmd_remove(args):
    with _connect() as conn:
        conn.execute(
            "UPDATE devices SET approved = 0 WHERE mac = ?",
            (args.mac.lower(),)
        )
        conn.commit()
    log_action("deactivated", mac=args.mac.lower(), actor=args.by)
    print(f"[ok] {args.mac.lower()} desativado (continuará em quarentena)")


def cmd_audit(args):
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM audit_log ORDER BY ts DESC LIMIT ?",
            (args.limit,)
        ).fetchall()
    from datetime import datetime
    for r in rows:
        ts_str = datetime.fromtimestamp(r["ts"]).strftime("%Y-%m-%d %H:%M:%S")
        mac = r["mac"] or "-"
        detail = r["detail"] or ""
        print(f"[{ts_str}] {r['action']:<16} mac={mac:<20} "
              f"actor={r['actor']:<12} {detail}")


# --------------------------------------------------------------------------- #
#  CLI
# --------------------------------------------------------------------------- #

def main(argv=None):
    p = argparse.ArgumentParser(
        description="Registro de dispositivos — pré-cadastro para auto-enroll")
    sub = p.add_subparsers(dest="command", required=True)

    # add
    pa = sub.add_parser("add", help="cadastra ou atualiza um dispositivo")
    pa.add_argument("--mac", required=True, help="endereço MAC (ex: aa:bb:cc:dd:ee:ff)")
    pa.add_argument("--name", required=True, help="nome amigável")
    pa.add_argument("--class", dest="klass", required=True, choices=CLASS_NAMES)
    pa.add_argument("--owner", help="responsável (email/nome)")
    pa.add_argument("--department", help="departamento")
    pa.add_argument("--model", help="modelo do dispositivo")
    pa.add_argument("--location", help="localização física")
    pa.add_argument("--expires-days", type=int, metavar="N",
                    help="dias até expirar (omitir = sem expiração)")
    pa.add_argument("--bypass", action="store_true",
                    help="dispositivo de infraestrutura (não envia identity shim, ex: AP, câmera)")
    pa.add_argument("--notes", help="observações livres")
    pa.add_argument("--by", default="admin", help="quem está cadastrando")

    # list
    sub.add_parser("list", help="lista todos os dispositivos cadastrados")

    # lookup
    pl = sub.add_parser("lookup", help="consulta um MAC específico")
    pl.add_argument("--mac", required=True)

    # remove
    pr = sub.add_parser("remove", help="desativa um dispositivo")
    pr.add_argument("--mac", required=True)
    pr.add_argument("--by", default="admin")

    # audit
    pau = sub.add_parser("audit", help="exibe log de auditoria")
    pau.add_argument("--limit", type=int, default=50)

    args = p.parse_args(argv)
    dispatch = {
        "add":    cmd_add,
        "list":   cmd_list,
        "lookup": cmd_lookup,
        "remove": cmd_remove,
        "audit":  cmd_audit,
    }
    dispatch[args.command](args)


if __name__ == "__main__":
    main()
