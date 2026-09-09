#!/usr/bin/env python3
"""Administra o inventário SQLite privado do C3-agentless.

O comando é executado pelo administrador da controladora, não pelo endpoint.
No enrollment, a chave HMAC chega exclusivamente pela variável de ambiente
configurada pelo serviço da controladora. O banco recebe o UUID privado, o tag
opaco, sinais de classificação e a política; nunca recebe ``K_servidor``.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


PROJECT_DIR = Path(__file__).resolve().parents[1]
ROOT = PROJECT_DIR.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common.agentless_store import (  # noqa: E402
    AgentlessStoreError,
    SQLiteIdentityStore,
    load_server_key_from_environment,
)


DEFAULT_DATABASE = ROOT / "state" / "agentless_controller.sqlite3"


def _emit(document: dict[str, object]) -> None:
    print(json.dumps(document, ensure_ascii=False, sort_keys=True))


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Inventário persistente e privado da controladora C3-agentless"
    )
    parser.add_argument(
        "--database",
        type=Path,
        default=DEFAULT_DATABASE,
        help=f"SQLite local da controladora (padrão: {DEFAULT_DATABASE.relative_to(ROOT)})",
    )
    subcommands = parser.add_subparsers(dest="command", required=True)

    subcommands.add_parser("init", help="cria/valida o esquema privado SQLite")
    subcommands.add_parser("list", help="lista perfis sem expor UUID privado ou K_servidor")

    enroll = subcommands.add_parser("enroll", help="aprova um ativo e gera fingerprint_tag no servidor")
    enroll.add_argument("--server-key-env", default="C3_AGENTLESS_SERVER_KEY")
    enroll.add_argument("--device-class", required=True, help="ex.: printer, notebook, iot")
    enroll.add_argument("--vlan", type=int, required=True)
    enroll.add_argument("--mac", required=True)
    enroll.add_argument("--dhcp-fingerprint", required=True)
    enroll.add_argument("--manufacturer", required=True)
    enroll.add_argument("--traffic-profile", required=True)

    status = subcommands.add_parser("set-status", help="suspende, revoga ou reaprova perfil existente")
    status.add_argument("--fingerprint-tag", required=True)
    status.add_argument("--status", choices=("approved", "suspended", "revoked"), required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        store = SQLiteIdentityStore(args.database)
        if args.command == "init":
            _emit(
                {
                    "record_type": "agentless_inventory_initialized",
                    "database": str(store.path),
                    "secrets_stored": False,
                    "storage": "sqlite_private_controller_inventory",
                }
            )
            return 0
        if args.command == "list":
            _emit(
                {
                    "record_type": "agentless_inventory_list",
                    "database": str(store.path),
                    "profiles": store.list_profile_summaries(),
                    "private_identifiers_exposed": False,
                    "secrets_stored": False,
                }
            )
            return 0
        if args.command == "enroll":
            profile = store.enroll(
                server_key=load_server_key_from_environment(args.server_key_env),
                device_class=args.device_class,
                vlan=args.vlan,
                source_mac=args.mac,
                dhcp_fingerprint=args.dhcp_fingerprint,
                manufacturer=args.manufacturer,
                traffic_profile=args.traffic_profile,
            )
            _emit(
                {
                    "record_type": "agentless_inventory_enrollment",
                    "database": str(store.path),
                    "fingerprint_tag": profile.fingerprint_tag,
                    "device_class": profile.device_class,
                    "vlan": profile.vlan,
                    "source_mac": profile.source_mac,
                    "status": "approved",
                    "private_identifier_exposed": False,
                    "secrets_stored": False,
                }
            )
            return 0
        if args.command == "set-status":
            changed = store.set_profile_status(args.fingerprint_tag, args.status)
            if not changed:
                raise AgentlessStoreError("fingerprint_tag não encontrado no inventário")
            _emit(
                {
                    "record_type": "agentless_inventory_status_changed",
                    "database": str(store.path),
                    "fingerprint_tag": args.fingerprint_tag,
                    "status": args.status,
                }
            )
            return 0
    except (AgentlessStoreError, OSError, ValueError) as exc:
        print(f"[erro] inventário agentless: {exc}", file=sys.stderr)
        return 1
    raise AssertionError(f"subcomando não tratado: {args.command}")


if __name__ == "__main__":
    raise SystemExit(main())
