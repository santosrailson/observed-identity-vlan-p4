"""Inicialização segura do painel web local."""

from __future__ import annotations

import argparse
import ipaddress
import logging
import os
from pathlib import Path

import uvicorn

from .app import create_app
from .security import SessionManager, security_settings_from_environment
from .service import ControllerSettings, DEFAULT_DATABASE, DEFAULT_DEVICE_CONFIG, DEFAULT_P4INFO


def _loopback(host: str) -> bool:
    normalized = host.strip().casefold()
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Painel web da controladora de VLAN por identidade observada")
    parser.add_argument("--host", default="127.0.0.1", help="bind HTTP; o padrão não expõe o painel à rede")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--database", type=Path, default=DEFAULT_DATABASE)
    parser.add_argument("--p4runtime-address", default=os.environ.get("P4RUNTIME_ADDR", "127.0.0.1:9559"))
    parser.add_argument("--p4info", type=Path, default=DEFAULT_P4INFO)
    parser.add_argument("--device-config", type=Path, default=DEFAULT_DEVICE_CONFIG)
    parser.add_argument("--lease-ttl-seconds", type=int, default=300)
    parser.add_argument("--minimum-history-seconds", type=int, default=300, help="tempo de conexão que torna uma porta habitual")
    parser.add_argument("--probation-seconds", type=int, default=86_400, help="tempo de conexão que libera uma porta incomum")
    parser.add_argument("--half-life-seconds", type=int, default=604_800, help="tempo em que uma conexão perde metade do peso")
    parser.add_argument("--server-key-env", default="CONTROLADORA_SERVER_KEY")
    parser.add_argument("--admin-password-env", default="PAINEL_ADMIN_PASSWORD")
    parser.add_argument("--session-secret-env", default="PAINEL_SESSION_SECRET")
    parser.add_argument("--https", action="store_true", help="marca cookie como Secure; TLS deve ser terminado pelo proxy/servidor")
    parser.add_argument("--controller", help="host:porta do serviço da controladora; com ele, as aprovações valem no switch")
    parser.add_argument("--demo", action="store_true", help="insere somente perfis didáticos para demonstrar a interface")
    parser.add_argument("--trusted-host", action="append", default=[], help="Host HTTP permitido; repita ao expor atrás de proxy")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if not 1 <= args.port <= 65535:
        raise SystemExit("--port deve estar entre 1 e 65535")
    password = os.environ.get(args.admin_password_env, "").strip() or None
    if not _loopback(args.host) and not password:
        raise SystemExit(
            "exposição fora de loopback exige uma senha em "
            f"{args.admin_password_env}; use TLS/proxy reverso em produção"
        )
    if args.https and not password:
        raise SystemExit("--https exige senha de operador configurada no ambiente")
    trusted_hosts = ["127.0.0.1", "localhost", "testserver", *args.trusted_host]
    if not _loopback(args.host) and not args.trusted_host:
        raise SystemExit("exposição fora de loopback exige ao menos um --trusted-host explícito")

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    settings = ControllerSettings(
        database_path=args.database,
        server_key_environment=args.server_key_env,
        lease_ttl_s=args.lease_ttl_seconds,
        minimum_history_s=args.minimum_history_seconds,
        probation_s=args.probation_seconds,
        half_life_s=args.half_life_seconds,
        p4runtime_address=args.p4runtime_address,
        p4info_path=args.p4info,
        device_config_path=args.device_config,
        bootstrap_demo_inventory=args.demo,
        controller_address=args.controller,
    )
    sessions = SessionManager(
        security_settings_from_environment(
            password_environment=args.admin_password_env,
            session_secret_environment=args.session_secret_env,
            secure_cookies=args.https,
        )
    )
    app = create_app(settings, session_manager=sessions, trusted_hosts=trusted_hosts)
    uvicorn.run(app, host=args.host, port=args.port, server_header=False, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
