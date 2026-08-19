#!/usr/bin/env python3
"""Plano de controle explícito do cenário de VLAN tradicional.

O módulo registra cada alteração de porta como uma operação humana auditável.
Ele também consegue emitir os comandos equivalentes para ``simple_switch_CLI``
quando a topologia BMv2 estiver em execução.  O experimento usa a API Python
para que as repetições sejam determinísticas e independentes de privilégios de
rede do host.
"""
from __future__ import annotations

import argparse
import json
import subprocess
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional


PROJECT_DIR = Path(__file__).resolve().parent
AUDIT_FILE = PROJECT_DIR / "results" / "admin_audit.jsonl"

# A topologia usa três portas access por switch, trunk na porta 4 e uma
# segunda ligação pré-cabeada de h1 na porta 5 de s1 para repetir E-B.
STATIC_FDB = {
    "s1": {
        "access": {1: 10, 2: 20, 3: 30, 5: 20}, "trunk": 4,
        "fdb": {
            (10, "00:00:00:10:00:01"): 1, (20, "00:00:00:20:00:02"): 2,
            (30, "00:00:00:30:00:03"): 3, (10, "00:00:00:10:00:04"): 4,
            (20, "00:00:00:20:00:05"): 4, (30, "00:00:00:30:00:06"): 4,
        },
    },
    "s2": {
        "access": {1: 10, 2: 20, 3: 30}, "trunk": 4,
        "fdb": {
            (10, "00:00:00:10:00:01"): 4, (20, "00:00:00:20:00:02"): 4,
            (30, "00:00:00:30:00:03"): 4, (10, "00:00:00:10:00:04"): 1,
            (20, "00:00:00:20:00:05"): 2, (30, "00:00:00:30:00:06"): 3,
        },
    },
}


@dataclass(frozen=True)
class ManualOperation:
    operation: str
    port: int
    old_vlan: Optional[int]
    new_vlan: Optional[int]
    reason: str
    command: str


class StaticVlanAdmin:
    """Mantém o estado de portas configuradas manualmente.

    A VLAN pertence à porta, não ao dispositivo.  Por isso, ``unknown_access``
    é deliberadamente permissivo: ele documenta a limitação de segurança do
    cenário tradicional, não uma vulnerabilidade acidental do simulador.
    """

    def __init__(self, port_vlan: Optional[Dict[int, int]] = None) -> None:
        self.port_vlan: Dict[int, int] = dict(port_vlan or {
            1: 10, 2: 20, 3: 30, 5: 20,
        })
        self.operations: List[ManualOperation] = []

    def configure_access_port(self, port: int, vlan: int, reason: str) -> ManualOperation:
        if not 1 <= port <= 64:
            raise ValueError("porta fora do intervalo 1..64")
        if not 1 <= vlan <= 4094:
            raise ValueError("VLAN fora do intervalo 1..4094")
        old = self.port_vlan.get(port)
        command = (
            f"table_add ingress_port_config set_access_vlan {port} => {vlan}\n"
            f"table_add egress_membership emit_access {port} {vlan}"
        )
        op = ManualOperation("set_access_vlan", port, old, vlan, reason, command)
        self.port_vlan[port] = vlan
        self.operations.append(op)
        return op

    def disable_port(self, port: int, reason: str) -> ManualOperation:
        old = self.port_vlan.get(port)
        command = f"table_delete ingress_port_config {port}  # porta bloqueada"
        op = ManualOperation("disable_port", port, old, None, reason, command)
        self.port_vlan.pop(port, None)
        self.operations.append(op)
        return op

    def quarantine_with_acl(self, port: int, reason: str,
                            source_mac: str = "02:00:00:00:00:03") -> ManualOperation:
        vlan = self.port_vlan.get(port)
        if vlan is None:
            raise ValueError("porta sem VLAN access para aplicar ACL")
        command = f"table_add source_acl drop {vlan} {source_mac}"
        op = ManualOperation("install_source_acl", port, vlan, vlan, reason, command)
        self.operations.append(op)
        return op

    def unknown_access(self, port: int) -> dict:
        vlan = self.port_vlan.get(port)
        return {
            "authorized": vlan is not None,
            "blocked": False if vlan is not None else True,
            "assigned_vlan": vlan,
            "reason": "VLAN herdada da porta; não existe autenticação de identidade",
        }

    def bmv2_commands(self, switch: str = "s1") -> List[str]:
        if switch not in STATIC_FDB:
            raise ValueError("switch deve ser s1 ou s2")
        design = STATIC_FDB[switch]
        commands = [f"table_add ingress_port_config trunk_ingress {design['trunk']}"]
        commands += [
            f"table_add ingress_port_config set_access_vlan {port} => {vlan}"
            for port, vlan in sorted(design["access"].items())
        ]
        commands += [f"table_add vlan_allow permit_vlan {vlan}" for vlan in (10, 20, 30, 999)]
        for port, vlan in sorted(design["access"].items()):
            commands.append(f"table_add egress_membership emit_access {port} {vlan}")
        for vlan in (10, 20, 30, 999):
            commands.append(f"table_add egress_membership emit_trunk {design['trunk']} {vlan}")
        commands += [
            f"table_add l2_forward forward {vlan} {mac} => {port}"
            for (vlan, mac), port in sorted(design["fdb"].items())
        ]
        return commands

    def persist_audit(self, path: Path = AUDIT_FILE) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as audit:
            for op in self.operations:
                audit.write(json.dumps({
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    **asdict(op),
                }, ensure_ascii=False) + "\n")


def _push(commands: List[str], thrift_port: int) -> str:
    proc = subprocess.run(
        ["simple_switch_CLI", "--thrift-port", str(thrift_port)],
        input="\n".join(commands) + "\n", text=True,
        capture_output=True, check=False,
    )
    if proc.returncode:
        raise RuntimeError(proc.stderr.strip() or proc.stdout.strip())
    return proc.stdout


def main() -> int:
    parser = argparse.ArgumentParser(description="Operador de VLAN estática")
    parser.add_argument("--thrift-port", type=int, default=9090)
    parser.add_argument("--switch", choices=("s1", "s2"), default="s1")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("show", help="exibe comandos de bootstrap")
    configure = sub.add_parser("configure", help="altera manualmente uma porta")
    configure.add_argument("--port", type=int, required=True)
    configure.add_argument("--vlan", type=int, required=True)
    configure.add_argument("--reason", default="alteração manual")
    configure.add_argument("--push", action="store_true", help="envia ao BMv2")

    args = parser.parse_args()
    admin = StaticVlanAdmin()
    if args.command == "show":
        print("\n".join(admin.bmv2_commands(args.switch)))
        return 0

    op = admin.configure_access_port(args.port, args.vlan, args.reason)
    admin.persist_audit()
    print(json.dumps(asdict(op), ensure_ascii=False, indent=2))
    if args.push:
        print(_push([op.command], args.thrift_port))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
