#!/usr/bin/env python3
"""Contrato da topologia de demonstração C3-agentless."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


PROJECT_DIR = Path(__file__).resolve().parent
P4_SOURCE = PROJECT_DIR / "p4" / "c3_agentless.p4"
P4_JSON = PROJECT_DIR / "p4" / "build" / "c3_agentless.json"
TOPOLOGY = {
    "switch": {"name": "s1", "grpc_port": 9559, "pipeline_source": str(P4_SOURCE), "pipeline": str(P4_JSON)},
    "ports": [
        {"port": 1, "role": "access", "endpoint": "ativo observado", "tag_on_wire": False},
        {"port": 2, "role": "access", "endpoint": "recurso local", "tag_on_wire": False},
        {"port": 3, "role": "trunk", "endpoint": "firewall/agregação", "tag_on_wire": True, "allowed_vlans": [10, 20]},
    ],
    "control_plane": [
        "coleta de MAC, DHCP, fabricante/OUI e perfil de tráfego",
        "inventário SQLite e fingerprint_tag somente no servidor",
        "P4Runtime instala lease (ingress_port, source_mac) -> VLAN",
    ],
    "dataplane": [
        "access não aceita quadros 802.1Q do endpoint",
        "FDB e broadcast indexados por VLAN",
        "access remove tag; trunk insere ou preserva 802.1Q",
        "default drop sem lease, role ou VLAN permitida",
    ],
}


def main() -> int:
    parser = argparse.ArgumentParser(description="Exibe a topologia C3-agentless")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--verify-pipeline", action="store_true")
    args = parser.parse_args()
    if args.verify_pipeline:
        if P4_JSON.exists():
            print(f"pipeline BMv2 C3-agentless disponível: {P4_JSON}")
        elif P4_SOURCE.exists():
            print(f"fonte P4 disponível: {P4_SOURCE}")
            print("execute python3 scripts/compile_bmv2.py para gerar JSON e P4Info")
        else:
            raise SystemExit(f"fonte P4 ausente: {P4_SOURCE}")
    elif args.json:
        print(json.dumps(TOPOLOGY, ensure_ascii=False, indent=2))
    else:
        print("C3-agentless: S1 P4 com p1/p2 access e p3 trunk 802.1Q; decisão de identidade somente na controladora.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
