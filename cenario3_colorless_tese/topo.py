#!/usr/bin/env python3
"""Topologia BMv2 curta e verificável para os estágios A/B/C da tese.

Usa um switch e quatro portas de acesso em vez do anel D1: assim a validação
comparativa não herda a limitação conhecida de remoção do identity shim no
trunk VXLAN da prova de conceito original. O anel/ctrl_node foi copiado como
referência de pesquisa, mas não é o caminho de medição deste cenário.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path


PROJECT_DIR = Path(__file__).resolve().parent
P4_SOURCE = PROJECT_DIR / "p4" / "colorless_v1.p4"
P4_JSON = PROJECT_DIR / "p4" / "build" / "colorless_v1.json"
LEGACY_P4_JSON = PROJECT_DIR / "p4" / "colorless_v1.json"
TOPOLOGY = {
    "switch": {"name": "s1", "grpc_port": 9559, "pipeline_source": str(P4_SOURCE), "pipeline": str(P4_JSON)},
    "hosts": [
        {"name": "h1", "port": 1, "mac": "02:00:00:00:10:01", "class": "pc"},
        {"name": "h2", "port": 2, "mac": "02:00:00:00:10:02", "class": "iot"},
        {"name": "h3", "port": 3, "mac": "02:00:00:00:10:03", "class": "printer"},
        {"name": "h4", "port": 4, "mac": "02:00:00:00:10:04", "class": "unknown"},
    ],
    "stages": [
        "controller: HMAC challenge-response + Kd + source MAC",
        "P4Runtime: session_policy",
        "fast path: (ingress_port, source_mac, device_id, session_id)",
    ],
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--verify-pipeline", action="store_true")
    args = parser.parse_args()
    if args.verify_pipeline:
        available_json = P4_JSON if P4_JSON.exists() else LEGACY_P4_JSON
        if available_json.exists():
            print(f"pipeline BMv2 C3-v1 disponível: {available_json}")
        elif P4_SOURCE.exists():
            print(f"fonte C3-v1 disponível, mas ainda não compilada: {P4_SOURCE}")
            print("execute bootstrap.sh em um ambiente que possua p4c para gerar colorless_v1.json")
        else:
            raise SystemExit(f"fonte P4 ausente: {P4_SOURCE}")
    elif args.json:
        print(json.dumps(TOPOLOGY, ensure_ascii=False, indent=2))
    else:
        print("Cenário 3: 1 switch BMv2 / 4 portas, focado em C3-v1 e session_policy.")
        print("O pipeline D1/D2 é referência legada; não entra na medição comparável.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
