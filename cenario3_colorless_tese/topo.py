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
P4_JSON = PROJECT_DIR / "p4" / "colorless_d1d2.generated.json"
TOPOLOGY = {
    "switch": {"name": "s1", "thrift_port": 9090, "pipeline": str(P4_JSON)},
    "hosts": [
        {"name": "h1", "port": 1, "mac": "02:00:00:00:10:01", "class": "pc"},
        {"name": "h2", "port": 2, "mac": "02:00:00:00:10:02", "class": "iot"},
        {"name": "h3", "port": 3, "mac": "02:00:00:00:10:03", "class": "printer"},
        {"name": "h4", "port": 4, "mac": "02:00:00:00:10:04", "class": "unknown"},
    ],
    "stages": ["A: HMAC token + epoch", "B: RF 13 features -> DT P4", "C/D2: limiar -> VLAN 999 autônoma"],
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--verify-pipeline", action="store_true")
    args = parser.parse_args()
    if args.verify_pipeline:
        if not P4_JSON.exists():
            raise SystemExit(f"pipeline compilada ausente: {P4_JSON}")
        print(f"pipeline BMv2 disponível: {P4_JSON}")
    elif args.json:
        print(json.dumps(TOPOLOGY, ensure_ascii=False, indent=2))
    else:
        print("Cenário 3: 1 switch BMv2 / 4 portas, focado nos estágios A-B-C-D2.")
        print("O anel D1 é referência copiada; não entra na medição até corrigir o shim VXLAN.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
