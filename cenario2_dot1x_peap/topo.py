#!/usr/bin/env python3
"""Manifesto da topologia 802.1X/PEAP (dois switches BMv2 e quatro hosts)."""
from __future__ import annotations

import argparse
import json


TOPOLOGY = {
    "switches": [
        {"name": "s1", "thrift_port": 9090, "roles": {"1": "supplicant", "2": "supplicant", "3": "trunk", "255": "authenticator"}},
        {"name": "s2", "thrift_port": 9091, "roles": {"1": "supplicant", "2": "supplicant", "3": "trunk", "255": "authenticator"}},
    ],
    "hosts": ["h1/alice", "h2/sensor-01", "h3/printer-01", "h4/unauthorized"],
    "control_path": "EAPOL semântico -> authenticator.py -> users.db/RADIUS -> session_policy BMv2",
    "data_policy": "default deny; apenas EtherType 0x888e antes de Access-Accept",
}


def main() -> int:
    parser = argparse.ArgumentParser(); parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    if args.json:
        print(json.dumps(TOPOLOGY, ensure_ascii=False, indent=2))
    else:
        print("Cenário 2: dois switches com portas controladas por sessão (porta, MAC).")
        print("Execute authenticator.py init-db e experiments.py; o P4 aplica default-deny.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
