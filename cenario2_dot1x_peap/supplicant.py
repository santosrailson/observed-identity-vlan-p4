#!/usr/bin/env python3
"""Cliente didático que descreve a troca EAPOL/PEAP do cenário 2.

O frame EAPOL é serializado como bytes para inspeção. A autenticação é enviada
ao authenticator local como evento de laboratório; não há alegação de túnel TLS
ou MSCHAPv2 interoperável na rede.
"""
from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from authenticator import DEFAULT_DB, PeapAuthenticator, UserStore


def eapol_start_frame() -> bytes:
    # Versão 802.1X=1, tipo EAP-Packet=0, comprimento=0.
    return bytes((1, 0, 0, 0))


def main() -> int:
    parser = argparse.ArgumentParser(description="Supplicant PEAP semântico")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    parser.add_argument("--user", required=True); parser.add_argument("--password", required=True)
    parser.add_argument("--mac", required=True); parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()
    decision = PeapAuthenticator(UserStore(args.db)).authenticate(args.user, args.password, args.mac, args.port)
    print(json.dumps({"eapol_start_hex": eapol_start_frame().hex(), **asdict(decision)}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
