#!/usr/bin/env python3
"""Simula um dispositivo ligado a uma porta do switch BMv2.

``conectar`` levanta o enlace, envia uma solicitação DHCP e informa se o
dispositivo alcança o recurso local. ``desconectar`` derruba o enlace.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from avaliacao.bmv2 import quadros  # noqa: E402
from avaliacao.bmv2.cliente import lab_signals, send_dhcp  # noqa: E402
from avaliacao.bmv2.funcional import exchange  # noqa: E402
from avaliacao.bmv2.sondas import ESSENTIAL, interface_of, set_link  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("acao", choices=("conectar", "desconectar"))
    # A porta 2 é a do recurso local usado para verificar o acesso.
    parser.add_argument("porta", type=int, choices=(1, 4))
    parser.add_argument("--mac", default=lab_signals()["source_mac"])
    args = parser.parse_args()
    if args.acao == "desconectar":
        set_link(args.porta, False)
        print(f"Porta {args.porta}: enlace derrubado.")
        return 0
    set_link(args.porta, True)
    send_dhcp(args.porta, source_mac=args.mac)
    frame = quadros.build(args.mac, ESSENTIAL[1], b"demonstracao")
    # A decisão leva alguns milissegundos.
    admitted = any(exchange(frame, interface_of(args.porta), {ESSENTIAL[0]: None}, 0.1) for _ in range(3))
    print(f"Porta {args.porta}, {args.mac}: {'acesso liberado' if admitted else 'sem acesso ao recurso local, que fica na VLAN 10. Veja se há um pedido no painel'}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
