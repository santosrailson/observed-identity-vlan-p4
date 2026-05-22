#!/usr/bin/env python3
"""registrar.py — daemon de auto-enroll baseado em detecção de MAC.

Fluxo:
  1. Sniffa pacotes nas interfaces do switch (ex: s1-eth1, s1-eth2, s1-eth3).
  2. Quando aparece um source MAC ainda não enrollado:
       a. Consulta device_registry.db
       b. Dispositivo válido  → enroll() + sync parcial → VLAN correta
       c. Expirado/inativo    → log + quarentena mantida
       d. Desconhecido        → log + quarentena mantida
  3. O port_of_mac é inferido automaticamente do nome da interface
     (s1-eth1 → porta 1, s1-eth2 → porta 2, etc.).

Segurança:
  - Este daemon NUNCA acessa secrets.json diretamente.
  - Chama enroll() do control_plane, que é a única entidade que deriva tokens.
  - O device_registry.db não contém tokens nem a master_key.

Uso:
    sudo python3 registrar.py --ifaces s1-eth1 s1-eth2 s1-eth3

    # Se precisar mapear portas manualmente (override):
    sudo python3 registrar.py --ifaces s1-eth1 s1-eth2 \\
        --port 00:11:22:33:44:55=1 --port aa:bb:cc:dd:ee:ff=2
"""

from __future__ import annotations

import argparse
import re
import sys
import time
from pathlib import Path
from typing import Dict, Set

try:
    from scapy.all import AsyncSniffer, Ether
except ImportError:
    raise SystemExit("pip3 install scapy")

import device_registry as reg
import control_plane as cp

PROJECT_DIR = Path(__file__).resolve().parent

# MACs que já foram processados nesta sessão (evita logar o mesmo MAC repetido)
_seen: Set[str] = set()

# Mapa acumulado mac → porta (atualizado a cada novo pacote)
_port_of_mac: Dict[str, int] = {}


def _port_from_iface(iface: str) -> int | None:
    """Extrai o número da porta do nome da interface.

    s1-eth1  → 1
    s1-eth12 → 12
    eth3     → 3
    Retorna None se o padrão não casar.
    """
    m = re.search(r"eth(\d+)$", iface)
    return int(m.group(1)) if m else None


def _partial_sync(thrift_port: int = cp.THRIFT_PORT):
    """Sincroniza identity + mac_forwarding sem tocar em quarantine_state.

    O sync_switch() padrão do control_plane reseta todos os bits de
    quarentena, o que liberaria dispositivos já quarentenados pelo watch.
    Aqui fazemos apenas o que precisamos para o novo enroll ter efeito.
    """
    policy = cp.load_policy()
    inventory = cp.load_inventory()

    cmds = []
    cmds.extend(cp.build_identity_commands(policy, inventory))
    cmds.extend(cp.build_mac_forwarding_commands(policy, inventory, _port_of_mac))
    cmds.extend(cp.build_mac_bypass_commands(inventory))

    # Garante que o behaviour classifier existe (usa sintético se ainda não treinou)
    tree = cp._load_json(cp.TREE_FILE, {"leaves": []})
    if not tree.get("leaves"):
        tree = cp.train_tree(cp.synth_training_data(), max_depth=3)
        cp.save_json(cp.TREE_FILE, tree)
    cmds.extend(cp.build_behavior_commands(tree))

    cp.run_cli(cmds, thrift_port=thrift_port)


def _handle_mac(mac: str, iface: str, thrift_port: int):
    """Processa um novo source MAC detectado."""
    if mac in _seen:
        return
    _seen.add(mac)

    # Atualiza o mapa de portas com o que sabemos desta interface
    port = _port_from_iface(iface)
    if port is not None:
        _port_of_mac[mac] = port

    ts = time.strftime("%H:%M:%S")

    device = reg.lookup(mac)
    if device is None:
        print(f"[{ts}] DESCONHECIDO  {mac} (iface={iface}) → quarentena mantida")
        reg.log_action("unknown_mac", mac=mac,
                       detail=f"iface={iface}")
        return

    valid, reason = reg.is_valid(device)
    if not valid:
        print(f"[{ts}] NEGADO        {mac} «{device['name']}» — {reason}")
        reg.log_action("denied", mac=mac,
                       detail=reason)
        return

    # Dispositivo válido → enrollar
    name = device.get("name") or mac
    klass = device["intended_class"]
    owner = device.get("owner", "")
    dept = device.get("department", "")
    bypass_mode = bool(device.get("bypass_mode", 0))
    mode_str = "BYPASS" if bypass_mode else "IDENTITY"
    print(f"[{ts}] ENROLLANDO [{mode_str}] {mac} «{name}» class={klass} "
          f"owner={owner} dept={dept} porta={port}")

    try:
        dev = cp.enroll(mac, klass, name=name)

        # Guarda metadados extras do registry no inventory (campos livres)
        inventory = cp.load_inventory()
        entry = inventory["devices"][mac]
        for field in ("owner", "department", "model", "location", "notes"):
            if device.get(field):
                entry[field] = device[field]
        cp.save_json(cp.INVENTORY_FILE, inventory)

        _partial_sync(thrift_port=thrift_port)

        mode_log = "bypass" if bypass_mode else "identity"
        reg.log_action("enrolled", mac=mac,
                       detail=f"vlan={dev['vlan']} class={klass} porta={port} mode={mode_log}")
        print(f"[{ts}]   → VLAN {dev['vlan']} ativada na porta {port} (modo {mode_log})")

    except Exception as exc:
        reg.log_action("enroll_error", mac=mac, detail=str(exc))
        print(f"[{ts}]   ! Erro ao enrollar: {exc}", file=sys.stderr)


def _make_callback(thrift_port: int):
    def callback(pkt):
        if not pkt.haslayer(Ether):
            return
        src = cp.normalize_mac(pkt[Ether].src)
        # ignora broadcast/multicast e MACs que já estão no inventory
        if src.startswith("ff:") or int(src.replace(":", ""), 16) & 0x010000000000:
            return
        if src in _seen:
            return
        # verifica se já está no inventory (enrollado em sessão anterior)
        inv = cp.load_inventory()
        if src in inv["devices"]:
            _seen.add(src)
            return
        # determina a interface a partir do atributo sniffed_on (Scapy 2.5+)
        iface = getattr(pkt, "sniffed_on", "?")
        _handle_mac(src, iface, thrift_port)
    return callback


def main(argv=None):
    p = argparse.ArgumentParser(description="Registrar — daemon de auto-enroll")
    p.add_argument(
        "--ifaces", nargs="+", required=True,
        help="Interfaces do switch a monitorar (ex: s1-eth1 s1-eth2 s1-eth3)",
    )
    p.add_argument(
        "--port", action="append", default=[],
        metavar="MAC=PORTA",
        help="Mapeamento manual mac→porta (ex: --port aa:bb:cc:dd:ee:ff=3)",
    )
    p.add_argument(
        "--thrift-port", type=int, default=cp.THRIFT_PORT,
        help="Porta Thrift do BMv2 (padrão: 9090)",
    )
    args = p.parse_args(argv)

    # Mapas manuais têm prioridade
    for spec in args.port:
        mac, port = spec.split("=", 1)
        _port_of_mac[cp.normalize_mac(mac)] = int(port)

    # Pré-carrega MACs já enrollados para não reprocessar
    for mac in cp.load_inventory()["devices"]:
        _seen.add(cp.normalize_mac(mac))

    print(f"[*] Registrar iniciado")
    print(f"[*] Monitorando interfaces: {', '.join(args.ifaces)}")
    print(f"[*] {len(_seen)} MACs já enrollados (ignorados)")
    print(f"[*] Banco de dispositivos: {reg.DB_PATH}")
    print(f"[*] Ctrl-C para parar\n")

    callback = _make_callback(args.thrift_port)

    sniffers = []
    for iface in args.ifaces:
        s = AsyncSniffer(iface=iface, prn=callback, store=False)
        s.start()
        sniffers.append(s)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] Parando registrar...")
    finally:
        for s in sniffers:
            try:
                s.stop()
            except Exception:
                pass


if __name__ == "__main__":
    main()
