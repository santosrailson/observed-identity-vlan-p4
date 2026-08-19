#!/usr/bin/env python3
"""Topologia BMv2 de dois switches para o cenário VLAN tradicional.

Sem argumentos, o programa descreve a topologia sem exigir privilégios.
``--mininet`` inicia a topologia real quando Mininet, BMv2 e um JSON P4
compilado estão disponíveis dentro do container.
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import time
from pathlib import Path
from typing import Optional


PROJECT_DIR = Path(__file__).resolve().parent
P4_JSON = PROJECT_DIR / "p4" / "static_vlan.json"

TOPOLOGY = {
    "switches": [
        {"name": "s1", "thrift_port": 9090, "ports": {"1": "h1", "2": "h2", "3": "h3", "4": "s2", "5": "h1 (alternativo)"}},
        {"name": "s2", "thrift_port": 9091, "ports": {"1": "h4", "2": "h5", "3": "h6", "4": "s1"}},
    ],
    "hosts": [
        {"name": "h1", "ip": "10.10.0.1/24", "mac": "00:00:00:10:00:01", "vlan": 10, "ports": ["s1:1", "s1:5 (mobilidade pré-cabeada)"]},
        {"name": "h2", "ip": "10.20.0.2/24", "mac": "00:00:00:20:00:02", "vlan": 20},
        {"name": "h3", "ip": "10.30.0.3/24", "mac": "00:00:00:30:00:03", "vlan": 30},
        {"name": "h4", "ip": "10.10.0.4/24", "mac": "00:00:00:10:00:04", "vlan": 10},
        {"name": "h5", "ip": "10.20.0.5/24", "mac": "00:00:00:20:00:05", "vlan": 20},
        {"name": "h6", "ip": "10.30.0.6/24", "mac": "00:00:00:30:00:06", "vlan": 30},
    ],
    "links": ["h1-s1:1", "h2-s1:2", "h3-s1:3", "h1-s1:5 (link alternativo E-B)", "s1:4-s2:4 (trunk 802.1Q)", "h4-s2:1", "h5-s2:2", "h6-s2:3"],
}


def _wait_thrift(port: int, timeout: float = 10.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.2)
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.1)
    return False


def _require_network_namespace() -> None:
    """Explica a limitação de Docker Desktop antes de Mininet falhar em stack trace."""
    probe = subprocess.run(["unshare", "--net", "true"], capture_output=True, text=True, check=False)
    if probe.returncode != 0:
        raise SystemExit(
            "Mininet requer criação de network namespaces (CAP_NET_ADMIN). "
            "O Docker Desktop/macOS pode bloquear isso mesmo em modo privileged. "
            "Use --json neste ambiente ou execute --mininet em Linux nativo/VM com netns habilitado."
        )


def _launch_mininet() -> None:
    _require_network_namespace()
    try:
        from mininet.cli import CLI
        from mininet.net import Mininet
        from mininet.node import Host, Switch
        from mininet.topo import Topo
    except ImportError as exc:
        raise SystemExit("Mininet não instalado; execute bash bootstrap.sh no container") from exc
    if not P4_JSON.exists():
        raise SystemExit(f"JSON P4 ausente: {P4_JSON}. Execute bash bootstrap.sh.")
    if not shutil_which("simple_switch"):
        raise SystemExit("simple_switch não encontrado no container BMv2")

    class P4Switch(Switch):
        def __init__(self, name, thrift_port=9090, **kwargs):
            kwargs.setdefault("inNamespace", False)
            super().__init__(name, **kwargs)
            self.thrift_port = thrift_port
            self.pid = None

        def start(self, controllers):
            interfaces = []
            for port, intf in sorted(self.intfs.items()):
                if not intf.IP():
                    self.cmd(f"ip link set {intf.name} up")
                    interfaces += ["-i", f"{port}@{intf.name}"]
            command = " ".join([
                "simple_switch", "--thrift-port", str(self.thrift_port),
                "--device-id", str(self.thrift_port), *interfaces, str(P4_JSON),
                f"> /tmp/{self.name}.log 2>&1 & echo $!",
            ])
            pid = self.cmd(command).strip().splitlines()[-1]
            self.pid = int(pid)
            if not _wait_thrift(self.thrift_port):
                raise RuntimeError(f"{self.name}: Thrift não ficou pronto")

        def stop(self, deleteIntfs=True):
            if self.pid:
                self.cmd(f"kill {self.pid} 2>/dev/null")
            super().stop(deleteIntfs)

    class TwoSwitchTopo(Topo):
        def build(self):
            s1 = self.addSwitch("s1", thrift_port=9090)
            s2 = self.addSwitch("s2", thrift_port=9091)
            h1 = self.addHost("h1", ip="10.10.0.1/24", mac="00:00:00:10:00:01")
            h2 = self.addHost("h2", ip="10.20.0.2/24", mac="00:00:00:20:00:02")
            h3 = self.addHost("h3", ip="10.30.0.3/24", mac="00:00:00:30:00:03")
            h4 = self.addHost("h4", ip="10.10.0.4/24", mac="00:00:00:10:00:04")
            h5 = self.addHost("h5", ip="10.20.0.5/24", mac="00:00:00:20:00:05")
            h6 = self.addHost("h6", ip="10.30.0.6/24", mac="00:00:00:30:00:06")
            self.addLink(h1, s1, port2=1); self.addLink(h2, s1, port2=2); self.addLink(h3, s1, port2=3)
            self.addLink(h1, s1, port2=5)  # E-B: troca física pré-cabeada, uma interface por vez.
            self.addLink(s1, s2, port1=4, port2=4)
            self.addLink(h4, s2, port2=1); self.addLink(h5, s2, port2=2); self.addLink(h6, s2, port2=3)

    net = None
    try:
        net = Mininet(topo=TwoSwitchTopo(), host=Host, switch=P4Switch, controller=None)
        net.start()
        net.staticArp()
        print("Topologia ativa. Carregue regras com admin_cli.py e use o CLI Mininet.")
        CLI(net)
    except Exception as exc:
        # Docker Desktop pode permitir unshare, mas ainda bloquear a criação
        # das veths/namespace que o Mininet delega ao mnexec.
        subprocess.run(["mn", "-c"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        raise SystemExit(
            "Não foi possível criar a topologia Mininet neste runtime. "
            "Execute em Linux nativo/VM com CAP_NET_ADMIN; o runner de eventos "
            f"e o JSON BMv2 continuam utilizáveis. Detalhe: {exc}"
        )
    finally:
        if net is not None:
            net.stop()


def shutil_which(binary: str) -> Optional[str]:
    # Import local evita custo do Mininet quando apenas descrevemos a arquitetura.
    import shutil
    return shutil.which(binary)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mininet", action="store_true", help="inicia switches BMv2 reais")
    parser.add_argument("--json", action="store_true", help="emite a topologia em JSON")
    args = parser.parse_args()
    if args.mininet:
        _launch_mininet()
    elif args.json:
        print(json.dumps(TOPOLOGY, ensure_ascii=False, indent=2))
    else:
        print("Cenário 1 — VLAN estática: seis hosts, trunk s1:4--s2:4 e h1 pré-cabeado para E-B.")
        print("Use --mininet no container para subir BMv2 ou --json para o manifesto.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
