"""Tradução da topologia e das leases para entradas do programa P4.

As funções são puras: recebem a topologia ou uma lease e devolvem entradas
declarativas. Nenhuma delas abre conexão com o switch.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from .motor import normalize_mac

INGRESS = "ObservedIdentityIngress"
EGRESS = "ObservedIdentityEgress"
IDENTITY_TABLE = f"{INGRESS}.observed_identity_policy"
PORT_ROLE_TABLE = f"{INGRESS}.ingress_port_role"
VLAN_ALLOW_TABLE = f"{INGRESS}.vlan_allow"
FORWARD_TABLE = f"{INGRESS}.l2_forward"
BROADCAST_TABLE = f"{INGRESS}.broadcast_flood"
ESSENTIAL_TABLE = f"{INGRESS}.essential_destination"
MEMBERSHIP_TABLE = f"{EGRESS}.egress_vlan_membership"
REQUEST_LIMIT = f"{INGRESS}.dhcp_request_limit"

# Porta que liga o switch à controladora; igual a CPU_PORT no programa P4.
CPU_PORT = 255

MULTICAST_GROUP_BASE = 1000
PROVISIONAL_GROUP_BASE = 2000


@dataclass(frozen=True)
class TableEntry:
    """Uma entrada exata: tabela, campos comparados, ação e parâmetros."""

    table: str
    match: tuple[tuple[str, str], ...]
    action: str
    params: tuple[tuple[str, str], ...] = ()

    @property
    def key(self) -> tuple[str, tuple[tuple[str, str], ...]]:
        return self.table, self.match


@dataclass(frozen=True)
class StaticHost:
    """Destino fixo do laboratório, que não depende de lease."""

    name: str
    port: int
    vlan: int
    mac: str
    # Continua acessível a um dispositivo com acesso provisório.
    essential: bool = False


@dataclass(frozen=True)
class Topology:
    access_ports: tuple[int, ...]
    trunk_port: int
    trunk_vlans: tuple[int, ...]
    static_hosts: tuple[StaticHost, ...]

    def __post_init__(self) -> None:
        ports = (*self.access_ports, self.trunk_port)
        if len(set(ports)) != len(ports) or not all(0 < port < 511 and port != CPU_PORT for port in ports):
            raise ValueError("portas devem ser distintas, estar entre 1 e 510 e não usar a porta da controladora")
        for vlan in (*self.trunk_vlans, *(host.vlan for host in self.static_hosts)):
            validate_vlan(vlan)
        for host in self.static_hosts:
            if host.port not in ports:
                raise ValueError(f"porta desconhecida para {host.name}: {host.port}")
            if host.port == self.trunk_port and host.vlan not in self.trunk_vlans:
                raise ValueError(f"VLAN {host.vlan} de {host.name} não é permitida no trunk")

    @property
    def ports(self) -> tuple[int, ...]:
        return tuple(sorted((*self.access_ports, self.trunk_port)))

    @classmethod
    def load(cls, path: Path) -> "Topology":
        document = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            access_ports=tuple(int(port) for port in document["access_ports"]),
            trunk_port=int(document["trunk_port"]),
            trunk_vlans=tuple(int(vlan) for vlan in document["trunk_vlans"]),
            static_hosts=tuple(
                StaticHost(str(host["name"]), int(host["port"]), int(host["vlan"]), normalize_mac(host["mac"]), bool(host.get("essential", False)))
                for host in document["static_hosts"]
            ),
        )


def validate_vlan(vlan: int) -> int:
    if not 1 <= int(vlan) <= 4094:
        raise ValueError(f"VLAN fora do intervalo 1 a 4094: {vlan}")
    return int(vlan)


def _entry(table: str, match: Mapping[str, object], action: str, **params: object) -> TableEntry:
    return TableEntry(
        table=table,
        match=tuple((field, str(value)) for field, value in match.items()),
        action=action,
        params=tuple((name, str(value)) for name, value in params.items()),
    )


def mac_to_p4(mac: str) -> str:
    return "0x" + normalize_mac(mac).replace(":", "")


def _forward(vlan: int, mac: str, port: int) -> TableEntry:
    return _entry(
        FORWARD_TABLE,
        {"meta.assigned_vlan": vlan, "hdr.ethernet.dst_addr": mac_to_p4(mac)},
        f"{INGRESS}.forward",
        egress_port=port,
    )


def _membership(port: int, vlan: int, *, trunk: bool) -> TableEntry:
    return _entry(
        MEMBERSHIP_TABLE,
        {"standard_metadata.egress_port": port, "meta.assigned_vlan": vlan},
        f"{EGRESS}.{'emit_trunk' if trunk else 'emit_access'}",
    )


def _broadcast(vlan: int, ingress_port: int, *, provisional: bool = False) -> TableEntry:
    return _entry(
        BROADCAST_TABLE,
        {
            "meta.assigned_vlan": vlan,
            "meta.ingress_port": ingress_port,
            "meta.provisional": int(provisional),
        },
        f"{INGRESS}.flood_vlan",
        multicast_group=(PROVISIONAL_GROUP_BASE if provisional else MULTICAST_GROUP_BASE) + ingress_port,
    )


def multicast_groups(topology: Topology) -> dict[int, tuple[int, ...]]:
    """Um grupo por porta de ingresso, com todas as outras portas.

    O grupo não conhece VLANs. Quem retira as cópias destinadas a portas de
    outra VLAN é a tabela de participação no egresso, que só aceita portas com
    lease ativa, destinos fixos ou VLANs permitidas no trunk. O grupo
    provisório de cada porta access contém só as portas de destinos essenciais.
    """

    essential = sorted({host.port for host in topology.static_hosts if host.essential})
    groups = {
        MULTICAST_GROUP_BASE + ingress: tuple(port for port in topology.ports if port != ingress)
        for ingress in topology.ports
    }
    for ingress in topology.access_ports:
        groups[PROVISIONAL_GROUP_BASE + ingress] = tuple(port for port in essential if port != ingress)
    return groups


def base_entries(topology: Topology) -> tuple[TableEntry, ...]:
    """Entradas fixas: papéis de porta, trunk e destinos do laboratório."""

    trunk = topology.trunk_port
    entries = [
        _entry(PORT_ROLE_TABLE, {"meta.ingress_port": port}, f"{INGRESS}.access_port")
        for port in topology.access_ports
    ]
    entries.append(_entry(PORT_ROLE_TABLE, {"meta.ingress_port": trunk}, f"{INGRESS}.trunk_port"))
    for vlan in topology.trunk_vlans:
        entries.append(
            _entry(
                VLAN_ALLOW_TABLE,
                {"meta.ingress_port": trunk, "meta.assigned_vlan": vlan},
                f"{INGRESS}.permit_vlan",
            )
        )
        entries.append(_membership(trunk, vlan, trunk=True))
        entries.append(_broadcast(vlan, trunk))
    for host in topology.static_hosts:
        entries.append(_forward(host.vlan, host.mac, host.port))
        if host.essential:
            entries.append(
                _entry(
                    ESSENTIAL_TABLE,
                    {"meta.assigned_vlan": host.vlan, "hdr.ethernet.dst_addr": mac_to_p4(host.mac)},
                    f"{INGRESS}.permit_essential",
                )
            )
        if host.port != trunk:
            entries.append(_membership(host.port, host.vlan, trunk=False))
    return tuple(dict.fromkeys(entries))


def lease_entries(*, port: int, source_mac: str, vlan: int, provisional: bool = False) -> tuple[TableEntry, ...]:
    """Entradas que existem somente enquanto a lease está ativa.

    A entrada de identidade é a última: ela é instalada depois das demais e
    removida antes delas, para que o quadro só seja aceito com o caminho
    completo no switch.
    """

    vlan = validate_vlan(vlan)
    return (
        _forward(vlan, source_mac, port),
        _membership(port, vlan, trunk=False),
        _broadcast(vlan, port, provisional=provisional),
        _entry(
            IDENTITY_TABLE,
            {"meta.ingress_port": port, "hdr.ethernet.src_addr": mac_to_p4(source_mac)},
            f"{INGRESS}.{'authorize_provisional_vlan' if provisional else 'authorize_access_vlan'}",
            vlan_id=vlan,
        ),
    )
