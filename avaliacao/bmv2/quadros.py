"""Quadros Ethernet e 802.1Q usados pelos testes no BMv2."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass

ETHERTYPE_PROBE = 0x88B6
ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_VLAN = 0x8100
ETHERNET = struct.Struct("!6s6sH")
VLAN = struct.Struct("!HH")
# O Linux pode retirar a marca 802.1Q do quadro e informá-la à parte, em
# PACKET_AUXDATA. A estrutura segue a ordem nativa do kernel.
AUXDATA = struct.Struct("=IIIHHHH")
SOL_PACKET = getattr(socket, "SOL_PACKET", 263)
PACKET_AUXDATA = 8
TP_STATUS_VLAN_VALID = 1 << 4
BROADCAST = "ff:ff:ff:ff:ff:ff"


@dataclass(frozen=True)
class Frame:
    """Quadro recebido, com a VLAN normalizada (``None`` se veio sem marca)."""

    vlan: int | None
    ether_type: int
    payload: bytes


def mac_bytes(mac: str) -> bytes:
    raw = bytes.fromhex(mac.replace(":", ""))
    if len(raw) != 6:
        raise ValueError(f"MAC inválido: {mac}")
    return raw


def build(source: str, destination: str, payload: bytes, *, vlan: int | None = None) -> bytes:
    header = mac_bytes(destination) + mac_bytes(source)
    if vlan is not None:
        header += struct.pack("!H", ETHERTYPE_VLAN) + struct.pack("!H", vlan)
    return header + struct.pack("!H", ETHERTYPE_PROBE) + payload


def _checksum(data: bytes) -> int:
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def dhcp_discover(source: str, *, parameter_list: bytes, vendor_class: bytes, transaction: int) -> bytes:
    """Um DHCPDISCOVER completo, como o que o dispositivo envia ao se conectar."""

    options = bytes([53, 1, 1, 55, len(parameter_list)]) + parameter_list
    if vendor_class:
        options += bytes([60, len(vendor_class)]) + vendor_class
    bootp = struct.pack("!BBBBIHH", 1, 1, 6, 0, transaction, 0, 0x8000) + bytes(16) + mac_bytes(source) + bytes(10 + 64 + 128)
    data = bootp + b"\x63\x82\x53\x63" + options + b"\xff"
    udp = struct.pack("!HHHH", 68, 67, 8 + len(data), 0) + data
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, bytes(4), b"\xff" * 4)
    header = header[:10] + struct.pack("!H", _checksum(header)) + header[12:]
    return mac_bytes(BROADCAST) + mac_bytes(source) + struct.pack("!H", ETHERTYPE_IPV4) + header + udp


def parse(data: bytes, auxiliary_vlan: int | None = None) -> Frame:
    _, _, ether_type = ETHERNET.unpack_from(data)
    offset, vlan = ETHERNET.size, auxiliary_vlan
    if ether_type == ETHERTYPE_VLAN:
        tci, ether_type = VLAN.unpack_from(data, offset)
        vlan, offset = tci & 0x0FFF, offset + VLAN.size
    return Frame(vlan, ether_type, data[offset:])


def open_receiver(interface: str) -> socket.socket:
    receiver = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    receiver.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
    receiver.bind((interface, 0))
    return receiver


def open_sender(interface: str) -> socket.socket:
    # Protocolo 0: o soquete só envia e não acumula quadros recebidos.
    sender = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
    sender.bind((interface, 0))
    return sender


def receive(receiver: socket.socket) -> Frame:
    data, ancillary, _, _ = receiver.recvmsg(65_535, 256)
    vlan = None
    for level, kind, value in ancillary:
        if level == SOL_PACKET and kind == PACKET_AUXDATA and len(value) >= AUXDATA.size:
            status, *_, tci, _tpid = AUXDATA.unpack_from(value)
            if status & TP_STATUS_VLAN_VALID:
                vlan = tci & 0x0FFF
    return parse(data, vlan)
