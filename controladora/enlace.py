"""Eventos de enlace lidos do kernel Linux por netlink.

No laboratório, cada porta do BMv2 é uma interface veth. Quando a outra ponta
cai, o kernel avisa a perda de portadora na interface do switch. Em um switch
físico, o mesmo evento viria do sistema do equipamento.
"""

from __future__ import annotations

import socket
import struct
from typing import Mapping

RTMGRP_LINK = 1
RTM_NEWLINK = 16
IFLA_IFNAME = 3
IFF_LOWER_UP = 1 << 16
_HEADER = struct.Struct("=IHHII")
_LINK = struct.Struct("=BxHiII")
_ATTRIBUTE = struct.Struct("=HH")


def _align(length: int) -> int:
    return (length + 3) & ~3


def parse_link_messages(data: bytes) -> list[tuple[str, bool]]:
    """Extrai pares (interface, portadora ativa) de um datagrama netlink."""

    events: list[tuple[str, bool]] = []
    offset = 0
    while offset + _HEADER.size <= len(data):
        length, message_type, *_ = _HEADER.unpack_from(data, offset)
        if length < _HEADER.size:
            break
        if message_type == RTM_NEWLINK:
            body = offset + _HEADER.size
            _family, _kind, _index, flags, _change = _LINK.unpack_from(data, body)
            cursor, end = body + _LINK.size, min(offset + length, len(data))
            while cursor + _ATTRIBUTE.size <= end:
                size, kind = _ATTRIBUTE.unpack_from(data, cursor)
                if size < _ATTRIBUTE.size:
                    break
                if kind == IFLA_IFNAME:
                    name = data[cursor + _ATTRIBUTE.size : cursor + size].rstrip(b"\0").decode()
                    events.append((name, bool(flags & IFF_LOWER_UP)))
                cursor += _align(size)
        offset += _align(length)
    return events


class LinkMonitor:
    """Entrega somente as quedas de enlace das portas conhecidas."""

    def __init__(self, port_by_interface: Mapping[str, int]) -> None:
        self._ports = dict(port_by_interface)
        self._up = {name: True for name in self._ports}
        self._socket = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_NONBLOCK, socket.NETLINK_ROUTE)
        self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        self._socket.bind((0, RTMGRP_LINK))

    def fileno(self) -> int:
        return self._socket.fileno()

    def ports_down(self) -> list[int]:
        down: list[int] = []
        while True:
            try:
                data = self._socket.recv(65_535)
            except BlockingIOError:
                return down
            for name, carrier in parse_link_messages(data):
                if name not in self._ports:
                    continue
                if self._up[name] and not carrier:
                    down.append(self._ports[name])
                self._up[name] = carrier

    def close(self) -> None:
        self._socket.close()
