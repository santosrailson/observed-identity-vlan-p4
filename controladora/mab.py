"""Cenário de comparação: MAB com profiling em um servidor RADIUS.

O MAC Authentication Bypass (MAB) autoriza um dispositivo sem suplicante pelo
MAC. Com profiling, o servidor confere também outros sinais. Esta é uma versão
própria e aberta do mecanismo, não a reprodução de um produto comercial.

A solicitação DHCP coletada no switch, a mesma da identidade observada, vira um
Access-Request com o MAC e as opções 55 e 60. O servidor devolve a VLAN, e a
entrada (porta, MAC) → VLAN segue pelo mesmo aplicador. ``mac_move`` define o que
fazer quando um MAC com sessão ativa aparece em outra porta: levar a sessão para
a porta nova ou recusar a porta nova. Os switches oferecem as duas opções.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import socket
import struct
from typing import Callable

from .aplicador import LeaseEnforcer
from .coleta import read_request
from .motor import normalize_mac

ACCESS_REQUEST, ACCESS_ACCEPT, DISCONNECT_REQUEST, DISCONNECT_ACK, DISCONNECT_NAK = 1, 2, 40, 41, 42
USER_NAME, NAS_PORT, SERVICE_TYPE, VENDOR_SPECIFIC = 1, 5, 6, 26
CALLING_STATION_ID, NAS_IDENTIFIER, MESSAGE_AUTHENTICATOR, TUNNEL_PRIVATE_GROUP_ID = 31, 32, 80, 81
CALL_CHECK = 10
CISCO, CISCO_AVPAIR = 9, 1
HEADER = struct.Struct("!BBH16s")


def attribute(kind: int, value: bytes) -> bytes:
    if len(value) > 253:
        raise ValueError("atributo RADIUS muito longo")
    return bytes([kind, len(value) + 2]) + value


def read_attributes(packet: bytes) -> list[tuple[int, bytes]]:
    attributes, offset = [], HEADER.size
    while offset < len(packet):
        size = packet[offset + 1] if offset + 1 < len(packet) else 0
        if size < 2 or offset + size > len(packet):
            raise ValueError("atributo RADIUS truncado")
        attributes.append((packet[offset], packet[offset + 2 : offset + size]))
        offset += size
    return attributes


def user_name(mac: str) -> str:
    """Nome de usuário do MAB: o MAC em minúsculas, sem separadores."""

    return normalize_mac(mac).replace(":", "")


def signal_pairs(dhcp_fingerprint: str, manufacturer: str) -> list[str]:
    return [f"dhcp-parameter-list={dhcp_fingerprint}", f"dhcp-class-identifier={manufacturer}"]


def seal(code: int, identifier: int, authenticator: bytes, attributes: bytes, secret: bytes) -> bytes:
    """Monta o pacote com o autenticador calculado sobre ele e a chave (RFC 5176)."""

    size = HEADER.size + len(attributes)
    digest = hashlib.md5(HEADER.pack(code, identifier, size, authenticator) + attributes + secret).digest()
    return HEADER.pack(code, identifier, size, digest) + attributes


class MabAuthenticator:
    def __init__(
        self,
        enforcer: LeaseEnforcer,
        send: Callable[[int, bytes], None],
        *,
        mac_move: bool,
        secret: bytes,
        nas_identifier: str = "switch-p4",
        server: tuple[str, int] = ("127.0.0.1", 1812),
        disconnect_address: tuple[str, int] = ("127.0.0.1", 3799),
    ) -> None:
        self.enforcer = enforcer
        self.send = send
        self.mac_move = mac_move
        self.secret = secret
        self.nas_identifier = nas_identifier
        self._radius = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._radius.settimeout(2)
        self._radius.connect(server)
        self.disconnects = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.disconnects.bind(disconnect_address)
        self._identifier = 0

    def close(self) -> None:
        self._radius.close()
        self.disconnects.close()

    def _ask(self, port: int, observation) -> int | None:
        """Consulta o servidor. Devolve a VLAN ou ``None`` se ele recusar."""

        self._identifier = (self._identifier + 1) % 256
        authenticator = os.urandom(16)
        attributes = b"".join(
            (
                attribute(USER_NAME, user_name(observation.source_mac).encode()),
                attribute(SERVICE_TYPE, struct.pack("!I", CALL_CHECK)),
                attribute(CALLING_STATION_ID, observation.source_mac.replace(":", "-").upper().encode()),
                attribute(NAS_IDENTIFIER, self.nas_identifier.encode()),
                attribute(NAS_PORT, struct.pack("!I", port)),
                *(
                    attribute(VENDOR_SPECIFIC, struct.pack("!I", CISCO) + attribute(CISCO_AVPAIR, pair.encode()[:247]))
                    for pair in signal_pairs(observation.dhcp_fingerprint, observation.manufacturer)
                ),
            )
        )
        size = HEADER.size + len(attributes) + 18
        head = HEADER.pack(ACCESS_REQUEST, self._identifier, size, authenticator) + attributes
        signature = hmac.new(self.secret, head + attribute(MESSAGE_AUTHENTICATOR, bytes(16)), hashlib.md5).digest()
        self._radius.send(head + attribute(MESSAGE_AUTHENTICATOR, signature))
        while True:
            reply = self._radius.recv(4096)
            code, identifier, _, received = HEADER.unpack_from(reply)
            if identifier == self._identifier:
                break
        if seal(code, identifier, authenticator, reply[HEADER.size :], self.secret)[4:20] != received:
            raise ValueError("resposta RADIUS com autenticador inválido")
        if code != ACCESS_ACCEPT:
            return None
        value = dict(read_attributes(reply))[TUNNEL_PRIVATE_GROUP_ID]
        return int((value[1:] if value[0] <= 0x1F else value).decode())

    def request(self, port: int, frame: bytes) -> dict[str, object] | None:
        observation = read_request(frame)
        if observation is None:
            return None
        others = [
            int(lease["port"])
            for lease in self.enforcer.engine.lease_report()
            if lease["source_mac"] == observation.source_mac and lease["port"] != port
        ]
        reason, vlan = "mac_move_denied", None
        if self.mac_move or not others:
            try:
                reason, vlan = "access_reject", self._ask(port, observation)
            except TimeoutError:
                reason = "radius_timeout"
        if vlan is None:
            return {"accepted": False, "reason": reason, "switch": self.enforcer.reconcile()}
        for other in others:
            self.enforcer.engine.deauthorize(other, observation.source_mac)
        result = self.enforcer.authorize(port, observation.source_mac, vlan)
        self.send(port, frame)
        return {"accepted": True, "reason": None, "vlan": vlan, **result}

    def disconnect(self) -> dict[str, object] | None:
        """Atende um Disconnect-Request enviado pelo operador."""

        packet, sender = self.disconnects.recvfrom(4096)
        if len(packet) < HEADER.size:
            return None
        code, identifier, size, authenticator = HEADER.unpack_from(packet)
        if code != DISCONNECT_REQUEST or size != len(packet):
            return None
        if seal(code, identifier, bytes(16), packet[HEADER.size :], self.secret)[4:20] != authenticator:
            return None
        mac = normalize_mac(dict(read_attributes(packet))[CALLING_STATION_ID].decode())
        removed = 0
        for lease in self.enforcer.engine.lease_report():
            if lease["source_mac"] == mac:
                removed += self.enforcer.engine.deauthorize(int(lease["port"]), mac)
        result = {"leases_removed": removed, "switch": self.enforcer.reconcile()}
        reply = seal(DISCONNECT_ACK if removed else DISCONNECT_NAK, identifier, authenticator, b"", self.secret)
        self.disconnects.sendto(reply, sender)
        return result
