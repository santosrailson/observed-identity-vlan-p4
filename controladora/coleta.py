"""Coleta dos sinais no switch e primeiro acesso de um dispositivo.

O switch envia à controladora a solicitação DHCP de quem não tem lease, com o
número da porta. Dela saem três sinais: o MAC, a lista de parâmetros pedidos
(opção 55) e a classe do fabricante (opção 60). O perfil de tráfego não pode
ser visto antes da admissão e, por isso, não conta nesta coleta.

Um dispositivo desconhecido fica em uma lista de espera até o operador aprová-lo.
A lista tem um limite por porta e é esvaziada quando o enlace da porta cai.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from .aplicador import LeaseEnforcer
from .inventario import InventoryError
from .motor import UNOBSERVED, FingerprintObservation, normalize_mac

# Solicitações por segundo e rajada aceitas pelo switch em cada porta.
REQUESTS_PER_SECOND = 5
REQUEST_BURST = 10
# Dispositivos desconhecidos à espera em cada porta. Os demais são ignorados.
WAITING_PER_PORT = 8

ETHERNET_SIZE, IPV4_SIZE, UDP_SIZE, BOOTP_SIZE = 14, 20, 8, 236
MAGIC_COOKIE = b"\x63\x82\x53\x63"
PAD, MESSAGE_TYPE, PARAMETER_LIST, VENDOR_CLASS, END = 0, 53, 55, 60, 255
DISCOVER, REQUEST = 1, 3
ABSENT = "ausente"


def _options(data: bytes) -> dict[int, bytes]:
    options: dict[int, bytes] = {}
    offset = 0
    while offset < len(data) and data[offset] != END:
        if data[offset] == PAD:
            offset += 1
            continue
        if offset + 2 > len(data) or offset + 2 + data[offset + 1] > len(data):
            raise ValueError("opção DHCP truncada")
        size = data[offset + 1]
        # Uma opção longa pode vir em partes, que devem ser unidas (RFC 3396).
        options[data[offset]] = options.get(data[offset], b"") + data[offset + 2 : offset + 2 + size]
        offset += 2 + size
    return options


def read_request(frame: bytes) -> FingerprintObservation | None:
    """Extrai os sinais de uma solicitação DHCP.

    Devolve ``None`` se o quadro não for um DISCOVER ou REQUEST bem formado do
    próprio dispositivo. O conteúdo vem da rede e não é confiável.
    """

    bootp = ETHERNET_SIZE + IPV4_SIZE + UDP_SIZE
    options_start = bootp + BOOTP_SIZE
    if len(frame) < options_start + len(MAGIC_COOKIE) or frame[options_start : options_start + 4] != MAGIC_COOKIE:
        return None
    operation, hardware_type, hardware_size = frame[bootp : bootp + 3]
    # O MAC do DHCP deve ser o mesmo do quadro, que é o usado na lease.
    if (operation, hardware_type, hardware_size) != (1, 1, 6) or frame[bootp + 28 : bootp + 34] != frame[6:12]:
        return None
    try:
        options = _options(frame[options_start + 4 :])
    except ValueError:
        return None
    if options.get(MESSAGE_TYPE) not in (bytes([DISCOVER]), bytes([REQUEST])):
        return None
    vendor = "".join(chr(value) if 32 <= value < 127 else "?" for value in options.get(VENDOR_CLASS, b"")[:64]).strip()
    return FingerprintObservation(
        source_mac=normalize_mac(frame[6:12].hex()),
        dhcp_fingerprint=",".join(str(value) for value in options.get(PARAMETER_LIST, b"")) or ABSENT,
        manufacturer=vendor or ABSENT,
        traffic_profile=UNOBSERVED,
    ).normalized()


@dataclass(frozen=True)
class Waiting:
    """Dispositivo desconhecido, ainda conectado, à espera do operador."""

    pending_id: str
    observation: FingerprintObservation
    frame: bytes


class Collector:
    """Transforma solicitações DHCP em observações do motor de identidade."""

    def __init__(self, enforcer: LeaseEnforcer, send: Callable[[int, bytes], None], *, server_key: bytes) -> None:
        self.enforcer = enforcer
        self.send = send
        self.server_key = server_key
        self.waiting: dict[tuple[int, str], Waiting] = {}
        store = enforcer.engine.identity_store
        # Quem esperava antes de um reinício só volta à lista se pedir de novo.
        for item in store.list_pending_observations() if store is not None else ():
            store.resolve_pending_observation(str(item["pending_observation_id"]), status="dismissed")

    def _observe(self, observation: FingerprintObservation, port: int, frame: bytes) -> dict[str, object]:
        # O switch avisa a queda do enlace. Por isso, a lease vale até ela, sem
        # depender de uma nova solicitação do dispositivo.
        result = self.enforcer.observe(observation, port, link_bound=True)
        if result["decision"]["accepted"]:
            self.waiting.pop((port, observation.source_mac), None)
            # A primeira solicitação segue para a rede. Sem isso, o dispositivo
            # só teria endereço IP depois de repetir o pedido.
            self.send(port, frame)
        return result

    def request(self, port: int, frame: bytes) -> dict[str, object] | None:
        """Trata uma solicitação. Devolve ``None`` se ela for ignorada."""

        observation = read_request(frame)
        if observation is None:
            return None
        key = (port, observation.source_mac)
        result = self._observe(observation, port, frame)
        decision = result["decision"]
        store = self.enforcer.engine.identity_store
        if decision["accepted"] or decision["action"] != "quarantine" or store is None:
            return result
        if key not in self.waiting and sum(waiting_port == port for waiting_port, _ in self.waiting) >= WAITING_PER_PORT:
            return {**result, "ignored": "waiting_limit"}
        previous = self.waiting.get(key)
        if previous is not None and previous.observation != observation:
            # O operador só pode aprovar os sinais que viu no painel.
            store.resolve_pending_observation(previous.pending_id, status="dismissed")
        pending = store.record_pending_observation(
            ingress_port=port,
            source_mac=observation.source_mac,
            dhcp_fingerprint=observation.dhcp_fingerprint,
            manufacturer=observation.manufacturer,
            traffic_profile=observation.traffic_profile,
            fingerprint_digest=str(decision["fingerprint_digest"]),
            reason=str(decision["failure_reason"]),
            confidence=float(decision["confidence"]),
        )
        pending_id = str(pending["pending_observation_id"])
        self.waiting[key] = Waiting(pending_id, observation, frame)
        return {**result, "pending": pending_id}

    def approve(self, pending_id: str, *, device_class: str, vlan: int) -> dict[str, object]:
        """Cadastra o dispositivo em espera e instala a primeira lease."""

        key = next((key for key, item in self.waiting.items() if item.pending_id == pending_id), None)
        if key is None:
            raise InventoryError("o dispositivo não está mais à espera; aguarde uma nova solicitação dele")
        item = self.waiting[key]
        engine = self.enforcer.engine
        profile = engine.identity_store.enroll(
            server_key=self.server_key,
            device_class=device_class,
            vlan=int(vlan),
            source_mac=item.observation.source_mac,
            dhcp_fingerprint=item.observation.dhcp_fingerprint,
            manufacturer=item.observation.manufacturer,
            traffic_profile=item.observation.traffic_profile,
        )
        engine.profiles[profile.fingerprint_tag] = profile
        result = self._observe(item.observation, key[0], item.frame)
        self.waiting.pop(key, None)
        engine.identity_store.resolve_pending_observation(pending_id, status="approved")
        return {**result, "port": key[0]}

    def link_down(self, port: int) -> None:
        """O dispositivo saiu: ele volta à lista quando pedir acesso de novo."""

        for key in [key for key in self.waiting if key[0] == port]:
            self.enforcer.engine.identity_store.resolve_pending_observation(self.waiting.pop(key).pending_id, status="dismissed")
