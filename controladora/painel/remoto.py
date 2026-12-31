"""Liga o painel à controladora que escreve no switch.

A classe oferece ao painel a parte do motor de identidade que ele usa, mas
repassa cada pedido ao serviço ``controladora.servico``. Assim, só existe um
motor, e o painel não fala com o switch.
"""

from __future__ import annotations

import json
import socket
from typing import Mapping

from controladora.inventario import InventoryError


class RemoteEngine:
    def __init__(self, address: tuple[str, int], *, timeout_s: float = 5.0) -> None:
        self.address = address
        self.timeout_s = timeout_s

    def call(self, op: str, **fields: object) -> dict[str, object]:
        try:
            with socket.create_connection(self.address, timeout=self.timeout_s) as connection:
                connection.sendall(json.dumps({"op": op, **fields}).encode() + b"\n")
                with connection.makefile("rb") as reader:
                    reply = json.loads(reader.readline())
        except (OSError, ValueError) as exc:
            raise InventoryError("a controladora do switch não respondeu") from exc
        if not reply.pop("ok"):
            raise InventoryError(str(reply["error"]))
        return reply

    def lease_report(self, *, now_ns: int | None = None) -> list[dict[str, object]]:
        return self.call("report")["leases"]

    def conflict_report(self) -> list[dict[str, object]]:
        return self.call("report")["conflicts"]

    def history_report(self) -> list[dict[str, object]]:
        return self.call("report")["history"]

    def connection_report(self) -> list[dict[str, object]]:
        return self.call("report")["connections"]

    def approve_port(self, fingerprint_tag: str, now_ns: int | None = None) -> Mapping[str, object]:
        result = self.call("approve", tag=fingerprint_tag)
        return {"fingerprint_tag": fingerprint_tag, "port": result["port"], "event_type": "port_approved"}

    def approve_pending(self, pending_id: str, *, device_class: str, vlan: int) -> dict[str, object]:
        return self.call("approve_pending", id=pending_id, device_class=device_class, vlan=vlan)

    def resolve_conflict(self, conflict_id: str) -> dict[str, object]:
        return self.call("resolve", id=conflict_id)

    def revoke_profile(self, fingerprint_tag: str, *, reason: str) -> dict[str, object]:
        return self.call("end_leases", tag=fingerprint_tag, reason=reason)

    def reload_profiles(self) -> None:
        self.call("reload_profiles")
