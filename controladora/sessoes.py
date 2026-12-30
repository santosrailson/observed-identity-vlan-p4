"""Autorizações decididas por um autenticador externo, como o 802.1X.

A classe oferece ao aplicador a mesma interface do motor de identidade usada na
reconciliação. Com isso, a sessão autenticada pelo RADIUS e a lease da
identidade observada chegam ao switch pelo mesmo caminho, e só a origem da
decisão muda.
"""

from __future__ import annotations

from .motor import normalize_mac


class ExternalSessions:
    identity_store = None

    def __init__(self) -> None:
        self._sessions: dict[tuple[int, str], int] = {}
        self.conflicts: dict[str, object] = {}

    def authorize(self, port: int, source_mac: str, vlan: int) -> None:
        self._sessions[int(port), normalize_mac(source_mac)] = int(vlan)

    def deauthorize(self, port: int, source_mac: str) -> bool:
        return self._sessions.pop((int(port), normalize_mac(source_mac)), None) is not None

    def link_down(self, port: int, now_ns: int | None = None) -> int:
        ended = [key for key in self._sessions if key[0] == int(port)]
        for key in ended:
            del self._sessions[key]
        return len(ended)

    def lease_report(self, *, now_ns: int | None = None) -> list[dict[str, object]]:
        return [{"port": port, "source_mac": mac, "vlan": vlan} for (port, mac), vlan in sorted(self._sessions.items())]

    def next_expiry_ns(self) -> int | None:
        return None

    def next_promotion_ns(self) -> int | None:
        return None
