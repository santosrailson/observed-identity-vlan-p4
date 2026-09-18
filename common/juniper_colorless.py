"""C2: referência semântica de Juniper Colorless Ports com 802.1X/RADIUS.

Este módulo não executa Junos e não tenta reproduzir tempos de firmware. Ele
modela somente os comportamentos que a documentação Juniper descreve para a
comparação de gestão:

* a porta permanece bloqueada até a autenticação 802.1X;
* o RADIUS devolve atributos de VLAN dinâmica;
* Accounting-Start e Accounting-Stop deixam uma trilha de sessão;
* uma mudança de sessão pode ser encerrada por Disconnect/CoA.

``single_session_policy='deny_new'`` é uma política de RADIUS/NAC escolhida
explicitamente pelo experimento de clone simultâneo. Não deve ser lida como
um padrão universal de Junos ou de todo servidor RADIUS.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping


RADIUS_DYNAMIC_VLAN_ATTRIBUTES = {
    "Tunnel-Type": "VLAN",
    "Tunnel-Medium-Type": "IEEE-802",
}


@dataclass(frozen=True)
class RadiusSession:
    """Uma sessão autenticada observável pelo plano de gestão RADIUS."""

    session_id: str
    principal: str
    port: int
    source_mac: str
    vlan: int
    started_at_ns: int


class JuniperColorlessRadiusModel:
    """Modelo mínimo do fluxo de gestão 802.1X/RADIUS para portas colorless."""

    def __init__(
        self,
        vlan_by_principal: Mapping[str, int],
        *,
        single_session_policy: str = "deny_new",
    ) -> None:
        if single_session_policy not in {"deny_new", "allow_multiple"}:
            raise ValueError("single_session_policy deve ser deny_new ou allow_multiple")
        self.vlan_by_principal = {str(principal): int(vlan) for principal, vlan in vlan_by_principal.items()}
        if not self.vlan_by_principal:
            raise ValueError("ao menos um principal RADIUS deve ser informado")
        if any(vlan <= 0 or vlan > 4094 for vlan in self.vlan_by_principal.values()):
            raise ValueError("VLAN RADIUS fora do intervalo 1..4094")
        self.single_session_policy = single_session_policy
        self.sessions: dict[str, RadiusSession] = {}
        self.revoked_principals: set[str] = set()
        self.audit_events: list[dict[str, object]] = []
        self._session_counter = 0

    def _event(self, event_type: str, *, principal: str, port: int, now_ns: int, **extra: object) -> dict[str, object]:
        event = {
            "event_type": event_type,
            "principal": principal,
            "port": int(port),
            "observed_at_ns": int(now_ns),
            **extra,
        }
        self.audit_events.append(event)
        return event

    def _active_for_principal(self, principal: str) -> list[RadiusSession]:
        return sorted(
            (session for session in self.sessions.values() if session.principal == principal),
            key=lambda session: (session.started_at_ns, session.port),
        )

    @staticmethod
    def _radius_attributes(vlan: int) -> dict[str, str]:
        return {**RADIUS_DYNAMIC_VLAN_ATTRIBUTES, "Tunnel-Private-Group-ID": str(vlan)}

    def authenticate(
        self,
        *,
        principal: str,
        port: int,
        source_mac: str,
        now_ns: int,
        credential_valid: bool,
    ) -> dict[str, object]:
        """Modela EAPOL/EAP/RADIUS e a autorização dinâmica de VLAN."""

        normalized_principal = str(principal).strip()
        if not normalized_principal:
            raise ValueError("principal RADIUS não pode ser vazio")
        if port <= 0:
            raise ValueError("porta deve ser positiva")
        messages = ["EAPOL-Start", "EAP-Request/Identity", "EAP-Response/Identity", "RADIUS Access-Request"]
        if not credential_valid or normalized_principal in self.revoked_principals or normalized_principal not in self.vlan_by_principal:
            event = self._event(
                "radius_access_reject",
                principal=normalized_principal,
                port=port,
                now_ns=now_ns,
                reason="credential_invalid_or_revoked",
            )
            return {
                "accepted": False,
                "access_blocked": True,
                "failure_reason": "radius_access_reject",
                "assigned_vlan": None,
                "radius_attributes": {},
                "messages": [*messages, "RADIUS Access-Reject"],
                "audit_events": [event],
                "existing_sessions": [],
            }

        existing = [session for session in self._active_for_principal(normalized_principal) if session.port != port]
        if existing and self.single_session_policy == "deny_new":
            event = self._event(
                "radius_access_reject",
                principal=normalized_principal,
                port=port,
                now_ns=now_ns,
                reason="radius_single_session_policy",
                active_ports=[session.port for session in existing],
            )
            return {
                "accepted": False,
                "access_blocked": True,
                "failure_reason": "radius_single_session_policy",
                "assigned_vlan": None,
                "radius_attributes": {},
                "messages": [*messages, "RADIUS Access-Reject"],
                "audit_events": [event],
                "existing_sessions": [session.port for session in existing],
            }

        vlan = self.vlan_by_principal[normalized_principal]
        self._session_counter += 1
        session = RadiusSession(
            session_id=f"radius-session-{self._session_counter:06d}",
            principal=normalized_principal,
            port=int(port),
            source_mac=str(source_mac),
            vlan=vlan,
            started_at_ns=int(now_ns),
        )
        self.sessions[session.session_id] = session
        start = self._event(
            "radius_accounting_start",
            principal=normalized_principal,
            port=port,
            now_ns=now_ns,
            session_id=session.session_id,
            source_mac=str(source_mac),
            vlan=vlan,
        )
        return {
            "accepted": True,
            "access_blocked": False,
            "failure_reason": None,
            "assigned_vlan": vlan,
            "radius_attributes": self._radius_attributes(vlan),
            "messages": [*messages, "RADIUS Access-Accept", "dynamic VLAN apply", "Accounting-Start"],
            "audit_events": [start],
            "session_id": session.session_id,
            "existing_sessions": [session.port for session in existing],
        }

    def link_down(self, port: int, *, now_ns: int) -> list[dict[str, object]]:
        """Encerra sessões na porta e registra Accounting-Stop."""

        events: list[dict[str, object]] = []
        for session_id, session in list(self.sessions.items()):
            if session.port != int(port):
                continue
            del self.sessions[session_id]
            events.append(
                self._event(
                    "radius_accounting_stop",
                    principal=session.principal,
                    port=session.port,
                    now_ns=now_ns,
                    session_id=session.session_id,
                    source_mac=session.source_mac,
                    vlan=session.vlan,
                )
            )
        return events

    def revoke_principal(self, principal: str, *, now_ns: int) -> dict[str, object]:
        """Modela revogação no AAA seguida de Disconnect/CoA para sessões ativas."""

        normalized_principal = str(principal).strip()
        if not normalized_principal:
            raise ValueError("principal RADIUS não pode ser vazio")
        self.revoked_principals.add(normalized_principal)
        events: list[dict[str, object]] = []
        removed_ports: list[int] = []
        for session_id, session in list(self.sessions.items()):
            if session.principal != normalized_principal:
                continue
            del self.sessions[session_id]
            removed_ports.append(session.port)
            events.append(
                self._event(
                    "radius_disconnect",
                    principal=session.principal,
                    port=session.port,
                    now_ns=now_ns,
                    session_id=session.session_id,
                    source_mac=session.source_mac,
                    vlan=session.vlan,
                )
            )
            events.append(
                self._event(
                    "radius_accounting_stop",
                    principal=session.principal,
                    port=session.port,
                    now_ns=now_ns,
                    session_id=session.session_id,
                    source_mac=session.source_mac,
                    vlan=session.vlan,
                    reason="credential_revoked",
                )
            )
        return {
            "revoked": True,
            "removed_ports": sorted(removed_ports),
            "audit_events": events,
            "messages": ["RADIUS principal revoke", "RADIUS Disconnect", "Accounting-Stop"] if events else ["RADIUS principal revoke"],
        }
