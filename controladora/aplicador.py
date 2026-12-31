"""Mantém as entradas do switch iguais às leases do motor de identidade.

Depois de cada evento, o aplicador calcula as entradas desejadas, compara com
as instaladas e envia somente a diferença. Assim, queda do enlace, expiração,
clone, colisão e revogação usam o mesmo caminho para retirar a autorização. As
conexões e os eventos são gravados em disco depois da atualização do switch.
"""

from __future__ import annotations

import socket
import threading
import time
from collections import deque
from typing import Callable, Iterable, Mapping, Protocol

from .motor import PROVISIONAL, FingerprintObservation, ObservedIdentityEngine
from .plano_vlan import IDENTITY_TABLE, REQUEST_LIMIT, TableEntry, Topology, base_entries, lease_entries, multicast_groups, validate_vlan
from .sessoes import ExternalSessions


class Switch(Protocol):
    def insert_group(self, group_id: int, ports: tuple[int, ...]) -> None: ...

    def insert(self, entry: TableEntry) -> None: ...

    def modify(self, entry: TableEntry) -> None: ...

    def delete(self, entry: TableEntry) -> None: ...


class MemorySwitch:
    """Switch em memória que rejeita as mesmas inconsistências do P4Runtime."""

    def __init__(self) -> None:
        self.groups: dict[int, tuple[int, ...]] = {}
        self.entries: dict[tuple[str, tuple[tuple[str, str], ...]], TableEntry] = {}
        self.operations: list[tuple[str, TableEntry]] = []

    def insert_group(self, group_id: int, ports: tuple[int, ...]) -> None:
        if group_id in self.groups:
            raise RuntimeError(f"grupo já existe: {group_id}")
        self.groups[group_id] = ports

    def insert(self, entry: TableEntry) -> None:
        if entry.key in self.entries:
            raise RuntimeError(f"entrada já existe: {entry}")
        self.entries[entry.key] = entry
        self.operations.append(("insert", entry))

    def modify(self, entry: TableEntry) -> None:
        if entry.key not in self.entries:
            raise RuntimeError(f"entrada ausente: {entry}")
        self.entries[entry.key] = entry
        self.operations.append(("modify", entry))

    def delete(self, entry: TableEntry) -> None:
        if entry.key not in self.entries:
            raise RuntimeError(f"entrada ausente: {entry}")
        del self.entries[entry.key]
        self.operations.append(("delete", entry))


class P4RuntimeSwitch:
    """Cliente P4Runtime. A importação é tardia para o motor não depender dele."""

    def __init__(self, *, grpc_addr: str, p4info: str, device_config: str, device_id: int = 0) -> None:
        import p4runtime_sh.shell as shell  # type: ignore

        self._shell = shell
        # Carregar o pipeline limpa as tabelas: o switch começa sem leases.
        shell.setup(
            device_id=device_id,
            grpc_addr=grpc_addr,
            election_id=(0, 1),
            config=shell.FwdPipeConfig(p4info, device_config),
            verbose=False,
        )
        # As solicitações DHCP chegam em outra linha de execução. O par de
        # soquetes acorda o laço do serviço, que as trata em ordem.
        self._requests: deque[tuple[int, int, bytes]] = deque()
        self._wake, self._signal = socket.socketpair()
        self._wake.setblocking(False)
        threading.Thread(target=self._receive, daemon=True).start()

    def _receive(self) -> None:
        while (message := self._shell.client.get_stream_packet("packet", timeout=None)) is not None:
            port = int.from_bytes(message.packet.metadata[0].value, "big")
            self._requests.append((time.monotonic_ns(), port, message.packet.payload))
            self._signal.send(b"\0")

    def fileno(self) -> int:
        return self._wake.fileno()

    def take_requests(self) -> list[tuple[int, int, bytes]]:
        """Solicitações recebidas: instante, porta e quadro."""

        try:
            self._wake.recv(65_536)
        except BlockingIOError:
            pass
        return [self._requests.popleft() for _ in range(len(self._requests))]

    def send(self, port: int, frame: bytes) -> None:
        """Devolve ao switch um quadro que entrou pela porta indicada."""

        self._shell.PacketOut(frame, ingress_port=str(port)).send()

    def limit_requests(self, ports: Iterable[int], *, per_second: int, burst: int) -> None:
        for port in ports:
            limit = self._shell.MeterEntry(REQUEST_LIMIT)(index=port)
            limit.cir = limit.pir = per_second
            limit.cburst = limit.pburst = burst
            limit.modify()

    def _table_entry(self, entry: TableEntry) -> object:
        item = self._shell.TableEntry(entry.table)(action=entry.action)
        for field, value in entry.match:
            item.match[field] = value
        for name, value in entry.params:
            item.action[name] = value
        return item

    def insert_group(self, group_id: int, ports: tuple[int, ...]) -> None:
        group = self._shell.MulticastGroupEntry(group_id)
        for instance, port in enumerate(ports, start=1):
            group.add(port, instance)
        group.insert()

    def insert(self, entry: TableEntry) -> None:
        self._table_entry(entry).insert()

    def modify(self, entry: TableEntry) -> None:
        self._table_entry(entry).modify()

    def delete(self, entry: TableEntry) -> None:
        self._table_entry(entry).delete()

    def count(self) -> dict[str, int]:
        """Lê do switch quantas entradas e grupos estão instalados."""

        tables = {entry_table: 0 for entry_table in sorted(self._tables())}
        for table in tables:
            tables[table] = sum(1 for _ in self._shell.TableEntry(table).read())
        groups = sum(1 for _ in self._shell.MulticastGroupEntry().read())
        return {**tables, "multicast_groups": groups}

    @staticmethod
    def _tables() -> set[str]:
        from . import plano_vlan

        return {
            plano_vlan.IDENTITY_TABLE,
            plano_vlan.PORT_ROLE_TABLE,
            plano_vlan.VLAN_ALLOW_TABLE,
            plano_vlan.FORWARD_TABLE,
            plano_vlan.ESSENTIAL_TABLE,
            plano_vlan.BROADCAST_TABLE,
            plano_vlan.MEMBERSHIP_TABLE,
        }

    def close(self) -> None:
        self._shell.teardown()


class LeaseEnforcer:
    """Liga o motor de identidade ao switch."""

    def __init__(
        self,
        engine: ObservedIdentityEngine | ExternalSessions,
        switch: Switch,
        topology: Topology,
        *,
        clock: Callable[[], int] = time.monotonic_ns,
    ) -> None:
        self._use(engine)
        self.switch = switch
        self.topology = topology
        self.clock = clock
        self._installed: dict[TableEntry, None] = {}
        for group_id, ports in multicast_groups(topology).items():
            switch.insert_group(group_id, ports)
        self._base = base_entries(topology)
        for entry in self._base:
            switch.insert(entry)

    def _use(self, engine: ObservedIdentityEngine | ExternalSessions) -> None:
        self.engine = engine
        if isinstance(engine, ObservedIdentityEngine):
            engine.defer_writes = True

    def _desired(self) -> dict[TableEntry, None]:
        desired: dict[TableEntry, None] = {}
        base = set(self._base)
        for lease in self.engine.lease_report():
            for entry in lease_entries(
                port=int(lease["port"]),
                source_mac=str(lease["source_mac"]),
                vlan=int(lease["vlan"]),
                provisional=lease.get("access") == PROVISIONAL,
            ):
                if entry not in base:
                    desired[entry] = None
        return desired

    @staticmethod
    def _identity_first(entries: Iterable[TableEntry]) -> list[TableEntry]:
        return sorted(entries, key=lambda entry: entry.table != IDENTITY_TABLE)

    def reconcile(self) -> dict[str, int]:
        """Retira o que não tem mais lease e depois instala o que falta.

        Quando só a ação muda, como na liberação de uma lease provisória, a
        entrada é alterada no lugar e o acesso não é interrompido.
        """

        desired = self._desired()
        kept = {entry.key for entry in desired}
        replaced = {entry.key: entry for entry in self._installed if entry not in desired and entry.key in kept}
        removed = self._identity_first(entry for entry in self._installed if entry.key not in kept)
        added = self._identity_first(entry for entry in desired if entry not in self._installed)[::-1]
        denied_ns = 0
        for entry in removed:
            self.switch.delete(entry)
            del self._installed[entry]
            if entry.table == IDENTITY_TABLE:
                denied_ns = self.clock()
        for entry in added:
            previous = replaced.get(entry.key)
            if previous is None:
                self.switch.insert(entry)
            else:
                self.switch.modify(entry)
                del self._installed[previous]
            self._installed[entry] = None
        result = {"removed": len(removed), "added": len(added), "denied_ns": denied_ns, "applied_ns": self.clock()}
        if isinstance(self.engine, ObservedIdentityEngine):
            self.engine.flush_writes()
        return result

    def observe(
        self,
        observation: FingerprintObservation,
        port: int,
        *,
        lease_ttl_ns: int | None = None,
        link_bound: bool = False,
    ) -> dict[str, object]:
        if port not in self.topology.access_ports:
            raise ValueError(f"a porta {port} não é access")
        decision = self.engine.observe(observation, port, self.clock(), lease_ttl_ns=lease_ttl_ns, link_bound=link_bound)
        return {"decision": decision, "switch": self.reconcile()}

    def link_down(self, port: int) -> dict[str, object]:
        leases = self.engine.link_down(port, self.clock())
        return {"leases_removed": leases, "switch": self.reconcile()}

    def revoke(self, fingerprint_tag: str) -> dict[str, object]:
        """Retira a aprovação do perfil e, com ela, as leases ativas."""

        store = self.engine.identity_store
        if store is not None:
            store.set_profile_status(fingerprint_tag, "revoked")
        self.engine.profiles.pop(fingerprint_tag, None)
        result: Mapping[str, object] = self.engine.revoke_profile(
            fingerprint_tag, reason="operator_revocation", now_ns=self.clock()
        )
        return {"leases_removed": result["removed_leases"], "switch": self.reconcile()}

    def approve_port(self, fingerprint_tag: str) -> dict[str, object]:
        """Libera o acesso completo da lease provisória, a pedido do operador."""

        event = self.engine.approve_port(fingerprint_tag, self.clock())
        return {"port": event["port"], "switch": self.reconcile()}

    def expire(self) -> dict[str, object]:
        before = len(self.engine.leases)
        self.engine.lease_report(now_ns=self.clock())
        return {"leases_removed": before - len(self.engine.leases), "switch": self.reconcile()}

    def _external(self) -> ExternalSessions:
        if not isinstance(self.engine, ExternalSessions):
            raise ValueError("a controladora não está no modo de autenticador externo")
        return self.engine

    def authorize(self, port: int, source_mac: str, vlan: int) -> dict[str, object]:
        """Aplica uma sessão aceita por um autenticador externo."""

        if port not in self.topology.access_ports:
            raise ValueError(f"a porta {port} não é access")
        self._external().authorize(port, source_mac, validate_vlan(vlan))
        return {"switch": self.reconcile()}

    def deauthorize(self, port: int, source_mac: str) -> dict[str, object]:
        return {"leases_removed": int(self._external().deauthorize(port, source_mac)), "switch": self.reconcile()}

    def reset(self, engine: ObservedIdentityEngine | ExternalSessions) -> dict[str, object]:
        """Troca o motor por um novo, sem leases nem conflitos."""

        self._use(engine)
        return {"switch": self.reconcile()}
