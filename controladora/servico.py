#!/usr/bin/env python3
"""Serviço da controladora no laboratório BMv2.

Um único laço atende quatro fontes: solicitações DHCP enviadas pelo switch,
quedas de enlace avisadas pelo kernel, o prazo da próxima lease e pedidos JSON
em uma porta TCP local. Em todos os casos o motor decide e o aplicador atualiza
o switch.

Pedidos aceitos, um JSON por linha:

* ``{"op": "observe", "port": 1, "signals": {...}, "ttl_ms": 300}``
* ``{"op": "revoke", "tag": "ft:v1:..."}``
* ``{"op": "approve", "tag": "ft:v1:..."}``, que libera uma lease provisória ou confirma a porta liberada por prazo
* ``{"op": "approve_pending", "id": "pending-...", "device_class": "pc", "vlan": 10}``,
  que cadastra um dispositivo desconhecido e instala a primeira lease
* ``{"op": "report"}``, ``{"op": "reload_profiles"}``, ``{"op": "resolve", "id": "..."}`` e
  ``{"op": "end_leases", "tag": "ft:v1:...", "reason": "..."}``, usados pelo painel
* ``{"op": "state"}``, ``{"op": "events"}`` e ``{"op": "shutdown"}``
* ``{"op": "authorize", "port": 1, "source_mac": "...", "vlan": 10}`` e
  ``{"op": "deauthorize", "port": 1, "source_mac": "..."}``, enviados pelo
  autenticador 802.1X depois de ``{"op": "reset", "admission": "external"}``
* ``{"op": "reset"}`` e ``{"op": "link_events", "enabled": false}``, usados
  somente pelos testes; ``reset`` aceita ``minimum_history_ms``,
  ``probation_ms``, ``half_life_ms``, ``inventory`` (``"empty"`` começa sem
  perfis) e ``admission`` (``"external"`` ou ``"mab"``, este com ``mac_move``)
"""

from __future__ import annotations

import argparse
import itertools
import json
import selectors
import socket
import sys
import tempfile
import time
from collections import deque
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from controladora.aplicador import LeaseEnforcer, P4RuntimeSwitch  # noqa: E402
from controladora.coleta import REQUEST_BURST, REQUESTS_PER_SECOND, Collector  # noqa: E402
from controladora.enlace import LinkMonitor  # noqa: E402
from controladora.inventario import InventoryError, SQLiteIdentityStore, load_server_key_from_environment  # noqa: E402
from controladora.laboratorio import provision_lab_devices  # noqa: E402
from controladora.mab import MabAuthenticator  # noqa: E402
from controladora.motor import (  # noqa: E402
    LAB_FINGERPRINT_TAG_KEY, FingerprintObservation, ObservedIdentityEngine, profiles_from_devices,
)  # fmt: skip
from controladora.plano_vlan import Topology  # noqa: E402
from controladora.sessoes import ExternalSessions  # noqa: E402

SIGNALS = ("source_mac", "dhcp_fingerprint", "manufacturer", "traffic_profile")
# Eventos guardados até o próximo pedido ``events``.
MAX_EVENTS = 5_000
LAB_RADIUS_SECRET = b"laboratorio"


class ControllerService:
    def __init__(self, enforcer: LeaseEnforcer, new_engine, *, collector: Collector | None = None, switch_counts=None) -> None:
        self.enforcer = enforcer
        self.new_engine = new_engine
        self.collector = collector
        self.mab: MabAuthenticator | None = None
        self.switch_counts = switch_counts
        self.link_events = True
        self.running = True
        self.events: deque[dict[str, object]] = deque(maxlen=MAX_EVENTS)
        self._link_down_ns: dict[int, int] = {}

    def _log(self, cause: str, detected_ns: int, result: dict[str, object], **extra: object) -> dict[str, object]:
        switch = result["switch"]
        event = {"cause": cause, "detected_ns": detected_ns, **extra, **switch}
        self.events.append(event)
        return event

    def on_link_down(self, port: int) -> None:
        if self.link_events:
            detected_ns = time.monotonic_ns()
            self._link_down_ns[port] = detected_ns
            if self.collector is not None:
                self.collector.link_down(port)
            self._log("link_down", detected_ns, self.enforcer.link_down(port), port=port)

    @staticmethod
    def _decision_fields(result: dict[str, object]) -> dict[str, object]:
        decision = result["decision"]
        return {
            "accepted": decision["accepted"],
            "reason": decision["failure_reason"],
            "vlan": decision["assigned_vlan"],
            "access": decision.get("access"),
            "tag": decision["fingerprint_tag"],
            "history": [item["event_type"] for item in decision["history_events"]],
        }

    def on_request(self, received_ns: int, port: int, frame: bytes) -> None:
        """Trata uma solicitação DHCP que o switch enviou."""

        # O enlace caiu depois da solicitação: o dispositivo não está mais lá.
        if received_ns < self._link_down_ns.get(port, 0) or port not in self.enforcer.topology.access_ports:
            return
        if self.mab is not None:
            result = self.mab.request(port, frame)
            if result is not None:
                fields = {name: result.get(name) for name in ("accepted", "reason", "vlan")}
                self._log("dhcp", received_ns, result, port=port, **fields)
        elif self.collector is not None and not isinstance(self.enforcer.engine, ExternalSessions):
            result = self.collector.request(port, frame)
            if result is not None:
                fields = {name: result[name] for name in ("pending", "ignored") if name in result}
                self._log("dhcp", received_ns, result, port=port, **self._decision_fields(result), **fields)

    def on_disconnect(self) -> None:
        if self.mab is None:
            return
        received_ns = time.monotonic_ns()
        result = self.mab.disconnect()
        if result is not None:
            self._log("deauthorize", received_ns, result)

    def _next_deadline(self) -> tuple[int, str] | None:
        engine = self.enforcer.engine
        deadlines = ((engine.next_expiry_ns(), "expiry"), (engine.next_promotion_ns(), "promotion"))
        return min(((moment, cause) for moment, cause in deadlines if moment is not None), default=None)

    def on_timer(self) -> None:
        deadline = self._next_deadline()
        if deadline is not None and time.monotonic_ns() > deadline[0]:
            detected_ns = time.monotonic_ns()
            self._log(deadline[1], detected_ns, self.enforcer.expire(), deadline_ns=deadline[0])

    def timeout_s(self) -> float | None:
        deadline = self._next_deadline()
        return None if deadline is None else max(0.0, (deadline[0] - time.monotonic_ns()) / 1e9)

    def handle(self, request: dict[str, object]) -> dict[str, object]:
        received_ns = time.monotonic_ns()
        operation = request.get("op")
        if operation == "observe":
            if isinstance(self.enforcer.engine, ExternalSessions):
                raise ValueError("a admissão está a cargo do autenticador externo")
            signals = request.get("signals")
            if not isinstance(signals, dict) or any(not str(signals.get(name, "")).strip() for name in SIGNALS):
                raise ValueError("a observação exige os quatro sinais")
            ttl_ms = request.get("ttl_ms")
            result = self.enforcer.observe(
                FingerprintObservation(**{name: str(signals[name]) for name in SIGNALS}),
                int(request["port"]),
                lease_ttl_ns=None if ttl_ms is None else int(float(ttl_ms) * 1e6),
            )
            event = self._log("observe", received_ns, result, port=int(request["port"]))
            return {**event, **self._decision_fields(result), "expires_ns": self.enforcer.engine.next_expiry_ns()}
        if operation == "approve_pending":
            if self.collector is None:
                raise ValueError("a coleta no switch não está ativa")
            result = self.collector.approve(
                str(request["id"]), device_class=str(request["device_class"]), vlan=int(request["vlan"])
            )
            return self._log("approve_pending", received_ns, result, port=result["port"], **self._decision_fields(result))
        if operation == "report":
            engine = self.enforcer.engine
            return {
                "leases": engine.lease_report(now_ns=self.enforcer.clock()),
                "conflicts": engine.conflict_report(),
                "history": engine.history_report(),
                "connections": engine.connection_report(),
                "access_ports": list(self.enforcer.topology.access_ports),
            }
        if operation == "reload_profiles":
            self.enforcer.engine.profiles = self.enforcer.engine.identity_store.load_profiles()
            return {}
        if operation == "resolve":
            return dict(self.enforcer.engine.resolve_conflict(str(request["id"])))
        if operation == "end_leases":
            tag = str(request["tag"])
            self.enforcer.engine.profiles.pop(tag, None)
            result = self.enforcer.engine.revoke_profile(tag, reason=str(request["reason"]), now_ns=received_ns)
            self._log("revoke", received_ns, {"switch": self.enforcer.reconcile()})
            return dict(result)
        if operation == "revoke":
            return self._log("revoke", received_ns, self.enforcer.revoke(str(request["tag"])))
        if operation == "approve":
            result = self.enforcer.approve_port(str(request["tag"]))
            return self._log("approve", received_ns, result, port=result["port"])
        if operation in ("authorize", "deauthorize"):
            port, source_mac = int(request["port"]), str(request["source_mac"])
            if operation == "authorize":
                result = self.enforcer.authorize(port, source_mac, int(request["vlan"]))
            else:
                result = self.enforcer.deauthorize(port, source_mac)
            return self._log(operation, received_ns, result, port=port)
        if operation == "state":
            leases = [
                {"port": lease["port"], "source_mac": lease["source_mac"], "vlan": lease["vlan"]}
                for lease in self.enforcer.engine.lease_report()
            ]
            counts = self.switch_counts() if self.switch_counts is not None else None
            return {
                "leases": leases,
                "conflicts": len(self.enforcer.engine.conflicts),
                "waiting": len(self.collector.waiting) if self.collector is not None else 0,
                "switch_entries": counts,
            }
        if operation == "events":
            events = list(self.events)
            self.events.clear()
            return {"events": events}
        if operation == "reset":
            self.link_events = True
            options = {}
            for name in ("minimum_history", "probation", "half_life"):
                if f"{name}_ms" in request:
                    options[f"{name}_ns"] = int(float(request[f"{name}_ms"]) * 1e6)
            if "inventory" in request:
                options["inventory"] = str(request["inventory"])
            admission = request.get("admission")
            if self.mab is not None:
                self.mab.close()
                self.mab = None
            self.enforcer.reset(ExternalSessions() if admission in ("external", "mab") else self.new_engine(**options))
            if admission == "mab":
                self.mab = MabAuthenticator(
                    self.enforcer, self.collector.send, mac_move=bool(request["mac_move"]), secret=LAB_RADIUS_SECRET
                )
            if self.collector is not None:
                self.collector.waiting.clear()
            self.events.clear()
            return {}
        if operation == "link_events":
            self.link_events = bool(request["enabled"])
            return {}
        if operation == "shutdown":
            self.running = False
            return {}
        raise ValueError(f"operação desconhecida: {operation}")


def serve(
    service: ControllerService, *, address: tuple[str, int], monitor: LinkMonitor | None, switch: P4RuntimeSwitch | None = None
) -> None:
    selector = selectors.DefaultSelector()
    listener = socket.create_server(address)
    selector.register(listener, selectors.EVENT_READ, "listener")
    if monitor is not None:
        selector.register(monitor, selectors.EVENT_READ, "links")
    if switch is not None:
        selector.register(switch, selectors.EVENT_READ, "requests")
    print(json.dumps({"ready": f"{address[0]}:{address[1]}"}), flush=True)
    buffers: dict[socket.socket, bytes] = {}
    try:
        while service.running:
            # O cenário MAB abre o próprio soquete, só enquanto está ativo.
            disconnects = service.mab.disconnects if service.mab is not None else None
            if disconnects is not None:
                selector.register(disconnects, selectors.EVENT_READ, "disconnects")
            ready = selector.select(service.timeout_s())
            if disconnects is not None:
                selector.unregister(disconnects)
            # A queda do enlace é tratada antes dos pedidos: um dispositivo que
            # mudou de porta não pode ser confundido com uma duplicidade.
            if monitor is not None:
                for port in monitor.ports_down():
                    service.on_link_down(port)
            service.on_timer()
            if switch is not None:
                for received_ns, port, frame in switch.take_requests():
                    try:
                        service.on_request(received_ns, port, frame)
                    except (OSError, ValueError, InventoryError) as exc:
                        print(json.dumps({"dhcp_error": str(exc), "port": port}), flush=True)
            for key, _ in ready:
                if key.data == "disconnects":
                    service.on_disconnect()
                if key.data == "listener":
                    connection, _ = listener.accept()
                    connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    buffers[connection] = b""
                    selector.register(connection, selectors.EVENT_READ, "client")
                elif key.data == "client":
                    connection = key.fileobj
                    data = connection.recv(65_536)
                    if not data:
                        selector.unregister(connection)
                        connection.close()
                        del buffers[connection]
                        continue
                    *lines, buffers[connection] = (buffers[connection] + data).split(b"\n")
                    for line in lines:
                        try:
                            reply = {"ok": True, **service.handle(json.loads(line))}
                        except (KeyError, TypeError, ValueError, InventoryError) as exc:
                            reply = {"ok": False, "error": str(exc)}
                        connection.sendall(json.dumps(reply).encode() + b"\n")
    finally:
        for connection in (listener, *buffers):
            connection.close()
        selector.close()


def wait_for_switch(address: str, timeout_s: float = 30.0) -> None:
    host, _, port = address.rpartition(":")
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            socket.create_connection((host, int(port)), timeout=0.5).close()
            return
        except OSError:
            if time.monotonic() > deadline:
                raise TimeoutError(f"P4Runtime não respondeu em {address}") from None
            time.sleep(0.1)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Controladora que mantém as leases no switch P4")
    parser.add_argument("--grpc-addr", default="127.0.0.1:9559")
    parser.add_argument("--p4info", type=Path, default=ROOT / "p4/build/identidade_observada.p4info.txt")
    parser.add_argument("--device-config", type=Path, default=ROOT / "p4/build/identidade_observada.json")
    parser.add_argument("--topology", type=Path, default=ROOT / "avaliacao/bmv2/topologia.json")
    parser.add_argument("--listen", default="127.0.0.1:9560", help="endereço dos pedidos; mantenha em loopback")
    parser.add_argument("--inventory-db", type=Path, help="inventário SQLite; sem ele, usa os perfis de laboratório em um inventário temporário")
    parser.add_argument("--server-key-env", default="CONTROLADORA_SERVER_KEY", help="variável com a chave que gera os pseudônimos do inventário")
    parser.add_argument("--interface-prefix", default="p4s", help="interface da porta N: prefixo seguido de N")
    args = parser.parse_args(argv)

    host, _, port = args.listen.rpartition(":")
    if host != "127.0.0.1":
        parser.error("o serviço não tem autenticação e só pode escutar em 127.0.0.1")
    topology = Topology.load(args.topology)

    laboratory = tempfile.TemporaryDirectory(prefix="controladora-")
    inventories = itertools.count()

    server_key = LAB_FINGERPRINT_TAG_KEY if args.inventory_db is None else load_server_key_from_environment(args.server_key_env)

    def new_engine(*, inventory: str = "laboratory", **options: object) -> ObservedIdentityEngine:
        if args.inventory_db is not None:
            return ObservedIdentityEngine(identity_store=SQLiteIdentityStore(args.inventory_db), **options)
        store = SQLiteIdentityStore(Path(laboratory.name) / f"inventario-{next(inventories)}.sqlite3")
        if inventory == "empty":
            return ObservedIdentityEngine(identity_store=store, **options)
        return ObservedIdentityEngine(profiles_from_devices(provision_lab_devices().values()), identity_store=store, **options)

    wait_for_switch(args.grpc_addr)
    switch = P4RuntimeSwitch(grpc_addr=args.grpc_addr, p4info=str(args.p4info), device_config=str(args.device_config))
    monitor = LinkMonitor({f"{args.interface_prefix}{number}": number for number in topology.access_ports})
    try:
        enforcer = LeaseEnforcer(new_engine(), switch, topology)
        switch.limit_requests(topology.access_ports, per_second=REQUESTS_PER_SECOND, burst=REQUEST_BURST)
        collector = Collector(enforcer, switch.send, server_key=server_key)
        service = ControllerService(enforcer, new_engine, collector=collector, switch_counts=switch.count)
        serve(service, address=(host, int(port)), monitor=monitor, switch=switch)
    finally:
        monitor.close()
        switch.close()
        laboratory.cleanup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
