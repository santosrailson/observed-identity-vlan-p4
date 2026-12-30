from __future__ import annotations

import json
import socket
import struct
import tempfile
import threading
import unittest
from pathlib import Path

from avaliacao.bmv2 import quadros
from avaliacao.bmv2.cliente import Controller, lab_signals
from controladora.aplicador import LeaseEnforcer, MemorySwitch
from controladora.enlace import IFF_LOWER_UP, parse_link_messages
from controladora.inventario import SQLiteIdentityStore
from controladora.laboratorio import provision_lab_devices
from controladora.motor import ObservedIdentityEngine, lab_fingerprint_tag, observation_for, profiles_from_devices
from controladora.plano_vlan import (
    BROADCAST_TABLE,
    IDENTITY_TABLE,
    StaticHost,
    Topology,
    base_entries,
    lease_entries,
    multicast_groups,
)
from controladora.servico import ControllerService, serve

ROOT = Path(__file__).resolve().parents[1]
TOPOLOGY = Topology.load(ROOT / "avaliacao" / "bmv2" / "topologia.json")
P4_SOURCE = (ROOT / "p4" / "identidade_observada.p4").read_text(encoding="utf-8")


def new_engine(**options: object) -> ObservedIdentityEngine:
    return ObservedIdentityEngine(profiles_from_devices(provision_lab_devices().values()), **options)


class PlanTests(unittest.TestCase):
    def test_every_table_and_action_exists_in_the_p4_program(self) -> None:
        entries = (*base_entries(TOPOLOGY), *lease_entries(port=1, source_mac="02:00:00:00:00:01", vlan=10))
        self.assertEqual(len(entries), 18)
        for entry in entries:
            self.assertIn(f"table {entry.table.rpartition('.')[2]} ", P4_SOURCE)
            self.assertIn(f"action {entry.action.rpartition('.')[2]}(", P4_SOURCE)

    def test_every_table_drops_by_default(self) -> None:
        self.assertEqual(P4_SOURCE.count("    table "), P4_SOURCE.count("default_action = drop();"))

    def test_broadcast_group_never_returns_to_the_ingress_port(self) -> None:
        for group, ports in multicast_groups(TOPOLOGY).items():
            self.assertNotIn(group - 1000, ports)

    def test_invalid_topologies_are_rejected(self) -> None:
        host = StaticHost("x", 1, 10, "02:00:00:00:00:09")
        for arguments in ((( 1, 1), 3, (10,), ()), ((1, 2), 2, (10,), ()), ((1,), 3, (4095,), ()), ((2,), 3, (10,), (host,))):
            with self.assertRaises(ValueError):
                Topology(*arguments)


class EnforcerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = 1_000
        self.switch = MemorySwitch()
        self.enforcer = LeaseEnforcer(new_engine(), self.switch, TOPOLOGY, clock=lambda: self.now)
        self.base = dict(self.switch.entries)
        self.tag = lab_fingerprint_tag("pc-01")
        self.observation = observation_for(self.enforcer.engine.profile(self.tag))
        self.switch.operations.clear()

    def authorized_ports(self) -> list[int]:
        return sorted(int(dict(entry.match)["standard_metadata.ingress_port"]) for entry in self.switch.entries.values() if entry.table == IDENTITY_TABLE)

    def test_identity_entry_is_installed_last_and_removed_first(self) -> None:
        self.enforcer.observe(self.observation, 1)
        self.assertEqual(self.switch.operations[-1][1].table, IDENTITY_TABLE)
        self.switch.operations.clear()
        self.enforcer.link_down(1)
        self.assertEqual(self.switch.operations[0][1].table, IDENTITY_TABLE)
        self.assertEqual(self.switch.entries, self.base)

    def test_move_leaves_nothing_on_the_old_port(self) -> None:
        self.enforcer.observe(self.observation, 1)
        self.enforcer.link_down(1)
        self.assertEqual(self.authorized_ports(), [])
        moved = self.enforcer.observe(self.observation, 4)
        self.assertTrue(moved["decision"]["accepted"])
        self.assertEqual(self.authorized_ports(), [4])
        self.assertEqual(len(self.switch.entries), len(self.base) + 4)

    def test_renewal_does_not_touch_the_switch(self) -> None:
        self.enforcer.observe(self.observation, 1)
        self.switch.operations.clear()
        self.now += 5
        self.enforcer.observe(self.observation, 1)
        self.assertEqual(self.switch.operations, [])

    def test_expiry_removes_the_lease_after_the_deadline(self) -> None:
        self.enforcer.observe(self.observation, 1, lease_ttl_ns=100)
        self.now = self.enforcer.engine.next_expiry_ns()
        self.enforcer.expire()
        self.assertEqual(self.authorized_ports(), [1])
        self.now += 1
        self.assertEqual(self.enforcer.expire()["leases_removed"], 1)
        self.assertEqual(self.switch.entries, self.base)

    def test_simultaneous_clone_removes_the_original_and_never_installs_the_new(self) -> None:
        self.enforcer.observe(self.observation, 1)
        self.assertFalse(self.enforcer.observe(self.observation, 4)["decision"]["accepted"])
        self.assertEqual(self.switch.entries, self.base)

    def test_return_of_the_legitimate_device_contains_the_sequential_clone(self) -> None:
        self.enforcer.observe(self.observation, 1)
        self.enforcer.link_down(1)
        self.assertTrue(self.enforcer.observe(self.observation, 4)["decision"]["accepted"])
        returned = self.enforcer.observe(self.observation, 1)["decision"]
        self.assertFalse(returned["accepted"])
        self.assertEqual([event["event_type"] for event in returned["history_events"]], ["identity_collision"])
        self.assertEqual(self.switch.entries, self.base)

    def test_revoked_profile_is_not_admitted_again(self) -> None:
        self.enforcer.observe(self.observation, 1)
        self.enforcer.revoke(self.tag)
        self.assertEqual(self.switch.entries, self.base)
        self.assertFalse(self.enforcer.observe(self.observation, 1)["decision"]["accepted"])

    def test_revocation_survives_a_restart_with_the_sqlite_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteIdentityStore(Path(directory) / "inventario.sqlite3")
            store.bootstrap_profiles(profiles_from_devices(provision_lab_devices().values()).values())
            enforcer = LeaseEnforcer(ObservedIdentityEngine(identity_store=store), MemorySwitch(), TOPOLOGY)
            self.assertTrue(enforcer.observe(self.observation, 1)["decision"]["accepted"])
            enforcer.revoke(self.tag)
            self.assertNotIn(self.tag, ObservedIdentityEngine(identity_store=store).profiles)

    def test_failed_write_is_retried_on_the_next_event(self) -> None:
        self.enforcer.observe(self.observation, 1)
        delete = self.switch.delete

        def unavailable(_entry: object) -> None:
            raise RuntimeError("switch indisponível")

        self.switch.delete = unavailable
        with self.assertRaises(RuntimeError):
            self.enforcer.link_down(1)
        self.switch.delete = delete
        self.enforcer.reconcile()
        self.assertEqual(self.switch.entries, self.base)

    def test_two_leases_on_one_port_share_the_port_entries(self) -> None:
        profiles = profiles_from_devices(provision_lab_devices().values())
        iot = observation_for(profiles[lab_fingerprint_tag("iot-01")])
        self.enforcer.observe(self.observation, 1)
        self.enforcer.observe(iot, 1)
        self.enforcer.revoke(self.tag)
        tables = [entry.table for key, entry in self.switch.entries.items() if key not in self.base]
        self.assertEqual(len(tables), 4)
        self.assertIn(BROADCAST_TABLE, tables)

    def test_trunk_port_never_receives_a_lease(self) -> None:
        with self.assertRaises(ValueError):
            self.enforcer.observe(self.observation, TOPOLOGY.trunk_port)


class ServiceTests(unittest.TestCase):
    """O serviço completo em TCP, com o switch em memória."""

    def setUp(self) -> None:
        self.switch = MemorySwitch()
        self.service = ControllerService(LeaseEnforcer(new_engine(), self.switch, TOPOLOGY), new_engine)
        with socket.create_server(("127.0.0.1", 0)) as free:
            address = free.getsockname()
        self.thread = threading.Thread(target=serve, args=(self.service,), kwargs={"address": address, "monitor": None})
        self.thread.start()
        self.controller = Controller(address)

    def tearDown(self) -> None:
        self.controller.call("shutdown")
        self.controller.close()
        self.thread.join(5)
        self.assertFalse(self.thread.is_alive())

    def test_expiry_wakes_the_service_without_any_request(self) -> None:
        self.assertTrue(self.controller.observe(1, ttl_ms=30)["accepted"])
        event = self.controller.wait_event("expiry")
        self.assertGreater(event["denied_ns"], event["deadline_ns"])
        self.assertEqual(self.controller.call("state")["leases"], [])

    def test_invalid_requests_are_refused_and_the_service_continues(self) -> None:
        for request in ({"op": "observe", "port": 1, "signals": {}}, {"op": "observe", "port": 3, "signals": lab_signals()}, {"op": "x"}):
            with self.assertRaises(RuntimeError):
                self.controller.call(**request)
        self.assertEqual(self.controller.call("state")["leases"], [])


class LinkMessageTests(unittest.TestCase):
    def test_carrier_state_is_read_from_netlink(self) -> None:
        def message(name: str, flags: int) -> bytes:
            raw = name.encode() + b"\0"
            attribute = struct.pack("=HH", 4 + len(raw), 3) + raw
            attribute += b"\0" * (-len(attribute) % 4)
            body = struct.pack("=BxHiII", 0, 1, 7, flags, 0) + attribute
            return struct.pack("=IHHII", 16 + len(body), 16, 0, 0, 0) + body

        data = message("p4s1", IFF_LOWER_UP | 1) + message("p4s4", 1)
        self.assertEqual(parse_link_messages(data), [("p4s1", True), ("p4s4", False)])


class FrameTests(unittest.TestCase):
    def test_tagged_and_untagged_frames(self) -> None:
        source, destination = "02:00:00:00:00:01", "02:00:00:00:02:02"
        self.assertIsNone(quadros.parse(quadros.build(source, destination, b"x")).vlan)
        tagged = quadros.parse(quadros.build(source, destination, b"x", vlan=10))
        self.assertEqual((tagged.vlan, tagged.ether_type, tagged.payload), (10, quadros.ETHERTYPE_PROBE, b"x"))


if __name__ == "__main__":
    unittest.main()
