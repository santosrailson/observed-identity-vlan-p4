from __future__ import annotations

import contextlib
import json
import socket
import sqlite3
import struct
import tempfile
import threading
import unittest
from pathlib import Path

from avaliacao.bmv2 import dot1x, quadros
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
from controladora.sessoes import ExternalSessions

ROOT = Path(__file__).resolve().parents[1]
HOUR = 3600 * 1_000_000_000
TOPOLOGY = Topology.load(ROOT / "avaliacao" / "bmv2" / "topologia.json")
P4_SOURCE = (ROOT / "p4" / "identidade_observada.p4").read_text(encoding="utf-8")


def new_engine(**options: object) -> ObservedIdentityEngine:
    return ObservedIdentityEngine(profiles_from_devices(provision_lab_devices().values()), **options)


class PlanTests(unittest.TestCase):
    def test_every_table_and_action_exists_in_the_p4_program(self) -> None:
        lease = {"port": 1, "source_mac": "02:00:00:00:00:01", "vlan": 10}
        entries = (*base_entries(TOPOLOGY), *lease_entries(**lease), *lease_entries(**lease, provisional=True))
        self.assertEqual(len(entries), 23)
        for entry in entries:
            self.assertIn(f"table {entry.table.rpartition('.')[2]} ", P4_SOURCE)
            self.assertIn(f"action {entry.action.rpartition('.')[2]}(", P4_SOURCE)

    def test_every_table_drops_by_default(self) -> None:
        self.assertEqual(P4_SOURCE.count("    table "), P4_SOURCE.count("default_action = drop();"))

    def test_broadcast_group_never_returns_to_the_ingress_port(self) -> None:
        for group, ports in multicast_groups(TOPOLOGY).items():
            self.assertNotIn(group % 1000, ports)

    def test_provisional_broadcast_reaches_only_essential_ports(self) -> None:
        groups = multicast_groups(TOPOLOGY)
        self.assertEqual((groups[2001], groups[2002], groups[2004]), ((2,), (), (2,)))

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
        return sorted(int(dict(entry.match)["meta.ingress_port"]) for entry in self.switch.entries.values() if entry.table == IDENTITY_TABLE)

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

    def test_clone_refused_by_history_does_not_touch_the_switch(self) -> None:
        self.enforcer.observe(self.observation, 1, lease_ttl_ns=2 * HOUR)
        self.now += HOUR
        self.switch.operations.clear()
        self.assertFalse(self.enforcer.observe(self.observation, 4)["decision"]["accepted"])
        self.assertEqual(self.switch.operations, [])
        self.assertEqual(self.authorized_ports(), [1])

    def test_return_to_the_habitual_port_replaces_the_clone_in_the_switch(self) -> None:
        self.enforcer.observe(self.observation, 1, lease_ttl_ns=2 * HOUR)
        self.now += HOUR
        self.enforcer.link_down(1)
        self.assertTrue(self.enforcer.observe(self.observation, 4)["decision"]["accepted"])
        self.switch.operations.clear()
        self.assertTrue(self.enforcer.observe(self.observation, 1)["decision"]["accepted"])
        self.assertEqual((self.switch.operations[0][0], self.switch.operations[0][1].table), ("delete", IDENTITY_TABLE))
        self.assertEqual(self.authorized_ports(), [1])

    def test_connection_history_survives_a_restart(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteIdentityStore(Path(directory) / "inventario.sqlite3")
            enforcer = LeaseEnforcer(new_engine(identity_store=store), MemorySwitch(), TOPOLOGY, clock=lambda: self.now)
            enforcer.observe(self.observation, 1, lease_ttl_ns=2 * HOUR)
            self.now += HOUR
            enforcer.link_down(1)
            enforcer.observe(self.observation, 4)

            restarted = ObservedIdentityEngine(identity_store=store)
            self.assertAlmostEqual(restarted.port_time_ns(self.tag, 1, self.now) / HOUR, 1, places=2)
            # A conexão que a parada interrompeu fica no registro, mas não soma tempo.
            self.assertEqual(restarted.port_time_ns(self.tag, 4, self.now), 0)
            reasons = [(row["port"], row["end_reason"]) for row in restarted.connection_report()]
            self.assertEqual(reasons, [(4, "controller_restart"), (1, "link_down")])
            restarted.observe(self.observation, 4, self.now)
            self.assertEqual(restarted.observe(self.observation, 1, self.now + 1)["history_events"][0]["kept_port"], 1)

    def test_probation_and_approval_survive_a_restart(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteIdentityStore(Path(directory) / "inventario.sqlite3")
            enforcer = LeaseEnforcer(new_engine(identity_store=store), MemorySwitch(), TOPOLOGY, clock=lambda: self.now)
            self.move(enforcer)
            self.now += HOUR
            enforcer.link_down(4)

            restarted = ObservedIdentityEngine(identity_store=store)
            self.assertEqual(restarted.observe(self.observation, 4, self.now)["access"], "provisional")
            self.assertEqual(restarted.next_promotion_ns(), self.now + 23 * HOUR)
            restarted.approve_port(self.tag, self.now + 1)
            restarted.link_down(4, self.now + 2)

            again = ObservedIdentityEngine(identity_store=store)
            self.assertEqual(again.port_time_ns(self.tag, 1, self.now), 0)
            self.assertAlmostEqual(again.port_time_ns(self.tag, 4, self.now) / HOUR, 1, places=2)
            self.assertEqual(again.observe(self.observation, 4, self.now)["access"], "full")

    def test_oldest_port_survives_a_restart(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteIdentityStore(Path(directory) / "inventario.sqlite3")
            enforcer = LeaseEnforcer(new_engine(identity_store=store), MemorySwitch(), TOPOLOGY, clock=lambda: self.now)
            self.move(enforcer)
            self.now += 48 * HOUR
            enforcer.expire()
            enforcer.link_down(4)

            restarted = ObservedIdentityEngine(identity_store=store)
            restarted.observe(self.observation, 4, self.now, link_bound=True)
            returned = restarted.observe(self.observation, 1, self.now + 1)
            self.assertEqual((returned["accepted"], returned["access"]), (True, "provisional"))
            self.assertEqual(returned["history_events"][0]["decision"], "oldest_port_restored")

    def test_inventory_from_the_previous_version_is_migrated(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "inventario.sqlite3"
            enforcer = LeaseEnforcer(new_engine(identity_store=SQLiteIdentityStore(path)), MemorySwitch(), TOPOLOGY, clock=lambda: self.now)
            self.move(enforcer)
            self.now += HOUR
            enforcer.observe(self.observation, 1)  # recusa o clone da porta 4
            with contextlib.closing(sqlite3.connect(path)) as connection, connection:
                connection.execute("ALTER TABLE device_connections DROP COLUMN counts_as")
                connection.execute("UPDATE controller_metadata SET value = '3' WHERE key = 'schema_version'")

            migrated = ObservedIdentityEngine(identity_store=SQLiteIdentityStore(path))
            self.assertAlmostEqual(migrated.port_time_ns(self.tag, 1, self.now) / HOUR, 1, places=2)
            self.assertEqual(migrated.port_time_ns(self.tag, 4, self.now), 0)

    def move(self, enforcer: LeaseEnforcer) -> dict[str, object]:
        """Uma hora na porta 1 e, em seguida, conexão na porta 4."""

        enforcer.observe(self.observation, 1, lease_ttl_ns=2 * HOUR)
        self.now += HOUR
        enforcer.link_down(1)
        return enforcer.observe(self.observation, 4, lease_ttl_ns=100 * HOUR)

    def identity_actions(self) -> list[str]:
        return [entry.action.rpartition(".")[2] for entry in self.switch.entries.values() if entry.table == IDENTITY_TABLE]

    def test_provisional_lease_is_released_without_interrupting_the_access(self) -> None:
        for release in ("approval", "probation"):
            with self.subTest(release):
                self.setUp()
                self.move(self.enforcer)
                self.assertEqual(self.identity_actions(), ["authorize_provisional_vlan"])
                self.switch.operations.clear()
                if release == "approval":
                    self.enforcer.approve_port(self.tag)
                else:
                    self.now += 24 * HOUR + 1
                    self.enforcer.expire()
                self.assertEqual(self.identity_actions(), ["authorize_access_vlan"])
                # Nenhum instante sem regra de identidade.
                changed = [name for name, entry in self.switch.operations if entry.table == IDENTITY_TABLE]
                self.assertEqual(changed, ["modify"])
                self.enforcer.link_down(4)
                self.assertEqual(self.switch.entries, self.base)

    def test_switch_is_updated_before_the_log_is_written(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteIdentityStore(Path(directory) / "inventario.sqlite3")
            enforcer = LeaseEnforcer(new_engine(identity_store=store), self.switch_after(store), TOPOLOGY)
            enforcer.observe(self.observation, 1)
            enforcer.link_down(1)
            self.assertEqual(self.logged_at_removal, [None])
            self.assertEqual(store.load_connections(limit=1)[0]["end_reason"], "link_down")

    def switch_after(self, store: SQLiteIdentityStore) -> MemorySwitch:
        """Switch que anota o estado do registro no momento da retirada."""

        self.logged_at_removal: list[object] = []
        test = self

        class Observed(MemorySwitch):
            def delete(self, entry) -> None:
                if entry.table == IDENTITY_TABLE:
                    test.logged_at_removal.append(store.load_connections(limit=1)[0]["end_reason"])
                super().delete(entry)

        return Observed()

    def test_duplicate_without_history_removes_the_original_and_never_installs_the_new(self) -> None:
        self.enforcer.observe(self.observation, 1)
        self.assertFalse(self.enforcer.observe(self.observation, 4)["decision"]["accepted"])
        self.assertEqual(self.switch.entries, self.base)

    def test_return_without_history_blocks_both_ports(self) -> None:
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

    def test_external_authenticator_uses_the_same_entries_as_a_lease(self) -> None:
        mac = lab_signals()["source_mac"]
        self.controller.observe(1)
        by_lease = dict(self.switch.entries)
        with self.assertRaises(RuntimeError):
            self.controller.call("authorize", port=1, source_mac=mac, vlan=10)
        self.controller.call("reset", admission="external")
        self.controller.call("authorize", port=1, source_mac=mac, vlan=10)
        self.assertEqual(self.switch.entries, by_lease)
        with self.assertRaises(RuntimeError):
            self.controller.observe(1)
        self.assertGreater(self.controller.call("deauthorize", port=1, source_mac=mac)["denied_ns"], 0)
        self.assertEqual(self.controller.call("state")["leases"], [])

    def test_link_down_ends_only_the_external_sessions_of_the_port(self) -> None:
        sessions = ExternalSessions()
        for port in (1, 4):
            sessions.authorize(port, "02:00:00:00:00:01", 10)
        self.assertEqual(sessions.link_down(1), 1)
        self.assertEqual([lease["port"] for lease in sessions.lease_report()], [4])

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


class RadiusTests(unittest.TestCase):
    def test_vlan_is_read_with_and_without_the_tag_octet(self) -> None:
        for value in (b"10", b"\x0010", b"\x0110"):
            attribute = bytes((dot1x.TUNNEL_PRIVATE_GROUP_ID, 2 + len(value))) + value
            packet = bytes((2, 7)) + (20 + len(attribute)).to_bytes(2, "big") + bytes(16) + attribute
            self.assertEqual(dot1x.tunnel_vlan(dot1x.radius_attributes(packet)), 10)
        self.assertIsNone(dot1x.tunnel_vlan({}))


class FrameTests(unittest.TestCase):
    def test_tagged_and_untagged_frames(self) -> None:
        source, destination = "02:00:00:00:00:01", "02:00:00:00:02:02"
        self.assertIsNone(quadros.parse(quadros.build(source, destination, b"x")).vlan)
        tagged = quadros.parse(quadros.build(source, destination, b"x", vlan=10))
        self.assertEqual((tagged.vlan, tagged.ether_type, tagged.payload), (10, quadros.ETHERTYPE_PROBE, b"x"))


if __name__ == "__main__":
    unittest.main()
