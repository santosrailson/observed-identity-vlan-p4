from __future__ import annotations

import socket
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from avaliacao.bmv2 import quadros
from avaliacao.bmv2.cliente import dhcp_frame, lab_signals
from avaliacao.bmv2.dot1x import MAB_DAS_PORT, Dot1xLab, das_port
from controladora import mab
from controladora.aplicador import LeaseEnforcer, MemorySwitch
from controladora.coleta import ABSENT, WAITING_PER_PORT, Collector, read_request
from controladora.inventario import InventoryError, SQLiteIdentityStore
from controladora.laboratorio import provision_lab_devices
from controladora.motor import (
    LAB_FINGERPRINT_TAG_KEY,
    UNOBSERVED,
    ObservedIdentityEngine,
    profiles_from_devices,
)
from controladora.plano_vlan import IDENTITY_TABLE, Topology
from controladora.painel.service import ControllerService as PanelService, ControllerSettings
from controladora.servico import ControllerService, serve
from controladora.sessoes import ExternalSessions

ROOT = Path(__file__).resolve().parents[1]
TOPOLOGY = Topology.load(ROOT / "avaliacao" / "bmv2" / "topologia.json")
MAC = lab_signals()["source_mac"]


class RequestTests(unittest.TestCase):
    def test_signals_are_read_from_a_real_frame(self) -> None:
        observation = read_request(dhcp_frame())
        self.assertEqual(
            (observation.source_mac, observation.dhcp_fingerprint, observation.manufacturer, observation.traffic_profile),
            (MAC, lab_signals()["dhcp_fingerprint"], lab_signals()["manufacturer"], UNOBSERVED),
        )

    def test_missing_vendor_class_is_reported_as_absent(self) -> None:
        frame = quadros.dhcp_discover(MAC, parameter_list=b"\x01\x03", vendor_class=b"", transaction=1)
        self.assertEqual(read_request(frame).manufacturer, ABSENT)

    def test_control_characters_never_reach_the_inventory(self) -> None:
        frame = quadros.dhcp_discover(MAC, parameter_list=b"\x01", vendor_class=b"a\x00\x1b\xff<b", transaction=1)
        self.assertEqual(read_request(frame).manufacturer, "a???<b")

    def test_malformed_or_foreign_requests_are_ignored(self) -> None:
        frame = dhcp_frame()
        other_mac = frame[:70] + bytes.fromhex("020000000099") + frame[76:]
        self.assertEqual(len(other_mac), len(frame))
        for bad in (b"", frame[:60], frame[:280], frame[:-20], other_mac, frame.replace(b"\x63\x82\x53\x63", bytes(4)), frame.replace(b"\x35\x01\x01", b"\x35\x01\x02")):
            self.assertIsNone(read_request(bad))


class CollectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.store = SQLiteIdentityStore(Path(self.directory.name) / "estado" / "inventario.sqlite3")
        self.now = 1
        self.sent: list[tuple[int, bytes]] = []
        self.switch = MemorySwitch()

    def collector(self, *, empty: bool = False) -> Collector:
        profiles = None if empty else profiles_from_devices(provision_lab_devices().values())
        self.enforcer = LeaseEnforcer(ObservedIdentityEngine(profiles, identity_store=self.store), self.switch, TOPOLOGY, clock=lambda: self.now)
        return Collector(self.enforcer, lambda port, frame: self.sent.append((port, frame)), server_key=LAB_FINGERPRINT_TAG_KEY)

    def ports(self) -> list[int]:
        return [int(dict(entry.match)["meta.ingress_port"]) for entry in self.switch.entries.values() if entry.table == IDENTITY_TABLE]

    def test_three_collected_signals_admit_until_the_link_goes_down(self) -> None:
        result = self.collector().request(1, dhcp_frame())
        self.assertEqual((result["decision"]["accepted"], result["decision"]["confidence"]), (True, 0.8))
        # A solicitação volta ao switch, para chegar ao servidor DHCP.
        self.assertEqual(self.sent, [(1, dhcp_frame())])
        self.now += 10 * 86_400_000_000_000
        self.enforcer.expire()
        self.assertEqual(self.ports(), [1])
        self.enforcer.link_down(1)
        self.assertEqual(self.ports(), [])

    def test_copied_mac_with_another_dhcp_signature_waits_for_the_operator(self) -> None:
        result = self.collector().request(4, dhcp_frame(copied=False))
        self.assertFalse(result["decision"]["accepted"])
        self.assertIn("pending", result)
        self.assertEqual((self.ports(), self.sent), ([], []))

    def test_first_access_is_released_only_by_the_operator(self) -> None:
        collector = self.collector(empty=True)
        pending = collector.request(1, dhcp_frame())["pending"]
        self.assertEqual((self.ports(), self.sent), ([], []))
        result = collector.approve(pending, device_class="pc", vlan=10)
        self.assertTrue(result["decision"]["accepted"])
        self.assertEqual((self.ports(), len(self.sent), self.store.list_pending_observations()), ([1], 1, []))
        # O perfil de tráfego, que não foi visto, continua sem contar.
        self.assertEqual(result["decision"]["confidence"], 0.8)
        self.enforcer.link_down(1)
        self.assertTrue(collector.request(4, dhcp_frame())["decision"]["accepted"])

    def test_operator_approves_only_the_signals_that_were_shown(self) -> None:
        collector = self.collector(empty=True)
        shown = collector.request(1, dhcp_frame())["pending"]
        changed = collector.request(1, dhcp_frame(copied=False))["pending"]
        self.assertNotEqual(shown, changed)
        with self.assertRaises(InventoryError):
            collector.approve(shown, device_class="pc", vlan=10)
        self.assertEqual([item["pending_observation_id"] for item in self.store.list_pending_observations()], [changed])

    def test_waiting_list_is_limited_and_cleared_with_the_link(self) -> None:
        collector = self.collector()
        results = [collector.request(4, dhcp_frame(source_mac=f"02:00:00:00:01:{number:02x}")) for number in range(WAITING_PER_PORT + 3)]
        self.assertEqual(sum("pending" in result for result in results), WAITING_PER_PORT)
        self.assertEqual(results[-1]["ignored"], "waiting_limit")
        # Outra porta não é afetada.
        self.assertIn("pending", collector.request(1, dhcp_frame(source_mac="02:00:00:00:02:00")))
        collector.link_down(4)
        self.assertEqual(len(self.store.list_pending_observations()), 1)

    def test_restart_discards_the_old_waiting_list(self) -> None:
        pending = self.collector(empty=True).request(1, dhcp_frame())["pending"]
        self.switch = MemorySwitch()
        collector = self.collector(empty=True)
        self.assertEqual(self.store.list_pending_observations(), [])
        with self.assertRaises(InventoryError):
            collector.approve(pending, device_class="pc", vlan=10)

    def test_request_older_than_the_link_down_is_discarded(self) -> None:
        collector = self.collector()
        service = ControllerService(self.enforcer, None, collector=collector)
        service.on_link_down(1)
        service.on_request(service._link_down_ns[1] - 1, 1, dhcp_frame())
        self.assertEqual(self.ports(), [])
        service.on_request(service._link_down_ns[1] + 1, 1, dhcp_frame())
        self.assertEqual(self.ports(), [1])


class PanelConnectionTests(unittest.TestCase):
    """O painel ligado ao serviço que escreve no switch."""

    setUp, collector, ports = CollectorTests.setUp, CollectorTests.collector, CollectorTests.ports

    def test_panel_approval_reaches_the_switch(self) -> None:
        collector = self.collector(empty=True)
        service = ControllerService(self.enforcer, None, collector=collector)
        with socket.create_server(("127.0.0.1", 0)) as free:
            address = free.getsockname()
        thread = threading.Thread(target=serve, args=(service,), kwargs={"address": address, "monitor": None})
        thread.start()
        try:
            settings = ControllerSettings(database_path=self.store.path, bootstrap_demo_inventory=False, controller_address=f"127.0.0.1:{address[1]}")
            panel = PanelService(settings)
            for _ in range(200):
                try:
                    panel.dashboard()
                    break
                except InventoryError:
                    pass
            pending = collector.request(1, dhcp_frame())["pending"]
            shown = panel.dashboard()["pending_observations"]
            self.assertEqual([(item["pending_observation_id"], item["known_mac"]) for item in shown], [(pending, False)])
            result = panel.approve_pending_observation(pending, device_class="pc", vlan=10)
            self.assertEqual((result["port"], result["assigned_vlan"], self.ports()), (1, 10, [1]))
            self.assertEqual([lease["port"] for lease in panel.dashboard()["leases"]], [1])
            with self.assertRaises(InventoryError):
                panel.link_down(1)
            panel.set_profile_status(str(result["tag"]), "revoked")
            self.assertEqual(self.ports(), [])
            collector.request(1, dhcp_frame())
            self.assertTrue(panel.dashboard()["pending_observations"][0]["known_mac"])
        finally:
            service.running = False
            socket.create_connection(address).close()
            thread.join(timeout=5)


class MabTests(unittest.TestCase):
    SECRET = b"segredo"

    def setUp(self) -> None:
        self.server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.server.bind(("127.0.0.1", 0))
        self.addCleanup(self.server.close)
        self.requests: list[dict[int, bytes]] = []
        threading.Thread(target=self._answer, daemon=True).start()

    def _answer(self) -> None:
        while True:
            try:
                packet, sender = self.server.recvfrom(4096)
            except OSError:
                return
            _, identifier, _, authenticator = mab.HEADER.unpack_from(packet)
            attributes = mab.read_attributes(packet)
            self.requests.append(attributes)
            expected = {pair.encode() for pair in mab.signal_pairs(lab_signals()["dhcp_fingerprint"], lab_signals()["manufacturer"])}
            pairs = {value[6:] for kind, value in attributes if kind == mab.VENDOR_SPECIFIC}
            accepted = pairs == expected
            reply = mab.attribute(mab.TUNNEL_PRIVATE_GROUP_ID, b"10") if accepted else b""
            self.server.sendto(mab.seal(mab.ACCESS_ACCEPT if accepted else 3, identifier, authenticator, reply, self.SECRET), sender)

    def authenticator(self, *, mac_move: bool) -> mab.MabAuthenticator:
        self.switch = MemorySwitch()
        enforcer = LeaseEnforcer(ExternalSessions(), self.switch, TOPOLOGY)
        result = mab.MabAuthenticator(
            enforcer, lambda port, frame: None, mac_move=mac_move, secret=self.SECRET,
            server=self.server.getsockname(), disconnect_address=("127.0.0.1", 0),
        )  # fmt: skip
        self.addCleanup(result.close)
        return result

    def ports(self) -> list[int]:
        return [int(dict(entry.match)["meta.ingress_port"]) for entry in self.switch.entries.values() if entry.table == IDENTITY_TABLE]

    def test_server_checks_the_mac_and_the_collected_signals(self) -> None:
        authenticator = self.authenticator(mac_move=True)
        self.assertEqual(authenticator.request(1, dhcp_frame(copied=False))["reason"], "access_reject")
        self.assertEqual(authenticator.request(1, dhcp_frame())["vlan"], 10)
        self.assertEqual(self.ports(), [1])
        self.assertEqual(dict(self.requests[0])[mab.USER_NAME], MAC.replace(":", "").encode())

    def test_same_mac_on_another_port_follows_the_configuration(self) -> None:
        for mac_move, accepted, ports in ((True, True, [4]), (False, False, [1])):
            with self.subTest(mac_move=mac_move):
                authenticator = self.authenticator(mac_move=mac_move)
                authenticator.request(1, dhcp_frame())
                self.assertEqual(authenticator.request(4, dhcp_frame())["accepted"], accepted)
                self.assertEqual(self.ports(), ports)

    def test_disconnect_requires_the_shared_secret(self) -> None:
        authenticator = self.authenticator(mac_move=True)
        authenticator.request(1, dhcp_frame())
        attributes = mab.attribute(mab.CALLING_STATION_ID, MAC.replace(":", "-").encode())
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as operator:
            operator.settimeout(2)
            operator.connect(authenticator.disconnects.getsockname())
            operator.send(mab.seal(mab.DISCONNECT_REQUEST, 7, bytes(16), attributes, b"outro"))
            self.assertIsNone(authenticator.disconnect())
            self.assertEqual(self.ports(), [1])
            operator.send(mab.seal(mab.DISCONNECT_REQUEST, 8, bytes(16), attributes, self.SECRET))
            self.assertEqual(authenticator.disconnect()["leases_removed"], 1)
            self.assertEqual((self.ports(), operator.recv(64)[0]), ([], mab.DISCONNECT_ACK))


class MessageCountTests(unittest.TestCase):
    def test_a_reused_client_port_does_not_change_the_disconnect_port(self) -> None:
        def packet(source: int, destination: int, code: int, attributes: bytes = b"") -> bytes:
            radius = struct.pack("!BBH16x", code, 1, 20 + len(attributes)) + attributes
            udp = struct.pack("!HHHH", source, destination, 8 + len(radius), 0) + radius
            return b"\x45" + bytes(8) + bytes((socket.IPPROTO_UDP,)) + bytes(10) + udp

        with patch("avaliacao.bmv2.dot1x.Controller"):
            lab = Dot1xLab()
        lab._on_ip(packet(40_000, 1812, 1, struct.pack("!BBI", 5, 6, 1)))
        lab._on_ip(packet(1812, 40_000, 3))
        lab._on_ip(packet(MAB_DAS_PORT, 40_000, 41))
        lab._on_ip(packet(das_port(4), 40_000, 41))
        self.assertEqual([message.port for message in lab.messages], [1, 1, 0, 4])


if __name__ == "__main__":
    unittest.main()
