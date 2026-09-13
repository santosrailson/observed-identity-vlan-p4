from __future__ import annotations

import unittest

from common.agentless import AgentlessIdentityEngine, FingerprintObservation, lab_fingerprint_tag, observation_for, profiles_from_devices
from common.agentless_catalog import provision_lab_devices


class AgentlessEngineIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.devices = provision_lab_devices()
        self.engine = AgentlessIdentityEngine(profiles_from_devices(self.devices.values()))
        self.profile = self.engine.profile(lab_fingerprint_tag("pc-01"))
        self.observation = observation_for(self.profile)

    def test_reattach_reuses_approved_profile_without_endpoint_credential(self) -> None:
        first = self.engine.observe(self.observation, port=1, now_ns=1_000)
        self.assertTrue(first["accepted"])
        self.assertEqual(self.engine.link_down(1, now_ns=2_000), 1)
        moved = self.engine.observe(self.observation, port=3, now_ns=3_000)
        self.assertTrue(moved["accepted"])
        self.assertEqual(moved["assigned_vlan"], 10)
        self.assertEqual(self.engine.active_ports(self.profile.fingerprint_tag), [3])
        self.assertEqual(self.engine.history_report()[0]["event_type"], "port_change")

    def test_link_bound_lease_stays_active_until_link_down(self) -> None:
        """O simulador não perde um cabo virtual por ausência de tráfego."""

        first = self.engine.observe(self.observation, port=1, now_ns=1_000, link_bound=True)
        self.assertTrue(first["accepted"])
        self.assertTrue(self.engine.fast_path(1, self.observation.source_mac, 400_000_000_000)["accepted"])
        self.assertEqual(self.engine.lease_report(now_ns=400_000_000_000)[0]["link_bound"], True)

        self.assertEqual(self.engine.link_down(1, now_ns=400_000_000_001), 1)
        self.assertFalse(self.engine.fast_path(1, self.observation.source_mac, 400_000_000_002)["accepted"])

    def test_duplicate_fingerprint_locks_both_ports_and_records_oldest_connection(self) -> None:
        self.assertTrue(self.engine.observe(self.observation, port=1, now_ns=1_000)["accepted"])
        duplicate = self.engine.observe(self.observation, port=3, now_ns=2_000)
        self.assertFalse(duplicate["accepted"])
        self.assertEqual(duplicate["failure_reason"], "duplicate_fingerprint_tag_active_on_multiple_ports")
        self.assertEqual(duplicate["blocked_ports"], [1, 3])
        self.assertEqual(duplicate["conflict"]["evidence"]["oldest_active_connection"]["port"], 1)
        self.assertFalse(self.engine.fast_path(1, self.observation.source_mac, 3_000)["accepted"])

    def test_unknown_fingerprint_is_quarantined_without_p4_lease(self) -> None:
        attacker = self.devices["attacker-01"]
        unknown = FingerprintObservation(
            source_mac=attacker.mac,
            dhcp_fingerprint="1,3,6,15,28",
            manufacturer="unrecognized-device",
            traffic_profile="scanning-burst",
        )
        result = self.engine.observe(unknown, port=4, now_ns=1_000)
        self.assertFalse(result["accepted"])
        self.assertEqual(result["action"], "quarantine")
        self.assertEqual(result["recommended_quarantine_vlan"], 999)
        self.assertEqual(result["p4_operations"], [])

    def test_sequential_clone_remains_declared_residual_risk(self) -> None:
        self.assertTrue(self.engine.observe(self.observation, port=1, now_ns=1_000)["accepted"])
        self.engine.link_down(1, now_ns=2_000)
        clone = self.engine.observe(self.observation, port=3, now_ns=3_000)
        self.assertTrue(clone["accepted"])
        self.assertEqual(self.engine.active_ports(self.profile.fingerprint_tag), [3])
        self.assertEqual(self.engine.history_report()[0]["verification"].split(";")[0], "agentless_inference_not_cryptographic")


if __name__ == "__main__":
    unittest.main()
