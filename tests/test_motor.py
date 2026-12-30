from __future__ import annotations

import unittest

from controladora.laboratorio import provision_lab_devices
from controladora.motor import (
    MINIMUM_HISTORY_NS,
    FingerprintObservation,
    ObservedIdentityEngine,
    lab_fingerprint_tag,
    observation_for,
    profiles_from_devices,
)

MINUTE = 60_000_000_000
HOUR = 60 * MINUTE


class EngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.devices = provision_lab_devices()
        self.engine = ObservedIdentityEngine(profiles_from_devices(self.devices.values()))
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

    def test_duplicate_without_history_locks_both_ports_and_records_oldest_connection(self) -> None:
        self.assertTrue(self.engine.observe(self.observation, port=1, now_ns=1_000)["accepted"])
        duplicate = self.engine.observe(self.observation, port=3, now_ns=2_000)
        self.assertFalse(duplicate["accepted"])
        self.assertEqual(duplicate["failure_reason"], "duplicate_fingerprint_tag_active_on_multiple_ports")
        self.assertEqual(duplicate["blocked_ports"], [1, 3])
        self.assertEqual(duplicate["conflict"]["evidence"]["oldest_active_connection"]["port"], 1)
        self.assertFalse(self.engine.fast_path(1, self.observation.source_mac, 3_000)["accepted"])

    def test_history_keeps_the_habitual_port_and_refuses_only_the_new_one(self) -> None:
        self.engine.observe(self.observation, port=1, now_ns=0, lease_ttl_ns=HOUR)
        clone = self.engine.observe(self.observation, port=3, now_ns=HOUR)
        self.assertFalse(clone["accepted"])
        self.assertEqual(clone["failure_reason"], "clone_refused_by_port_history")
        self.assertEqual(clone["blocked_ports"], [3])
        self.assertEqual(self.engine.active_ports(self.profile.fingerprint_tag), [1])
        self.assertEqual(self.engine.conflict_report(), [])

    def test_insisting_clone_generates_one_alert_until_its_link_drops(self) -> None:
        self.engine.observe(self.observation, port=1, now_ns=0, lease_ttl_ns=2 * HOUR)
        for moment in range(5):
            self.assertFalse(self.engine.observe(self.observation, port=3, now_ns=HOUR + moment)["accepted"])
        self.assertEqual([event["event_type"] for event in self.engine.history_report()], ["clone_refused"])
        self.engine.link_down(3, now_ns=HOUR + 10)
        self.engine.observe(self.observation, port=3, now_ns=HOUR + 11)
        self.assertEqual(len(self.engine.history_report()), 2)

    def test_return_to_the_habitual_port_removes_the_clone(self) -> None:
        tag = self.profile.fingerprint_tag
        self.engine.observe(self.observation, port=1, now_ns=0, lease_ttl_ns=2 * HOUR)
        self.engine.link_down(1, now_ns=HOUR)
        self.assertTrue(self.engine.observe(self.observation, port=3, now_ns=HOUR + 1)["accepted"])
        returned = self.engine.observe(self.observation, port=1, now_ns=HOUR + MINUTE)
        self.assertTrue(returned["accepted"])
        self.assertEqual(returned["history_events"][0]["decision"], "habitual_port_restored")
        self.assertEqual([item["operation"] for item in returned["p4_operations"]], ["delete", "upsert"])
        self.assertEqual(self.engine.active_ports(tag), [1])
        # O tempo do clone na porta 3 não conta como hábito.
        self.assertEqual(self.engine.port_time_ns(tag, 3, HOUR + MINUTE), 0)
        self.assertFalse(self.engine.observe(self.observation, port=3, now_ns=HOUR + MINUTE + 1)["accepted"])

    def test_history_without_a_clear_winner_locks_both_ports(self) -> None:
        """As duas portas têm histórico parecido: nenhuma é favorecida."""

        self.engine.observe(self.observation, port=1, now_ns=0, lease_ttl_ns=2 * HOUR)
        self.engine.link_down(1, now_ns=HOUR)
        self.engine.observe(self.observation, port=3, now_ns=HOUR + 1, lease_ttl_ns=2 * HOUR)
        result = self.engine.observe(self.observation, port=1, now_ns=HOUR + 40 * MINUTE)
        self.assertFalse(result["accepted"])
        self.assertEqual(result["blocked_ports"], [1, 3])
        self.assertEqual(self.engine.lease_report(), [])

    def test_history_limits_are_exact(self) -> None:
        for elapsed, reason in (
            (MINIMUM_HISTORY_NS - 1, "duplicate_fingerprint_tag_active_on_multiple_ports"),
            (MINIMUM_HISTORY_NS, "clone_refused_by_port_history"),
        ):
            engine = ObservedIdentityEngine(profiles_from_devices(self.devices.values()))
            engine.observe(self.observation, port=1, now_ns=0, lease_ttl_ns=HOUR)
            self.assertEqual(engine.observe(self.observation, port=3, now_ns=elapsed)["failure_reason"], reason)

    def test_copied_mac_with_other_signals_never_wins_by_history(self) -> None:
        copied = FingerprintObservation(self.observation.source_mac, "1,3", "outro", "outro")
        self.engine.observe(self.observation, port=3, now_ns=0, lease_ttl_ns=2 * HOUR)
        self.engine.link_down(3, now_ns=HOUR)
        self.engine.observe(self.observation, port=1, now_ns=HOUR + 1)
        # A porta 3 é a habitual, mas quem está nela não tem os sinais aprovados.
        self.assertEqual(self.engine.observe(copied, port=3, now_ns=HOUR + 2)["blocked_ports"], [1, 3])

        engine = ObservedIdentityEngine(profiles_from_devices(self.devices.values()))
        engine.observe(self.observation, port=1, now_ns=0, lease_ttl_ns=2 * HOUR)
        self.assertEqual(engine.observe(copied, port=3, now_ns=HOUR)["blocked_ports"], [3])
        self.assertEqual(engine.active_ports(self.profile.fingerprint_tag), [1])

    def test_connections_are_logged_with_start_end_and_cause(self) -> None:
        self.engine.observe(self.observation, port=1, now_ns=0)
        self.engine.observe(self.observation, port=1, now_ns=MINUTE)
        self.engine.link_down(1, now_ns=2 * MINUTE)
        self.engine.observe(self.observation, port=3, now_ns=3 * MINUTE)
        self.engine.lease_report(now_ns=HOUR)
        rows = [(row["port"], row["duration_ns"], row["end_reason"]) for row in self.engine.connection_report()]
        self.assertEqual(rows, [(3, 5 * MINUTE, "expiry"), (1, 2 * MINUTE, "link_down")])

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
        self.assertEqual(self.engine.history_report()[0]["verification"].split(";")[0], "observed_signals_not_cryptographic_proof")


if __name__ == "__main__":
    unittest.main()
