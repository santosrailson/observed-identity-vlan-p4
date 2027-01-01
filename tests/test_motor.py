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

    def test_two_devices_behind_the_same_port_have_independent_leases(self) -> None:
        """Um hub ligado à porta: a lease é do par (porta, MAC), não da porta."""

        other = self.engine.profile(lab_fingerprint_tag("iot-01"))
        self.assertTrue(self.engine.observe(self.observation, port=1, now_ns=1_000)["accepted"])
        self.assertTrue(self.engine.observe(observation_for(other), port=1, now_ns=2_000)["accepted"])
        self.assertEqual(len(self.engine.lease_report(now_ns=3_000)), 2)
        self.assertEqual(self.engine.link_down(1, now_ns=4_000), 2)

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

    def test_oldest_port_wins_with_provisional_access_when_the_history_is_unclear(self) -> None:
        """As duas portas têm histórico parecido: a de entrada mais antiga prevalece."""

        engine = self.new_engine(probation_ns=MINUTE)
        engine.observe(self.observation, port=1, now_ns=0, lease_ttl_ns=2 * HOUR)
        engine.link_down(1, now_ns=HOUR)
        engine.observe(self.observation, port=3, now_ns=HOUR + 1, lease_ttl_ns=2 * HOUR)
        result = engine.observe(self.observation, port=1, now_ns=HOUR + 40 * MINUTE)
        self.assertEqual((result["accepted"], result["access"]), (True, "provisional"))
        self.assertEqual(result["history_events"][0]["decision"], "oldest_port_restored")
        self.assertEqual(engine.active_ports(self.profile.fingerprint_tag), [1])

    def test_long_staying_clone_never_beats_the_oldest_port(self) -> None:
        """O legítimo sai, o clone fica semanas na porta 3 e o legítimo volta."""

        day = 24 * HOUR
        tag = self.profile.fingerprint_tag
        for stay, access in ((1, "full"), (7, "provisional"), (30, "provisional"), (400, "provisional")):
            with self.subTest(stay):
                engine = self.new_engine()
                engine.observe(self.observation, port=1, now_ns=0, link_bound=True)
                engine.link_down(1, now_ns=30 * day)
                engine.observe(self.observation, port=3, now_ns=30 * day, link_bound=True)
                now = (30 + stay) * day
                returned = engine.observe(self.observation, port=1, now_ns=now, link_bound=True)
                self.assertEqual((returned["accepted"], returned["access"]), (True, access))
                self.assertEqual(engine.active_ports(tag), [1])
                # O clone insiste e continua recusado.
                self.assertFalse(engine.observe(self.observation, port=3, now_ns=now + MINUTE)["accepted"])
                self.assertEqual(engine.active_ports(tag), [1])
                # Reconectar o cabo não encerra o período provisório.
                engine.link_down(1, now_ns=now + HOUR)
                again = engine.observe(self.observation, port=1, now_ns=now + HOUR, link_bound=True)
                self.assertEqual(again["access"], access)

    def test_operator_confirms_a_port_released_by_the_deadline(self) -> None:
        engine = self.new_engine(probation_ns=MINUTE)
        self.move(engine)
        tag = self.profile.fingerprint_tag
        lease = engine.lease_report(now_ns=5 * HOUR)[0]
        self.assertEqual((lease["port"], lease["access"], lease["yields_to"]), (3, "full", 1))
        engine.approve_port(tag, 5 * HOUR)
        self.assertIsNone(engine.lease_report()[0]["yields_to"])
        self.assertFalse(engine.observe(self.observation, port=1, now_ns=6 * HOUR)["accepted"])
        self.assertEqual(engine.active_ports(tag), [3])

    def test_port_used_for_less_than_the_minimum_is_not_the_oldest(self) -> None:
        self.engine.observe(self.observation, port=1, now_ns=0)
        self.engine.link_down(1, now_ns=MINIMUM_HISTORY_NS // 2)
        self.engine.observe(self.observation, port=3, now_ns=HOUR, lease_ttl_ns=100 * HOUR)
        self.assertFalse(self.engine.observe(self.observation, port=1, now_ns=3 * HOUR)["accepted"])
        self.assertEqual(self.engine.active_ports(self.profile.fingerprint_tag), [3])

    def new_engine(self, **options: object) -> ObservedIdentityEngine:
        return ObservedIdentityEngine(profiles_from_devices(self.devices.values()), **options)

    def move(self, engine: ObservedIdentityEngine) -> dict[str, object]:
        """Uma hora na porta 1 e, em seguida, conexão na porta 3."""

        engine.observe(self.observation, port=1, now_ns=0, lease_ttl_ns=2 * HOUR)
        engine.link_down(1, now_ns=HOUR)
        return engine.observe(self.observation, port=3, now_ns=HOUR, lease_ttl_ns=100 * HOUR)

    def events(self, engine: ObservedIdentityEngine) -> list[str]:
        return [str(event["event_type"]) for event in engine.history]

    def test_uncommon_port_gets_provisional_access_and_an_alert(self) -> None:
        moved = self.move(self.engine)
        self.assertTrue(moved["accepted"])
        self.assertEqual(moved["access"], "provisional")
        self.assertEqual(self.engine.lease_report()[0]["access"], "provisional")
        alert = next(event for event in moved["history_events"] if event["event_type"] == "provisional_access")
        self.assertEqual((alert["severity"], alert["port"], alert["habitual_port"]), ("high", 3, 1))
        # Uma nova observação na mesma porta mantém a restrição sem repetir o alerta.
        again = self.engine.observe(self.observation, port=3, now_ns=HOUR + MINUTE)
        self.assertEqual((again["access"], again["history_events"]), ("provisional", []))

    def test_habitual_port_and_devices_without_a_habit_get_full_access(self) -> None:
        self.assertEqual(self.engine.observe(self.observation, port=1, now_ns=0, lease_ttl_ns=2 * HOUR)["access"], "full")
        self.engine.link_down(1, now_ns=MINIMUM_HISTORY_NS // 2)
        self.assertEqual(self.engine.observe(self.observation, port=3, now_ns=HOUR)["access"], "full")
        engine = self.new_engine()
        self.move(engine)
        engine.link_down(3, now_ns=HOUR + MINUTE)
        self.assertEqual(engine.observe(self.observation, port=1, now_ns=2 * HOUR)["access"], "full")

    def test_operator_approval_releases_the_port_and_ends_the_old_habit(self) -> None:
        self.move(self.engine)
        tag = self.profile.fingerprint_tag
        self.engine.approve_port(tag, HOUR + MINUTE)
        self.assertEqual(self.engine.lease_report()[0]["access"], "full")
        self.assertEqual(self.engine.port_time_ns(tag, 1, HOUR + MINUTE), 0)
        # A porta antiga passa a ser a incomum, e um clone nela é recusado.
        clone = self.engine.observe(self.observation, port=1, now_ns=2 * HOUR)
        self.assertEqual(clone["failure_reason"], "clone_refused_by_port_history")
        with self.assertRaises(ValueError):
            self.engine.approve_port(tag, 2 * HOUR)

    def test_probation_releases_the_port_without_the_operator(self) -> None:
        engine = self.new_engine(probation_ns=30 * MINUTE)
        self.move(engine)
        self.assertEqual(engine.next_promotion_ns(), HOUR + 30 * MINUTE)
        # O período conta o tempo conectado, somado entre conexões.
        engine.link_down(3, now_ns=HOUR + 20 * MINUTE)
        self.assertIsNone(engine.next_promotion_ns())
        engine.observe(self.observation, port=3, now_ns=3 * HOUR, lease_ttl_ns=HOUR)
        self.assertEqual(engine.next_promotion_ns(), 3 * HOUR + 10 * MINUTE)
        self.assertEqual(engine.lease_report(now_ns=3 * HOUR + 10 * MINUTE)[0]["access"], "provisional")
        self.assertEqual(engine.lease_report(now_ns=3 * HOUR + 10 * MINUTE + 1)[0]["access"], "full")
        self.assertEqual(self.events(engine)[-1], "access_released")
        # A porta já liberada continua conhecida depois de uma desconexão.
        engine.link_down(3, now_ns=3 * HOUR + 11 * MINUTE)
        self.assertEqual(engine.observe(self.observation, port=3, now_ns=4 * HOUR)["access"], "full")

    def test_refused_clone_loses_its_probation_time(self) -> None:
        engine = self.new_engine(probation_ns=30 * MINUTE)
        self.move(engine)
        returned = engine.observe(self.observation, port=1, now_ns=HOUR + 20 * MINUTE)
        self.assertTrue(returned["accepted"])
        self.assertEqual(returned["history_events"][0]["event_type"], "clone_refused")
        engine.link_down(1, now_ns=2 * HOUR)
        engine.link_down(3, now_ns=2 * HOUR)
        engine.observe(self.observation, port=3, now_ns=2 * HOUR)
        self.assertEqual(engine.next_promotion_ns(), 2 * HOUR + 30 * MINUTE)

    def test_recent_connections_weigh_more(self) -> None:
        """Dez horas antigas pesam menos do que três horas recentes."""

        engine = self.new_engine(half_life_ns=HOUR, probation_ns=MINUTE)
        engine.observe(self.observation, port=1, now_ns=0, lease_ttl_ns=20 * HOUR)
        engine.link_down(1, now_ns=10 * HOUR)
        engine.observe(self.observation, port=3, now_ns=10 * HOUR, lease_ttl_ns=20 * HOUR)
        tag = self.profile.fingerprint_tag
        engine.lease_report(now_ns=13 * HOUR)
        self.assertGreater(engine.port_time_ns(tag, 3, 13 * HOUR), 2 * engine.port_time_ns(tag, 1, 13 * HOUR))
        # O histórico recente não tira a vez da porta antiga, mas limita o acesso.
        self.assertEqual(engine.observe(self.observation, port=1, now_ns=13 * HOUR)["access"], "provisional")

    def test_half_life_is_exact(self) -> None:
        engine = self.new_engine(half_life_ns=HOUR)
        tag = self.profile.fingerprint_tag
        engine.observe(self.observation, port=1, now_ns=0)
        engine.link_down(1, now_ns=MINUTE)
        weight = engine.port_time_ns(tag, 1, MINUTE)
        self.assertAlmostEqual(engine.port_time_ns(tag, 1, MINUTE + HOUR) / weight, 0.5)
        self.assertAlmostEqual(engine.port_time_ns(tag, 1, MINUTE + 2 * HOUR) / weight, 0.25)

    def test_minimum_history_separates_refusal_from_lock(self) -> None:
        for elapsed, reason in (
            (MINIMUM_HISTORY_NS * 0.99, "duplicate_fingerprint_tag_active_on_multiple_ports"),
            (MINIMUM_HISTORY_NS * 1.01, "clone_refused_by_port_history"),
        ):
            engine = ObservedIdentityEngine(profiles_from_devices(self.devices.values()))
            engine.observe(self.observation, port=1, now_ns=0, lease_ttl_ns=HOUR)
            self.assertEqual(engine.observe(self.observation, port=3, now_ns=int(elapsed))["failure_reason"], reason)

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
