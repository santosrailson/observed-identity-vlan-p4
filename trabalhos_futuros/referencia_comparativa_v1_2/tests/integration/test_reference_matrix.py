from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from common.agentless import (
    AgentlessIdentityEngine,
    FingerprintObservation,
    fingerprint_tag_for_record,
    lab_fingerprint_tag,
    observation_for,
    profiles_from_devices,
)
from common.matrix import run_matrix
from common.schema import REQUIRED_FIELDS, validate_record
from common.simulators import SecureIdentityEngine, provision_devices
from common.events import LinkEventRecorder
from common.security import run_security_smoke
from comparacao import stats


class ReferenceMatrixIntegrationTests(unittest.TestCase):
    def test_agentless_fingerprint_tag_is_stable_and_distinct_per_private_record(self) -> None:
        first = fingerprint_tag_for_record("record-uuid-a", server_key=b"test-server-key")
        repeated = fingerprint_tag_for_record("record-uuid-a", server_key=b"test-server-key")
        second = fingerprint_tag_for_record("record-uuid-b", server_key=b"test-server-key")
        self.assertEqual(first, repeated)
        self.assertNotEqual(first, second)
        self.assertTrue(first.startswith("ft:v1:"))
        self.assertNotIn("record-uuid-a", first)

    def test_all_cells_are_reproducible_and_security_cases_are_visible(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sdd-matrix-test-") as directory:
            output = Path(directory) / "matrix.jsonl"
            result, manifest, records = run_matrix(blocks=2, seed=17, output=output)
            self.assertEqual(result, output)
            self.assertTrue(manifest.exists())
            self.assertEqual(len(records), 38)
            self.assertEqual(len(output.read_text(encoding="utf-8").splitlines()), 38)

            for record in records:
                validate_record(record)
                self.assertTrue(set(REQUIRED_FIELDS).issubset(record))
                self.assertEqual(record["schema_version"], "1.2")
                self.assertEqual(record["t0_linkup_ns"] - record["t_down_ns"], 100_000_000)

            by_experiment = {}
            for record in records:
                by_experiment.setdefault(record["experiment"], []).append(record)
            self.assertTrue(all(not row["success"] for row in by_experiment["E1"]))
            self.assertTrue(all(row["success"] for row in by_experiment["E1b"]))
            self.assertTrue(all(row["false_acceptance"] for row in by_experiment["E9"]))
            self.assertTrue(all(row["false_acceptance"] for row in by_experiment["E10"]))
            self.assertTrue(all(row["blocked"] and not row["replay_accepted"] for row in by_experiment["E11"]))
            self.assertTrue(
                all(
                    row["false_acceptance"]
                    and row["failure_reason"] == "same_port_session_hijack_with_spoofed_mac_accepted"
                    and row["same_ingress_different_mac_blocked"]
                    and row["same_ingress_spoofed_mac_accepted"]
                    for row in by_experiment["E18"]
                )
            )
            self.assertTrue(all(row["success"] for row in by_experiment["E6"]))
            self.assertTrue(all(row["success"] for row in by_experiment["E7"]))
            self.assertTrue(all(row["rate_limited"] > 0 for row in by_experiment["E12"]))
            self.assertTrue(all(row["success"] for row in by_experiment["E13"]))
            self.assertTrue(all(row["success"] for row in by_experiment["E14"]))
            self.assertTrue(
                all(
                    row["blocked"]
                    and row["failure_reason"] == "duplicate_fingerprint_tag_active_on_multiple_ports"
                    and row["conflicting_ports"] == [1, 3]
                    and row["table_entries"] == 0
                    and row["identity_history_event_count"] == 1
                    and row["identity_history"][0]["event_type"] == "identity_collision"
                    and row["oldest_active_connection"]["port"] == 1
                    for row in by_experiment["E15"]
                )
            )
            self.assertTrue(all(row["blocked"] and row["quarantine_vlan"] == 999 for row in by_experiment["E16"]))
            self.assertTrue(
                all(
                    row["false_acceptance"]
                    and row["failure_reason"] == "sequential_clone_fingerprint_accepted"
                    and row["identity_history_event_count"] == 1
                    and row["identity_history"][0]["event_type"] == "port_change"
                    for row in by_experiment["E17"]
                )
            )

            loaded_manifest = json.loads(manifest.read_text(encoding="utf-8"))
            self.assertEqual(loaded_manifest["record_count"], 38)
            self.assertEqual(loaded_manifest["cells_per_block"], 19)

            second_output = Path(directory) / "matrix-second.jsonl"
            _, _, second_records = run_matrix(blocks=2, seed=17, output=second_output)
            signature = lambda rows: [
                (row["block_id"], row["experiment"], row["randomization_order"], row["success"], row["metric_ms"])
                for row in rows
            ]
            self.assertEqual(signature(records), signature(second_records))

    def test_v1_session_binding_and_v0_replay_difference(self) -> None:
        devices = provision_devices(123)
        engine = SecureIdentityEngine(devices)
        device = devices["pc-01"]
        attacker = devices["attacker-01"]
        self.assertNotEqual(
            SecureIdentityEngine.canonical_message(
                device.device_id,
                device.mac,
                b"c" * 16,
                b"s" * 16,
                "0" * 32,
            ),
            SecureIdentityEngine.canonical_message(
                device.device_id,
                attacker.mac,
                b"c" * 16,
                b"s" * 16,
                "0" * 32,
            ),
        )
        challenge = engine.request(device.device_id, 3, 1_000, source_mac=device.mac, client_nonce=b"c" * 16)
        proof = engine.proof_for(challenge)
        self.assertEqual(
            engine.prove(
                challenge["challenge_id"],
                proof,
                1_500,
                device_id=device.device_id,
                port=3,
                source_mac=attacker.mac,
            )["failure_reason"],
            "source_mac_binding_mismatch",
        )
        accepted = engine.prove(
            challenge["challenge_id"],
            proof,
            2_000,
            device_id=device.device_id,
            port=3,
            source_mac=device.mac,
        )
        self.assertTrue(accepted["accepted"])
        self.assertFalse(
            engine.fast_path(4, device.device_id, accepted["session_id"], 3_000, source_mac=device.mac)["accepted"]
        )
        self.assertFalse(
            engine.prove(
                challenge["challenge_id"],
                proof,
                4_000,
                device_id=device.device_id,
                port=3,
                source_mac=device.mac,
            )["accepted"]
        )
        same_port_different_mac = engine.fast_path(
            3,
            device.device_id,
            accepted["session_id"],
            4_500,
            source_mac=attacker.mac,
        )
        self.assertFalse(same_port_different_mac["accepted"])
        self.assertEqual(same_port_different_mac["failure_reason"], "source_mac_session_mismatch")
        self.assertTrue(
            engine.fast_path(
                3,
                device.device_id,
                accepted["session_id"],
                4_750,
                source_mac=device.mac,
            )["accepted"]
        )
        engine.link_down(3)
        self.assertFalse(
            engine.fast_path(3, device.device_id, accepted["session_id"], 5_000, source_mac=device.mac)["accepted"]
        )

        expired = engine.request(device.device_id, 3, 6_000, source_mac=device.mac, client_nonce=b"x" * 16)
        expired_result = engine.prove(
            expired["challenge_id"],
            engine.proof_for(expired),
            6_000 + engine.challenge_ttl_ns + 1,
            device_id=device.device_id,
            port=3,
            source_mac=device.mac,
        )
        self.assertEqual(expired_result["failure_reason"], "challenge_expired")

        token = engine.issue_v0_token(device, 1)
        self.assertTrue(engine.accept_v0(token, 1, 3)["accepted"])
        self.assertTrue(engine.accept_v0(token, 1, 4)["accepted"])

    def test_agentless_duplicate_lockdown_reports_both_ports_and_requires_review(self) -> None:
        devices = provision_devices(123)
        engine = AgentlessIdentityEngine(profiles_from_devices(devices.values()))
        fingerprint_tag = lab_fingerprint_tag("pc-01")
        profile = engine.profile(fingerprint_tag)
        observation = observation_for(profile)
        self.assertTrue(engine.observe(observation, 1, 1_000)["accepted"])
        duplicate = engine.observe(observation, 3, 2_000)
        self.assertFalse(duplicate["accepted"])
        self.assertEqual(duplicate["failure_reason"], "duplicate_fingerprint_tag_active_on_multiple_ports")
        self.assertEqual(duplicate["fingerprint_tag"], fingerprint_tag)
        self.assertEqual(duplicate["blocked_ports"], [1, 3])
        self.assertEqual(duplicate["table_entries_removed"], 1)
        self.assertEqual(duplicate["p4_operations"][0]["operation"], "delete")
        self.assertEqual(duplicate["p4_operations"][0]["ingress_port"], 1)
        self.assertEqual(duplicate["p4_operations"][0]["fingerprint_tag_server_side"], fingerprint_tag)
        self.assertEqual(duplicate["p4_enforcement"]["ports_without_allow_lease"], [1, 3])
        self.assertFalse(engine.fast_path(1, observation.source_mac, 3_000)["accepted"])
        self.assertFalse(engine.fast_path(3, observation.source_mac, 3_000)["accepted"])
        self.assertEqual(engine.conflict_report()[0]["ports"], [1, 3])
        self.assertEqual(engine.conflict_report()[0]["evidence"]["oldest_active_connection"]["connected_at_ns"], 1_000)
        self.assertEqual(engine.history_report()[0]["event_type"], "identity_collision")
        self.assertFalse(engine.observe(observation, 3, 4_000)["accepted"])
        self.assertTrue(engine.resolve_conflict(fingerprint_tag)["resolved"])
        self.assertTrue(engine.observe(observation, 3, 5_000)["accepted"])

    def test_agentless_reattach_and_sequential_clone_are_distinguished(self) -> None:
        devices = provision_devices(123)
        fingerprint_tag = lab_fingerprint_tag("pc-01")
        profile = AgentlessIdentityEngine(profiles_from_devices(devices.values())).profile(fingerprint_tag)
        observation = observation_for(profile)

        reattach = AgentlessIdentityEngine(profiles_from_devices(devices.values()))
        self.assertTrue(reattach.observe(observation, 1, 1_000)["accepted"])
        self.assertEqual(reattach.link_down(1, now_ns=1_500), 1)
        self.assertEqual(reattach.last_link_down_operations[0]["reason"], "link_down_revocation")
        self.assertTrue(reattach.observe(observation, 3, 2_000)["accepted"])
        history = reattach.history_report(fingerprint_tag=fingerprint_tag)
        self.assertEqual([item["event_type"] for item in history], ["port_change"])
        self.assertEqual(history[0]["previous_connection"]["port"], 1)
        self.assertEqual(history[0]["new_connection"]["port"], 3)
        self.assertEqual(history[0]["oldest_connection"]["connected_at_ns"], 1_000)

        clone = AgentlessIdentityEngine(profiles_from_devices(devices.values()))
        self.assertTrue(clone.observe(observation, 1, 1_000)["accepted"])
        clone.link_down(1, now_ns=1_500)
        # Limitação deliberadamente exposta: sem posse de segredo, um clone
        # sequencial que reproduz todos os sinais observáveis pode passar.
        self.assertTrue(clone.observe(observation, 3, 2_000)["accepted"])

        unknown = FingerprintObservation(
            source_mac=devices["attacker-01"].mac,
            dhcp_fingerprint="1,3,6,15,28",
            manufacturer="unrecognized-device",
            traffic_profile="scanning-burst",
        )
        rejected = clone.observe(unknown, 4, 3_000)
        self.assertEqual(rejected["failure_reason"], "fingerprint_below_threshold")
        self.assertEqual(rejected["recommended_quarantine_vlan"], 999)

    def test_agentless_duplicate_mac_is_locked_and_history_omits_normal_connections(self) -> None:
        devices = provision_devices(123)
        fingerprint_tag = lab_fingerprint_tag("pc-01")
        engine = AgentlessIdentityEngine(profiles_from_devices(devices.values()))
        profile = engine.profile(fingerprint_tag)
        original = observation_for(profile)
        self.assertTrue(engine.observe(original, 1, 1_000)["accepted"])
        self.assertEqual(engine.history_report(), [])

        duplicate_mac = FingerprintObservation(
            source_mac=original.source_mac,
            dhcp_fingerprint="different-dhcp-client",
            manufacturer="different-manufacturer",
            traffic_profile="different-traffic",
        )
        blocked = engine.observe(duplicate_mac, 3, 2_000)
        self.assertFalse(blocked["accepted"])
        self.assertEqual(blocked["failure_reason"], "duplicate_source_mac_active_on_multiple_ports")
        self.assertEqual(blocked["blocked_ports"], [1, 3])
        self.assertEqual(blocked["conflict"]["evidence"]["oldest_active_connection"]["port"], 1)
        self.assertEqual(blocked["conflict"]["evidence"]["oldest_active_connection"]["connected_at_ns"], 1_000)
        history = engine.history_report(source_mac=original.source_mac)
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["event_type"], "identity_collision")
        self.assertEqual(history[0]["collision_type"], "duplicate_source_mac_active_on_multiple_ports")

    def test_agentless_history_log_persists_only_a_confirmed_port_change(self) -> None:
        devices = provision_devices(123)
        fingerprint_tag = lab_fingerprint_tag("pc-01")
        with tempfile.TemporaryDirectory(prefix="sdd-agentless-history-") as directory:
            log_path = Path(directory) / "agentless-history.jsonl"
            engine = AgentlessIdentityEngine(
                profiles_from_devices(devices.values()),
                audit_log_path=log_path,
            )
            observation = observation_for(engine.profile(fingerprint_tag))
            self.assertTrue(engine.observe(observation, 1, 1_000)["accepted"])
            self.assertFalse(log_path.exists())
            self.assertEqual(engine.link_down(1, now_ns=1_500), 1)
            self.assertTrue(engine.observe(observation, 3, 2_000)["accepted"])

            events = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["event_type"], "port_change")
            self.assertEqual(events[0]["fingerprint_tag"], fingerprint_tag)
            self.assertEqual(events[0]["previous_connection"]["port"], 1)
            self.assertEqual(events[0]["new_connection"]["port"], 3)

    def test_link_recorder_uses_debounce_and_monotonic_timestamps(self) -> None:
        recorder = LinkEventRecorder(debounce_ms=100)
        recorder.link_down(3, 1_000)
        self.assertIsNone(recorder.link_up(3, 1_000 + 99_999_999))
        recorder.link_down(3, 2_000_000_000)
        event = recorder.link_up(3, 2_100_000_000)
        self.assertIsNotNone(event)
        self.assertEqual(event.t_down_ns, 2_000_000_000)
        self.assertEqual(event.t0_linkup_ns, 2_100_000_000)

    def test_statistics_uses_complete_paired_blocks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sdd-stats-test-") as directory:
            root = Path(directory)
            input_path = root / "matrix.jsonl"
            tables = root / "tables"
            run_matrix(blocks=4, seed=19, output=input_path)
            result = stats.run(tables_dir=tables, input_paths=[input_path])
            self.assertEqual(result["manifest"]["blocks"], 4)
            self.assertTrue(result["inferential"])
            self.assertTrue(all(item["n_blocks"] == 4 for item in result["inferential"]))
            self.assertTrue(result["global"])
            self.assertTrue((tables / "comparacoes_pareadas.csv").exists())

    def test_security_smoke_covers_sdd_a1_to_a11(self) -> None:
        checks = run_security_smoke()
        self.assertEqual([check.case for check in checks], [f"A{index}" for index in range(1, 12)])
        self.assertTrue(all(check.passed for check in checks))

    def test_c3_v1_p4_contract_exposes_port_bound_session_table(self) -> None:
        source = (Path(__file__).resolve().parents[2] / "cenario3_colorless_tese/p4/colorless_v1.p4").read_text(encoding="utf-8")
        self.assertIn("table session_policy", source)
        self.assertIn("standard_metadata.ingress_port : exact", source)
        self.assertIn("hdr.ethernet.src_addr : exact", source)
        self.assertIn("hdr.identity.device_id : exact", source)
        self.assertIn("hdr.identity.session_id : exact", source)
        self.assertNotIn("bit<256>", source)

    def test_agentless_p4_contract_exposes_only_observed_port_mac(self) -> None:
        source = (Path(__file__).resolve().parents[2] / "cenario3_colorless_tese/p4/colorless_agentless.p4").read_text(encoding="utf-8")
        self.assertIn("table observed_identity_policy", source)
        self.assertIn("standard_metadata.ingress_port : exact", source)
        self.assertIn("hdr.ethernet.src_addr : exact", source)
        self.assertIn("default_action = drop();", source)
        self.assertNotIn("device_id : exact", source)
        self.assertNotIn("session_id : exact", source)


if __name__ == "__main__":
    unittest.main()
