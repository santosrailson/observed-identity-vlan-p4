from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from common.agentless import AgentlessIdentityEngine, FingerprintObservation, observation_for, profiles_from_devices
from common.matrix import run_matrix
from common.schema import REQUIRED_FIELDS, validate_record
from common.simulators import SecureIdentityEngine, provision_devices
from common.events import LinkEventRecorder
from common.security import run_security_smoke
from comparacao import stats


class ReferenceMatrixIntegrationTests(unittest.TestCase):
    def test_all_cells_are_reproducible_and_security_cases_are_visible(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sdd-matrix-test-") as directory:
            output = Path(directory) / "matrix.jsonl"
            result, manifest, records = run_matrix(blocks=2, seed=17, output=output)
            self.assertEqual(result, output)
            self.assertTrue(manifest.exists())
            self.assertEqual(len(records), 36)
            self.assertEqual(len(output.read_text(encoding="utf-8").splitlines()), 36)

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
            self.assertTrue(all(row["success"] for row in by_experiment["E6"]))
            self.assertTrue(all(row["success"] for row in by_experiment["E7"]))
            self.assertTrue(all(row["rate_limited"] > 0 for row in by_experiment["E12"]))
            self.assertTrue(all(row["success"] for row in by_experiment["E13"]))
            self.assertTrue(all(row["success"] for row in by_experiment["E14"]))
            self.assertTrue(
                all(
                    row["blocked"]
                    and row["failure_reason"] == "duplicate_asset_active_on_multiple_ports"
                    and row["conflicting_ports"] == [1, 3]
                    and row["table_entries"] == 0
                    for row in by_experiment["E15"]
                )
            )
            self.assertTrue(all(row["blocked"] and row["quarantine_vlan"] == 999 for row in by_experiment["E16"]))
            self.assertTrue(
                all(
                    row["false_acceptance"]
                    and row["failure_reason"] == "sequential_clone_fingerprint_accepted"
                    for row in by_experiment["E17"]
                )
            )

            loaded_manifest = json.loads(manifest.read_text(encoding="utf-8"))
            self.assertEqual(loaded_manifest["record_count"], 36)
            self.assertEqual(loaded_manifest["cells_per_block"], 18)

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
        challenge = engine.request(device.device_id, 3, 1_000, client_nonce=b"c" * 16)
        proof = engine.proof_for(challenge)
        accepted = engine.prove(challenge["challenge_id"], proof, 2_000, device_id=device.device_id, port=3)
        self.assertTrue(accepted["accepted"])
        self.assertFalse(engine.fast_path(4, device.device_id, accepted["session_id"], 3_000)["accepted"])
        self.assertFalse(engine.prove(challenge["challenge_id"], proof, 4_000, device_id=device.device_id, port=3)["accepted"])
        engine.link_down(3)
        self.assertFalse(engine.fast_path(3, device.device_id, accepted["session_id"], 5_000)["accepted"])

        expired = engine.request(device.device_id, 3, 6_000, client_nonce=b"x" * 16)
        expired_result = engine.prove(
            expired["challenge_id"],
            engine.proof_for(expired),
            6_000 + engine.challenge_ttl_ns + 1,
            device_id=device.device_id,
            port=3,
        )
        self.assertEqual(expired_result["failure_reason"], "challenge_expired")

        token = engine.issue_v0_token(device, 1)
        self.assertTrue(engine.accept_v0(token, 1, 3)["accepted"])
        self.assertTrue(engine.accept_v0(token, 1, 4)["accepted"])

    def test_agentless_duplicate_lockdown_reports_both_ports_and_requires_review(self) -> None:
        devices = provision_devices(123)
        engine = AgentlessIdentityEngine(profiles_from_devices(devices.values()))
        profile = engine.profile("pc-01")
        observation = observation_for(profile)
        self.assertTrue(engine.observe(observation, 1, 1_000)["accepted"])
        duplicate = engine.observe(observation, 3, 2_000)
        self.assertFalse(duplicate["accepted"])
        self.assertEqual(duplicate["failure_reason"], "duplicate_asset_active_on_multiple_ports")
        self.assertEqual(duplicate["blocked_ports"], [1, 3])
        self.assertEqual(duplicate["table_entries_removed"], 1)
        self.assertEqual(duplicate["p4_operations"][0]["operation"], "delete")
        self.assertEqual(duplicate["p4_operations"][0]["ingress_port"], 1)
        self.assertEqual(duplicate["p4_enforcement"]["ports_without_allow_lease"], [1, 3])
        self.assertFalse(engine.fast_path(1, observation.source_mac, 3_000)["accepted"])
        self.assertFalse(engine.fast_path(3, observation.source_mac, 3_000)["accepted"])
        self.assertEqual(engine.conflict_report()[0]["ports"], [1, 3])
        self.assertFalse(engine.observe(observation, 3, 4_000)["accepted"])
        self.assertTrue(engine.resolve_conflict("pc-01")["resolved"])
        self.assertTrue(engine.observe(observation, 3, 5_000)["accepted"])

    def test_agentless_reattach_and_sequential_clone_are_distinguished(self) -> None:
        devices = provision_devices(123)
        profile = AgentlessIdentityEngine(profiles_from_devices(devices.values())).profile("pc-01")
        observation = observation_for(profile)

        reattach = AgentlessIdentityEngine(profiles_from_devices(devices.values()))
        self.assertTrue(reattach.observe(observation, 1, 1_000)["accepted"])
        self.assertEqual(reattach.link_down(1), 1)
        self.assertEqual(reattach.last_link_down_operations[0]["reason"], "link_down_revocation")
        self.assertTrue(reattach.observe(observation, 3, 2_000)["accepted"])

        clone = AgentlessIdentityEngine(profiles_from_devices(devices.values()))
        self.assertTrue(clone.observe(observation, 1, 1_000)["accepted"])
        clone.link_down(1)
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

    def test_security_smoke_covers_sdd_a1_to_a10(self) -> None:
        checks = run_security_smoke()
        self.assertEqual([check.case for check in checks], [f"A{index}" for index in range(1, 11)])
        self.assertTrue(all(check.passed for check in checks))

    def test_c3_v1_p4_contract_exposes_port_bound_session_table(self) -> None:
        source = (Path(__file__).resolve().parents[2] / "cenario3_colorless_tese/p4/colorless_v1.p4").read_text(encoding="utf-8")
        self.assertIn("table session_policy", source)
        self.assertIn("standard_metadata.ingress_port : exact", source)
        self.assertIn("hdr.identity.device_id : exact", source)
        self.assertIn("hdr.identity.session_id : exact", source)
        self.assertNotIn("bit<256>", source)

    def test_agentless_p4_contract_exposes_only_observed_port_mac(self) -> None:
        source = (Path(__file__).resolve().parents[2] / "cenario3_colorless_tese/p4/colorless_agentless.p4").read_text(encoding="utf-8")
        self.assertIn("table observed_asset_policy", source)
        self.assertIn("standard_metadata.ingress_port : exact", source)
        self.assertIn("hdr.ethernet.src_addr : exact", source)
        self.assertIn("default_action = drop();", source)
        self.assertNotIn("device_id : exact", source)
        self.assertNotIn("session_id : exact", source)


if __name__ == "__main__":
    unittest.main()
