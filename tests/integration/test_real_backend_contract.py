from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path

from comparacao import stats
from cenario3_colorless_tese.scripts.compile_bmv2 import PROGRAMS
from cenario3_colorless_tese.scripts.agentless_p4runtime_controller import _classify, _load_observation_file, _mac_to_p4
from cenario3_colorless_tese.scripts.agentless_packet_probe import _frame as agentless_frame
from cenario3_colorless_tese.scripts.packet_probe import _frame, _session_bytes
from cenario3_colorless_tese.scripts.p4runtime_controller import _admit_session, _hex_value


ROOT = Path(__file__).resolve().parents[2]


class RealBackendContractTests(unittest.TestCase):
    def test_p4runtime_pipeline_contract_is_exact(self) -> None:
        source = (ROOT / "cenario3_colorless_tese/p4/colorless_v1.p4").read_text(encoding="utf-8")
        self.assertIn("table session_policy", source)
        self.assertIn("standard_metadata.ingress_port : exact", source)
        self.assertIn("hdr.identity.device_id : exact", source)
        self.assertIn("hdr.identity.session_id : exact", source)
        self.assertIn("default_action = drop();", source)

    def test_compiler_manifest_covers_every_sdd_pipeline(self) -> None:
        self.assertEqual(set(PROGRAMS), {"c1", "c2", "c3-v0", "c3-v1", "c3-agentless"})
        for _, source, _ in PROGRAMS.values():
            self.assertTrue(source.exists(), source)

    def test_agentless_pipeline_contract_is_port_and_observed_mac_only(self) -> None:
        source = (ROOT / "cenario3_colorless_tese/p4/colorless_agentless.p4").read_text(encoding="utf-8")
        self.assertIn("C3AgentlessIngress.observed_identity_policy", (ROOT / "cenario3_colorless_tese/scripts/agentless_p4runtime_controller.py").read_text(encoding="utf-8"))
        self.assertIn("standard_metadata.ingress_port : exact", source)
        self.assertIn("hdr.ethernet.src_addr : exact", source)
        self.assertIn("default_action = drop();", source)
        self.assertNotIn("identity_t", source)
        self.assertEqual(_mac_to_p4("02:00:00:00:00:01"), "0x020000000001")
        self.assertEqual(
            len(agentless_frame(bytes.fromhex("020000000001"), bytes.fromhex("020000000002"), b"x")),
            15,
        )

    def test_agentless_controller_classifies_server_side_and_emits_p4_intent(self) -> None:
        observation, decision, elapsed_ns = _classify(
            "pc-01",
            None,
            None,
            None,
            None,
            ingress_port=3,
            inventory_seed=71,
            now_ns=1_000,
        )
        self.assertGreaterEqual(elapsed_ns, 0)
        self.assertEqual(observation.source_mac, "02:00:00:00:00:01")
        self.assertTrue(decision["accepted"])
        self.assertTrue(str(decision["fingerprint_tag"]).startswith("ft:v1:"))
        self.assertNotIn("pc-01", str(decision["fingerprint_tag"]))
        self.assertNotIn("asset_id", decision)
        self.assertEqual(decision["p4_operations"][0]["operation"], "upsert")
        self.assertEqual(decision["p4_operations"][0]["ingress_port"], 3)
        self.assertEqual(
            decision["p4_operations"][0]["fingerprint_tag_server_side"],
            decision["fingerprint_tag"],
        )

    def test_agentless_observation_file_requires_complete_external_evidence(self) -> None:
        observation = _load_observation_file(
            ROOT / "cenario3_colorless_tese/examples/agentless_observation_pc01.json"
        )
        _, decision, _ = _classify(
            "pc-01",
            observation["source_mac"],
            observation["dhcp_fingerprint"],
            observation["manufacturer"],
            observation["traffic_profile"],
            ingress_port=1,
            inventory_seed=71,
            now_ns=1_000,
        )
        self.assertTrue(str(decision["fingerprint_tag"]).startswith("ft:v1:"))
        with self.assertRaises(ValueError):
            _classify(
                "pc-01",
                observation["source_mac"],
                None,
                None,
                None,
                ingress_port=1,
                inventory_seed=71,
                now_ns=1_000,
            )

    def test_agentless_controller_can_use_persistent_sqlite_inventory(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sdd-agentless-controller-") as directory:
            database = Path(directory) / "controller.sqlite3"
            observation, first, _ = _classify(
                "pc-01",
                None,
                None,
                None,
                None,
                ingress_port=1,
                inventory_seed=71,
                now_ns=1_000,
                inventory_db=database,
                bootstrap_lab_inventory=True,
            )
            self.assertTrue(first["accepted"])
            _, later, _ = _classify(
                "pc-01",
                observation.source_mac,
                observation.dhcp_fingerprint,
                observation.manufacturer,
                observation.traffic_profile,
                ingress_port=3,
                inventory_seed=999,
                now_ns=2_000,
                inventory_db=database,
            )
            self.assertTrue(later["accepted"])
            self.assertEqual(later["fingerprint_tag"], first["fingerprint_tag"])

    def test_runtime_scripts_use_pipeline_push_and_real_ports(self) -> None:
        controller = (ROOT / "cenario3_colorless_tese/scripts/p4runtime_controller.py").read_text(encoding="utf-8")
        switch = (ROOT / "cenario3_colorless_tese/scripts/run_switch.sh").read_text(encoding="utf-8")
        self.assertIn("sh.FwdPipeConfig", controller)
        self.assertIn("C3Ingress.session_policy", controller)
        self.assertIn("C3Ingress.forward", controller)
        self.assertIn("--no-p4", switch)
        self.assertIn("--grpc-server-addr 0.0.0.0:9559", switch)
        self.assertIn("-i 1@p4s1", switch)
        self.assertIn("-i 2@p4s2", switch)

    def test_identity_wire_shape_is_32_plus_128_bits(self) -> None:
        session = _session_bytes("0x0123456789abcdef0123456789abcdef")
        frame = _frame(1, session, bytes.fromhex("020000000101"), bytes.fromhex("020000000202"), b"x")
        # Ethernet 14 + identity (4 + 16 + 2) + payload.
        self.assertEqual(len(frame), 14 + 22 + 1)
        self.assertEqual(frame[12:14], bytes.fromhex("88b5"))

    def test_input_widths_are_rejected_before_p4runtime(self) -> None:
        self.assertEqual(_hex_value("1", 32), "0x00000001")
        self.assertEqual(_hex_value("0xab", 128), "0x" + "0" * 30 + "ab")
        with self.assertRaises(ValueError):
            _hex_value("0x1" + "0" * 32, 128)
        with self.assertRaises(ValueError):
            _session_bytes("0x01")

    def test_real_controller_admits_hmac_without_returning_kd(self) -> None:
        admission = _admit_session("dev-pc-01", "0x" + "01" * 16, b"k" * 32)
        self.assertIn("t_crypto_verify_ns", admission)
        self.assertNotIn("kd", admission)
        self.assertNotIn("kd_hex", admission)

    def test_real_controller_exposes_canonical_install_metric(self) -> None:
        controller = (ROOT / "cenario3_colorless_tese/scripts/p4runtime_controller.py").read_text(encoding="utf-8")
        self.assertIn('"t_p4runtime_install_ns":', controller)

    def test_statistics_partition_virtual_and_bmv2_modes(self) -> None:
        base = {
            "scenario": "C3-v1",
            "variant": "secure-reattach",
            "experiment": "E6",
            "device_class": "pc",
            "metric_name": "T_segment_ok_ms",
            "metric_ms": 2.0,
            "success": True,
            "blocked": False,
            "false_acceptance": False,
            "_dataset": "same-file",
            "block_id": 1,
        }
        reference = copy.deepcopy(base)
        reference["measurement_mode"] = "reference_discrete_event_simulation"
        real = copy.deepcopy(base)
        real["measurement_mode"] = "bmv2_p4runtime_dataplane"
        real["metric_ms"] = 0.2
        summary = stats.describe([reference, real])
        self.assertEqual(len(summary), 2)
        self.assertEqual(
            {row["measurement_mode"] for row in summary},
            {"reference_discrete_event_simulation", "bmv2_p4runtime_dataplane"},
        )

    def test_compose_has_opt_in_real_profile(self) -> None:
        compose = (ROOT / "cenario3_colorless_tese/docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn('profiles: ["real"]', compose)
        self.assertIn('profiles: ["agentless"]', compose)
        self.assertIn("p4c-agentless", compose)
        self.assertIn("agentless-packet-probe", compose)
        self.assertIn("p4lang/p4c:1.2.5.15", compose)
        self.assertIn("p4lang/p4runtime-sh:latest", compose)
        self.assertIn("simple_switch_grpc", (ROOT / "cenario3_colorless_tese/scripts/run_switch.sh").read_text(encoding="utf-8"))

    def test_real_runner_waits_for_probe_and_cleans_up(self) -> None:
        runner = (ROOT / "cenario3_colorless_tese/scripts/run_real_bmv2.sh").read_text(encoding="utf-8")
        agentless_runner = (ROOT / "cenario3_colorless_tese/scripts/run_real_agentless_bmv2.sh").read_text(encoding="utf-8")
        self.assertIn("--detach", runner)
        self.assertIn("wait packet-probe", runner)
        self.assertIn("down --remove-orphans", runner)
        self.assertIn("--profile agentless", agentless_runner)
        self.assertIn("wait agentless-packet-probe", agentless_runner)
        self.assertIn("down --remove-orphans", agentless_runner)


if __name__ == "__main__":
    unittest.main()
