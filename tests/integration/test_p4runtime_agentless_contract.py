from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from c3_agentless.scripts.agentless_p4runtime_controller import (
    _build_vlan_dataplane_plan,
    _classify,
    _load_observation_file,
    _mac_to_p4,
)
from c3_agentless.scripts.agentless_packet_probe import _frame, _frame_vlan_id, _tagged_frame
from c3_agentless.scripts.compile_bmv2 import PROGRAM


ROOT = Path(__file__).resolve().parents[2]


class P4RuntimeAgentlessContractTests(unittest.TestCase):
    def test_only_agentless_pipeline_is_compiled(self) -> None:
        scenario, source, stem = PROGRAM
        self.assertEqual(scenario, "C3-agentless")
        self.assertEqual(stem, "c3_agentless")
        self.assertEqual(source, ROOT / "c3_agentless" / "p4" / "c3_agentless.p4")
        self.assertTrue(source.is_file())

    def test_p4_contract_enforces_port_mac_lease_and_full_vlan_behavior(self) -> None:
        source = (ROOT / "c3_agentless" / "p4" / "c3_agentless.p4").read_text(encoding="utf-8")
        for fragment in (
            "table observed_identity_policy",
            "standard_metadata.ingress_port : exact",
            "hdr.ethernet.src_addr : exact",
            "table ingress_port_role",
            "table vlan_allow",
            "table l2_forward",
            "table broadcast_flood",
            "table egress_vlan_membership",
            "Endpoint access nunca escolhe sua própria VLAN",
            "default_action = drop();",
        ):
            self.assertIn(fragment, source)
        self.assertNotIn("identity_t", source)

    def test_controller_plans_isolated_access_trunk_vlan_entries(self) -> None:
        plan = _build_vlan_dataplane_plan(
            ingress_port=1,
            access_egress_port=2,
            trunk_port=3,
            source_mac="02:00:00:00:00:01",
            access_destination_mac="02:00:00:00:02:02",
            trunk_destination_mac="02:00:00:00:03:03",
            isolated_vlan=20,
            isolated_destination_mac="02:00:00:00:20:02",
            allowed_vlans=(10, 20),
            multicast_group=None,
        )
        self.assertEqual(plan["assigned_vlan"], 10)
        self.assertEqual(plan["access_ports"], [1, 2])
        self.assertEqual(plan["trunk_port"], 3)
        self.assertEqual(plan["tag_policy"]["ingress_access"], "drop_tagged_frames")
        self.assertEqual(plan["tag_policy"]["egress_trunk"], "insert_or_preserve_8021q")
        identity = [item for item in plan["table_operations"] if item["table"].endswith("observed_identity_policy")]
        self.assertEqual(identity[0]["match"], {"standard_metadata.ingress_port": "1", "hdr.ethernet.src_addr": "0x020000000001"})

    def test_controller_classifies_server_side_and_probe_handles_8021q(self) -> None:
        observation = _load_observation_file(ROOT / "c3_agentless" / "examples" / "agentless_observation_pc01.json")
        observed, decision, elapsed = _classify(
            "pc-01",
            observation["source_mac"],
            observation["dhcp_fingerprint"],
            observation["manufacturer"],
            observation["traffic_profile"],
            ingress_port=1,
            inventory_seed=71,
            now_ns=1_000,
        )
        self.assertGreaterEqual(elapsed, 0)
        self.assertTrue(decision["accepted"])
        self.assertEqual(_mac_to_p4(observed.source_mac), "0x020000000001")
        frame = _frame(bytes.fromhex("020000000001"), bytes.fromhex("020000000303"), b"probe")
        tagged = _tagged_frame(bytes.fromhex("020000000001"), bytes.fromhex("020000000303"), b"probe", 10)
        self.assertIsNone(_frame_vlan_id(frame))
        self.assertEqual(_frame_vlan_id(tagged), 10)

    def test_compose_and_runner_are_agentless_only(self) -> None:
        compose = (ROOT / "c3_agentless" / "docker-compose.yml").read_text(encoding="utf-8")
        runner = (ROOT / "c3_agentless" / "scripts" / "run_real_agentless_bmv2.sh").read_text(encoding="utf-8")
        switch = (ROOT / "c3_agentless" / "scripts" / "run_switch.sh").read_text(encoding="utf-8")
        self.assertNotIn("profiles:", compose)
        self.assertIn("c3_agentless.p4info.txt", compose)
        self.assertIn("wait packet-probe", runner)
        self.assertIn("simple_switch_grpc", switch)


if __name__ == "__main__":
    unittest.main()
