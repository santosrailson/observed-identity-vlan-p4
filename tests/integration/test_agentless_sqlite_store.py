from __future__ import annotations

import base64
import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from cenario3_colorless_tese.scripts.agentless_inventory import main as inventory_main
from common.agentless import AgentlessIdentityEngine, observation_for
from common.agentless_store import SQLiteIdentityStore


class AgentlessSQLiteStoreIntegrationTests(unittest.TestCase):
    SERVER_KEY = b"unit-test-controller-secret-that-never-enters-sqlite"

    def _enroll_printer(self, store: SQLiteIdentityStore):
        return store.enroll(
            server_key=self.SERVER_KEY,
            device_class="printer",
            vlan=30,
            source_mac="02:00:00:00:30:01",
            dhcp_fingerprint="1,3,6,15,31,33,43,44",
            manufacturer="office-printer",
            traffic_profile="periodic-printing",
        )

    def test_enrollment_keeps_server_key_and_private_uuid_out_of_admin_summary(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sdd-agentless-store-") as directory:
            database = Path(directory) / "controller.sqlite3"
            store = SQLiteIdentityStore(database)
            profile = self._enroll_printer(store)

            self.assertTrue(profile.fingerprint_tag.startswith("ft:v1:"))
            self.assertIsNotNone(profile.record_uuid)
            self.assertNotIn(str(profile.record_uuid), profile.fingerprint_tag)
            summaries = store.list_profile_summaries()
            self.assertEqual(len(summaries), 1)
            self.assertNotIn("record_uuid", summaries[0])
            self.assertNotIn("server_key", summaries[0])
            self.assertEqual(summaries[0]["vlan"], 30)
            self.assertEqual(store.load_profiles()[profile.fingerprint_tag].device_class, "printer")

            raw_database = database.read_bytes()
            self.assertNotIn(self.SERVER_KEY, raw_database)
            if os.name != "nt":
                self.assertEqual(database.stat().st_mode & 0o077, 0)

    def test_approved_profile_is_reused_after_controller_restart_without_new_enrollment(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sdd-agentless-restart-") as directory:
            database = Path(directory) / "controller.sqlite3"
            profile = self._enroll_printer(SQLiteIdentityStore(database))
            observation = observation_for(profile)

            first_controller = AgentlessIdentityEngine(identity_store=SQLiteIdentityStore(database))
            self.assertTrue(first_controller.observe(observation, port=1, now_ns=1_000)["accepted"])

            # Leases anteriores não são restauradas: o controlador reiniciado
            # revalida os sinais e reinstala a política na nova porta sem pedir
            # outra aprovação ao administrador.
            restarted_controller = AgentlessIdentityEngine(identity_store=SQLiteIdentityStore(database))
            moved = restarted_controller.observe(observation, port=3, now_ns=2_000)
            self.assertTrue(moved["accepted"])
            self.assertEqual(moved["fingerprint_tag"], profile.fingerprint_tag)
            self.assertEqual(moved["assigned_vlan"], 30)
            self.assertEqual(restarted_controller.active_ports(profile.fingerprint_tag), [3])

    def test_collision_lock_and_selective_history_survive_controller_restart(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sdd-agentless-conflict-") as directory:
            database = Path(directory) / "controller.sqlite3"
            profile = self._enroll_printer(SQLiteIdentityStore(database))
            observation = observation_for(profile)
            first_controller = AgentlessIdentityEngine(identity_store=SQLiteIdentityStore(database))
            self.assertTrue(first_controller.observe(observation, port=1, now_ns=1_000)["accepted"])
            collision = first_controller.observe(observation, port=3, now_ns=2_000)
            self.assertEqual(collision["failure_reason"], "duplicate_fingerprint_tag_active_on_multiple_ports")

            restarted_controller = AgentlessIdentityEngine(identity_store=SQLiteIdentityStore(database))
            self.assertEqual(restarted_controller.conflict_report()[0]["ports"], [1, 3])
            self.assertEqual(restarted_controller.history_report()[0]["event_type"], "identity_collision")
            self.assertFalse(restarted_controller.observe(observation, port=3, now_ns=3_000)["accepted"])
            self.assertTrue(restarted_controller.resolve_conflict(profile.fingerprint_tag)["resolved"])

            final_controller = AgentlessIdentityEngine(identity_store=SQLiteIdentityStore(database))
            self.assertEqual(final_controller.conflict_report(), [])
            self.assertEqual(
                [event["event_type"] for event in final_controller.history_report()],
                ["identity_collision", "identity_collision_resolved"],
            )

    def test_inventory_cli_enrolls_with_environment_secret_without_printing_it(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sdd-agentless-cli-") as directory:
            database = Path(directory) / "controller.sqlite3"
            output = io.StringIO()
            encoded_key = base64.b64encode(self.SERVER_KEY).decode("ascii")
            with patch.dict(os.environ, {"C3_AGENTLESS_SERVER_KEY": encoded_key}, clear=False), redirect_stdout(output):
                result = inventory_main(
                    [
                        "--database",
                        str(database),
                        "enroll",
                        "--device-class",
                        "printer",
                        "--vlan",
                        "30",
                        "--mac",
                        "02:00:00:00:30:01",
                        "--dhcp-fingerprint",
                        "1,3,6,15,31,33,43,44",
                        "--manufacturer",
                        "office-printer",
                        "--traffic-profile",
                        "periodic-printing",
                    ]
                )
            self.assertEqual(result, 0)
            document = output.getvalue()
            self.assertIn("ft:v1:", document)
            self.assertNotIn(encoded_key, document)
            self.assertNotIn("record_uuid", document)


if __name__ == "__main__":
    unittest.main()
