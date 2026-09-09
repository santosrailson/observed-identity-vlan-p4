from __future__ import annotations

import base64
import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from c3_agentless.scripts.agentless_inventory import main as inventory_main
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

    def test_enrollment_keeps_secret_and_private_uuid_out_of_summary(self) -> None:
        with tempfile.TemporaryDirectory(prefix="c3-agentless-store-") as directory:
            database = Path(directory) / "controller.sqlite3"
            store = SQLiteIdentityStore(database)
            profile = self._enroll_printer(store)
            summary = store.list_profile_summaries()[0]
            self.assertTrue(profile.fingerprint_tag.startswith("ft:v1:"))
            self.assertNotIn("record_uuid", summary)
            self.assertNotIn("server_key", summary)
            self.assertNotIn(self.SERVER_KEY, database.read_bytes())
            if os.name != "nt":
                self.assertEqual(database.stat().st_mode & 0o077, 0)

    def test_approved_profile_survives_restart_but_lease_is_reclassified(self) -> None:
        with tempfile.TemporaryDirectory(prefix="c3-agentless-restart-") as directory:
            database = Path(directory) / "controller.sqlite3"
            profile = self._enroll_printer(SQLiteIdentityStore(database))
            observation = observation_for(profile)
            self.assertTrue(AgentlessIdentityEngine(identity_store=SQLiteIdentityStore(database)).observe(observation, 1, 1_000)["accepted"])
            restarted = AgentlessIdentityEngine(identity_store=SQLiteIdentityStore(database))
            moved = restarted.observe(observation, 3, 2_000)
            self.assertTrue(moved["accepted"])
            self.assertEqual(restarted.active_ports(profile.fingerprint_tag), [3])

    def test_inventory_cli_reads_secret_from_environment_without_echoing_it(self) -> None:
        with tempfile.TemporaryDirectory(prefix="c3-agentless-cli-") as directory:
            database = Path(directory) / "controller.sqlite3"
            encoded_key = base64.b64encode(self.SERVER_KEY).decode("ascii")
            output = io.StringIO()
            with patch.dict(os.environ, {"C3_AGENTLESS_SERVER_KEY": encoded_key}, clear=False), redirect_stdout(output):
                exit_code = inventory_main(
                    [
                        "--database", str(database), "enroll", "--device-class", "printer", "--vlan", "30",
                        "--mac", "02:00:00:00:30:01", "--dhcp-fingerprint", "1,3,6,15,31,33,43,44",
                        "--manufacturer", "office-printer", "--traffic-profile", "periodic-printing",
                    ]
                )
            self.assertEqual(exit_code, 0)
            self.assertIn("ft:v1:", output.getvalue())
            self.assertNotIn(encoded_key, output.getvalue())


if __name__ == "__main__":
    unittest.main()
