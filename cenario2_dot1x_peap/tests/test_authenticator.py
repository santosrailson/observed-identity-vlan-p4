import tempfile
import unittest
from pathlib import Path

from authenticator import LAB_COA_SECRET, PeapAuthenticator, SessionState, init_demo_database


class PeapAuthenticatorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.auth = PeapAuthenticator(init_demo_database(Path(self.temp.name) / "users.db", reset=True))

    def tearDown(self):
        self.temp.cleanup()

    def test_default_flow_installs_dynamic_vlan(self):
        decision = self.auth.authenticate("alice", "alice-demo-2026", "02:00:00:00:00:01", 1)
        self.assertTrue(decision.authorized)
        self.assertEqual(decision.vlan, 10)
        self.assertIn("session_policy authorize", decision.p4_command)

    def test_invalid_credential_never_authorizes(self):
        decision = self.auth.authenticate("alice", "wrong", "02:00:00:00:00:02", 2)
        self.assertFalse(decision.authorized)
        self.assertEqual(decision.state, SessionState.REJECTED.value)

    def test_move_revokes_old_port_before_reauth(self):
        self.auth.authenticate("alice", "alice-demo-2026", "02:00:00:00:00:03", 1)
        self.assertEqual(self.auth.disconnect(1, "02:00:00:00:00:03"), 1)
        next_session = self.auth.authenticate("alice", "alice-demo-2026", "02:00:00:00:00:03", 4)
        self.assertTrue(next_session.authorized)

    def test_authenticated_coa_quarantines_session(self):
        session = self.auth.authenticate("sensor-01", "sensor-demo-2026", "02:00:00:00:00:04", 2)
        coa = self.auth.coa_quarantine(session.session_id, "scan", LAB_COA_SECRET)
        self.assertEqual(coa.state, SessionState.QUARANTINED.value)
        self.assertEqual(coa.vlan, 999)

    def test_bad_coa_secret_is_refused(self):
        session = self.auth.authenticate("alice", "alice-demo-2026", "02:00:00:00:00:05", 2)
        with self.assertRaises(PermissionError):
            self.auth.coa_quarantine(session.session_id, "scan", b"bad")


if __name__ == "__main__":
    unittest.main()
