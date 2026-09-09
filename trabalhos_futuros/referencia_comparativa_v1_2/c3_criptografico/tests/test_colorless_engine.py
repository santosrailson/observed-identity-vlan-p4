import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from colorless_engine import ColorlessEngine, QUARANTINE_VLAN, profile_for


class ColorlessEngineTests(unittest.TestCase):
    def test_hmac_token_is_accepted_for_current_epoch(self):
        engine = ColorlessEngine(); identity = engine.enroll("02:00:00:00:10:01", "pc")
        self.assertEqual(engine.validate_token(identity.token, identity.epoch), identity)

    def test_invalid_token_is_isolated_from_production(self):
        outcome = ColorlessEngine().unauthenticated_outcome(0, 7)
        self.assertTrue(outcome["blocked_from_production"])
        self.assertEqual(outcome["assigned_vlan"], QUARANTINE_VLAN)

    def test_move_does_not_need_port_reconfiguration(self):
        engine = ColorlessEngine(); identity = engine.enroll("02:00:00:00:10:02", "pc")
        engine.port_of_identity[identity.identity_id] = 1
        self.assertTrue(engine.move(identity, 4))
        self.assertEqual(engine.port_of_identity[identity.identity_id], 4)

    def test_suspect_profile_causes_d2_quarantine(self):
        engine = ColorlessEngine(); identity = engine.enroll("02:00:00:00:10:03", "iot")
        outcome = engine.trigger_d2_quarantine(identity, profile_for("suspect"))
        self.assertTrue(outcome["quarantined"])
        self.assertEqual(outcome["vlan"], QUARANTINE_VLAN)

    def test_rf_admits_matching_profile(self):
        outcome = ColorlessEngine().admit_from_profile("02:00:00:00:10:04", "pc", profile_for("pc"))
        self.assertTrue(outcome["admitted"])
        self.assertEqual(outcome["rf_class"], "pc")


if __name__ == "__main__":
    unittest.main()
