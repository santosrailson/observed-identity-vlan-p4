import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from admin_cli import StaticVlanAdmin


class StaticVlanPolicyTests(unittest.TestCase):
    def test_unknown_device_inherits_vlan_of_port(self):
        outcome = StaticVlanAdmin({3: 10}).unknown_access(3)
        self.assertTrue(outcome["authorized"])
        self.assertFalse(outcome["blocked"])
        self.assertEqual(outcome["assigned_vlan"], 10)

    def test_move_requires_two_manual_changes(self):
        admin = StaticVlanAdmin({1: 10, 4: 20})
        admin.disable_port(1, "move")
        admin.configure_access_port(4, 10, "move")
        self.assertEqual(len(admin.operations), 2)
        self.assertEqual(admin.port_vlan[4], 10)

    def test_invalid_vlan_is_rejected(self):
        with self.assertRaises(ValueError):
            StaticVlanAdmin().configure_access_port(1, 5000, "invalid")


if __name__ == "__main__":
    unittest.main()
