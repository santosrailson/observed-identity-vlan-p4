from __future__ import annotations

import unittest

from avaliacao import eventos


class EventModelTests(unittest.TestCase):
    def test_each_case_has_one_expected_decision_in_every_block(self) -> None:
        records = eventos.run(blocks=6, seed=71)
        self.assertEqual(len(records), 6 * 10)
        expected = {
            "E13": ("autoriza", "4", "full", "port_change", 0),
            "E14": ("autoriza", "1", "full", "", 0),
            "E15": ("drop", "1", "full", "clone_refused", 0),
            "E16": ("quarantine", "", "", "", 0),
            "E17": ("autoriza", "4", "full", "port_change", 1),
            "E18": ("drop", "", "", "identity_collision", 0),
            "E19": ("autoriza", "1", "full", "provisional_access port_change clone_refused", 0),
            "E20": ("autoriza", "4", "provisional", "provisional_access port_change", 0),
            "E21": ("autoriza", "4", "full", "provisional_access port_change access_released", 0),
            "E22": ("drop", "4", "full", "provisional_access port_change access_released clone_refused", 0),
        }
        for record in records:
            observed = (record["decisao"], record["portas_autorizadas"], record["acesso"], record["historico"], record["falsa_aceitacao"])
            self.assertEqual(observed, expected[record["caso"]], record)

    def test_order_changes_between_blocks_and_repeats_with_the_seed(self) -> None:
        first, second = eventos.run(blocks=6, seed=71), eventos.run(blocks=6, seed=71)
        self.assertEqual(first, second)
        orders = {tuple(row["caso"] for row in first if row["bloco"] == block) for block in range(1, 7)}
        self.assertGreater(len(orders), 1)


if __name__ == "__main__":
    unittest.main()
