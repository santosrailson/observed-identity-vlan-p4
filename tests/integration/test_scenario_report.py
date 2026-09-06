from __future__ import annotations

import csv
import tempfile
import unittest
from pathlib import Path

from common.matrix import run_matrix
from comparacao.relatorio_cenario import generate_report


class ScenarioReportIntegrationTests(unittest.TestCase):
    def test_quick_style_c3_collection_generates_academic_artifacts(self) -> None:
        """Uma coleta parcial deve produzir uma evidência legível sem matriz completa."""

        with tempfile.TemporaryDirectory(prefix="sdd-report-test-") as directory:
            root = Path(directory)
            input_path = root / "c3-quick.jsonl"
            run_matrix(
                blocks=2,
                seed=71,
                scenarios=["C3-v0", "C3-v1"],
                output=input_path,
            )
            artifacts = generate_report(input_path, output_dir=root / "reports")

            self.assertTrue(artifacts.png.is_file())
            self.assertTrue(artifacts.pdf.is_file())
            self.assertTrue(artifacts.csv.is_file())
            self.assertGreater(artifacts.png.stat().st_size, 50_000)
            self.assertGreater(artifacts.pdf.stat().st_size, 10_000)

            with artifacts.csv.open(encoding="utf-8", newline="") as source:
                rows = list(csv.DictReader(source))
            self.assertEqual(len(rows), 7)
            outcomes = {row["experiment"]: row["outcome_observed"] for row in rows}
            self.assertIn("replay aceito", outcomes["E10"])
            self.assertIn("replay bloqueado", outcomes["E11"])
            self.assertIn("MAC falsificado", outcomes["E18"])
            self.assertEqual({row["n_blocks"] for row in rows}, {"2"})

    def test_agentless_collection_exposes_collision_and_residual_clone_risk(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sdd-agentless-report-test-") as directory:
            root = Path(directory)
            input_path = root / "c3-agentless-quick.jsonl"
            run_matrix(
                blocks=2,
                seed=71,
                scenarios=["C3-agentless"],
                output=input_path,
            )
            artifacts = generate_report(input_path, output_dir=root / "reports")
            with artifacts.csv.open(encoding="utf-8", newline="") as source:
                rows = list(csv.DictReader(source))

            self.assertEqual(len(rows), 5)
            outcomes = {row["experiment"]: row["outcome_observed"] for row in rows}
            self.assertIn("duas portas bloqueadas", outcomes["E15"])
            self.assertIn("risco residual", outcomes["E17"])
            self.assertEqual({row["n_blocks"] for row in rows}, {"2"})


if __name__ == "__main__":
    unittest.main()
