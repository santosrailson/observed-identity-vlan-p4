from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from common.agentless_matrix import run_experiments
from common.agentless_reporting import generate_report, load_records, summarize


class AgentlessMatrixReportingTests(unittest.TestCase):
    def test_matrix_covers_e13_to_e17_and_exposes_expected_security_results(self) -> None:
        with tempfile.TemporaryDirectory(prefix="c3-agentless-matrix-") as directory:
            raw = Path(directory) / "dados.jsonl"
            output, manifest, records = run_experiments(blocks=3, seed=71, phase="pilot", output=raw)
            self.assertEqual(output, raw)
            self.assertTrue(manifest.exists())
            self.assertEqual(len(records), 15)
            grouped = {record["experiment"]: [] for record in records}
            for record in records:
                grouped[record["experiment"]].append(record)
            self.assertTrue(all(record["success"] for record in grouped["E13"]))
            self.assertTrue(all(record["success"] for record in grouped["E14"]))
            self.assertTrue(all(record["blocked"] for record in grouped["E15"]))
            self.assertTrue(all(record["blocked"] for record in grouped["E16"]))
            self.assertTrue(all(record["false_acceptance"] for record in grouped["E17"]))

    def test_reporting_generates_csv_formulas_and_three_figures(self) -> None:
        with tempfile.TemporaryDirectory(prefix="c3-agentless-report-") as directory:
            root = Path(directory)
            raw, _, _ = run_experiments(blocks=3, seed=72, phase="pilot", output=root / "dados.jsonl")
            artifacts = generate_report(raw, output_dir=root / "out", publish_dir=root / "published")
            self.assertEqual(len(load_records(raw)), 15)
            self.assertEqual(len(summarize(load_records(raw))), 5)
            for artifact in (
                artifacts.descriptive_csv,
                artifacts.dissertation_csv,
                artifacts.dissertation_markdown,
                artifacts.formulas_markdown,
                artifacts.manifest_json,
                *artifacts.figures,
                *artifacts.published,
            ):
                self.assertTrue(artifact.is_file(), artifact)
                self.assertGreater(artifact.stat().st_size, 0)


if __name__ == "__main__":
    unittest.main()
