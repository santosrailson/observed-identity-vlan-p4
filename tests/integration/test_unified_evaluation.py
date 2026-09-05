from __future__ import annotations

import csv
import json
import tempfile
import unittest
from pathlib import Path

from common.matrix import run_matrix
from comparacao.avaliacao_unificada import ARTICLE_COLUMNS, COMPARISONS, generate_artifacts
from run_comparacoes import run


class UnifiedEvaluationIntegrationTests(unittest.TestCase):
    def test_single_matrix_generates_the_six_requested_comparisons(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sdd-unified-evaluation-") as directory:
            root = Path(directory)
            source = root / "matrix.jsonl"
            run_matrix(blocks=3, seed=29, output=source)
            artifacts = generate_artifacts(source, output_dir=root / "resultados")

            self.assertEqual(len(artifacts.figures), 6)
            self.assertTrue(all(path.is_file() and path.stat().st_size > 40_000 for path in artifacts.figures))
            self.assertTrue(artifacts.formulas_markdown.is_file())
            self.assertIn("ECDF", artifacts.formulas_markdown.read_text(encoding="utf-8"))

            with artifacts.descriptive_csv.open(encoding="utf-8", newline="") as handle:
                descriptive = list(csv.DictReader(handle))
            self.assertEqual(len(descriptive), 12)
            self.assertEqual(
                {row["comparison"] for row in descriptive},
                {comparison.slug for comparison in COMPARISONS},
            )
            self.assertTrue(
                {"mean_ms", "median_ms", "p25_ms", "p95_ms", "p99_ms", "iqr_ms"}.issubset(
                    descriptive[0]
                )
            )

            with artifacts.article_csv.open(encoding="utf-8", newline="") as handle:
                article_reader = csv.DictReader(handle)
                article_rows = list(article_reader)
            self.assertEqual(tuple(article_reader.fieldnames or ()), ARTICLE_COLUMNS)
            self.assertEqual(len(article_rows), 12)

            with artifacts.paired_csv.open(encoding="utf-8", newline="") as handle:
                paired = {row["comparison"]: row for row in csv.DictReader(handle)}
            self.assertEqual(len(paired), 6)
            self.assertEqual(paired["c1_vs_c2"]["analysis_scope"], "descritiva")
            self.assertEqual(paired["c1_vs_c3"]["analysis_scope"], "descritiva")
            self.assertEqual(paired["c2_vs_c3"]["analysis_scope"], "pareada-inferencial")
            self.assertNotEqual(paired["c3_v1_vs_c3_agentless"]["p_value_holm"], "")

            manifest = json.loads(artifacts.manifest_json.read_text(encoding="utf-8"))
            self.assertEqual(manifest["blocks"], 3)
            self.assertEqual(len(manifest["comparisons"]), 6)

    def test_runner_keeps_the_latest_execution_in_a_flat_directory(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sdd-unified-runner-") as directory:
            output_dir = Path(directory) / "resultados"
            raw, manifest, artifacts = run(blocks=2, seed=31, output_dir=output_dir)

            self.assertEqual(raw, output_dir / "dados_brutos.jsonl")
            self.assertEqual(manifest, output_dir / "manifesto_coleta.json")
            self.assertTrue(raw.is_file())
            self.assertTrue(manifest.is_file())
            self.assertTrue(all(path.parent == output_dir for path in artifacts.figures))
            self.assertTrue(all(path.is_file() for path in output_dir.iterdir()))


if __name__ == "__main__":
    unittest.main()
