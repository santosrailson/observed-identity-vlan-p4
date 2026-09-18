from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from common.management_comparison import (
    ARCHITECTURE_BY_VARIANT,
    ARCHITECTURE_LABEL_BY_VARIANT,
    C3_VARIANT,
    JUNIPER_VARIANT,
    run_comparison,
)
from common.management_reporting import generate_report, load_records, summarize


class ManagementComparisonTests(unittest.TestCase):
    def _collect(self, root: Path) -> tuple[Path, list[dict[str, object]]]:
        raw, manifest, records = run_comparison(
            blocks=3,
            seed=20260917,
            phase="pilot",
            output=root / "gestao.jsonl",
        )
        self.assertTrue(manifest.is_file())
        self.assertEqual(raw, root / "gestao.jsonl")
        self.assertEqual(len(records), 3 * 4 * 2)
        return raw, records

    @staticmethod
    def _rows(records: list[dict[str, object]], experiment: str, variant: str) -> list[dict[str, object]]:
        return [
            record
            for record in records
            if record["experiment"] == experiment and record["variant"] == variant
        ]

    def test_management_cases_make_the_security_scope_explicit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="c3-management-matrix-") as directory:
            _, records = self._collect(Path(directory))

            topology = records[0]["topology"]
            self.assertEqual(topology["source_access_port"], 1)
            self.assertEqual(topology["target_access_port"], 2)
            self.assertEqual(topology["trunk_port"], 3)

            c3_reentry = self._rows(records, "G01", C3_VARIANT)
            radius_reentry = self._rows(records, "G01", JUNIPER_VARIANT)
            self.assertTrue(all(row["architecture"] == ARCHITECTURE_BY_VARIANT[C3_VARIANT] for row in c3_reentry))
            self.assertTrue(all(row["architecture"] == ARCHITECTURE_BY_VARIANT[JUNIPER_VARIANT] for row in radius_reentry))
            self.assertTrue(all(row["architecture_label"] == ARCHITECTURE_LABEL_BY_VARIANT[C3_VARIANT] for row in c3_reentry))
            self.assertTrue(all(row["architecture_label"] == ARCHITECTURE_LABEL_BY_VARIANT[JUNIPER_VARIANT] for row in radius_reentry))
            self.assertTrue(all(row["access_authorized"] for row in c3_reentry + radius_reentry))
            self.assertTrue(all(row["operator_actions_during_event"] == 0 for row in c3_reentry + radius_reentry))
            self.assertTrue(all(row["endpoint_prerequisites"] == 0 for row in c3_reentry))
            self.assertTrue(all(row["endpoint_prerequisites"] == 2 for row in radius_reentry))

            c3_concurrent = self._rows(records, "G02", C3_VARIANT)
            radius_concurrent = self._rows(records, "G02", JUNIPER_VARIANT)
            self.assertTrue(all(row["outcome"] == "blocked_fail_closed" for row in c3_concurrent))
            self.assertTrue(all(row["containment_scope"] == "both_ports_fail_closed_pending_operator_review" for row in c3_concurrent))
            self.assertTrue(all(row["failure_reason"] == "radius_single_session_policy" for row in radius_concurrent))
            self.assertTrue(all("não é assumida" in row["security_assumptions"][0] for row in radius_concurrent))

            c3_sequential = self._rows(records, "G03", C3_VARIANT)
            radius_sequential = self._rows(records, "G03", JUNIPER_VARIANT)
            self.assertTrue(all(row["false_acceptance"] and not row["objective_achieved"] for row in c3_sequential))
            self.assertTrue(all(row["access_blocked"] and not row["false_acceptance"] for row in radius_sequential))
            self.assertTrue(all("não cobre roubo de credencial" in row["security_assumptions"][0] for row in radius_sequential))

            for variant in (C3_VARIANT, JUNIPER_VARIANT):
                revocation = self._rows(records, "G04", variant)
                self.assertTrue(all(row["objective_achieved"] and row["access_blocked"] for row in revocation))
                self.assertTrue(all(row["operator_actions_during_event"] == 1 for row in revocation))

    def test_reporting_generates_management_artifacts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="c3-management-report-") as directory:
            root = Path(directory)
            raw, _ = self._collect(root)
            artifacts = generate_report(raw, output_dir=root / "out", publish_dir=root / "published")
            self.assertEqual(len(load_records(raw)), 24)
            self.assertEqual(len(summarize(load_records(raw))), 8)
            for artifact in (
                artifacts.descriptive_csv,
                artifacts.dissertation_csv,
                artifacts.comparison_markdown,
                artifacts.methodology_markdown,
                artifacts.manifest_json,
                *artifacts.figures,
                *artifacts.published,
            ):
                self.assertTrue(artifact.is_file(), artifact)
                self.assertGreater(artifact.stat().st_size, 0)

    def test_reporting_supports_a_single_selected_case(self) -> None:
        """O comando documentado --experiment G03 não depende de G01."""

        with tempfile.TemporaryDirectory(prefix="c3-management-selected-") as directory:
            root = Path(directory)
            raw, _, records = run_comparison(
                blocks=2,
                seed=20260917,
                phase="pilot",
                experiments=["G03"],
                output=root / "g03.jsonl",
            )
            self.assertEqual(len(records), 4)
            artifacts = generate_report(raw, output_dir=root / "out")
            self.assertTrue(artifacts.reentry_png.is_file())
            self.assertTrue(artifacts.clone_png.is_file())
            self.assertGreater(artifacts.reentry_png.stat().st_size, 0)
            self.assertGreater(artifacts.clone_png.stat().st_size, 0)


if __name__ == "__main__":
    unittest.main()
