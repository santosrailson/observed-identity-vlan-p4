from __future__ import annotations

import json
import unittest

from avaliacao import eventos, gestao, relatorio
from avaliacao.bmv2.cliente import summary, tested_code
from avaliacao.registros import RESULTS, read_csv


class ReportTests(unittest.TestCase):
    """Os arquivos publicados precisam corresponder ao código do repositório."""

    def setUp(self) -> None:
        self.functional, self.lifecycle = (
            json.loads((RESULTS / "bmv2" / f"{name}.json").read_text(encoding="utf-8")) for name in ("funcional", "ciclo_de_vida")
        )

    def test_published_records_can_be_reproduced(self) -> None:
        for name, model in (("eventos", eventos), ("gestao", gestao)):
            expected = [{key: str(value) for key, value in row.items()} for row in model.run()]
            self.assertEqual(read_csv(RESULTS / name / "registros.csv"), expected)

    def test_published_report_matches_the_records(self) -> None:
        text = relatorio.report(
            relatorio.events_table(read_csv(RESULTS / "eventos" / "registros.csv")),
            relatorio.management_table(read_csv(RESULTS / "gestao" / "registros.csv")),
            self.functional,
            self.lifecycle,
        )
        self.assertEqual((RESULTS / "README.md").read_text(encoding="utf-8"), text)

    def test_bmv2_results_were_collected_with_the_current_code(self) -> None:
        for result in (self.functional, self.lifecycle):
            self.assertTrue(result["aprovado"])
            self.assertEqual(result["codigo_sha256"], tested_code(), "execute avaliacao/bmv2/executar.sh novamente")

    def test_lifecycle_summary_matches_its_records(self) -> None:
        values = [row["retirada_ms"] for row in self.lifecycle["registros"] if row["caso"] == "C01"]
        self.assertEqual(self.lifecycle["casos"]["C01"]["retirada_ms"], summary(values))

    def test_a_count_that_varies_between_blocks_is_an_error(self) -> None:
        with self.assertRaises(ValueError):
            relatorio.constant([{"mensagens": "2"}, {"mensagens": "3"}], "mensagens")


if __name__ == "__main__":
    unittest.main()
