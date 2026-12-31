from __future__ import annotations

import json
import unittest

from avaliacao import eventos, relatorio
from avaliacao.bmv2.cliente import summary, tested_code
from avaliacao.registros import RESULTS, read_csv


class ReportTests(unittest.TestCase):
    """Os arquivos publicados precisam corresponder ao código do repositório."""

    def setUp(self) -> None:
        self.functional, self.lifecycle = (
            json.loads((RESULTS / "bmv2" / f"{name}.json").read_text(encoding="utf-8")) for name in ("funcional", "ciclo_de_vida")
        )

    def test_published_records_can_be_reproduced(self) -> None:
        expected = [{key: str(value) for key, value in row.items()} for row in eventos.run()]
        self.assertEqual(read_csv(RESULTS / "eventos" / "registros.csv"), expected)

    def test_published_report_matches_the_records(self) -> None:
        text = relatorio.report(
            relatorio.events_table(read_csv(RESULTS / "eventos" / "registros.csv")),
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

    def test_comparison_outcomes_agree_with_the_records(self) -> None:
        for record in self.lifecycle["registros"]:
            case = record["caso"]
            if case in ("C04", "C05", "M04", "M05", "M06", "M07", "R04", "R05"):
                self.assertEqual(record["clone_aceito"], relatorio.OUTCOMES[case].startswith("Clone aceito"), record)
            if case == "C05":
                self.assertTrue(record["legitimo_aceito_no_retorno"])
                self.assertFalse(record["clone_aceito_apos_retorno"])
            if case in ("M05", "M07"):
                self.assertEqual(record["legitimo_aceito_no_retorno"], case == "M05", record)
                self.assertGreater(record["sondas_do_clone_aceitas_no_outro_destino"], 0)
            if case in ("C04", "M06", "R04"):
                self.assertGreater(record["sondas_aceitas_do_legitimo"], 0.95 * record["sondas_enviadas_pelo_legitimo"])

    def test_a_count_that_varies_between_blocks_is_an_error(self) -> None:
        with self.assertRaises(ValueError):
            relatorio.constant([{"mensagens": "2"}, {"mensagens": "3"}], "mensagens")


if __name__ == "__main__":
    unittest.main()
