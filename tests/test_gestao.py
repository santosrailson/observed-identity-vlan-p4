from __future__ import annotations

import unittest

from avaliacao import gestao
from avaliacao.radius import RadiusModel


class ManagementModelTests(unittest.TestCase):
    # caso, cenário: pré-requisitos, mensagens, ações humanas, auditoria,
    # acesso novo, acesso original, falsa aceitação (Tabela 3 do artigo)
    EXPECTED = {
        ("G01", gestao.OBSERVED): (0, 2, 0, 1, 1, 0, 0),
        ("G01", gestao.RADIUS): (2, 7, 0, 2, 1, 0, 0),
        ("G02", gestao.OBSERVED): (0, 2, 0, 1, 0, 0, 0),
        ("G02", gestao.RADIUS): (2, 5, 0, 1, 0, 1, 0),
        ("G03", gestao.OBSERVED): (0, 2, 0, 1, 1, 0, 1),
        ("G03", gestao.RADIUS): (2, 5, 0, 2, 0, 0, 0),
        ("G04", gestao.OBSERVED): (0, 1, 1, 1, 0, 0, 0),
        ("G04", gestao.RADIUS): (2, 3, 1, 2, 0, 0, 0),
    }

    def test_counts_and_outcomes_match_the_article(self) -> None:
        records = gestao.run(blocks=4, seed=5)
        self.assertEqual(len(records), 4 * 8)
        fields = ("pre_requisitos", "mensagens", "acoes_humanas", "auditoria", "acesso_novo", "acesso_original", "falsa_aceitacao")
        for record in records:
            observed = tuple(record[field] for field in fields)
            self.assertEqual(observed, self.EXPECTED[record["caso"], record["cenario"]], record)

    def test_radius_returns_the_dynamic_vlan_attributes(self) -> None:
        model = RadiusModel({"a": 10})
        accepted = model.authenticate(principal="a", port=1, source_mac="02:00:00:00:00:01", now_ns=1, credential_valid=True)
        self.assertEqual(
            accepted["radius_attributes"],
            {"Tunnel-Type": "VLAN", "Tunnel-Medium-Type": "IEEE-802", "Tunnel-Private-Group-ID": "10"},
        )


if __name__ == "__main__":
    unittest.main()
