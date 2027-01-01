#!/usr/bin/env python3
"""Gera as tabelas e os gráficos em ``resultados/`` a partir dos registros.

O modelo de eventos aparece somente em contagens e desfechos. Os tempos e a
comparação com o 802.1X/RADIUS vêm do BMv2, onde foram medidos.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from avaliacao import eventos  # noqa: E402
from avaliacao.registros import RESULTS, read_csv, write_csv  # noqa: E402

OBSERVED, MAB, RADIUS = "Identidade observada", "MAB com profiling", "802.1X/RADIUS"
MOVED, DENIED = f"{MAB}, sessão movida", f"{MAB}, porta nova recusada"
REQUIREMENTS = {OBSERVED: "nada", MAB: "nada", MOVED: "nada", DENIED: "nada", RADIUS: "suplicante e credencial"}
# evento, caso de cada cenário, medida comum a todos, ações humanas no evento
COMPARISON = (
    ("Reentrada", ((OBSERVED, "C01"), (MAB, "M01"), (RADIUS, "R01")), "readmissao_ms", 0),
    ("Clone simultâneo", ((OBSERVED, "C04"), (MOVED, "M04"), (DENIED, "M06"), (RADIUS, "R04")), None, 0),
    ("Clone sequencial", ((OBSERVED, "C05"), (MOVED, "M05"), (DENIED, "M07"), (RADIUS, "R05")), "readmissao_do_legitimo_ms", 0),
    ("Revogação", ((OBSERVED, "C03"), (MAB, "M03"), (RADIUS, "R03")), "retirada_ms", 1),
)
OUTCOMES = {
    "C01": "Autorizado na porta nova",
    "M01": "Autorizado na porta nova",
    "R01": "Autorizado na porta nova",
    "C04": "Clone recusado; legítimo mantém o acesso",
    "M04": "Clone aceito com acesso completo; legítimo perde o acesso",
    "M06": "Clone recusado; legítimo mantém o acesso",
    "R04": "Clone recusado; legítimo mantém o acesso",
    "C05": "Clone aceito só no destino essencial, até o legítimo voltar à porta habitual",
    "M05": "Clone aceito com acesso completo; legítimo volta, mas perde o acesso quando o clone insiste",
    "M07": "Clone aceito com acesso completo; legítimo é recusado ao voltar",
    "R05": "Clone recusado; legítimo volta a ter acesso",
    "C03": "Acesso retirado",
    "M03": "Acesso retirado",
    "R03": "Acesso retirado",
}
CHART_ROWS = (
    ("Retirada após a\nqueda do enlace", "retirada_ms", ("C01", "M01", "R01")),
    ("Acesso na\nporta nova", "readmissao_ms", ("C01", "M01", "R01")),
    ("Retirada após\na revogação", "retirada_ms", ("C03", "M03", "R03")),
    ("Volta do legítimo\nà porta habitual", "readmissao_do_legitimo_ms", ("C05", "M05", "R05")),
)
# caso do ciclo de vida, medida, evento que inicia a contagem
REMOVALS = (
    ("C01", "retirada_ms", "Queda do enlace"),
    ("C02", "retirada_ms", "Expiração"),
    ("C03", "retirada_ms", "Revogação"),
    ("C05", "retirada_ms", "Volta do legítimo"),
    ("C06", "retirada_ms", "Clone, sem histórico"),
)
MEASURES = {
    "retirada_ms": "retirada",
    "recusa_ms": "recusa",
    "decisao_ms": "resposta da controladora",
    "readmissao_ms": "readmissão",
    "readmissao_do_legitimo_ms": "readmissão do legítimo",
    "admissao_do_clone_ms": "admissão do clone",
    "recusa_do_clone_apos_retorno_ms": "recusa do clone após o retorno",
    "acesso_essencial_ms": "acesso ao destino essencial",
    "confirmacao_da_liberacao_ms": "liberação confirmada",
    "acesso_completo_ms": "acesso completo após a liberação",
    "aviso_ms": "aviso ao operador",
    "admissao_apos_aprovacao_ms": "acesso após a aprovação",
    "readmissao_em_outra_porta_ms": "acesso em outra porta, sem nova aprovação",
}
PROBES = {
    "sondas_aceitas_na_porta_antiga": "porta antiga",
    "sondas_aceitas_na_porta_nova_antes_da_lease": "porta nova antes da lease",
    "sondas_aceitas_do_clone": "clone",
    "sondas_aceitas_do_legitimo": "legítimo durante a tentativa",
    "sondas_do_clone_aceitas_no_outro_destino": "clone, em outro destino",
    "sondas_aceitas_no_outro_destino_antes": "outro destino antes da liberação",
    "sondas_aceitas_no_essencial": "destino essencial",
    "sondas_aceitas_antes_da_aprovacao": "antes da aprovação",
    "sondas_aceitas_do_clone_apos_retorno": "clone, depois da volta do legítimo",
}
SENT = {
    "sondas_aceitas_na_porta_antiga": "sondas_enviadas_pela_porta_antiga",
    "sondas_aceitas_do_legitimo": "sondas_enviadas_pelo_legitimo",
    "sondas_aceitas_no_outro_destino_antes": "sondas_enviadas_ao_outro_destino_antes",
    "sondas_aceitas_no_essencial": "sondas_enviadas_ao_essencial",
    "sondas_aceitas_antes_da_aprovacao": "sondas_enviadas_antes_da_aprovacao",
}
BLUE, PURPLE, ORANGE = "#257de0", "#7b2d8b", "#f47230"
INK, MUTED, GRID = "#191919", "#666666", "#e4e4e4"


def number(value: float) -> str:
    return f"{value:.2f}".replace(".", ",")


def markdown(header: Sequence[str], rows: Sequence[Sequence[object]]) -> str:
    lines = [header, ["---"] * len(header), *rows]
    return "\n".join("| " + " | ".join(str(cell) for cell in line) + " |" for line in lines)


def constant(rows: Sequence[Mapping[str, str]], field: str) -> str:
    """Valor de um campo que precisa ser igual em todos os blocos."""

    values = {row[field] for row in rows}
    if len(values) != 1:
        raise ValueError(f"{field} variou entre os blocos: {sorted(values)}")
    return values.pop()


def events_table(records: Sequence[Mapping[str, str]]) -> list[dict[str, object]]:
    table = []
    for case, (name, _, _) in eventos.CASES.items():
        rows = [row for row in records if row["caso"] == case]
        table.append(
            {
                "caso": case,
                "nome": name,
                "decisao": constant(rows, "decisao"),
                "portas_autorizadas": constant(rows, "portas_autorizadas"),
                "acesso": constant(rows, "acesso"),
                "historico": constant(rows, "historico"),
                "falsas_aceitacoes": sum(int(row["falsa_aceitacao"]) for row in rows),
                "blocos": len(rows),
            }
        )
    return table


def _count(values: Sequence[int]) -> str:
    if len(values) == 1:
        return str(values[0])
    return f"{values[0]} {'ou' if values[-1] - values[0] == 1 else 'a'} {values[-1]}"


def comparison_table(lifecycle: Mapping[str, object]) -> list[dict[str, object]]:
    """Os quatro eventos medidos nos três cenários, no mesmo switch."""

    table = []
    for event, cases, measure, actions in COMPARISON:
        for scenario, case in cases:
            data = lifecycle["casos"][case]
            if data["conforme_previsto"] != data["n"]:
                raise ValueError(f"{case} teve repetições fora do previsto")
            timing = data.get(measure) if measure else None
            table.append(
                {
                    "evento": event,
                    "cenario": scenario,
                    "caso": case,
                    "exige_no_dispositivo": REQUIREMENTS[scenario],
                    "mensagens_eapol": _count(data.get("mensagens_eapol", [0])),
                    "mensagens_radius": _count(data.get("mensagens_radius", [0])),
                    "acoes_humanas": actions,
                    "medida": MEASURES[measure] if timing else "",
                    "mediana_ms": number(timing["p50"]) if timing else "",
                    "p95_ms": number(timing["p95"]) if timing else "",
                    "resultado": OUTCOMES[case],
                    "repeticoes": data["n"],
                }
            )
    return table


def _style():
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans", "font.size": 10, "text.color": INK, "axes.labelcolor": MUTED,
            "xtick.color": MUTED, "ytick.color": INK, "axes.edgecolor": GRID, "axes.grid": True, "axes.axisbelow": True,
            "grid.color": GRID, "grid.linewidth": 0.8, "axes.spines.top": False, "axes.spines.right": False,
            "axes.spines.left": False, "ytick.major.size": 0, "savefig.dpi": 200, "savefig.facecolor": "white",
        }
    )  # fmt: skip
    return plt


def removal_chart(lifecycle: Mapping[str, object], path: Path) -> None:
    """Um ponto por repetição: do evento à retirada confirmada pelo switch."""

    plt = _style()
    figure, axis = plt.subplots(figsize=(8, 4.2), layout="constrained")
    records = lifecycle["registros"]
    highest = 0.0
    for row, (case, field, label) in enumerate(REMOVALS):
        values = [record[field] for record in records if record["caso"] == case]
        highest = max(highest, *values)
        # Deslocamento fixo por bloco, só para separar pontos próximos.
        offsets = [((index * 7) % 11 - 5) * 0.035 for index in range(len(values))]
        axis.scatter(values, [row + offset for offset in offsets], s=34, color=BLUE, edgecolor="white", linewidth=1)
        median = lifecycle["casos"][case][field]["p50"]
        axis.plot([median, median], [row - 0.3, row + 0.3], color=INK, linewidth=2)
        axis.text(median, row - 0.36, f"mediana {number(median)}", ha="center", va="bottom", fontsize=9)
    axis.set_yticks(range(len(REMOVALS)), [label for *_, label in REMOVALS])
    axis.set_ylim(len(REMOVALS) - 0.5, -0.75)
    axis.set_xlim(0, highest * 1.08)
    axis.grid(axis="y", visible=False)
    axis.set_xlabel("Tempo até a retirada da autorização no switch (ms)")
    axis.set_title(f"Retirada da lease no BMv2, {lifecycle['repeticoes']} repetições por evento", loc="left", fontsize=11)
    path.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(path)
    plt.close(figure)


def comparison_chart(lifecycle: Mapping[str, object], path: Path) -> None:
    """Um ponto por repetição, nos três cenários."""

    plt = _style()
    figure, axis = plt.subplots(figsize=(8, 6), layout="constrained")
    highest = 0.0
    for row, (_, field, cases) in enumerate(CHART_ROWS):
        for shift, case, scenario, color in zip((-0.28, 0, 0.28), cases, (OBSERVED, MAB, RADIUS), (BLUE, PURPLE, ORANGE)):
            values = [record[field] for record in lifecycle["registros"] if record["caso"] == case]
            highest = max(highest, *values)
            offsets = [((index * 7) % 11 - 5) * 0.011 for index in range(len(values))]
            axis.scatter(
                values, [row + shift + offset for offset in offsets], s=30, color=color, edgecolor="white", linewidth=0.8,
                label=scenario if row == 0 else None,
            )  # fmt: skip
            median = lifecycle["casos"][case][field]["p50"]
            axis.plot([median, median], [row + shift - 0.1, row + shift + 0.1], color=INK, linewidth=2)
            axis.text(max(values) + 0.35, row + shift, f"mediana {number(median)}", ha="left", va="center", fontsize=9)
    axis.set_yticks(range(len(CHART_ROWS)), [label for label, *_ in CHART_ROWS])
    axis.set_ylim(len(CHART_ROWS) - 0.5, -0.5)
    axis.set_xlim(0, highest * 1.2)
    axis.grid(axis="y", visible=False)
    axis.set_xlabel("Tempo medido no BMv2 (ms)")
    axis.set_title(f"Os três cenários no mesmo switch, {lifecycle['repeticoes']} repetições por evento", loc="left", fontsize=11)
    figure.legend(*axis.get_legend_handles_labels(), loc="outside lower center", ncols=3, frameon=False)
    path.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(path)
    plt.close(figure)


def _interval(measure: Mapping[str, float]) -> str:
    return f"{number(measure['p50'])} ({number(measure['p95'])})"


def report(
    events: Sequence[Mapping[str, object]],
    functional: Mapping[str, object],
    lifecycle: Mapping[str, object],
) -> str:
    repetitions = functional["repeticoes"]
    cases = lifecycle["casos"]
    stay = lifecycle["permanencia_do_clone"]
    lifecycle_rows = []
    for case, data in cases.items():
        times = "; ".join(f"{name} {_interval(data[key])}" for key, name in MEASURES.items() if key in data)
        accepted = []
        for key, name in PROBES.items():
            if key in data:
                sent = data.get(SENT.get(key, ""))
                accepted.append(f"{name}: {data[key]}" + (f" de {sent}" if sent else ""))
        lifecycle_rows.append((case, data["nome"], f"{data['conforme_previsto']}/{data['n']}", times or "sem retirada", "; ".join(accepted) or "–"))
    sections = [
        "# Resultados",
        "Arquivo gerado por `python3 -m avaliacao.relatorio`. Não editar à mão.",
        "Os códigos dos casos (E01, C01, R01, M01) são explicados em [`avaliacao/README.md`](../avaliacao/README.md).",
        "## BMv2: teste funcional",
        markdown(
            ("Quadro", "Entregas"), [(name, f"{count}/{repetitions}") for name, count in functional["entregas"].items()]
        ),
        markdown(
            ("Quadro que deve ser descartado", "Vazamentos"),
            [(name, f"{count}/{repetitions}") for name, count in functional["vazamentos"].items()],
        ),
        markdown(
            ("Caminho", "P50 (ms)", "P95 (ms)"),
            [(name, number(data["p50"]), number(data["p95"])) for name, data in functional["latencia_ms"].items()],
        ),
        "## BMv2: ciclo de vida da lease",
        "Tempos em ms, mediana e P95 entre parênteses. *Retirada* termina quando o switch confirma a remoção da "
        "entrada. *Recusa* e *readmissão* são vistas pelas sondas, enviadas a cada "
        f"{lifecycle['intervalo_entre_sondas_ms']:.0f} ms. *Conforme previsto* inclui a entrada do clone em C05 "
        "enquanto o legítimo está ausente, que é um limite declarado da proposta, e os clones aceitos pelo MAB. A admissão começa com um "
        "DHCPDISCOVER enviado pelo dispositivo, coletado pelo switch. Em C04, C05, C07, C08 e C13, uma conexão anterior de "
        f"{lifecycle['conexao_anterior_ms']:.0f} ms forma o histórico, com tempo mínimo reduzido de cinco minutos para "
        f"{lifecycle['historico_minimo_ms']} ms. O acesso provisório é reduzido de um dia para {lifecycle['periodo_provisorio_ms']} ms em C08. "
        f"Em C09, o legítimo soma {stay['porta_antiga_ms']:.0f} ms na porta antiga e o clone fica cerca de {stay['porta_nova_ms']:.0f} ms na nova, "
        f"com acesso provisório de {stay['probation_ms']} ms e meia-vida de {stay['half_life_ms']} ms no lugar de sete dias. Conexões, eventos e revogações são gravados em SQLite.",
        markdown(("Caso", "Evento", "Conforme previsto", "Tempos", "Sondas aceitas"), lifecycle_rows),
        f"Em C11, uma porta enviou {cases['C11']['solicitacoes_enviadas'][0]} solicitações DHCP, cada uma com um MAC, em cerca de um segundo. "
        f"O limite do switch deixou passar {_count(cases['C11']['solicitacoes_na_controladora'])}, e a lista de espera parou em "
        f"{_count(cases['C11']['dispositivos_em_espera'])} dispositivos.",
        "![Retirada da lease no BMv2](figuras/retirada_da_lease.png)",
        "## BMv2: comparação com MAB e com 802.1X/RADIUS",
        "Os casos R01, R03, R04 e R05 usam "
        + ", ".join(f"{name} {version}" for name, version in lifecycle["programas_802_1x"].items())
        + ", com EAP-TLS, no mesmo switch e nos mesmos blocos. O clone copia o MAC e o nome do dispositivo, mas não tem "
        "a credencial.",
        "Os casos M01 e M03 a M08 usam MAB com profiling no mesmo FreeRADIUS. É uma versão própria e aberta do mecanismo, não um "
        "produto comercial: o servidor confere o MAC e as opções 55 e 60 do DHCP, os mesmos sinais da identidade observada. Quando o "
        "MAC aparece em outra porta, a sessão é movida ou a porta nova é recusada, as duas configurações comuns em switches. Aqui, o "
        "clone copia o MAC e os sinais. Em C12 e M08, ele copia só o MAC e é recusado.",
        "As mensagens EAPOL e RADIUS foram contadas nas interfaces, e no clone sequencial referem-se à tentativa do clone. Na reentrada e na "
        "volta do legítimo, o tempo começa no DHCPDISCOVER ou no EAPOL-Start do dispositivo e termina na primeira entrega. Na revogação, "
        "começa no pedido à controladora, que inclui a gravação em disco, ou no Disconnect-Request, enviado depois do bloqueio no servidor, "
        "e termina na retirada confirmada.",
        markdown(
            ("Evento", "Cenário", "Exige no dispositivo", "EAPOL", "RADIUS", "Ações humanas", "Tempo (ms)", "Resultado"),
            [
                (
                    row["evento"], row["cenario"], row["exige_no_dispositivo"], row["mensagens_eapol"], row["mensagens_radius"],
                    row["acoes_humanas"], f"{row['mediana_ms']} ({row['p95_ms']})" if row["mediana_ms"] else "–",
                    f"{row['resultado']} ({row['repeticoes']}/{row['repeticoes']})",
                )
                for row in comparison_table(lifecycle)
            ],
        ),  # fmt: skip
        "![Tempos nos três cenários](figuras/comparacao.png)",
        "## Modelo de eventos do motor",
        markdown(
            ("Caso", "Evento", "Decisão", "Portas autorizadas", "Acesso", "Histórico", "Falsa aceitação"),
            [
                (
                    row["caso"], row["nome"], row["decisao"], row["portas_autorizadas"] or "nenhuma",
                    {"full": "completo", "provisional": "provisório"}.get(str(row["acesso"]), "–"),
                    f"`{row['historico']}`" if row["historico"] else "–", f"{row['falsas_aceitacoes']}/{row['blocos']}",
                )
                for row in events
            ],
        ),  # fmt: skip
    ]
    return "\n\n".join(sections) + "\n"


def main() -> int:
    events = events_table(read_csv(RESULTS / "eventos" / "registros.csv"))
    functional, lifecycle = (
        json.loads((RESULTS / "bmv2" / name).read_text(encoding="utf-8")) for name in ("funcional.json", "ciclo_de_vida.json")
    )
    write_csv(RESULTS / "eventos" / "tabela_eventos.csv", events, list(events[0]))
    comparison = comparison_table(lifecycle)
    write_csv(RESULTS / "bmv2" / "tabela_comparacao.csv", comparison, list(comparison[0]))
    removal_chart(lifecycle, RESULTS / "figuras" / "retirada_da_lease.png")
    comparison_chart(lifecycle, RESULTS / "figuras" / "comparacao.png")
    output = RESULTS / "README.md"
    output.write_text(report(events, functional, lifecycle), encoding="utf-8")
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
