#!/usr/bin/env python3
"""Gera as tabelas e os gráficos em ``resultados/`` a partir dos registros.

Os modelos de eventos e de gestão aparecem somente em contagens e desfechos.
Os tempos vêm apenas do BMv2, onde foram medidos.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from avaliacao import eventos, gestao  # noqa: E402
from avaliacao.registros import RESULTS, read_csv, write_csv  # noqa: E402

COUNTS = ("pre_requisitos", "mensagens", "acoes_humanas", "auditoria")
COUNT_NAMES = {
    "pre_requisitos": "Pré-requisitos no dispositivo",
    "mensagens": "Operações de controle",
    "acoes_humanas": "Ações humanas no evento",
    "auditoria": "Registros de auditoria",
}
# caso do ciclo de vida, medida, evento que inicia a contagem
REMOVALS = (
    ("C01", "retirada_ms", "Queda do enlace"),
    ("C02", "retirada_ms", "Expiração"),
    ("C03", "retirada_ms", "Revogação"),
    ("C04", "retirada_ms", "Clone simultâneo"),
)
MEASURES = {
    "retirada_ms": "retirada",
    "recusa_ms": "recusa",
    "readmissao_ms": "readmissão",
    "admissao_do_clone_ms": "admissão do clone",
    "recusa_do_clone_apos_retorno_ms": "recusa do clone após o retorno",
}
PROBES = {
    "sondas_aceitas_na_porta_antiga": "porta antiga",
    "sondas_aceitas_na_porta_nova_antes_da_lease": "porta nova antes da lease",
    "sondas_aceitas_do_clone": "clone",
    "sondas_aceitas_do_legitimo_no_retorno": "legítimo no retorno",
}
BLUE, ORANGE = "#257de0", "#f47230"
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
                "historico": constant(rows, "historico"),
                "falsas_aceitacoes": sum(int(row["falsa_aceitacao"]) for row in rows),
                "blocos": len(rows),
            }
        )
    return table


def management_table(records: Sequence[Mapping[str, str]]) -> list[dict[str, object]]:
    table = []
    for case, name in gestao.CASES.items():
        for scenario in gestao.SCENARIOS:
            rows = [row for row in records if (row["caso"], row["cenario"]) == (case, scenario)]
            table.append(
                {
                    "caso": case,
                    "nome": name,
                    "cenario": scenario,
                    **{field: int(constant(rows, field)) for field in COUNTS},
                    "resultado": constant(rows, "resultado"),
                    "blocos": len(rows),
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
    figure, axis = plt.subplots(figsize=(8, 3.6), layout="constrained")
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


def management_chart(table: Sequence[Mapping[str, object]], path: Path) -> None:
    plt = _style()
    figure, axes = plt.subplots(1, len(COUNTS), figsize=(11, 3.8), sharey=True, sharex=True, layout="constrained")
    cases = list(gestao.CASES)
    for axis, field in zip(axes, COUNTS):
        for shift, scenario, color in ((-0.19, gestao.OBSERVED, BLUE), (0.19, gestao.RADIUS, ORANGE)):
            values = [next(row[field] for row in table if (row["caso"], row["cenario"]) == (case, scenario)) for case in cases]
            axis.barh([index + shift for index in range(len(cases))], values, height=0.34, color=color, label=scenario)
            for index, value in enumerate(values):
                axis.text(value + 0.15, index + shift, str(value), va="center", fontsize=9)
        axis.set_title(COUNT_NAMES[field], loc="left", fontsize=10)
        axis.set_xlim(0, 8)
        axis.set_xticks([])
        axis.grid(visible=False)
        axis.spines["bottom"].set_visible(False)
        axis.axvline(0, color=MUTED, linewidth=0.8)
    axes[0].set_yticks(range(len(cases)), [f"{case} {gestao.CASES[case]}" for case in cases])
    axes[0].invert_yaxis()
    figure.legend(*axes[0].get_legend_handles_labels(), loc="outside lower center", ncols=2, frameon=False)
    path.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(path)
    plt.close(figure)


def _interval(measure: Mapping[str, float]) -> str:
    return f"{number(measure['p50'])} ({number(measure['p95'])})"


def report(
    events: Sequence[Mapping[str, object]],
    management: Sequence[Mapping[str, object]],
    functional: Mapping[str, object],
    lifecycle: Mapping[str, object],
) -> str:
    repetitions = functional["repeticoes"]
    cases = lifecycle["casos"]
    lifecycle_rows = []
    for case, data in cases.items():
        times = "; ".join(f"{name} {_interval(data[key])}" for key, name in MEASURES.items() if key in data)
        accepted = []
        for key, name in PROBES.items():
            if key in data:
                sent = data["sondas_enviadas_pela_porta_antiga"] if key == "sondas_aceitas_na_porta_antiga" else None
                accepted.append(f"{name}: {data[key]}" + (f" de {sent}" if sent else ""))
        lifecycle_rows.append((case, data["nome"], f"{data['conforme_previsto']}/{data['n']}", times or "sem retirada", "; ".join(accepted) or "–"))
    sections = [
        "# Resultados",
        "Arquivo gerado por `python3 -m avaliacao.relatorio`. Não editar à mão.",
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
        f"{lifecycle['intervalo_entre_sondas_ms']:.0f} ms. *Conforme previsto* inclui a falsa aceitação de C05, que é um limite "
        "declarado da proposta.",
        markdown(("Caso", "Evento", "Conforme previsto", "Tempos", "Sondas aceitas"), lifecycle_rows),
        "![Retirada da lease no BMv2](figuras/retirada_da_lease.png)",
        "## Modelo de eventos do motor",
        markdown(
            ("Caso", "Evento", "Decisão", "Portas autorizadas", "Histórico", "Falsa aceitação"),
            [
                (
                    row["caso"], row["nome"], row["decisao"], row["portas_autorizadas"] or "nenhuma",
                    f"`{row['historico']}`" if row["historico"] else "–", f"{row['falsas_aceitacoes']}/{row['blocos']}",
                )
                for row in events
            ],
        ),  # fmt: skip
        "## Modelo de gestão",
        markdown(
            ("Caso", "Cenário", *COUNT_NAMES.values(), "Resultado"),
            [
                (f"{row['caso']} {row['nome']}", row["cenario"], *(row[field] for field in COUNTS), f"{row['resultado']} ({row['blocos']}/{row['blocos']})")
                for row in management
            ],
        ),
        "![Contagens do modelo de gestão](figuras/gestao.png)",
    ]
    return "\n\n".join(sections) + "\n"


def main() -> int:
    events = events_table(read_csv(RESULTS / "eventos" / "registros.csv"))
    management = management_table(read_csv(RESULTS / "gestao" / "registros.csv"))
    functional, lifecycle = (
        json.loads((RESULTS / "bmv2" / name).read_text(encoding="utf-8")) for name in ("funcional.json", "ciclo_de_vida.json")
    )
    write_csv(RESULTS / "eventos" / "tabela_eventos.csv", events, list(events[0]))
    write_csv(RESULTS / "gestao" / "tabela_gestao.csv", management, list(management[0]))
    removal_chart(lifecycle, RESULTS / "figuras" / "retirada_da_lease.png")
    management_chart(management, RESULTS / "figuras" / "gestao.png")
    output = RESULTS / "README.md"
    output.write_text(report(events, management, functional, lifecycle), encoding="utf-8")
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
