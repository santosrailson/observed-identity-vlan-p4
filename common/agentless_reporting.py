"""Relatórios estatísticos reproduzíveis do C3-agentless.

Os gráficos não misturam as métricas de reentrada/fast path com decisões de
contenção. E13 e E14 são apresentados como latência operacional; E15--E17
são evidências de segurança com taxas de bloqueio, quarentena e aceitação
residual explicitamente separadas.
"""

from __future__ import annotations

import csv
import hashlib
import json
import math
import os
import random
import shutil
import tempfile
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from statistics import mean, median, stdev
from typing import Iterable, Mapping, Sequence

# Em ambientes macOS com home protegido, evita que Matplotlib tente gravar em
# ~/.matplotlib ou no cache global de fontes. Valores fornecidos pelo operador
# continuam tendo precedência.
_PLOT_CACHE = Path(tempfile.gettempdir()) / "c3-agentless-matplotlib"
_PLOT_CACHE.mkdir(parents=True, exist_ok=True)
os.environ.setdefault("MPLCONFIGDIR", str(_PLOT_CACHE / "matplotlib"))
os.environ.setdefault("XDG_CACHE_HOME", str(_PLOT_CACHE / "cache"))

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCENARIO = "C3-agentless"
PROJECT_TITLE = "Segmentação de VLANs por identidade observada em P4"
ORDER = ("E13", "E14", "E15", "E16", "E17")
LABELS = {
    "E13": "E13 · Reentrada",
    "E14": "E14 · Fast path",
    "E15": "E15 · Duplicidade",
    "E16": "E16 · Desconhecido",
    "E17": "E17 · Clone sequencial",
}
OUTCOMES = {
    "E13": "reentrada aceita e lease reinstalada",
    "E14": "lookup por (porta, MAC) aceito",
    "E15": "duas portas bloqueadas até revisão",
    "E16": "quarentena recomendada (VLAN 999)",
    "E17": "aceitação residual declarada",
}
PALETTE = {
    "ink": "#102A43",
    "muted": "#52616B",
    "line": "#D9E2EC",
    "teal": "#007C83",
    "blue": "#2C5282",
    "green": "#1F8A5B",
    "amber": "#B7791F",
    "red": "#C53030",
    "soft": "#F5F7FA",
}


@dataclass(frozen=True)
class ReportArtifacts:
    descriptive_csv: Path
    dissertation_csv: Path
    dissertation_markdown: Path
    formulas_markdown: Path
    manifest_json: Path
    latency_png: Path
    security_png: Path
    table_png: Path
    published: tuple[Path, ...] = ()

    @property
    def figures(self) -> tuple[Path, Path, Path]:
        return (self.latency_png, self.security_png, self.table_png)


def _percentile(values: Sequence[float], percentile: float) -> float:
    ordered = sorted(float(value) for value in values)
    if not ordered:
        raise ValueError("não há valores para percentil")
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * float(percentile) / 100.0
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    fraction = position - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


def _bootstrap_mean_ci(values: Sequence[float], *, seed_material: str, resamples: int = 4000) -> tuple[float, float]:
    if not values:
        return math.nan, math.nan
    if len(values) == 1:
        return float(values[0]), float(values[0])
    seed = int(hashlib.sha256(seed_material.encode("utf-8")).hexdigest()[:16], 16)
    rng = random.Random(seed)
    size = len(values)
    estimates = sorted(mean(values[rng.randrange(size)] for _ in range(size)) for _ in range(resamples))
    return _percentile(estimates, 2.5), _percentile(estimates, 97.5)


def _rate(rows: Sequence[Mapping[str, object]], field: str) -> float:
    return sum(bool(row.get(field)) for row in rows) / len(rows) if rows else 0.0


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1_048_576), b""):
            digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


def load_records(path: Path) -> list[dict[str, object]]:
    """Carrega somente registros C3-agentless e valida o contrato mínimo."""

    source_path = Path(path)
    if not source_path.is_file():
        raise FileNotFoundError(f"JSONL não encontrado: {source_path}")
    rows: list[dict[str, object]] = []
    with source_path.open(encoding="utf-8") as source:
        for line_no, line in enumerate(source, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{source_path}:{line_no}: JSON inválido") from exc
            if not isinstance(row, dict):
                raise ValueError(f"{source_path}:{line_no}: registro deve ser objeto")
            required = ("scenario", "experiment", "block_id", "metric_ms", "success", "blocked", "false_acceptance")
            missing = [field for field in required if field not in row]
            if missing:
                raise ValueError(f"{source_path}:{line_no}: campos ausentes {missing}")
            if row["scenario"] != SCENARIO:
                raise ValueError(f"{source_path}:{line_no}: cenário inesperado {row['scenario']}")
            if str(row["experiment"]) not in ORDER:
                raise ValueError(f"{source_path}:{line_no}: experimento agentless desconhecido")
            value = float(row["metric_ms"])
            if not math.isfinite(value) or value < 0:
                raise ValueError(f"{source_path}:{line_no}: metric_ms inválido")
            rows.append(row)
    if not rows:
        raise ValueError(f"{source_path}: não há registros")
    return rows


def summarize(records: Iterable[Mapping[str, object]]) -> list[dict[str, object]]:
    grouped: dict[str, list[Mapping[str, object]]] = defaultdict(list)
    for row in records:
        grouped[str(row["experiment"])].append(row)
    summaries: list[dict[str, object]] = []
    for experiment in ORDER:
        rows = grouped.get(experiment, [])
        if not rows:
            continue
        values = [float(row["metric_ms"]) for row in rows]
        low, high = _bootstrap_mean_ci(values, seed_material=f"{experiment}:{len(values)}")
        first = rows[0]
        summaries.append(
            {
                "experiment": experiment,
                "variant": str(first.get("variant", "")),
                "event": str(first.get("event", "")),
                "metric_name": str(first.get("metric_name", "")),
                "measurement_mode": str(first.get("measurement_mode", "")),
                "n": len(values),
                "blocks": len({int(row["block_id"]) for row in rows}),
                "mean_ms": mean(values),
                "stddev_ms": stdev(values) if len(values) > 1 else 0.0,
                "min_ms": min(values),
                "p05_ms": _percentile(values, 5),
                "p25_ms": _percentile(values, 25),
                "median_ms": median(values),
                "p75_ms": _percentile(values, 75),
                "p90_ms": _percentile(values, 90),
                "p95_ms": _percentile(values, 95),
                "p99_ms": _percentile(values, 99),
                "max_ms": max(values),
                "iqr_ms": _percentile(values, 75) - _percentile(values, 25),
                "mean_ci95_low_ms": low,
                "mean_ci95_high_ms": high,
                "success_rate": _rate(rows, "success"),
                "segment_correct_rate": _rate(rows, "segment_correct"),
                "blocked_rate": _rate(rows, "blocked"),
                "false_acceptance_rate": _rate(rows, "false_acceptance"),
                "outcome": OUTCOMES[experiment],
            }
        )
    return summaries


def _write_csv(path: Path, rows: Sequence[Mapping[str, object]], headers: Sequence[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(
            output,
            fieldnames=list(headers),
            extrasaction="ignore",
            lineterminator="\n",
        )
        writer.writeheader()
        writer.writerows(rows)


def _format_rate(value: float) -> str:
    return f"{100.0 * value:.1f}%"


def _write_dissertation_markdown(path: Path, summaries: Sequence[Mapping[str, object]]) -> None:
    lines = [
        f"# Tabela de resultados — {PROJECT_TITLE}",
        "",
        "Os tempos são resultados do modelo de referência com relógio monotônico virtual; não representam benchmark de ASIC ou hardware de produção.",
        "",
        "| Experimento | Métrica | n | Média ± DP (ms) | Mediana (ms) | P95 (ms) | Resultado |",
        "| --- | --- | ---: | ---: | ---: | ---: | --- |",
    ]
    for row in summaries:
        result = (
            _format_rate(float(row["false_acceptance_rate"])) + " falsa aceitação residual"
            if float(row["false_acceptance_rate"]) > 0
            else _format_rate(float(row["blocked_rate"])) + " bloqueado"
            if float(row["blocked_rate"]) > 0
            else _format_rate(float(row["success_rate"])) + " sucesso"
        )
        lines.append(
            "| {experiment} | {metric_name} | {n} | {mean_ms:.3f} ± {stddev_ms:.3f} | {median_ms:.3f} | {p95_ms:.3f} | {result} |".format(
                result=result,
                **row,
            )
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _write_formulas(path: Path) -> None:
    path.write_text(
        "# Fórmulas estatísticas — " + PROJECT_TITLE + """

Para uma amostra temporal \(x_1, \ldots, x_n\):

- Média: \(\\bar{x}=\\frac{1}{n}\\sum_{i=1}^{n}x_i\).
- Desvio-padrão amostral: \(s=\\sqrt{\\frac{1}{n-1}\\sum_{i=1}^{n}(x_i-\\bar{x})^2}\).
- Percentil \(P_p\): interpolação linear sobre os valores ordenados; são reportados P5, P25, P50, P75, P90, P95 e P99.
- Intervalo interquartil: \(IQR=P_{75}-P_{25}\).
- ECDF: \(F_n(x)=\\frac{1}{n}\\sum_{i=1}^{n}\\mathbb{1}(x_i\\leq x)\).
- Taxa de bloqueio: \(R_b=\\frac{N_{bloqueado}}{N}\); taxa de falsa aceitação: \(R_{FA}=\\frac{N_{falsa\\ aceitação}}{N}\).

O IC de 95% da média usa bootstrap percentil com 4.000 reamostragens determinísticas. E13 e E14 são métricas operacionais distintas; E15--E17 são decisões de contenção/risco e não são submetidos a teste de hipótese pareado com E13/E14.
""",
        encoding="utf-8",
    )


def _style_axis(axis: plt.Axes) -> None:
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    axis.grid(axis="y", color=PALETTE["line"], linewidth=0.8, alpha=0.85)
    axis.set_axisbelow(True)


def _operational_values(records: Iterable[Mapping[str, object]]) -> dict[str, list[tuple[int, float]]]:
    grouped: dict[str, list[tuple[int, float]]] = defaultdict(list)
    for row in records:
        experiment = str(row["experiment"])
        if experiment in {"E13", "E14"} and bool(row.get("success")):
            grouped[experiment].append((int(row["block_id"]), float(row["metric_ms"])))
    return {key: sorted(value) for key, value in grouped.items()}


def _plot_latency(path: Path, records: Sequence[Mapping[str, object]], summaries: Sequence[Mapping[str, object]]) -> None:
    data = _operational_values(records)
    ordered = [experiment for experiment in ("E13", "E14") if experiment in data]
    figure, axes = plt.subplots(2, 2, figsize=(13.5, 8.8))
    figure.subplots_adjust(left=0.065, right=0.985, top=0.86, bottom=0.13, hspace=0.34, wspace=0.08)
    figure.patch.set_facecolor("white")
    colors = {"E13": PALETTE["teal"], "E14": PALETTE["blue"]}

    ecdf_axis = axes[0, 0]
    for experiment in ordered:
        values = sorted(value for _, value in data[experiment])
        y = [(index + 1) / len(values) for index in range(len(values))]
        ecdf_axis.step(values, y, where="post", label=LABELS[experiment], color=colors[experiment], linewidth=2.3)
    ecdf_axis.set_title("ECDF de latência operacional", color=PALETTE["ink"], fontweight="bold")
    ecdf_axis.set_xlabel("Tempo (ms)")
    ecdf_axis.set_ylabel("Frequência acumulada")
    ecdf_axis.legend(frameon=False, loc="lower right")
    _style_axis(ecdf_axis)

    box_axis = axes[0, 1]
    box_values = [[value for _, value in data[experiment]] for experiment in ordered]
    box = box_axis.boxplot(box_values, patch_artist=True, tick_labels=[LABELS[item] for item in ordered], medianprops={"color": "white", "linewidth": 2})
    for patch, experiment in zip(box["boxes"], ordered):
        patch.set(facecolor=colors[experiment], alpha=0.88)
    box_axis.set_title("Boxplot: dispersão por mecanismo", color=PALETTE["ink"], fontweight="bold")
    box_axis.set_ylabel("Tempo (ms)")
    _style_axis(box_axis)

    bar_axis = axes[1, 0]
    summaries_by_experiment = {str(item["experiment"]): item for item in summaries}
    positions = list(range(len(ordered)))
    width = 0.24
    mean_values = [float(summaries_by_experiment[item]["mean_ms"]) for item in ordered]
    median_values = [float(summaries_by_experiment[item]["median_ms"]) for item in ordered]
    p95_values = [float(summaries_by_experiment[item]["p95_ms"]) for item in ordered]
    bar_axis.bar([position - width for position in positions], mean_values, width, label="Média", color=PALETTE["teal"])
    bar_axis.bar(positions, median_values, width, label="Mediana", color=PALETTE["blue"])
    bar_axis.bar([position + width for position in positions], p95_values, width, label="P95", color=PALETTE["amber"])
    bar_axis.set_xticks(positions, [LABELS[item] for item in ordered])
    bar_axis.set_title("Média, mediana e P95", color=PALETTE["ink"], fontweight="bold")
    bar_axis.set_ylabel("Tempo (ms)")
    bar_axis.legend(frameon=False)
    _style_axis(bar_axis)

    line_axis = axes[1, 1]
    for experiment in ordered:
        blocks = [block for block, _ in data[experiment]]
        values = [value for _, value in data[experiment]]
        line_axis.plot(blocks, values, marker="o", markersize=3.8, linewidth=1.6, label=LABELS[experiment], color=colors[experiment])
    line_axis.set_title("Série por bloco", color=PALETTE["ink"], fontweight="bold")
    line_axis.set_xlabel("Bloco")
    line_axis.set_ylabel("Tempo (ms)")
    line_axis.legend(frameon=False)
    _style_axis(line_axis)

    figure.suptitle(
        f"{PROJECT_TITLE}\nEstatísticas de disponibilidade",
        color=PALETTE["ink"],
        fontsize=15,
        fontweight="bold",
    )
    figure.text(0.5, 0.025, "E13 e E14 são apresentados separadamente: reentrada inclui classificação e instalação; fast path mede a lease P4 já ativa.", ha="center", color=PALETTE["muted"], fontsize=9)
    figure.savefig(path, dpi=200, bbox_inches="tight")
    plt.close(figure)


def _plot_security(path: Path, summaries: Sequence[Mapping[str, object]]) -> None:
    by_experiment = {str(row["experiment"]): row for row in summaries}
    rows = [by_experiment[item] for item in ORDER if item in by_experiment]
    labels = [LABELS[str(row["experiment"])] for row in rows]
    success = [100 * float(row["success_rate"]) for row in rows]
    blocked = [100 * float(row["blocked_rate"]) for row in rows]
    false_acceptance = [100 * float(row["false_acceptance_rate"]) for row in rows]
    positions = list(range(len(rows)))

    figure, axis = plt.subplots(figsize=(13.5, 7.2))
    figure.subplots_adjust(left=0.16, right=0.72, top=0.78, bottom=0.16)
    figure.patch.set_facecolor("white")
    axis.barh(positions, success, color=PALETTE["green"], label="Operação aceita")
    axis.barh(positions, blocked, left=success, color=PALETTE["blue"], label="Bloqueado / quarentena")
    axis.barh(positions, false_acceptance, left=[success[i] + blocked[i] for i in positions], color=PALETTE["red"], label="Falsa aceitação residual")
    axis.set_yticks(positions, labels)
    axis.set_xlim(0, 100)
    axis.set_xlabel("Taxa por experimento (%)")
    figure.suptitle(PROJECT_TITLE, color=PALETTE["ink"], fontsize=15, fontweight="bold")
    axis.set_title("Resultado de segurança e contenção", color=PALETTE["ink"], fontweight="bold", pad=12)
    axis.legend(ncol=3, loc="upper center", bbox_to_anchor=(0.5, 1.15), frameon=False)
    axis.grid(axis="x", color=PALETTE["line"], linewidth=0.8)
    axis.set_axisbelow(True)
    for index, row in enumerate(rows):
        axis.text(101, index, OUTCOMES[str(row["experiment"])], va="center", fontsize=8.6, color=PALETTE["muted"], clip_on=False)
    figure.text(0.5, 0.03, "E17 não é tratado como sucesso de segurança: ele explicita a limitação de um clone que reproduz todos os sinais após link-down.", ha="center", color=PALETTE["muted"], fontsize=9)
    figure.savefig(path, dpi=200, bbox_inches="tight")
    plt.close(figure)


def _plot_table(path: Path, summaries: Sequence[Mapping[str, object]]) -> None:
    table_rows = []
    for row in summaries:
        status = (
            f"FA residual {_format_rate(float(row['false_acceptance_rate']))}"
            if float(row["false_acceptance_rate"]) > 0
            else f"bloqueio {_format_rate(float(row['blocked_rate']))}"
            if float(row["blocked_rate"]) > 0
            else f"sucesso {_format_rate(float(row['success_rate']))}"
        )
        table_rows.append(
            [
                str(row["experiment"]),
                str(row["metric_name"]),
                str(row["n"]),
                f"{float(row['mean_ms']):.3f} ± {float(row['stddev_ms']):.3f}",
                f"{float(row['median_ms']):.3f}",
                f"{float(row['p95_ms']):.3f}",
                status,
            ]
        )
    figure, axis = plt.subplots(figsize=(14.2, 4.9), constrained_layout=True)
    axis.axis("off")
    table = axis.table(
        cellText=table_rows,
        colLabels=["Experimento", "Métrica", "n", "Média ± DP (ms)", "Mediana", "P95", "Resultado"],
        cellLoc="center",
        colLoc="center",
        loc="center",
        colWidths=[0.10, 0.20, 0.06, 0.18, 0.11, 0.10, 0.25],
    )
    table.auto_set_font_size(False)
    table.set_fontsize(8.7)
    table.scale(1, 1.8)
    for (row_index, _), cell in table.get_celld().items():
        if row_index == 0:
            cell.set_facecolor(PALETTE["ink"])
            cell.get_text().set_color("white")
            cell.get_text().set_fontweight("bold")
        else:
            experiment = table_rows[row_index - 1][0]
            cell.set_facecolor("#F8FAFC" if row_index % 2 else "#EAF3F4")
            if experiment == "E17":
                cell.set_facecolor("#FDE8E7")
    figure.suptitle(
        f"{PROJECT_TITLE}\nTabela de resultados estatísticos",
        color=PALETTE["ink"],
        fontsize=13,
        fontweight="bold",
    )
    figure.text(0.5, 0.04, "Fonte: coleta de referência reproduzível; use os CSVs para valores numéricos e tabelas no texto acadêmico.", ha="center", color=PALETTE["muted"], fontsize=8.7)
    figure.savefig(path, dpi=220, bbox_inches="tight")
    plt.close(figure)


def generate_report(input_path: Path, *, output_dir: Path, publish_dir: Path | None = None) -> ReportArtifacts:
    """Materializa CSV, fórmulas e três figuras a partir de uma coleta JSONL."""

    records = load_records(input_path)
    summaries = summarize(records)
    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)
    descriptive_csv = destination / "estatisticas_descritivas.csv"
    dissertation_csv = destination / "tabela_dissertacao.csv"
    dissertation_markdown = destination / "tabela_dissertacao.md"
    formulas_markdown = destination / "formulas_estatisticas.md"
    manifest_json = destination / "manifesto_analise.json"
    latency_png = destination / "latencia_operacional.png"
    security_png = destination / "seguranca_contencao.png"
    table_png = destination / "tabela_resultados.png"

    headers = (
        "experiment", "variant", "event", "metric_name", "measurement_mode", "n", "blocks",
        "mean_ms", "stddev_ms", "min_ms", "p05_ms", "p25_ms", "median_ms", "p75_ms",
        "p90_ms", "p95_ms", "p99_ms", "max_ms", "iqr_ms", "mean_ci95_low_ms",
        "mean_ci95_high_ms", "success_rate", "segment_correct_rate", "blocked_rate",
        "false_acceptance_rate", "outcome",
    )
    normalized = [
        {
            key: round(float(value), 6) if isinstance(value, float) else value
            for key, value in summary.items()
        }
        for summary in summaries
    ]
    _write_csv(descriptive_csv, normalized, headers)
    _write_csv(
        dissertation_csv,
        normalized,
        ("experiment", "metric_name", "n", "mean_ms", "stddev_ms", "median_ms", "p95_ms", "success_rate", "blocked_rate", "false_acceptance_rate", "outcome"),
    )
    _write_dissertation_markdown(dissertation_markdown, normalized)
    _write_formulas(formulas_markdown)
    _plot_latency(latency_png, records, normalized)
    _plot_security(security_png, normalized)
    _plot_table(table_png, normalized)
    manifest = {
        "project": SCENARIO,
        "input": str(input_path),
        "input_sha256": _sha256(input_path),
        "record_count": len(records),
        "experiments": [row["experiment"] for row in normalized],
        "artifacts": [str(path) for path in (descriptive_csv, dissertation_csv, dissertation_markdown, formulas_markdown, latency_png, security_png, table_png)],
    }
    manifest_json.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    published: list[Path] = []
    if publish_dir is not None:
        target = Path(publish_dir)
        target.mkdir(parents=True, exist_ok=True)
        for artifact in (descriptive_csv, dissertation_csv, dissertation_markdown, formulas_markdown, manifest_json, latency_png, security_png, table_png):
            target_path = target / artifact.name
            shutil.copy2(artifact, target_path)
            published.append(target_path)
    return ReportArtifacts(
        descriptive_csv=descriptive_csv,
        dissertation_csv=dissertation_csv,
        dissertation_markdown=dissertation_markdown,
        formulas_markdown=formulas_markdown,
        manifest_json=manifest_json,
        latency_png=latency_png,
        security_png=security_png,
        table_png=table_png,
        published=tuple(published),
    )
