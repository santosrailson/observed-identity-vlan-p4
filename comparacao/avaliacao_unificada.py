#!/usr/bin/env python3
"""Avaliação estatística única e legível para as comparações do projeto.

Uma única matriz bloqueada alimenta as seis comparações definidas no README.
Os artefatos da última execução ficam todos no diretório plano resultados:
dados brutos, tabelas CSV/Markdown, fórmulas, manifesto e seis figuras PNG.

O módulo não mistura measurement modes. Uma execução de referência e uma
execução BMv2/P4Runtime devem ser analisadas separadamente.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean, median
from typing import Iterable, Sequence

import matplotlib
import numpy as np
from scipy.stats import rankdata, wilcoxon


matplotlib.use("Agg")
import matplotlib.pyplot as plt


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT_DIR = ROOT / "resultados"

SCENARIO_LABELS = {
    "C1": "C1 · VLAN estática",
    "C2": "C2 · 802.1X/PEAP",
    "C3-v0": "C3-v0 · token",
    "C3-v1": "C3 · identidade criptográfica",
    "C3-agentless": "C3-agentless · zero-touch",
}

PALETTE = {
    "C1": "#B7791F",
    "C2": "#2C5282",
    "C3-v0": "#805AD5",
    "C3-v1": "#007C83",
    "C3-agentless": "#1F8A5B",
    "grid": "#D9E2EC",
    "ink": "#102A43",
    "muted": "#52616B",
}

ARTICLE_COLUMNS = (
    "comparison",
    "comparison_label",
    "side",
    "scenario",
    "scenario_label",
    "experiment",
    "metric_name",
    "measurement_mode",
    "n",
    "n_blocks",
    "mean_ms",
    "mean_ci95_low_ms",
    "mean_ci95_high_ms",
    "std_ms",
    "min_ms",
    "p25_ms",
    "median_ms",
    "p75_ms",
    "p90_ms",
    "p95_ms",
    "p99_ms",
    "max_ms",
    "iqr_ms",
    "success_rate",
    "segment_correct_rate",
    "blocked_rate",
    "false_acceptance_rate",
)


@dataclass(frozen=True)
class Comparison:
    """Uma comparação de mecanismos, sempre extraída dos mesmos blocos."""

    slug: str
    title: str
    left_scenario: str
    left_experiment: str
    right_scenario: str
    right_experiment: str
    inferential: bool
    note: str


# C3, sem sufixo, é a proposta criptográfica principal C3-v1. C1/E1 mede
# recuperação manual; por isso suas duas comparações são explicitamente
# descritivas, apesar de preservarem os valores por bloco no relatório.
COMPARISONS: tuple[Comparison, ...] = (
    Comparison(
        "c1_vs_c2",
        "C1 vs. C2",
        "C1",
        "E1",
        "C2",
        "E2",
        False,
        "C1 registra recuperação operacional manual; a comparação é descritiva.",
    ),
    Comparison(
        "c1_vs_c3",
        "C1 vs. C3",
        "C1",
        "E1",
        "C3-v1",
        "E6",
        False,
        "C1 registra recuperação operacional manual; a comparação é descritiva.",
    ),
    Comparison(
        "c2_vs_c3",
        "C2 vs. C3",
        "C2",
        "E2",
        "C3-v1",
        "E6",
        True,
        "PEAP e reattach criptográfico são comparados por bloco na métrica temporal registrada.",
    ),
    Comparison(
        "c3_v0_vs_c3_v1",
        "C3-v0 vs. C3-v1",
        "C3-v0",
        "E8",
        "C3-v1",
        "E6",
        True,
        "Ablação do token reutilizável versus sessão criptográfica.",
    ),
    Comparison(
        "c3_v0_vs_c3_agentless",
        "C3-v0 vs. C3-agentless",
        "C3-v0",
        "E8",
        "C3-agentless",
        "E13",
        True,
        "Token reutilizável versus reattach zero-touch por sinais observáveis.",
    ),
    Comparison(
        "c3_v1_vs_c3_agentless",
        "C3-v1 vs. C3-agentless",
        "C3-v1",
        "E6",
        "C3-agentless",
        "E13",
        True,
        "Sessão criptográfica versus alternativa zero-touch; não equivale suas propriedades de segurança.",
    ),
)


@dataclass(frozen=True)
class EvaluationArtifacts:
    """Caminhos dos artefatos planos produzidos pela avaliação."""

    descriptive_csv: Path
    paired_csv: Path
    article_csv: Path
    article_markdown: Path
    formulas_markdown: Path
    manifest_json: Path
    figures: tuple[Path, ...]


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1_048_576), b""):
            digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


def _source_label(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def _as_metric(row: dict[str, object], source: Path, line_no: int) -> float:
    value = row.get("metric_ms")
    try:
        metric = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{source}:{line_no}: metric_ms não é numérico") from exc
    if not math.isfinite(metric):
        raise ValueError(f"{source}:{line_no}: metric_ms não é finito")
    return metric


def load_rows(input_path: Path) -> list[dict[str, object]]:
    """Carrega uma única matriz JSONL e exige as colunas da avaliação."""

    source = Path(input_path)
    if not source.is_file():
        raise FileNotFoundError(f"coleta não encontrada: {source}")
    rows: list[dict[str, object]] = []
    required = ("block_id", "scenario", "experiment", "metric_name", "metric_ms")
    with source.open(encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip():
                continue
            record = json.loads(line)
            if not isinstance(record, dict):
                raise ValueError(f"{source}:{line_no}: registro deve ser objeto")
            missing = [field for field in required if field not in record]
            if missing:
                raise ValueError(f"{source}:{line_no}: campos ausentes {missing}")
            record = dict(record)
            record["_metric"] = _as_metric(record, source, line_no)
            rows.append(record)
    if not rows:
        raise ValueError(f"{source}: não há métricas para analisar")
    return rows


def _measurement_mode(rows: Iterable[dict[str, object]]) -> str:
    modes = sorted({str(row.get("measurement_mode") or "unknown") for row in rows})
    if len(modes) != 1:
        raise ValueError(
            "a avaliação única não mistura measurement_mode; forneça uma coleta por backend"
        )
    return modes[0]


def _percentile(values: Sequence[float], percentile: float) -> float:
    return float(np.percentile(np.asarray(values, dtype=float), percentile))


def _bootstrap_mean_ci(values: Sequence[float], *, seed_material: str) -> tuple[float, float]:
    data = np.asarray(values, dtype=float)
    if len(data) == 1:
        value = float(data[0])
        return value, value
    seed = int.from_bytes(hashlib.sha256(seed_material.encode("utf-8")).digest()[:8], "big")
    rng = np.random.default_rng(seed)
    samples = data[rng.integers(0, len(data), size=(4_000, len(data)))]
    estimates = samples.mean(axis=1)
    return float(np.percentile(estimates, 2.5)), float(np.percentile(estimates, 97.5))


def _records_for(
    rows: Iterable[dict[str, object]],
    scenario: str,
    experiment: str,
) -> list[dict[str, object]]:
    records = [
        row
        for row in rows
        if str(row["scenario"]) == scenario and str(row["experiment"]) == experiment
    ]
    if not records:
        raise ValueError(f"faltam registros para {scenario}/{experiment}")
    return records


def _summary(
    comparison: Comparison,
    side: str,
    records: Sequence[dict[str, object]],
    measurement_mode: str,
) -> dict[str, object]:
    values = [float(row["_metric"]) for row in records]
    metric_names = sorted({str(row["metric_name"]) for row in records})
    scenario = comparison.left_scenario if side == "A" else comparison.right_scenario
    experiment = comparison.left_experiment if side == "A" else comparison.right_experiment
    ci_low, ci_high = _bootstrap_mean_ci(values, seed_material=f"{comparison.slug}:{side}")
    n = len(values)
    return {
        "comparison": comparison.slug,
        "comparison_label": comparison.title,
        "side": side,
        "scenario": scenario,
        "scenario_label": SCENARIO_LABELS[scenario],
        "experiment": experiment,
        "metric_name": ";".join(metric_names),
        "measurement_mode": measurement_mode,
        "n": n,
        "n_blocks": len({int(row["block_id"]) for row in records}),
        "mean_ms": round(mean(values), 6),
        "std_ms": round(float(np.std(np.asarray(values), ddof=1)), 6) if n > 1 else 0.0,
        "min_ms": round(min(values), 6),
        "p25_ms": round(_percentile(values, 25), 6),
        "median_ms": round(median(values), 6),
        "p75_ms": round(_percentile(values, 75), 6),
        "p90_ms": round(_percentile(values, 90), 6),
        "p95_ms": round(_percentile(values, 95), 6),
        "p99_ms": round(_percentile(values, 99), 6),
        "max_ms": round(max(values), 6),
        "iqr_ms": round(_percentile(values, 75) - _percentile(values, 25), 6),
        "mean_ci95_low_ms": round(ci_low, 6),
        "mean_ci95_high_ms": round(ci_high, 6),
        "success_rate": round(sum(bool(row.get("success")) for row in records) / n, 6),
        "segment_correct_rate": round(sum(bool(row.get("segment_correct")) for row in records) / n, 6),
        "blocked_rate": round(sum(bool(row.get("blocked")) for row in records) / n, 6),
        "false_acceptance_rate": round(
            sum(bool(row.get("false_acceptance")) for row in records) / n, 6
        ),
    }


def _by_block(records: Iterable[dict[str, object]]) -> dict[int, float]:
    grouped: dict[int, list[float]] = defaultdict(list)
    for row in records:
        grouped[int(row["block_id"])].append(float(row["_metric"]))
    return {block: float(median(values)) for block, values in grouped.items()}


def _paired_values(
    left_records: Iterable[dict[str, object]],
    right_records: Iterable[dict[str, object]],
) -> tuple[list[int], list[float], list[float]]:
    left = _by_block(left_records)
    right = _by_block(right_records)
    blocks = sorted(set(left).intersection(right))
    if not blocks:
        raise ValueError("não há blocos pareados para a comparação")
    return blocks, [left[block] for block in blocks], [right[block] for block in blocks]


def _rank_biserial(differences: Sequence[float]) -> float:
    nonzero = np.asarray([value for value in differences if value != 0], dtype=float)
    if not len(nonzero):
        return 0.0
    ranks = rankdata(np.abs(nonzero), method="average")
    return float((ranks[nonzero > 0].sum() - ranks[nonzero < 0].sum()) / ranks.sum())


def _wilcoxon(differences: Sequence[float]) -> tuple[float | None, float]:
    nonzero = [value for value in differences if value != 0]
    if len(nonzero) < 2:
        return None, 1.0
    result = wilcoxon(nonzero, alternative="two-sided", method="auto")
    return float(result.statistic), float(result.pvalue)


def _paired_summary(
    comparison: Comparison,
    left_records: Sequence[dict[str, object]],
    right_records: Sequence[dict[str, object]],
) -> dict[str, object]:
    blocks, left, right = _paired_values(left_records, right_records)
    differences = [left_value - right_value for left_value, right_value in zip(left, right)]
    left_metric = sorted({str(row["metric_name"]) for row in left_records})
    right_metric = sorted({str(row["metric_name"]) for row in right_records})
    comparable = comparison.inferential and left_metric == right_metric
    ci_low, ci_high = _bootstrap_mean_ci(differences, seed_material=f"{comparison.slug}:delta")
    statistic: float | None = None
    p_value: float | None = None
    effect: float | None = None
    scope = "descritiva"
    if comparable:
        statistic, p_value = _wilcoxon(differences)
        effect = _rank_biserial(differences)
        scope = "pareada-inferencial"
    return {
        "comparison": comparison.slug,
        "comparison_label": comparison.title,
        "scenario_a": comparison.left_scenario,
        "label_a": SCENARIO_LABELS[comparison.left_scenario],
        "experiment_a": comparison.left_experiment,
        "metric_name_a": ";".join(left_metric),
        "scenario_b": comparison.right_scenario,
        "label_b": SCENARIO_LABELS[comparison.right_scenario],
        "experiment_b": comparison.right_experiment,
        "metric_name_b": ";".join(right_metric),
        "n_blocks": len(blocks),
        "analysis_scope": scope,
        "mean_delta_a_minus_b_ms": round(mean(differences), 6),
        "median_delta_a_minus_b_ms": round(median(differences), 6),
        "delta_ci95_low_ms": round(ci_low, 6),
        "delta_ci95_high_ms": round(ci_high, 6),
        "wilcoxon_statistic": round(statistic, 6) if statistic is not None else None,
        "p_value": p_value,
        "p_value_holm": None,
        "paired_rank_biserial": round(effect, 6) if effect is not None else None,
        "interpretation": "A mais lento" if mean(differences) > 0 else "A mais rápido ou igual",
        "note": comparison.note,
    }


def _holm(rows: list[dict[str, object]]) -> None:
    candidates = [
        row
        for row in rows
        if row["analysis_scope"] == "pareada-inferencial" and row["p_value"] is not None
    ]
    ordered = sorted(candidates, key=lambda row: float(row["p_value"]))
    running = 0.0
    for index, row in enumerate(ordered):
        adjusted = min(1.0, (len(ordered) - index) * float(row["p_value"]))
        running = max(running, adjusted)
        row["p_value_holm"] = float(f"{running:.12g}")


def _write_csv(
    path: Path,
    rows: Sequence[dict[str, object]],
    *,
    headers: Sequence[str] | None = None,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    fieldnames = list(headers) if headers is not None else sorted({key for row in rows for key in row})
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=fieldnames,
            extrasaction="ignore",
            lineterminator="\n",
        )
        writer.writeheader()
        writer.writerows(rows)


def _format_ms(value: object) -> str:
    return f"{float(value):.3f}".replace(".", ",")


def _format_rate(value: object) -> str:
    return f"{float(value) * 100:.1f}%".replace(".", ",")


def _write_article_markdown(path: Path, descriptive: Sequence[dict[str, object]]) -> None:
    lines = [
        "# Tabela-resumo para o trabalho",
        "",
        "Valores descritivos da última execução. A unidade é milissegundo; C1/E1 é recuperação operacional manual.",
        "",
        "| Comparação | Mecanismo | n | Média | Mediana/P50 | P95 | IQR | Segmentação correta | Bloqueio | Falsa aceitação |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for row in descriptive:
        lines.append(
            "| {comparison_label} | {scenario_label} ({experiment}) | {n} | {mean} | {median} | {p95} | {iqr} | {correct} | {blocked} | {far} |".format(
                comparison_label=row["comparison_label"],
                scenario_label=row["scenario_label"],
                experiment=row["experiment"],
                n=row["n"],
                mean=_format_ms(row["mean_ms"]),
                median=_format_ms(row["median_ms"]),
                p95=_format_ms(row["p95_ms"]),
                iqr=_format_ms(row["iqr_ms"]),
                correct=_format_rate(row["segment_correct_rate"]),
                blocked=_format_rate(row["blocked_rate"]),
                far=_format_rate(row["false_acceptance_rate"]),
            )
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


FORMULAS = r"""# Fórmulas estatísticas

As figuras usam os valores de metric_ms registrados por bloco. Quando os dois
mecanismos possuem a mesma métrica temporal, a comparação usa as diferenças do
mesmo bloco; métricas de natureza diferente ficam apenas na leitura descritiva.

## Estatísticas descritivas

- Média:

  \[
  \bar{x} = \frac{1}{n}\sum_{i=1}^{n}x_i.
  \]

- Mediana/P50: valor central da amostra ordenada. Para um percentil $q$, o
  resultado $P_q$ é o valor abaixo do qual se encontra aproximadamente
  $q\%$ das observações.

- Intervalo interquartil:

  \[
  IQR = P_{75} - P_{25}.
  \]

- Desvio-padrão amostral:

  \[
  s = \sqrt{\frac{\sum_{i=1}^{n}(x_i-\bar{x})^2}{n-1}}.
  \]

## Distribuição acumulada empírica (ECDF)

\[
\widehat{F}_n(x) = \frac{1}{n}\sum_{i=1}^{n}\mathbf{1}\{x_i \leq x\}.
\]

Ela mostra a fração de observações que concluiu até o tempo x. Uma curva mais
à esquerda representa menor tempo registrado.

## Comparação pareada

Para cada bloco $b$, a diferença é:

\[
d_b = A_b - B_b.
\]

A tabela informa média e mediana de $d_b$, além de intervalo bootstrap
percentual de 95% para a média:

\[
[Q_{0,025}(\bar{x}^{*}),\;Q_{0,975}(\bar{x}^{*})],
\]

em que $\bar{x}^{*}$ são médias de 4.000 reamostragens com reposição.

Quando aplicável, o teste é Wilcoxon signed-rank bilateral sobre d_b e o
tamanho de efeito é a correlação rank-biserial pareada. O ajuste de Holm é
feito somente entre as comparações inferenciais desta execução.

## Taxas de resultado

Para uma propriedade booleana $z_i$ — sucesso, segmentação correta, bloqueio
ou falsa aceitação — a taxa reportada é:

\[
\widehat{p}_z = \frac{1}{n}\sum_{i=1}^{n}\mathbf{1}\{z_i = verdadeiro\}.
\]

## Limite de interpretação

C1/E1 mede recuperação operacional manual após porta incompatível. Portanto
C1 versus C2/C3 é uma comparação descritiva de custo operacional, sem p-valor
ou alegação de equivalência de latência automática.
"""


def _needs_log_scale(values: Sequence[float]) -> bool:
    positives = [value for value in values if value > 0]
    return bool(positives) and max(positives) / min(positives) >= 30


def _apply_scale(axis, values: Sequence[float]) -> None:
    if _needs_log_scale(values):
        axis.set_yscale("log")


def _render_pair_figure(
    comparison: Comparison,
    left_records: Sequence[dict[str, object]],
    right_records: Sequence[dict[str, object]],
    paired: dict[str, object],
    destination: Path,
) -> None:
    left_values = [float(row["_metric"]) for row in left_records]
    right_values = [float(row["_metric"]) for row in right_records]
    blocks, left_block_values, right_block_values = _paired_values(left_records, right_records)
    labels = (
        SCENARIO_LABELS[comparison.left_scenario],
        SCENARIO_LABELS[comparison.right_scenario],
    )
    colors = (PALETTE[comparison.left_scenario], PALETTE[comparison.right_scenario])
    all_values = [*left_values, *right_values]
    figure, axes = plt.subplots(2, 2, figsize=(13.6, 9.2), constrained_layout=False)
    figure.patch.set_facecolor("white")

    ecdf_axis = axes[0, 0]
    for values, label, color in zip((left_values, right_values), labels, colors):
        ordered = np.sort(np.asarray(values, dtype=float))
        ecdf_axis.step(
            ordered,
            np.arange(1, len(ordered) + 1) / len(ordered),
            where="post",
            label=label,
            color=color,
            linewidth=2.1,
        )
    if _needs_log_scale(all_values):
        ecdf_axis.set_xscale("log")
    ecdf_axis.set_title("ECDF da métrica registrada", loc="left", fontweight="bold")
    ecdf_axis.set_xlabel("milissegundos")
    ecdf_axis.set_ylabel("F(x)")
    ecdf_axis.set_ylim(0, 1.03)
    ecdf_axis.grid(alpha=0.25, color=PALETTE["grid"])
    ecdf_axis.legend(fontsize=8)

    box_axis = axes[0, 1]
    boxes = box_axis.boxplot(
        (left_values, right_values),
        patch_artist=True,
        tick_labels=labels,
        showmeans=True,
        meanprops={"marker": "D", "markerfacecolor": "white", "markeredgecolor": PALETTE["ink"]},
    )
    for patch, color in zip(boxes["boxes"], colors):
        patch.set_facecolor(color)
        patch.set_alpha(0.70)
        patch.set_edgecolor(color)
    _apply_scale(box_axis, all_values)
    box_axis.set_title("Boxplot por mecanismo", loc="left", fontweight="bold")
    box_axis.set_ylabel("milissegundos")
    box_axis.grid(axis="y", alpha=0.25, color=PALETTE["grid"])
    box_axis.tick_params(axis="x", rotation=12)

    bar_axis = axes[1, 0]
    categories = ("Média", "Mediana", "P95")
    left_summary = (mean(left_values), median(left_values), _percentile(left_values, 95))
    right_summary = (mean(right_values), median(right_values), _percentile(right_values, 95))
    positions = np.arange(len(categories))
    width = 0.36
    left_bars = bar_axis.bar(positions - width / 2, left_summary, width, label=labels[0], color=colors[0])
    right_bars = bar_axis.bar(positions + width / 2, right_summary, width, label=labels[1], color=colors[1])
    _apply_scale(bar_axis, [*left_summary, *right_summary])
    bar_axis.set_xticks(positions, categories)
    bar_axis.set_title("Média, mediana e percentil P95", loc="left", fontweight="bold")
    bar_axis.set_ylabel("milissegundos")
    bar_axis.grid(axis="y", alpha=0.25, color=PALETTE["grid"])
    bar_axis.legend(fontsize=8)
    for bar in [*left_bars, *right_bars]:
        value = bar.get_height()
        bar_axis.annotate(
            f"{value:.2f}",
            (bar.get_x() + bar.get_width() / 2, value),
            xytext=(0, 4),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=7.3,
            rotation=90,
        )

    line_axis = axes[1, 1]
    line_axis.plot(blocks, left_block_values, marker="o", linewidth=1.8, color=colors[0], label=labels[0])
    line_axis.plot(blocks, right_block_values, marker="s", linewidth=1.8, color=colors[1], label=labels[1])
    _apply_scale(line_axis, [*left_block_values, *right_block_values])
    line_axis.set_title("Linha por bloco pareado", loc="left", fontweight="bold")
    line_axis.set_xlabel("bloco")
    line_axis.set_ylabel("milissegundos")
    line_axis.grid(alpha=0.25, color=PALETTE["grid"])
    line_axis.legend(fontsize=8)

    figure.suptitle(comparison.title, x=0.055, y=0.975, ha="left", fontsize=17, color=PALETTE["ink"], fontweight="bold")
    metric_note = f"{comparison.left_experiment} / {comparison.right_experiment} · {paired['n_blocks']} blocos"
    if paired["analysis_scope"] == "pareada-inferencial":
        method = (
            f"Δ média A-B = {float(paired['mean_delta_a_minus_b_ms']):.3f} ms · "
            f"Wilcoxon p(Holm) = {float(paired['p_value_holm']):.4g}"
        )
    else:
        method = "Leitura descritiva: métricas operacionais de natureza diferente."
    figure.text(0.055, 0.936, f"{metric_note} · {comparison.note}", fontsize=8.6, color=PALETTE["muted"])
    figure.text(0.055, 0.014, method, fontsize=8.1, color=PALETTE["muted"])
    figure.subplots_adjust(left=0.075, right=0.975, top=0.88, bottom=0.09, wspace=0.24, hspace=0.32)
    figure.savefig(destination, dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(figure)


def generate_artifacts(
    input_path: Path,
    *,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
) -> EvaluationArtifacts:
    """Gera todas as tabelas, fórmulas e figuras a partir de uma matriz única."""

    source = Path(input_path)
    rows = load_rows(source)
    mode = _measurement_mode(rows)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    descriptive: list[dict[str, object]] = []
    paired_rows: list[dict[str, object]] = []
    figure_jobs: list[tuple[Comparison, list[dict[str, object]], list[dict[str, object]], dict[str, object], Path]] = []

    for comparison in COMPARISONS:
        left_records = _records_for(rows, comparison.left_scenario, comparison.left_experiment)
        right_records = _records_for(rows, comparison.right_scenario, comparison.right_experiment)
        descriptive.append(_summary(comparison, "A", left_records, mode))
        descriptive.append(_summary(comparison, "B", right_records, mode))
        paired = _paired_summary(comparison, left_records, right_records)
        paired_rows.append(paired)
        figure_jobs.append(
            (
                comparison,
                left_records,
                right_records,
                paired,
                output_dir / f"comparacao_{comparison.slug}.png",
            )
        )

    _holm(paired_rows)
    for comparison, left_records, right_records, paired, destination in figure_jobs:
        _render_pair_figure(comparison, left_records, right_records, paired, destination)

    descriptive_csv = output_dir / "estatisticas_descritivas.csv"
    paired_csv = output_dir / "comparacoes_pareadas.csv"
    article_csv = output_dir / "tabela_para_trabalho.csv"
    article_markdown = output_dir / "tabela_para_trabalho.md"
    formulas_markdown = output_dir / "formulas_estatisticas.md"
    manifest_json = output_dir / "manifesto_avaliacao.json"
    _write_csv(descriptive_csv, descriptive)
    _write_csv(paired_csv, paired_rows)
    _write_csv(article_csv, descriptive, headers=ARTICLE_COLUMNS)
    _write_article_markdown(article_markdown, descriptive)
    formulas_markdown.write_text(FORMULAS, encoding="utf-8")
    manifest = {
        "schema_version": "1.2",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "source": _source_label(source),
        "source_sha256": _sha256(source),
        "rows": len(rows),
        "blocks": len({int(row["block_id"]) for row in rows}),
        "measurement_mode": mode,
        "comparisons": [asdict(item) for item in COMPARISONS],
        "statistics": {
            "descriptive": "média, desvio-padrão, mediana/P50, P25, P75, P90, P95, P99, IQR e IC bootstrap 95% da média",
            "ecdf": "F(x) = proporção de observações com metric_ms menor ou igual a x",
            "paired": "diferença A-B no mesmo bloco",
            "inferential": "Wilcoxon signed-rank bilateral e rank-biserial somente onde as métricas temporais são equivalentes",
            "multiplicity": "Holm entre as comparações pareadas inferenciais desta execução",
        },
    }
    manifest_json.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return EvaluationArtifacts(
        descriptive_csv=descriptive_csv,
        paired_csv=paired_csv,
        article_csv=article_csv,
        article_markdown=article_markdown,
        formulas_markdown=formulas_markdown,
        manifest_json=manifest_json,
        figures=tuple(destination for *_, destination in figure_jobs),
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Gera as seis comparações, estatísticas e figuras em um diretório plano"
    )
    parser.add_argument("--input", type=Path, required=True, help="matriz JSONL única")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    args = parser.parse_args(argv)
    artifacts = generate_artifacts(args.input, output_dir=args.output_dir)
    for path in (
        artifacts.descriptive_csv,
        artifacts.paired_csv,
        artifacts.article_csv,
        artifacts.article_markdown,
        artifacts.formulas_markdown,
        artifacts.manifest_json,
        *artifacts.figures,
    ):
        print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
