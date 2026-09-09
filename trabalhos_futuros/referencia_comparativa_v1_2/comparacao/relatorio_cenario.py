#!/usr/bin/env python3
"""Gera um resumo visual, legível e rastreável de uma coleta SDD 1.2.

O ``stats.py`` é o caminho para a análise estatística da matriz completa.
Este módulo resolve outra necessidade: transformar uma coleta parcial, como
``experiments.py --quick``, em uma figura que possa ser apresentada durante a
demonstração ou incluída como evidência metodológica no trabalho acadêmico.

Ele não faz inferência estatística e não mistura métricas de natureza distinta.
Cada linha da tabela preserva o nome da métrica registrada no JSONL, enquanto
os painéis laterais mostram corretude/segurança e P50/P95 apenas como resumo
descritivo da própria célula.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from statistics import median
from typing import Iterable, Sequence

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT_DIR = ROOT / "resultados"
SCHEMA_VERSION = "1.2"

REQUIRED_FIELDS = (
    "schema_version",
    "block_id",
    "scenario",
    "variant",
    "experiment",
    "event",
    "success",
    "segment_correct",
    "blocked",
    "failure_reason",
    "metric_name",
    "metric_ms",
)

SCENARIO_LABELS = {
    "C1": "C1 · VLAN estática por porta",
    "C2": "C2 · 802.1X/PEAP e VLAN dinâmica",
    "C3-v0": "C3-v0 · token reutilizável",
    "C3-v1": "C3-v1 · sessão criptográfica",
    "C3-agentless": "C3-agentless · zero-touch por fingerprint",
}

REPORT_TITLES = {
    frozenset({"C1"}): "C1 · VLAN estática por porta",
    frozenset({"C2"}): "C2 · 802.1X/PEAP com VLAN dinâmica",
    frozenset({"C3-v0", "C3-v1"}): "C3 · Segmentação de VLANs por Identidade Criptográfica em Plano de Dados P4",
    frozenset({"C3-v0"}): "C3-v0 · ablação do token reutilizável",
    frozenset({"C3-v1"}): "C3-v1 · sessão por identidade criptográfica",
    frozenset({"C3-agentless"}): "C3-agentless · segmentação zero-touch por fingerprint",
    frozenset({"C3-v0", "C3-v1", "C3-agentless"}): "C3 · Comparação entre token, identidade criptográfica e zero-touch",
}

VARIANT_LABELS = {
    "port-incompatible": "porta incompatível",
    "port-compatible": "porta compatível",
    "peap": "PEAP",
    "tls-full": "EAP-TLS full",
    "tls-resume": "EAP-TLS resumed",
    "mab": "MAB",
    "mab-clone": "MAB · MAC clonado",
    "secure-reattach": "secure reattach",
    "fast-path": "fast path",
    "fast-token": "token C3-v0",
    "replay": "replay",
    "same-port-session-hijack": "sequestro na mesma porta",
    "secure-reattach-load": "reattach sob carga",
    "fingerprint-reattach": "fingerprint reattach",
    "fingerprint-fast-path": "fingerprint fast path",
    "duplicate-identity": "identidade duplicada",
    "unknown-fingerprint": "fingerprint desconhecido",
    "sequential-clone": "clone sequencial",
}

METRIC_LABELS = {
    "T_segment_ok_ms": "segmentação",
    "operator_recovery_ms": "recuperação manual",
    "security_decision_ms": "decisão de segurança",
}

FAILURE_OUTCOMES = {
    "port_policy_mismatch": "bloqueado pela política",
    "mab_accepts_cloned_mac": "MAC clonado aceito",
    "token_replay_accepted": "replay aceito",
    "challenge_replay_blocked": "replay bloqueado",
    "same_port_session_hijack_with_distinct_mac_accepted": "sessão copiada aceita com MAC divergente",
    "same_port_session_hijack_with_spoofed_mac_accepted": "MAC falsificado aceito (risco residual)",
    "same_port_session_hijack_blocked": "sequestro de sessão bloqueado",
    "challenge_expired": "desafio expirado",
    "challenge_unknown": "desafio desconhecido",
    "challenge_port_mismatch": "porta divergente",
    "session_unknown": "sessão desconhecida",
    "session_port_mismatch": "sessão em porta divergente",
    "duplicate_fingerprint_tag_active_on_multiple_ports": "duas portas bloqueadas",
    "duplicate_source_mac_active_on_multiple_ports": "duas portas bloqueadas",
    "fingerprint_below_threshold": "fingerprint em quarentena",
    "ambiguous_fingerprint": "fingerprint ambíguo\nem quarentena",
    "fingerprint_tag_or_mac_conflict_lockdown": "identidade/MAC bloqueado\naté revisão",
    "sequential_clone_fingerprint_accepted": "clone sequencial aceito\n(risco residual)",
}

PALETTE = {
    "ink": "#102A43",
    "muted": "#52616B",
    "line": "#D9E2EC",
    "soft": "#F5F7FA",
    "header": "#163A5F",
    "teal": "#007C83",
    "green": "#1F8A5B",
    "green_soft": "#E5F5EC",
    "amber": "#B7791F",
    "amber_soft": "#FFF4D6",
    "red": "#C53030",
    "red_soft": "#FDE8E7",
    "blue": "#2C5282",
    "blue_soft": "#E8F1FA",
}


@dataclass(frozen=True)
class CellSummary:
    """Resumo descritivo de uma célula experimental do JSONL."""

    scenario: str
    variant: str
    experiment: str
    event: str
    metric_name: str
    measurement_mode: str
    n: int
    n_blocks: int
    p50_ms: float
    p95_ms: float
    success_rate: float
    segment_correct_rate: float
    blocked_rate: float
    false_acceptance_rate: float
    security_case: bool
    failure_reasons: tuple[str, ...]


@dataclass(frozen=True)
class ReportArtifacts:
    """Arquivos produzidos por :func:`generate_report`."""

    png: Path
    pdf: Path
    csv: Path


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1_048_576), b""):
            digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


def _source_label(source: Path) -> str:
    """Exibe caminho relativo quando o JSONL pertence ao repositório."""

    return str(source.relative_to(ROOT)) if source.is_relative_to(ROOT) else str(source)


def _as_finite_float(value: object, *, field: str, source: Path, line_no: int) -> float:
    try:
        normalized = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{source}:{line_no}: {field} não é numérico") from exc
    if not math.isfinite(normalized):
        raise ValueError(f"{source}:{line_no}: {field} não é finito")
    return normalized


def load_rows(input_path: Path) -> list[dict[str, object]]:
    """Carrega uma coleta JSONL parcial ou completa, sem exigir matriz inteira."""

    input_path = Path(input_path)
    if not input_path.is_file():
        raise FileNotFoundError(f"JSONL não encontrado: {input_path}")
    rows: list[dict[str, object]] = []
    with input_path.open(encoding="utf-8") as source:
        for line_no, line in enumerate(source, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{input_path}:{line_no}: JSON inválido") from exc
            if not isinstance(row, dict):
                raise ValueError(f"{input_path}:{line_no}: registro deve ser objeto JSON")
            missing = [field for field in REQUIRED_FIELDS if field not in row]
            if missing:
                raise ValueError(f"{input_path}:{line_no}: campos ausentes {missing}")
            if row["schema_version"] != SCHEMA_VERSION:
                raise ValueError(f"{input_path}:{line_no}: schema não é {SCHEMA_VERSION}")
            if not isinstance(row["block_id"], int):
                raise ValueError(f"{input_path}:{line_no}: block_id deve ser inteiro")
            for field in ("success", "segment_correct", "blocked"):
                if not isinstance(row[field], bool):
                    raise ValueError(f"{input_path}:{line_no}: {field} deve ser booleano")
            _as_finite_float(row["metric_ms"], field="metric_ms", source=input_path, line_no=line_no)
            rows.append(row)
    if not rows:
        raise ValueError(f"{input_path}: não há registros JSONL")
    return rows


def _experiment_sort_key(experiment: str) -> tuple[int, str]:
    match = re.fullmatch(r"E(\d+)([A-Za-z]*)", str(experiment))
    if match:
        return int(match.group(1)), match.group(2).lower()
    return 10_000, str(experiment)


def _percentile(values: Sequence[float], percentile: float) -> float:
    """Percentil linear explícito, estável mesmo para n pequeno do modo quick."""

    ordered = sorted(float(value) for value in values)
    if not ordered:
        raise ValueError("não há valores para percentil")
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * percentile / 100
    lower = int(math.floor(position))
    upper = int(math.ceil(position))
    if lower == upper:
        return ordered[lower]
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def summarize_rows(rows: Iterable[dict[str, object]]) -> list[CellSummary]:
    """Agrupa registros por célula e calcula somente estatísticas descritivas."""

    groups: dict[tuple[str, str, str, str, str, str], list[dict[str, object]]] = defaultdict(list)
    for row in rows:
        key = (
            str(row["scenario"]),
            str(row["variant"]),
            str(row["experiment"]),
            str(row["event"]),
            str(row["metric_name"]),
            str(row.get("measurement_mode") or "unknown"),
        )
        groups[key].append(row)

    summaries: list[CellSummary] = []
    for (scenario, variant, experiment, event, metric_name, measurement_mode), group in groups.items():
        values = [_as_finite_float(row["metric_ms"], field="metric_ms", source=Path("<memória>"), line_no=0) for row in group]
        reasons = Counter(
            str(row["failure_reason"])
            for row in group
            if row.get("failure_reason") not in (None, "")
        )
        total = len(group)
        summaries.append(
            CellSummary(
                scenario=scenario,
                variant=variant,
                experiment=experiment,
                event=event,
                metric_name=metric_name,
                measurement_mode=measurement_mode,
                n=total,
                n_blocks=len({int(row["block_id"]) for row in group}),
                p50_ms=median(values),
                p95_ms=_percentile(values, 95),
                success_rate=sum(bool(row["success"]) for row in group) / total,
                segment_correct_rate=sum(bool(row["segment_correct"]) for row in group) / total,
                blocked_rate=sum(bool(row["blocked"]) for row in group) / total,
                false_acceptance_rate=sum(bool(row.get("false_acceptance")) for row in group) / total,
                security_case=any(bool(row.get("security_case")) for row in group),
                failure_reasons=tuple(reason for reason, _ in reasons.most_common()),
            )
        )
    return sorted(
        summaries,
        key=lambda item: (_experiment_sort_key(item.experiment), item.scenario, item.variant),
    )


def _format_pct(rate: float) -> str:
    return f"{rate * 100:.0f}%"


def _format_ms(value: float) -> str:
    if value >= 100:
        return f"{value:.1f}".replace(".", ",")
    if value >= 10:
        return f"{value:.2f}".replace(".", ",")
    return f"{value:.3f}".replace(".", ",")


def _metric_label(metric_name: str) -> str:
    return METRIC_LABELS.get(metric_name, metric_name.replace("_ms", "").replace("_", " "))


def _variant_label(summary: CellSummary) -> str:
    variant = VARIANT_LABELS.get(summary.variant, summary.variant.replace("-", " "))
    if summary.variant == "replay":
        return f"{summary.scenario} · {variant}"
    return variant


def _outcome(summary: CellSummary) -> tuple[str, str]:
    """Retorna texto e classe visual, sempre descrevendo o resultado observado."""

    reason = summary.failure_reasons[0] if summary.failure_reasons else ""
    if summary.false_acceptance_rate > 0:
        label = FAILURE_OUTCOMES.get(reason, "falsa aceitação")
        return f"{label}\n({_format_pct(summary.false_acceptance_rate)})", "danger"
    if summary.security_case and summary.blocked_rate > 0:
        label = FAILURE_OUTCOMES.get(reason, "ataque bloqueado")
        return f"{label}\n({_format_pct(summary.blocked_rate)})", "good"
    if summary.segment_correct_rate == 1 and summary.success_rate == 1:
        return "segmentação correta\n(100%)", "good"
    if summary.blocked_rate > 0:
        label = FAILURE_OUTCOMES.get(reason, "bloqueado")
        return f"{label}\n({_format_pct(summary.blocked_rate)})", "warning"
    if summary.segment_correct_rate > 0:
        return f"segmentação correta\n({_format_pct(summary.segment_correct_rate)})", "warning"
    return "sem segmentação\nobservada", "neutral"


def _outcome_facecolor(kind: str) -> str:
    return {
        "good": PALETTE["green_soft"],
        "warning": PALETTE["amber_soft"],
        "danger": PALETTE["red_soft"],
        "neutral": PALETTE["soft"],
    }[kind]


def _outcome_textcolor(kind: str) -> str:
    return {
        "good": PALETTE["green"],
        "warning": PALETTE["amber"],
        "danger": PALETTE["red"],
        "neutral": PALETTE["muted"],
    }[kind]


def _scenario_title(summaries: Sequence[CellSummary]) -> str:
    scenarios = frozenset(summary.scenario for summary in summaries)
    return REPORT_TITLES.get(
        scenarios,
        "Matriz SDD 1.2 · resumo da execução",
    )


def _table_values(summary: CellSummary) -> list[str]:
    outcome, _ = _outcome(summary)
    return [
        f"{summary.experiment}\n{summary.scenario}",
        _variant_label(summary),
        outcome,
        _format_pct(summary.segment_correct_rate),
        _format_pct(summary.blocked_rate),
        _format_pct(summary.false_acceptance_rate),
        (
            f"{_metric_label(summary.metric_name)}\n"
            f"P50 {_format_ms(summary.p50_ms)} · P95 {_format_ms(summary.p95_ms)} ms"
        ),
    ]


def _draw_table(axis, summaries: Sequence[CellSummary]) -> None:
    axis.axis("off")
    labels = [
        "Célula",
        "Fluxo",
        "Resultado observado",
        "Segmentação\ncorreta",
        "Bloqueio",
        "Falsa\naceitação",
        "Métrica registrada\n(P50 · P95)",
    ]
    table = axis.table(
        cellText=[_table_values(summary) for summary in summaries],
        colLabels=labels,
        cellLoc="center",
        colLoc="center",
        colWidths=[0.09, 0.17, 0.22, 0.12, 0.11, 0.13, 0.16],
        bbox=[0, 0, 1, 1],
    )
    table.auto_set_font_size(False)
    table.set_fontsize(8.2 if len(summaries) <= 8 else 7.5)

    for (row_index, column_index), cell in table.get_celld().items():
        cell.set_edgecolor(PALETTE["line"])
        cell.set_linewidth(0.55)
        if row_index == 0:
            cell.set_facecolor(PALETTE["header"])
            cell.get_text().set_color("white")
            cell.get_text().set_weight("bold")
            continue
        summary = summaries[row_index - 1]
        cell.set_facecolor("white" if row_index % 2 else PALETTE["soft"])
        cell.get_text().set_color(PALETTE["ink"])
        if column_index == 2:
            _, kind = _outcome(summary)
            cell.set_facecolor(_outcome_facecolor(kind))
            cell.get_text().set_color(_outcome_textcolor(kind))
            cell.get_text().set_weight("bold")
        elif column_index == 5 and summary.false_acceptance_rate > 0:
            cell.set_facecolor(PALETTE["red_soft"])
            cell.get_text().set_color(PALETTE["red"])
            cell.get_text().set_weight("bold")
        elif column_index == 4 and summary.blocked_rate > 0:
            cell.set_facecolor(PALETTE["blue_soft"])
            cell.get_text().set_color(PALETTE["blue"])
        elif column_index == 3 and summary.segment_correct_rate == 1:
            cell.set_facecolor(PALETTE["green_soft"])
            cell.get_text().set_color(PALETTE["green"])
    table.scale(1, 1.52 if len(summaries) <= 8 else 1.27)


def _draw_outcome_rates(axis, summaries: Sequence[CellSummary]) -> None:
    positions = list(range(len(summaries)))
    offsets = (-0.23, 0.0, 0.23)
    series = (
        ("segmentação correta", "segment_correct_rate", PALETTE["green"], "o"),
        ("bloqueio", "blocked_rate", PALETTE["blue"], "s"),
        ("falsa aceitação", "false_acceptance_rate", PALETTE["red"], "X"),
    )
    for offset, (label, attribute, color, marker) in zip(offsets, series):
        values = [getattr(summary, attribute) * 100 for summary in summaries]
        axis.scatter(values, [position + offset for position in positions], color=color, marker=marker, s=36, label=label, zorder=3)
    axis.set_xlim(-4, 104)
    axis.set_xticks((0, 50, 100), ("0%", "50%", "100%"))
    axis.set_yticks(positions, [f"{summary.experiment} · {summary.scenario}" for summary in summaries])
    axis.invert_yaxis()
    axis.grid(axis="x", color=PALETTE["line"], linewidth=0.7)
    axis.set_axisbelow(True)
    axis.tick_params(axis="both", labelsize=7.8, colors=PALETTE["muted"])
    for spine in axis.spines.values():
        spine.set_visible(False)
    axis.set_title("Corretude e segurança", loc="left", y=1.24, fontsize=10.2, color=PALETTE["ink"], fontweight="bold")
    axis.legend(
        loc="upper left",
        bbox_to_anchor=(0, 1.15),
        ncol=3,
        frameon=False,
        fontsize=6.65,
        handletextpad=0.4,
        borderaxespad=0,
        columnspacing=0.9,
    )


def _draw_timing(axis, summaries: Sequence[CellSummary]) -> None:
    positions = list(range(len(summaries)))
    p50 = [summary.p50_ms for summary in summaries]
    p95 = [summary.p95_ms for summary in summaries]
    for position, median_value, p95_value in zip(positions, p50, p95):
        axis.plot([median_value, p95_value], [position, position], color=PALETTE["line"], linewidth=2.3, solid_capstyle="round", zorder=1)
    axis.scatter(p50, positions, marker="o", s=32, color=PALETTE["teal"], label="P50", zorder=3)
    axis.scatter(p95, positions, marker="D", s=27, color=PALETTE["amber"], label="P95", zorder=3)
    axis.set_xscale("log")
    axis.set_yticks(positions, [summary.experiment for summary in summaries])
    axis.invert_yaxis()
    axis.grid(axis="x", color=PALETTE["line"], linewidth=0.7)
    axis.set_axisbelow(True)
    axis.tick_params(axis="both", labelsize=7.8, colors=PALETTE["muted"])
    axis.set_xlabel("milissegundos · escala log", fontsize=7.6, color=PALETTE["muted"], labelpad=4)
    for spine in axis.spines.values():
        spine.set_visible(False)
    axis.set_title("Métrica temporal por célula", loc="left", y=1.24, fontsize=10.2, color=PALETTE["ink"], fontweight="bold")
    axis.legend(
        handles=(
            Line2D([], [], marker="o", linestyle="", color=PALETTE["teal"], label="P50"),
            Line2D([], [], marker="D", linestyle="", color=PALETTE["amber"], label="P95"),
        ),
        loc="upper left",
        bbox_to_anchor=(0, 1.15),
        ncol=2,
        frameon=False,
        fontsize=7.2,
        handletextpad=0.4,
        borderaxespad=0,
    )


def _write_csv(destination: Path, summaries: Sequence[CellSummary], source: Path, source_sha256: str) -> None:
    fields = (
        "source_jsonl",
        "source_sha256",
        "scenario",
        "scenario_label",
        "experiment",
        "event",
        "variant",
        "metric_name",
        "measurement_mode",
        "n",
        "n_blocks",
        "p50_ms",
        "p95_ms",
        "success_rate_pct",
        "segment_correct_rate_pct",
        "blocked_rate_pct",
        "false_acceptance_rate_pct",
        "outcome_observed",
        "failure_reasons",
    )
    with destination.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        for summary in summaries:
            outcome, _ = _outcome(summary)
            writer.writerow(
                {
                    "source_jsonl": _source_label(source),
                    "source_sha256": source_sha256,
                    "scenario": summary.scenario,
                    "scenario_label": SCENARIO_LABELS.get(summary.scenario, summary.scenario),
                    "experiment": summary.experiment,
                    "event": summary.event,
                    "variant": summary.variant,
                    "metric_name": summary.metric_name,
                    "measurement_mode": summary.measurement_mode,
                    "n": summary.n,
                    "n_blocks": summary.n_blocks,
                    "p50_ms": f"{summary.p50_ms:.6f}",
                    "p95_ms": f"{summary.p95_ms:.6f}",
                    "success_rate_pct": f"{summary.success_rate * 100:.2f}",
                    "segment_correct_rate_pct": f"{summary.segment_correct_rate * 100:.2f}",
                    "blocked_rate_pct": f"{summary.blocked_rate * 100:.2f}",
                    "false_acceptance_rate_pct": f"{summary.false_acceptance_rate * 100:.2f}",
                    "outcome_observed": outcome.replace("\n", " "),
                    "failure_reasons": ";".join(summary.failure_reasons),
                }
            )


def _render_report(
    summaries: Sequence[CellSummary],
    *,
    source: Path,
    source_sha256: str,
    destination_png: Path,
    destination_pdf: Path,
    title: str | None,
) -> None:
    row_count = len(summaries)
    figure_height = max(8.3, 4.9 + 0.62 * row_count)
    figure = plt.figure(figsize=(16.5, figure_height), facecolor="white")
    grid = figure.add_gridspec(
        1,
        2,
        left=0.045,
        right=0.97,
        top=0.775,
        bottom=0.17,
        width_ratios=(2.2, 1.0),
        wspace=0.17,
    )
    table_axis = figure.add_subplot(grid[0, 0])
    side_grid = grid[0, 1].subgridspec(2, 1, hspace=0.54)
    rates_axis = figure.add_subplot(side_grid[0, 0])
    timing_axis = figure.add_subplot(side_grid[1, 0])

    report_title = title or _scenario_title(summaries)
    scenarios = ", ".join(sorted({summary.scenario for summary in summaries}))
    modes = ", ".join(sorted({summary.measurement_mode for summary in summaries}))
    blocks = sorted({summary.n_blocks for summary in summaries})
    block_label = str(blocks[0]) if len(blocks) == 1 else "/".join(str(value) for value in blocks)
    figure.text(0.045, 0.946, "RELATÓRIO DE DEMONSTRAÇÃO · SDD 1.2", fontsize=9.5, color=PALETTE["teal"], fontweight="bold")
    figure.text(0.045, 0.907, report_title, fontsize=18.2, color=PALETTE["ink"], fontweight="bold")
    figure.text(
        0.045,
        0.875,
        f"{len(summaries)} células · {sum(summary.n for summary in summaries)} registros · {block_label} blocos por célula · cenários {scenarios}",
        fontsize=9.2,
        color=PALETTE["muted"],
    )
    figure.add_artist(
        Line2D([0.045, 0.97], [0.846, 0.846], transform=figure.transFigure, color=PALETTE["line"], linewidth=1.0)
    )

    _draw_table(table_axis, summaries)
    _draw_outcome_rates(rates_axis, summaries)
    _draw_timing(timing_axis, summaries)

    relative_source = _source_label(source)
    figure.text(
        0.045,
        0.105,
        "Leitura: a tabela descreve o resultado observado por célula. P50/P95 resumem a métrica registrada em cada fluxo; "
        "não equiparam recuperação manual ou decisão de segurança a T_segment_ok.",
        fontsize=8.0,
        color=PALETTE["muted"],
    )
    figure.text(
        0.045,
        0.075,
        f"Fonte: {relative_source} · {source_sha256[:20]}… · medição: {modes} · percentil P95 por interpolação linear.",
        fontsize=7.45,
        color=PALETTE["muted"],
    )
    figure.savefig(destination_png, dpi=260, facecolor="white")
    figure.savefig(destination_pdf, facecolor="white", metadata={"Title": report_title})
    plt.close(figure)


def generate_report(
    input_path: Path,
    *,
    output_dir: Path | None = None,
    title: str | None = None,
) -> ReportArtifacts:
    """Gera PNG, PDF e CSV para uma coleta JSONL, inclusive uma coleta rápida."""

    source = Path(input_path).resolve()
    rows = load_rows(source)
    summaries = summarize_rows(rows)
    destination_dir = Path(output_dir) if output_dir is not None else DEFAULT_OUTPUT_DIR
    destination_dir.mkdir(parents=True, exist_ok=True)
    stem = f"{source.stem}_resumo"
    png = destination_dir / f"{stem}.png"
    pdf = destination_dir / f"{stem}.pdf"
    csv_path = destination_dir / f"{stem}.csv"
    source_sha256 = _file_sha256(source)
    _write_csv(csv_path, summaries, source, source_sha256)
    _render_report(
        summaries,
        source=source,
        source_sha256=source_sha256,
        destination_png=png,
        destination_pdf=pdf,
        title=title,
    )
    return ReportArtifacts(png=png, pdf=pdf, csv=csv_path)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Gera uma tabela e gráficos legíveis de uma coleta JSONL SDD 1.2"
    )
    parser.add_argument("--input", type=Path, required=True, help="arquivo JSONL de uma execução")
    parser.add_argument("--output-dir", type=Path, help="diretório para PNG, PDF e CSV")
    parser.add_argument("--title", help="sobrescreve o título da figura")
    args = parser.parse_args(argv)
    artifacts = generate_report(args.input, output_dir=args.output_dir, title=args.title)
    print("Relatório visual gerado:")
    print(f"  PNG: {artifacts.png}")
    print(f"  PDF: {artifacts.pdf}")
    print(f"  CSV: {artifacts.csv}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
