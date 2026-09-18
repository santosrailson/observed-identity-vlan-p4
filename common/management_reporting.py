"""Relatórios da comparação de gestão C3 × C2 (Juniper 802.1X/RADIUS).

O artefato compara fluxos de gestão no mesmo enlace de acesso.  A variante
Juniper é deliberadamente um modelo semântico, fundamentado na documentação
de Dynamic VLAN Assignment for Colorless Ports; portanto as figuras mostram
tempos parametrizados do workflow e *não* um benchmark de Junos, RADIUS, ASIC
ou P4Runtime.

As visualizações separam três perguntas que não devem ser confundidas:

* G01: quanto trabalho de gestão é necessário para uma reentrada legítima;
* G02--G03: qual é o limite de cada evidência diante de uma clonagem;
* G04: como uma decisão de revogação alcança uma sessão já autorizada.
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

# A execução em macOS pode não ter permissão para os caches do diretório do
# usuário. Mantemos os caches de renderização fora do repositório e deixamos
# valores explicitamente definidos pelo operador terem precedência.
_PLOT_CACHE = Path(tempfile.gettempdir()) / "c3-agentless-matplotlib"
_PLOT_CACHE.mkdir(parents=True, exist_ok=True)
os.environ.setdefault("MPLCONFIGDIR", str(_PLOT_CACHE / "matplotlib"))
os.environ.setdefault("XDG_CACHE_HOME", str(_PLOT_CACHE / "cache"))

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from .management_comparison import (
    C3_VARIANT,
    CELLS,
    JUNIPER_VARIANT,
    SCENARIO,
    SCHEMA_VERSION,
    validate_record,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
ORDER = tuple(cell.experiment for cell in CELLS)
CELL_TITLES = {cell.experiment: cell.title for cell in CELLS}
# C2 e C3 são os nomes das arquiteturas deste comparativo.  As chaves
# ``variant`` continuam técnicas nos JSONLs para preservar a rastreabilidade
# do runner, enquanto as figuras e os relatórios usam nomes legíveis.
VARIANT_REPORT_LABEL = {
    C3_VARIANT: "C3 · identidade observada (P4)",
    JUNIPER_VARIANT: "C2 · Juniper Colorless (802.1X/RADIUS)",
}
VARIANT_FIGURE_LABEL = {
    C3_VARIANT: "C3",
    JUNIPER_VARIANT: "C2",
}
VARIANT_TABLE_LABEL = {
    C3_VARIANT: "C3 · identidade\nobservada (P4)",
    JUNIPER_VARIANT: "C2 · Juniper Colorless\n802.1X/RADIUS",
}
PALETTE = {
    "ink": "#102A43",
    "muted": "#52616B",
    "line": "#D9E2EC",
    "soft": "#F5F7FA",
    "c3": "#007C83",
    "juniper": "#2C5282",
    "green": "#1F8A5B",
    "amber": "#B7791F",
    "red": "#C53030",
    "slate": "#64748B",
}
VARIANT_COLORS = {C3_VARIANT: PALETTE["c3"], JUNIPER_VARIANT: PALETTE["juniper"]}


@dataclass(frozen=True)
class ManagementReportArtifacts:
    """Caminhos para os artefatos de uma coleta comparativa."""

    descriptive_csv: Path
    dissertation_csv: Path
    comparison_markdown: Path
    methodology_markdown: Path
    manifest_json: Path
    reentry_png: Path
    operations_png: Path
    clone_png: Path
    table_png: Path
    published: tuple[Path, ...] = ()

    @property
    def figures(self) -> tuple[Path, Path, Path, Path]:
        return (self.reentry_png, self.operations_png, self.clone_png, self.table_png)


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
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def _bootstrap_mean_ci(values: Sequence[float], *, seed_material: str, resamples: int = 4000) -> tuple[float, float]:
    """IC descritivo determinístico; não é um teste de fabricante."""

    if not values:
        return math.nan, math.nan
    if len(values) == 1:
        return float(values[0]), float(values[0])
    seed = int(hashlib.sha256(seed_material.encode("utf-8")).hexdigest()[:16], 16)
    rng = random.Random(seed)
    count = len(values)
    estimates = sorted(mean(values[rng.randrange(count)] for _ in range(count)) for _ in range(resamples))
    return _percentile(estimates, 2.5), _percentile(estimates, 97.5)


def _rate(rows: Sequence[Mapping[str, object]], field: str) -> float:
    return sum(bool(row.get(field)) for row in rows) / len(rows) if rows else 0.0


def _mean_field(rows: Sequence[Mapping[str, object]], field: str) -> float:
    return mean(float(row[field]) for row in rows) if rows else 0.0


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1_048_576), b""):
            digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


def _display_path(path: Path) -> str:
    """Evita gravar caminhos pessoais absolutos nos artefatos publicados."""

    candidate = Path(path)
    try:
        return str(candidate.resolve().relative_to(PROJECT_ROOT))
    except ValueError:
        return str(candidate)


def load_records(path: Path) -> list[dict[str, object]]:
    """Carrega e valida registros do schema exclusivo de gestão."""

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
            try:
                validate_record(row)
            except ValueError as exc:
                raise ValueError(f"{source_path}:{line_no}: {exc}") from exc
            if row["schema_version"] != SCHEMA_VERSION or row["scenario"] != SCENARIO:
                raise ValueError(f"{source_path}:{line_no}: schema ou cenário inesperado")
            metric = float(row["metric_ms"])
            if not math.isfinite(metric) or metric < 0:
                raise ValueError(f"{source_path}:{line_no}: metric_ms inválido")
            rows.append(row)
    if not rows:
        raise ValueError(f"{source_path}: não há registros")
    return rows


def summarize(records: Iterable[Mapping[str, object]]) -> list[dict[str, object]]:
    """Agrupa por experimento e abordagem, mantendo métricas de gestão."""

    grouped: dict[tuple[str, str], list[Mapping[str, object]]] = defaultdict(list)
    for row in records:
        grouped[(str(row["experiment"]), str(row["variant"]))].append(row)

    summaries: list[dict[str, object]] = []
    for experiment in ORDER:
        for variant in (C3_VARIANT, JUNIPER_VARIANT):
            rows = grouped.get((experiment, variant), [])
            if not rows:
                continue
            values = [float(row["metric_ms"]) for row in rows]
            low, high = _bootstrap_mean_ci(values, seed_material=f"{experiment}:{variant}:{len(values)}")
            outcomes = sorted({str(row["outcome"]) for row in rows})
            summaries.append(
                {
                    "experiment": experiment,
                    "experiment_title": CELL_TITLES[experiment],
                    "variant": variant,
                    "variant_label": VARIANT_REPORT_LABEL[variant],
                    "baseline_kind": str(rows[0]["baseline_kind"]),
                    "metric_name": str(rows[0]["metric_name"]),
                    "measurement_mode": str(rows[0]["measurement_mode"]),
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
                    "objective_achieved_rate": _rate(rows, "objective_achieved"),
                    "access_authorized_rate": _rate(rows, "access_authorized"),
                    "access_blocked_rate": _rate(rows, "access_blocked"),
                    "false_acceptance_rate": _rate(rows, "false_acceptance"),
                    "operator_actions_during_event_mean": _mean_field(rows, "operator_actions_during_event"),
                    "operator_actions_after_event_mean": _mean_field(rows, "operator_actions_after_event"),
                    "automated_control_steps_mean": _mean_field(rows, "automated_control_steps"),
                    "control_plane_messages_mean": _mean_field(rows, "control_plane_messages"),
                    "switch_policy_operations_mean": _mean_field(rows, "switch_policy_operations"),
                    "endpoint_prerequisites_mean": _mean_field(rows, "endpoint_prerequisites"),
                    "persistent_audit_records_mean": _mean_field(rows, "persistent_audit_records"),
                    "outcome": "; ".join(outcomes),
                }
            )
    return summaries


def _write_csv(path: Path, rows: Sequence[Mapping[str, object]], headers: Sequence[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=list(headers), extrasaction="ignore", lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def _format_rate(value: float) -> str:
    return f"{100.0 * value:.1f}%"


def _format_number(value: float) -> str:
    return f"{value:.2f}".rstrip("0").rstrip(".")


def _result_label(row: Mapping[str, object]) -> str:
    """Traduz o desfecho sem chamar revogação de simples bloqueio."""

    if str(row["experiment"]) == "G04":
        return "revogação " + _format_rate(float(row["objective_achieved_rate"]))
    if float(row["false_acceptance_rate"]) > 0:
        return "falsa aceitação residual " + _format_rate(float(row["false_acceptance_rate"]))
    if float(row["access_blocked_rate"]) > 0:
        return "bloqueio " + _format_rate(float(row["access_blocked_rate"]))
    return "autorização " + _format_rate(float(row["access_authorized_rate"]))


def _by_key(summaries: Iterable[Mapping[str, object]]) -> dict[tuple[str, str], Mapping[str, object]]:
    return {(str(row["experiment"]), str(row["variant"])): row for row in summaries}


def _write_comparison_markdown(path: Path, summaries: Sequence[Mapping[str, object]]) -> None:
    by_key = _by_key(summaries)
    lines = [
        "# Comparação de gestão — C3 × C2 (Juniper Colorless 802.1X/RADIUS)",
        "",
        "Os números abaixo são uma execução do modelo de workflow versionado. Eles não são benchmark de Junos, RADIUS, BMv2, P4Runtime, ASIC ou equipamento comercial.",
        "",
        "| Caso | Abordagem | n | Mediana (ms) | P95 (ms) | Ações humanas no evento | Pré-requisitos no endpoint | Mensagens de controle | Auditoria persistente | Resultado |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for experiment in ORDER:
        for variant in (C3_VARIANT, JUNIPER_VARIANT):
            row = by_key.get((experiment, variant))
            if row is None:
                continue
            result = _result_label(row)
            lines.append(
                "| {experiment} · {title} | {variant} | {n} | {median:.3f} | {p95:.3f} | {operator:.2f} | {endpoint:.2f} | {messages:.2f} | {audit:.2f} | {result} |".format(
                    experiment=experiment,
                    title=row["experiment_title"],
                    variant=row["variant_label"],
                    n=row["n"],
                    median=float(row["median_ms"]),
                    p95=float(row["p95_ms"]),
                    operator=float(row["operator_actions_during_event_mean"]),
                    endpoint=float(row["endpoint_prerequisites_mean"]),
                    messages=float(row["control_plane_messages_mean"]),
                    audit=float(row["persistent_audit_records_mean"]),
                    result=result,
                )
            )
    lines.extend(
        [
            "",
            "## Leitura correta",
            "",
            "- Em G01, C3 e C2 são zero-touch do ponto de vista do operador **depois da preparação inicial**: não há ação humana durante a troca de porta. A diferença demonstrada é administrativa: C3 não requer supplicant/credencial no endpoint e tem menos etapas de controle no modelo; C2 entrega validação de credencial, atributos de VLAN dinâmica e Accounting.",
            "- Em G02 a contenção do C3 remove as leases das duas portas (fail-closed). O baseline RADIUS recusa a nova sessão porque a política `deny_new` foi escolhida explicitamente no servidor/NAC; essa política não é atribuída como padrão universal de Junos.",
            "- Em G03 o C3 aceita o clone sequencial quando todos os sinais observáveis são reproduzidos após `link-down`; isso é um risco residual, não uma vitória. O baseline 802.1X bloqueia apenas o clone sem credencial válida. O caso não representa roubo de credencial, certificado ou chave privada.",
            "- Em G04 ambos exigem uma decisão administrativa de revogação. C3 remove a lease P4 pelo inventário; o baseline usa revogação no AAA seguida de Disconnect/CoA e Accounting-Stop.",
            "",
        ]
    )
    path.write_text("\n".join(lines), encoding="utf-8")


def _write_methodology(path: Path) -> None:
    path.write_text(
        """# Metodologia — comparação de gestão

## Escopo comparável

Os dois fluxos usam o mesmo enlace access, VLAN de destino e mudança da porta access 1 para a porta access 2; a porta 3 permanece trunk 802.1Q. A topologia P4 do C3 não é substituída. C2 é o nome deste baseline semântico de *Dynamic VLAN Assignment for Colorless Ports* documentado pela Juniper: 802.1X bloqueia a porta antes da autenticação e o RADIUS retorna atributos de túnel/VLAN dinâmica. Não há Junos, switch Juniper, servidor RADIUS ou ASIC sendo executado nesta coleta.

## Casos

- **G01 — reentrada:** ativo legítimo troca de porta. Mede a reautorização e os artefatos administrativos gerados.
- **G02 — clone simultâneo:** a mesma identidade aparece em duas portas ativas. C3 coloca as duas em fail-closed; o baseline usa uma política RADIUS/NAC `deny_new` explicitamente configurada para recusar a nova sessão.
- **G03 — clone sequencial sem credencial:** depois de `link-down`, o atacante reproduz os sinais L2 observáveis. C3 demonstra a falsa aceitação residual; 802.1X/RADIUS rejeita o caso por falta de credencial válida. O teste não cobre credencial roubada, certificado comprometido ou chave privada copiada.
- **G04 — revogação:** uma decisão de administração elimina uma autorização ativa. C3 remove a lease P4; o baseline revoga o principal e envia Disconnect/CoA, registrando Accounting-Stop.

## Métricas de gestão

- **Ações humanas durante o evento:** decisões interativas exigidas para que o caso termine. Em G01, o cadastro/aprovação inicial do perfil C3 e o provisionamento prévio do supplicant/credencial C2 ficam fora da janela de reentrada.
- **Pré-requisitos no endpoint:** elementos de ciclo de vida necessários no cliente para o fluxo (supplicant e credencial no baseline; zero no C3).
- **Mensagens de controle:** mensagens semânticas de EAP/RADIUS/P4Runtime no workflow, não pacotes observados no fio.
- **Operações de política no switch:** intenção de instalar/remover a regra ou VLAN dinâmica.
- **Auditoria persistente:** eventos que o fluxo preserva para investigação e conformidade.

## Estatística e limites de inferência

Cada bloco randomiza a ordem de G01--G04 e das variantes. Os tempos somam etapas parametrizadas do arquivo `c3_agentless/management_comparison.json` e aplicam jitter determinístico de ±3% definido pela seed. São reportados média, desvio-padrão, P5, P25, P50, P75, P90, P95, P99, IQR e IC bootstrap percentil de 95% para descrição da distribuição do modelo.

Não é aplicado Mann--Whitney, teste t, p-valor ou afirmação de superioridade de fabricante: as amostras não são observações independentes de dispositivos Juniper reais. Para um benchmark de produção, substitua as etapas parametrizadas por timestamps coletados em uma bancada com switch, RADIUS, certificados, carga, versão de Junos e condições de rede declaradas.
""",
        encoding="utf-8",
    )


def _style_axis(axis: plt.Axes) -> None:
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    axis.grid(axis="y", color=PALETTE["line"], linewidth=0.8, alpha=0.9)
    axis.set_axisbelow(True)


def _annotate_bars(axis: plt.Axes, bars: Iterable[object], *, suffix: str = "", decimals: int = 1) -> None:
    for bar in bars:
        height = float(bar.get_height())
        axis.annotate(
            f"{height:.{decimals}f}{suffix}",
            (bar.get_x() + bar.get_width() / 2, height),
            xytext=(0, 4),
            textcoords="offset points",
            ha="center",
            va="bottom",
            color=PALETTE["ink"],
            fontsize=8,
        )


def _plot_notice(path: Path, *, title: str, body: str) -> None:
    """Produz uma figura explícita quando a execução seleciona outro caso."""

    figure, axis = plt.subplots(figsize=(12.5, 4.2))
    figure.patch.set_facecolor("white")
    axis.axis("off")
    figure.suptitle(title, color=PALETTE["ink"], fontsize=15, fontweight="bold", y=0.9)
    axis.text(0.5, 0.5, body, transform=axis.transAxes, ha="center", va="center", color=PALETTE["muted"], fontsize=11, linespacing=1.5)
    figure.text(0.5, 0.08, "Execute sem --experiment para gerar a matriz completa G01–G04.", ha="center", color=PALETTE["muted"], fontsize=8.8)
    figure.savefig(path, dpi=220, bbox_inches="tight")
    plt.close(figure)


def _plot_reentry(path: Path, records: Sequence[Mapping[str, object]], summaries: Sequence[Mapping[str, object]]) -> None:
    selected = [row for row in records if str(row["experiment"]) == "G01"]
    data = {
        variant: sorted(float(row["metric_ms"]) for row in selected if str(row["variant"]) == variant)
        for variant in (C3_VARIANT, JUNIPER_VARIANT)
    }
    by_key = _by_key(summaries)
    populated = [variant for variant in (C3_VARIANT, JUNIPER_VARIANT) if data[variant]]
    if not populated:
        _plot_notice(
            path,
            title="G01 · Reentrada em nova porta",
            body="G01 não foi selecionado nesta coleta; por isso não há ECDF, boxplot ou percentis de reentrada a comparar.",
        )
        return
    figure, axes = plt.subplots(2, 2, figsize=(14.4, 9.3))
    figure.subplots_adjust(left=0.07, right=0.98, top=0.86, bottom=0.16, hspace=0.36, wspace=0.23)
    figure.patch.set_facecolor("white")

    ecdf_axis = axes[0, 0]
    for variant, values in data.items():
        if not values:
            continue
        y = [(index + 1) / len(values) for index in range(len(values))]
        ecdf_axis.step(values, y, where="post", label=VARIANT_FIGURE_LABEL[variant], color=VARIANT_COLORS[variant], linewidth=2.4)
    ecdf_axis.set_title("ECDF do workflow de reentrada", color=PALETTE["ink"], fontweight="bold")
    ecdf_axis.set_xlabel("Tempo parametrizado (ms)")
    ecdf_axis.set_ylabel("Frequência acumulada")
    ecdf_axis.legend(frameon=False, loc="lower right")
    _style_axis(ecdf_axis)

    box_axis = axes[0, 1]
    box = box_axis.boxplot(
        [data[variant] for variant in populated],
        patch_artist=True,
        tick_labels=[VARIANT_FIGURE_LABEL[variant] for variant in populated],
        medianprops={"color": "white", "linewidth": 2.2},
    )
    for patch, variant in zip(box["boxes"], populated):
        patch.set(facecolor=VARIANT_COLORS[variant], alpha=0.9)
    box_axis.set_title("Boxplot e dispersão", color=PALETTE["ink"], fontweight="bold")
    box_axis.set_ylabel("Tempo parametrizado (ms)")
    _style_axis(box_axis)

    time_axis = axes[1, 0]
    positions = list(range(len(populated)))
    width = 0.23
    metric_rows = [by_key[("G01", variant)] for variant in populated]
    means = [float(row["mean_ms"]) for row in metric_rows]
    medians = [float(row["median_ms"]) for row in metric_rows]
    p95s = [float(row["p95_ms"]) for row in metric_rows]
    bar_mean = time_axis.bar([position - width for position in positions], means, width, label="Média", color=PALETTE["slate"])
    bar_median = time_axis.bar(positions, medians, width, label="P50", color=PALETTE["c3"])
    bar_p95 = time_axis.bar([position + width for position in positions], p95s, width, label="P95", color=PALETTE["amber"])
    time_axis.set_xticks(positions, [VARIANT_FIGURE_LABEL[variant] for variant in populated])
    time_axis.set_title("Percentis de reentrada", color=PALETTE["ink"], fontweight="bold")
    time_axis.set_ylabel("Tempo parametrizado (ms)")
    time_axis.legend(frameon=False, ncol=3)
    _style_axis(time_axis)
    for bars in (bar_mean, bar_median, bar_p95):
        _annotate_bars(time_axis, bars, decimals=2)

    management_axis = axes[1, 1]
    categories = ["Pré-requisitos\ndo endpoint", "Mensagens\nde controle", "Operações\nde política", "Auditoria\npersistente"]
    fields = (
        "endpoint_prerequisites_mean",
        "control_plane_messages_mean",
        "switch_policy_operations_mean",
        "persistent_audit_records_mean",
    )
    category_positions = list(range(len(categories)))
    width = 0.35
    for offset, variant in ((-width / 2, C3_VARIANT), (width / 2, JUNIPER_VARIANT)):
        row = by_key.get(("G01", variant))
        if row is None:
            continue
        values = [float(row[field]) for field in fields]
        bars = management_axis.bar(
            [position + offset for position in category_positions],
            values,
            width,
            label=VARIANT_FIGURE_LABEL[variant],
            color=VARIANT_COLORS[variant],
        )
        _annotate_bars(management_axis, bars)
    management_axis.set_xticks(category_positions, categories)
    management_axis.set_title("Artefatos de gestão por reentrada", color=PALETTE["ink"], fontweight="bold")
    management_axis.set_ylabel("Contagem média por workflow")
    management_axis.legend(frameon=False, fontsize=8.2)
    _style_axis(management_axis)
    management_axis.text(
        0.5,
        -0.23,
        "Ações humanas durante G01: 0 nos dois fluxos.\nA diferença é de pré-requisitos e etapas, não de intervenção manual.",
        transform=management_axis.transAxes,
        ha="center",
        va="top",
        fontsize=8.5,
        color=PALETTE["muted"],
    )

    figure.suptitle("G01 · Reentrada em nova porta — C3 × C2", color=PALETTE["ink"], fontsize=16, fontweight="bold")
    figure.text(
        0.5,
        0.02,
        "C3 = identidade observada/P4; C2 = Juniper Colorless 802.1X/RADIUS. Tempos parametrizados: compare o workflow, não fabricantes ou hardware.",
        ha="center",
        color=PALETTE["muted"],
        fontsize=8.7,
    )
    figure.savefig(path, dpi=220, bbox_inches="tight")
    plt.close(figure)


def _plot_operations(path: Path, summaries: Sequence[Mapping[str, object]]) -> None:
    by_key = _by_key(summaries)
    available = [experiment for experiment in ORDER if all((experiment, variant) in by_key for variant in (C3_VARIANT, JUNIPER_VARIANT))]
    figure, axes = plt.subplots(2, 2, figsize=(14.4, 9.4))
    figure.subplots_adjust(left=0.07, right=0.98, top=0.87, bottom=0.19, hspace=0.42, wspace=0.26)
    figure.patch.set_facecolor("white")
    positions = list(range(len(available)))
    width = 0.34
    labels = {
        "G01": "G01\nReentrada",
        "G02": "G02\nClone\nsimultâneo",
        "G03": "G03\nClone\nsequencial",
        "G04": "G04\nRevogação",
    }

    panels = (
        (axes[0, 0], "Mediana do workflow", "median_ms", "Tempo parametrizado (ms)"),
        (axes[0, 1], "Mensagens de controle", "control_plane_messages_mean", "Contagem média"),
        (axes[1, 0], "Pré-requisitos no endpoint", "endpoint_prerequisites_mean", "Contagem média"),
        (axes[1, 1], "Ações humanas", "operator_actions_during_event_mean", "Contagem média"),
    )
    for axis, title, field, ylabel in panels:
        for offset, variant in ((-width / 2, C3_VARIANT), (width / 2, JUNIPER_VARIANT)):
            values = [float(by_key[(experiment, variant)][field]) for experiment in available]
            bars = axis.bar(
                [position + offset for position in positions],
                values,
                width,
                label=VARIANT_FIGURE_LABEL[variant],
                color=VARIANT_COLORS[variant],
            )
            _annotate_bars(axis, bars, decimals=2 if field == "median_ms" else 1)
        axis.set_xticks(positions, [labels[experiment] for experiment in available])
        axis.tick_params(axis="x", labelsize=8.7)
        axis.set_title(title, color=PALETTE["ink"], fontweight="bold")
        axis.set_ylabel(ylabel)
        _style_axis(axis)
    axes[0, 0].legend(frameon=False, fontsize=8.5)
    axes[1, 1].text(
        0.5,
        -0.27,
        "G02 pode exigir revisão posterior: isso aparece separadamente nos dados brutos como\n`operator_actions_after_event`; não é contado como ação durante a contenção automática.",
        transform=axes[1, 1].transAxes,
        ha="center",
        va="top",
        fontsize=8.3,
        color=PALETTE["muted"],
    )
    figure.suptitle("Gestão do ciclo de vida — C3 × C2, mesma topologia de acesso", color=PALETTE["ink"], fontsize=16, fontweight="bold")
    figure.text(
        0.5,
        0.025,
        "C3 = identidade observada/P4; C2 = Juniper Colorless 802.1X/RADIUS. C3 reduz pré-requisitos; C2 acrescenta validação de credencial e trilha AAA.",
        ha="center",
        color=PALETTE["muted"],
        fontsize=8.7,
    )
    figure.savefig(path, dpi=220, bbox_inches="tight")
    plt.close(figure)


def _plot_clones(path: Path, summaries: Sequence[Mapping[str, object]]) -> None:
    by_key = _by_key(summaries)
    cases = [
        experiment
        for experiment in ("G02", "G03", "G04")
        if all((experiment, variant) in by_key for variant in (C3_VARIANT, JUNIPER_VARIANT))
    ]
    if not cases:
        _plot_notice(
            path,
            title="Clonagem, contenção e revogação",
            body="Nenhum dos casos G02, G03 ou G04 foi selecionado nesta coleta.",
        )
        return
    figure, axes = plt.subplots(1, 2, figsize=(15.1, 7.4), gridspec_kw={"width_ratios": [1.05, 1]})
    figure.subplots_adjust(left=0.08, right=0.97, top=0.82, bottom=0.16, wspace=0.32)
    figure.patch.set_facecolor("white")

    outcome_axis = axes[0]
    case_labels = {
        "G02": "G02\nclone simultâneo",
        "G03": "G03\nclone sequencial\nsem credencial",
        "G04": "G04\nrevogação",
    }
    labels = [case_labels[experiment] for experiment in cases]
    positions = list(range(len(cases)))
    width = 0.34
    for offset, variant in ((-width / 2, C3_VARIANT), (width / 2, JUNIPER_VARIANT)):
        values: list[float] = []
        for experiment in cases:
            row = by_key.get((experiment, variant))
            if row is None:
                values.append(0.0)
                continue
            if experiment == "G03" and variant == C3_VARIANT:
                values.append(100.0 * float(row["false_acceptance_rate"]))
            elif experiment == "G04":
                values.append(100.0 * float(row["objective_achieved_rate"]))
            else:
                values.append(100.0 * float(row["access_blocked_rate"]))
        bars = outcome_axis.bar(
            [position + offset for position in positions],
            values,
            width,
            label=VARIANT_FIGURE_LABEL[variant],
            color=VARIANT_COLORS[variant],
        )
        _annotate_bars(outcome_axis, bars, suffix="%", decimals=0)
        bar_labels = {
            ("G02", C3_VARIANT): "bloqueia\nambas",
            ("G02", JUNIPER_VARIANT): "recusa\nnova",
            ("G03", C3_VARIANT): "FA\nresidual",
            ("G03", JUNIPER_VARIANT): "bloqueia",
            ("G04", C3_VARIANT): "revoga",
            ("G04", JUNIPER_VARIANT): "revoga",
        }
        for bar, experiment in zip(bars, cases):
            label = bar_labels[(experiment, variant)]
            color = "#FFFFFF" if not (experiment == "G03" and variant == C3_VARIANT) else "#FFF4F4"
            outcome_axis.text(
                bar.get_x() + bar.get_width() / 2,
                max(float(bar.get_height()) - 8, 2),
                label,
                ha="center",
                va="top",
                fontsize=8.5,
                color=color,
                fontweight="bold",
            )
    outcome_axis.set_ylim(0, 112)
    outcome_axis.set_xticks(positions, labels)
    outcome_axis.set_ylabel("Taxa do desfecho declarado (%)")
    outcome_axis.set_title("Resultado por ameaça ou resposta", color=PALETTE["ink"], fontweight="bold")
    outcome_axis.legend(frameon=False, loc="lower right", fontsize=8.4)
    _style_axis(outcome_axis)

    scope_axis = axes[1]
    scope_axis.axis("off")
    scope_axis.set_title("Escopo de segurança e gestão", color=PALETTE["ink"], fontweight="bold", pad=12)
    scope_by_case = {
        "G02": ("G02 · clone simultâneo", "C3 remove as leases das duas portas e exige revisão.\n802.1X/RADIUS recusa a nova sessão com a política\nRADIUS/NAC `deny_new` modelada; a sessão original permanece."),
        "G03": ("G03 · clone sequencial", "C3 não prova posse: reproduzir todos os sinais após\nlink-down pode parecer mobilidade legítima.\n802.1X/RADIUS bloqueia somente o clone sem\ncredencial válida; roubo de credencial não foi simulado."),
        "G04": ("G04 · revogação", "C3: ação no inventário remove a lease P4.\n802.1X/RADIUS: revogação AAA + Disconnect/CoA\ne Accounting-Stop encerram a sessão ativa."),
    }
    scope_lines = [scope_by_case[experiment] for experiment in cases]
    y = 0.92
    for heading, body in scope_lines:
        scope_axis.text(0.02, y, heading, transform=scope_axis.transAxes, color=PALETTE["ink"], fontsize=11.2, fontweight="bold", va="top")
        scope_axis.text(0.02, y - 0.075, body, transform=scope_axis.transAxes, color=PALETTE["muted"], fontsize=9.5, va="top", linespacing=1.4)
        y -= 0.31
    scope_axis.text(
        0.02,
        0.01,
        "Não há conclusão de superioridade geral: o gráfico explicita\no benefício de gestão do C3 e a validação adicional de credencial\ndo C2 (802.1X/RADIUS).",
        transform=scope_axis.transAxes,
        color=PALETTE["ink"],
        fontsize=9.2,
        fontweight="bold",
        va="bottom",
    )
    figure.suptitle("Clonagem, contenção e revogação — limites declarados", color=PALETTE["ink"], fontsize=16, fontweight="bold")
    figure.text(
        0.5,
        0.035,
        "C3 = identidade observada/P4; C2 = Juniper Colorless 802.1X/RADIUS. G03 diferencia clone L2 de comprometimento de credencial; C2 é referência semântica, não Junos executado.",
        ha="center",
        color=PALETTE["muted"],
        fontsize=8.6,
    )
    figure.savefig(path, dpi=220, bbox_inches="tight")
    plt.close(figure)


def _plot_table(path: Path, summaries: Sequence[Mapping[str, object]]) -> None:
    table_rows: list[list[str]] = []
    for row in summaries:
        status = _result_label(row).replace("falsa aceitação", "FA")
        table_rows.append(
            [
                str(row["experiment"]),
                VARIANT_TABLE_LABEL[str(row["variant"])],
                str(row["n"]),
                f"{float(row['median_ms']):.3f}",
                f"{float(row['p95_ms']):.3f}",
                _format_number(float(row["operator_actions_during_event_mean"])),
                _format_number(float(row["endpoint_prerequisites_mean"])),
                _format_number(float(row["control_plane_messages_mean"])),
                _format_number(float(row["persistent_audit_records_mean"])),
                status,
            ]
        )
    figure, axis = plt.subplots(figsize=(16.4, 6.6), constrained_layout=True)
    axis.axis("off")
    table = axis.table(
        cellText=table_rows,
        colLabels=("Caso", "Abordagem", "n", "P50\n(ms)", "P95\n(ms)", "Ações\nhumanas", "Pré-requisitos\nendpoint", "Mensagens\ncontrole", "Auditoria", "Resultado"),
        cellLoc="center",
        colLoc="center",
        loc="center",
        colWidths=[0.06, 0.16, 0.045, 0.065, 0.065, 0.07, 0.10, 0.09, 0.07, 0.20],
    )
    table.auto_set_font_size(False)
    table.set_fontsize(8.6)
    table.scale(1, 1.65)
    for (row_index, column_index), cell in table.get_celld().items():
        if row_index == 0:
            cell.set_facecolor(PALETTE["ink"])
            cell.get_text().set_color("white")
            cell.get_text().set_fontweight("bold")
        else:
            variant = table_rows[row_index - 1][1]
            base = "#E9F6F5" if variant == VARIANT_TABLE_LABEL[C3_VARIANT] else "#EAF0F8"
            if table_rows[row_index - 1][0] == "G03" and variant == VARIANT_TABLE_LABEL[C3_VARIANT]:
                base = "#FDE8E7"
            cell.set_facecolor(base if row_index % 2 else "#F8FAFC")
            if column_index == 9 and "FA residual" in table_rows[row_index - 1][9]:
                cell.get_text().set_color(PALETTE["red"])
                cell.get_text().set_fontweight("bold")
    figure.suptitle("Tabela de resultados — C3 × C2", color=PALETTE["ink"], fontsize=15, fontweight="bold")
    figure.text(
        0.5,
        0.04,
        "Tempos parametrizados do modelo de workflow. Consulte CSV e metodologia para os limites de inferência e a definição de cada contagem.",
        ha="center",
        color=PALETTE["muted"],
        fontsize=8.6,
    )
    figure.savefig(path, dpi=230, bbox_inches="tight")
    plt.close(figure)


def generate_report(input_path: Path, *, output_dir: Path, publish_dir: Path | None = None) -> ManagementReportArtifacts:
    """Gera estatísticas, narrativa e figuras de gestão a partir do JSONL."""

    records = load_records(input_path)
    summaries = summarize(records)
    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)
    descriptive_csv = destination / "gestao_estatisticas_descritivas.csv"
    dissertation_csv = destination / "gestao_tabela_dissertacao.csv"
    comparison_markdown = destination / "comparacao_gestao.md"
    methodology_markdown = destination / "metodologia_gestao.md"
    manifest_json = destination / "manifesto_analise_gestao.json"
    reentry_png = destination / "reentrada_comparativa.png"
    operations_png = destination / "gestao_operacional.png"
    clone_png = destination / "clonagem_e_contencao.png"
    table_png = destination / "tabela_gestao.png"

    headers = (
        "experiment", "experiment_title", "variant", "variant_label", "baseline_kind", "metric_name", "measurement_mode",
        "n", "blocks", "mean_ms", "stddev_ms", "min_ms", "p05_ms", "p25_ms", "median_ms", "p75_ms", "p90_ms", "p95_ms", "p99_ms", "max_ms", "iqr_ms",
        "mean_ci95_low_ms", "mean_ci95_high_ms", "objective_achieved_rate", "access_authorized_rate", "access_blocked_rate", "false_acceptance_rate",
        "operator_actions_during_event_mean", "operator_actions_after_event_mean", "automated_control_steps_mean", "control_plane_messages_mean", "switch_policy_operations_mean", "endpoint_prerequisites_mean", "persistent_audit_records_mean", "outcome",
    )
    normalized = [{key: round(float(value), 6) if isinstance(value, float) else value for key, value in row.items()} for row in summaries]
    _write_csv(descriptive_csv, normalized, headers)
    _write_csv(
        dissertation_csv,
        normalized,
        ("experiment", "variant_label", "n", "mean_ms", "stddev_ms", "median_ms", "p95_ms", "objective_achieved_rate", "access_authorized_rate", "access_blocked_rate", "false_acceptance_rate", "operator_actions_during_event_mean", "endpoint_prerequisites_mean", "control_plane_messages_mean", "persistent_audit_records_mean", "outcome"),
    )
    _write_comparison_markdown(comparison_markdown, normalized)
    _write_methodology(methodology_markdown)
    _plot_reentry(reentry_png, records, normalized)
    _plot_operations(operations_png, normalized)
    _plot_clones(clone_png, normalized)
    _plot_table(table_png, normalized)
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "project": SCENARIO,
        "input": _display_path(input_path),
        "input_sha256": _sha256(input_path),
        "record_count": len(records),
        "experiments": [experiment for experiment in ORDER if any(row["experiment"] == experiment for row in normalized)],
        "variants": [variant for variant in (C3_VARIANT, JUNIPER_VARIANT) if any(row["variant"] == variant for row in normalized)],
        "measurement_scope": "reference management workflow model; not Junos/RADIUS/BMv2/P4Runtime/ASIC benchmark",
        "artifacts": [_display_path(path) for path in (descriptive_csv, dissertation_csv, comparison_markdown, methodology_markdown, reentry_png, operations_png, clone_png, table_png)],
    }
    manifest_json.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    published: list[Path] = []
    if publish_dir is not None:
        target = Path(publish_dir)
        target.mkdir(parents=True, exist_ok=True)
        for artifact in (descriptive_csv, dissertation_csv, comparison_markdown, methodology_markdown, manifest_json, reentry_png, operations_png, clone_png, table_png):
            target_path = target / artifact.name
            shutil.copy2(artifact, target_path)
            published.append(target_path)
    return ManagementReportArtifacts(
        descriptive_csv=descriptive_csv,
        dissertation_csv=dissertation_csv,
        comparison_markdown=comparison_markdown,
        methodology_markdown=methodology_markdown,
        manifest_json=manifest_json,
        reentry_png=reentry_png,
        operations_png=operations_png,
        clone_png=clone_png,
        table_png=table_png,
        published=tuple(published),
    )
