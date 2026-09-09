#!/usr/bin/env python3
"""Estatística compacta e pareada para o schema SDD 1.2.

Cada célula é repetida dentro dos mesmos blocos e a randomização ocorre no
nível do bloco. Portanto os testes principais usam diferenças pareadas, não
Mann–Whitney entre amostras independentes. O arquivo de entrada padrão é o
último ``resultados/dados_brutos.jsonl``; um caminho explícito evita misturar
coletas de fases ou seeds diferentes.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
from collections import defaultdict
from pathlib import Path
from statistics import mean, median
from typing import Callable, Iterable, Sequence

import numpy as np
from scipy.stats import friedmanchisquare, rankdata, wilcoxon


ROOT = Path(__file__).resolve().parents[1]
MATRIX_DIR = ROOT / "resultados"
TABLES_DIR = ROOT / "resultados"
SCENARIOS = ("C1", "C2", "C3-v0", "C3-v1", "C3-agentless")
LABELS = {
    "C1": "C1 · VLAN estática",
    "C2": "C2 · NAC/RADIUS",
    "C3-v0": "C3-v0 · token",
    "C3-v1": "C3-v1 · sessão",
    "C3-agentless": "C3-agentless · zero-touch",
}


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1_048_576), b""):
            digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


# Somente hipóteses definidas antes da coleta entram na tabela inferencial.
PAIRINGS = (
    ("authentication", "E3", "E2", "TLS full", "PEAP"),
    ("authentication", "E4", "E2", "TLS resume", "PEAP"),
    ("reattach", "E6", "E4", "C3-v1 secure", "TLS resume"),
    ("reattach", "E7", "E4", "C3-v1 fast", "TLS resume"),
    ("reattach", "E6", "E2", "C3-v1 secure", "PEAP"),
    ("reattach", "E6", "E3", "C3-v1 secure", "TLS full"),
    ("ablation", "E6", "E8", "C3-v1 secure", "C3-v0 token"),
    ("ablation", "E7", "E6", "C3-v1 fast", "C3-v1 secure"),
    ("load", "E12", "E6", "C3-v1 sob carga", "C3-v1 nominal"),
    ("agentless", "E13", "E4", "C3 agentless reattach", "TLS resume"),
    ("agentless", "E13", "E6", "C3 agentless reattach", "C3-v1 secure"),
    ("agentless", "E14", "E7", "C3 agentless fast", "C3-v1 fast"),
)
FRIEDMAN_GROUPS = (
    ("authentication-pc", ("E2", "E3", "E4")),
    ("reattach", ("E8", "E6", "E7")),
    ("reattach-agentless", ("E4", "E6", "E13")),
)


def latest_result_files(all_runs: bool = False, input_paths: Sequence[Path] | None = None) -> list[Path]:
    if input_paths:
        paths = [Path(path) for path in input_paths]
        missing = [str(path) for path in paths if not path.exists()]
        if missing:
            raise FileNotFoundError(f"JSONL não encontrado: {missing}")
        return paths
    canonical = MATRIX_DIR / "dados_brutos.jsonl"
    candidates = ([canonical] if canonical.exists() else []) + sorted(
        MATRIX_DIR.glob("coleta_*.jsonl"), key=lambda path: path.stat().st_mtime
    )
    if not candidates:
        raise FileNotFoundError(
            "nenhuma coleta SDD 1.2 em resultados; execute primeiro "
            "python3 run_comparacoes.py --blocks 20"
        )
    complete = []
    for candidate in candidates:
        manifest_path = (
            MATRIX_DIR / "manifesto_coleta.json"
            if candidate.name == "dados_brutos.jsonl"
            else candidate.with_suffix(".manifest.json")
        )
        if not manifest_path.exists():
            continue
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            scenarios = {cell["scenario"] for cell in manifest.get("cells", [])}
        except (OSError, ValueError, KeyError, TypeError):
            continue
        if set(SCENARIOS).issubset(scenarios):
            complete.append(candidate)
    if complete:
        return complete if all_runs else [complete[-1]]
    if len(candidates) == 1:
        return candidates
    raise FileNotFoundError(
        "há apenas coletas parciais em resultados; execute uma matriz completa "
        "com python3 run_comparacoes.py ou passe --input explicitamente"
    )


def load_rows(
    all_runs: bool = False,
    input_paths: Sequence[Path] | None = None,
) -> list[dict]:
    rows: list[dict] = []
    for path in latest_result_files(all_runs, input_paths):
        dataset = path.stem
        with path.open(encoding="utf-8") as source:
            for line_no, line in enumerate(source, 1):
                if not line.strip():
                    continue
                record = json.loads(line)
                required = (
                    "schema_version",
                    "run_id",
                    "block_id",
                    "scenario",
                    "variant",
                    "experiment",
                    "metric_name",
                    "success",
                    "segment_correct",
                    "blocked",
                    "failure_reason",
                )
                absent = [key for key in required if key not in record]
                if absent:
                    raise ValueError(f"{path}:{line_no}: campos ausentes {absent}")
                if record["schema_version"] != "1.2":
                    raise ValueError(f"{path}:{line_no}: schema não é 1.2")
                record["_source"] = str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path)
                record["_dataset"] = dataset
                rows.append(record)
    return rows


def percentile(values: Sequence[float], q: float) -> float:
    return float(np.percentile(np.asarray(values, dtype=float), q))


def wilson_interval(successes: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    if not n:
        return (float("nan"), float("nan"))
    p = successes / n
    denominator = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denominator
    radius = z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n) / denominator
    return max(0.0, center - radius), min(1.0, center + radius)


def bootstrap_interval(
    values: Sequence[float],
    statistic: Callable[[np.ndarray], float],
    *,
    seed: int,
    resamples: int = 4000,
) -> tuple[float, float]:
    if not values:
        return (float("nan"), float("nan"))
    data = np.asarray(values, dtype=float)
    if len(data) == 1:
        value = float(data[0])
        return (value, value)
    rng = np.random.default_rng(seed)
    indexes = rng.integers(0, len(data), size=(resamples, len(data)))
    sampled = data[indexes]
    estimates = np.asarray([statistic(sample) for sample in sampled], dtype=float)
    return float(np.percentile(estimates, 2.5)), float(np.percentile(estimates, 97.5))


def _measurement_mode(row: dict) -> str:
    """Identifica o relógio/backend sem misturar medições incompatíveis."""

    return str(row.get("measurement_mode") or "unknown")


def _block_key(row: dict) -> tuple[str, str, int]:
    return str(row["_dataset"]), _measurement_mode(row), int(row["block_id"])


def _metric_rows(rows: Iterable[dict]) -> list[dict]:
    output = []
    for row in rows:
        value = row.get("metric_ms")
        if value is None:
            continue
        try:
            value = float(value)
        except (TypeError, ValueError):
            continue
        if not math.isfinite(value):
            continue
        normalized = dict(row)
        normalized["_metric"] = value
        output.append(normalized)
    return output


def describe(rows: Iterable[dict]) -> list[dict]:
    """Resumo com apenas os números úteis para a decisão experimental."""

    grouped: dict[tuple[str, str, str, str, str, str], list[dict]] = defaultdict(list)
    for row in _metric_rows(rows):
        grouped[
            (
                row["scenario"],
                row["variant"],
                row["experiment"],
                row.get("device_class", "unknown"),
                row["metric_name"],
                _measurement_mode(row),
            )
        ].append(row)
    output: list[dict] = []
    for (scenario, variant, experiment, device_class, metric_name, measurement_mode), group in sorted(grouped.items()):
        values = [row["_metric"] for row in group]
        successes = sum(bool(row["success"]) for row in group)
        blocked = sum(bool(row["blocked"]) for row in group)
        false_acceptance = sum(bool(row.get("false_acceptance")) for row in group)
        mean_ci_low, mean_ci_high = bootstrap_interval(
            values,
            np.mean,
            seed=sum((index + 1) * ord(char) for index, char in enumerate(experiment)),
        )
        median_ci_low, median_ci_high = bootstrap_interval(
            values,
            np.median,
            seed=sum((index + 1) * ord(char) for index, char in enumerate(experiment)) + 1,
        )
        success_low, success_high = wilson_interval(successes, len(group))
        output.append(
            {
                "scenario": scenario,
                "scenario_label": LABELS.get(scenario, scenario),
                "variant": variant,
                "experiment": experiment,
                "device_class": device_class,
                "metric_name": metric_name,
                "measurement_mode": measurement_mode,
                "n": len(group),
                "n_blocks": len({_block_key(row) for row in group}),
                "mean_ms": round(mean(values), 6),
                "std_ms": round(float(np.std(np.asarray(values, dtype=float), ddof=1)), 6) if len(values) > 1 else 0.0,
                "min_ms": round(min(values), 6),
                "p25_ms": round(percentile(values, 25), 6),
                "median_ms": round(median(values), 6),
                "p75_ms": round(percentile(values, 75), 6),
                "p90_ms": round(percentile(values, 90), 6),
                "iqr_ms": round(percentile(values, 75) - percentile(values, 25), 6),
                "p95_ms": round(percentile(values, 95), 6),
                "p99_ms": round(percentile(values, 99), 6),
                "max_ms": round(max(values), 6),
                "mean_ci95_low_ms": round(mean_ci_low, 6),
                "mean_ci95_high_ms": round(mean_ci_high, 6),
                "median_ci95_low_ms": round(median_ci_low, 6),
                "median_ci95_high_ms": round(median_ci_high, 6),
                "success_rate": round(successes / len(group), 6),
                "success_wilson_low": round(success_low, 6),
                "success_wilson_high": round(success_high, 6),
                "blocked_rate": round(blocked / len(group), 6),
                "false_acceptance_rate": round(false_acceptance / len(group), 6),
            }
        )
    return output


def _paired_values(rows: Iterable[dict], left_experiment: str, right_experiment: str) -> tuple[list[float], list[float]]:
    grouped: dict[tuple[str, str, int], dict[str, float]] = defaultdict(dict)
    for row in _metric_rows(rows):
        experiment = str(row["experiment"])
        if experiment not in {left_experiment, right_experiment}:
            continue
        grouped[_block_key(row)][experiment] = float(row["_metric"])
    pairs = [(values[left_experiment], values[right_experiment]) for values in grouped.values() if left_experiment in values and right_experiment in values]
    return [pair[0] for pair in pairs], [pair[1] for pair in pairs]


def paired_rank_biserial(differences: Sequence[float]) -> float:
    nonzero = np.asarray([value for value in differences if value != 0], dtype=float)
    if not len(nonzero):
        return 0.0
    ranks = rankdata(np.abs(nonzero), method="average")
    return float((ranks[nonzero > 0].sum() - ranks[nonzero < 0].sum()) / ranks.sum())


def _wilcoxon_pvalue(differences: Sequence[float]) -> tuple[float, float]:
    nonzero = [value for value in differences if value != 0]
    if len(nonzero) < 2:
        return float("nan"), 1.0
    result = wilcoxon(nonzero, alternative="two-sided", method="auto")
    return float(result.statistic), float(result.pvalue)


def comparisons(rows: Iterable[dict]) -> list[dict]:
    output: list[dict] = []
    for family, left_exp, right_exp, left_label, right_label in PAIRINGS:
        left, right = _paired_values(rows, left_exp, right_exp)
        if not left:
            continue
        differences = [a - b for a, b in zip(left, right)]
        statistic, p_value = _wilcoxon_pvalue(differences)
        ci_low, ci_high = bootstrap_interval(differences, np.mean, seed=sum(ord(char) for char in left_exp + right_exp))
        output.append(
            {
                "family": family,
                "experiment_a": left_exp,
                "experiment_b": right_exp,
                "label_a": left_label,
                "label_b": right_label,
                "n_blocks": len(differences),
                "mean_delta_a_minus_b_ms": round(mean(differences), 6),
                "median_delta_a_minus_b_ms": round(median(differences), 6),
                "delta_ci95_low_ms": round(ci_low, 6),
                "delta_ci95_high_ms": round(ci_high, 6),
                "wilcoxon_statistic": round(statistic, 6) if math.isfinite(statistic) else None,
                "p_value": p_value,
                "paired_rank_biserial": round(paired_rank_biserial(differences), 6),
                "interpretation": "A mais lento" if mean(differences) > 0 else "A mais rápido ou igual",
            }
        )
    holm_adjust(output)
    return output


def holm_adjust(rows: list[dict]) -> None:
    """Ajusta p-values dentro de cada família planejada."""

    families: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        families[str(row["family"])].append(row)
    for family_rows in families.values():
        ordered = sorted(family_rows, key=lambda row: row["p_value"])
        running = 0.0
        total = len(ordered)
        for index, row in enumerate(ordered):
            adjusted = min(1.0, (total - index) * float(row["p_value"]))
            running = max(running, adjusted)
            row["p_value_holm"] = float(f"{running:.12g}")


def global_tests(rows: Iterable[dict]) -> list[dict]:
    """Friedman por família, respeitando somente blocos completos."""

    metric_rows = _metric_rows(rows)
    output: list[dict] = []
    for family, experiments in FRIEDMAN_GROUPS:
        by_block: dict[tuple[str, int], dict[str, float]] = defaultdict(dict)
        for row in metric_rows:
            if row["experiment"] in experiments:
                by_block[_block_key(row)][row["experiment"]] = row["_metric"]
        complete = [block for block in by_block.values() if all(experiment in block for experiment in experiments)]
        if len(complete) < 2:
            continue
        samples = [[block[experiment] for block in complete] for experiment in experiments]
        result = friedmanchisquare(*samples)
        output.append(
            {
                "family": family,
                "test": "friedman",
                "experiments": ",".join(experiments),
                "n_blocks": len(complete),
                "statistic": round(float(result.statistic), 6),
                "p_value": float(result.pvalue),
            }
        )
    holm_adjust(output)
    return output


def correctness(rows: Iterable[dict]) -> list[dict]:
    grouped: dict[tuple[str, str, str, str], list[dict]] = defaultdict(list)
    for row in rows:
        grouped[(row["scenario"], row["variant"], row["experiment"], _measurement_mode(row))].append(row)
    output = []
    for (scenario, variant, experiment, measurement_mode), group in sorted(grouped.items()):
        n = len(group)
        success = sum(bool(row["success"]) for row in group)
        blocked = sum(bool(row["blocked"]) for row in group)
        false_acceptance = sum(bool(row.get("false_acceptance")) for row in group)
        low, high = wilson_interval(success, n)
        output.append(
            {
                "scenario": scenario,
                "scenario_label": LABELS.get(scenario, scenario),
                "variant": variant,
                "experiment": experiment,
                "measurement_mode": measurement_mode,
                "n": n,
                "success_rate": round(success / n, 6),
                "success_wilson_low": round(low, 6),
                "success_wilson_high": round(high, 6),
                "blocked_rate": round(blocked / n, 6),
                "false_acceptance_rate": round(false_acceptance / n, 6),
                "failure_reasons": ";".join(sorted({str(row["failure_reason"]) for row in group if row["failure_reason"]})),
            }
        )
    return output


def write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    headers = sorted({key for row in rows for key in row})
    with path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=headers, extrasaction="ignore", lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def run(
    all_runs: bool = False,
    tables_dir: Path = TABLES_DIR,
    input_paths: Sequence[Path] | None = None,
) -> dict:
    rows = load_rows(all_runs, input_paths)
    descriptive = describe(rows)
    inferential = comparisons(rows)
    global_summary = global_tests(rows)
    correctness_summary = correctness(rows)
    write_csv(tables_dir / "resumo_descritivo.csv", descriptive)
    write_csv(tables_dir / "comparacao_cenarios.csv", descriptive)
    write_csv(tables_dir / "comparacoes_pareadas.csv", inferential)
    write_csv(tables_dir / "comparacoes_globais.csv", global_summary)
    write_csv(tables_dir / "corretude_e_seguranca.csv", correctness_summary)
    paths = latest_result_files(all_runs, input_paths)
    manifest = {
        "schema_version": "1.2",
        "rows": len(rows),
        "blocks": len({_block_key(row) for row in rows}),
        "sources": [str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path) for path in paths],
        "source_hashes": {str(path): file_sha256(path) for path in paths},
        "method": {
            "descriptive": "média, mediana, IQR, p95 e bootstrap percentile 95%",
            "rates": "Wilson 95%",
            "global": "Friedman por família em blocos completos",
            "paired": "Wilcoxon signed-rank bilateral",
            "effect": "paired rank-biserial",
            "multiplicity": "Holm por família planejada",
        },
        "planned_comparisons": [
            {"family": family, "experiment_a": left, "experiment_b": right}
            for family, left, right, _, _ in PAIRINGS
        ],
        "global_groups": [{"family": family, "experiments": list(experiments)} for family, experiments in FRIEDMAN_GROUPS],
        "metric_rule": "somente metric_ms; T_segment_ok e decisões de segurança permanecem separados por metric_name",
        "mode_rule": "measurement_mode também particiona resumo, pares e blocos; relógio virtual não é misturado com BMv2",
    }
    tables_dir.mkdir(parents=True, exist_ok=True)
    (tables_dir / "manifesto_analise.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {
        "manifest": manifest,
        "descriptive": descriptive,
        "inferential": inferential,
        "global": global_summary,
        "correctness": correctness_summary,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Analisa coleta JSONL SDD 1.2")
    parser.add_argument("--input", action="append", type=Path, help="JSONL; pode ser repetido")
    parser.add_argument("--all-runs", action="store_true", help="usa todas as matrizes em resultados")
    parser.add_argument("--tables-dir", type=Path, default=TABLES_DIR)
    args = parser.parse_args()
    result = run(args.all_runs, args.tables_dir, args.input)
    print(json.dumps(result["manifest"], ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
