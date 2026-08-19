#!/usr/bin/env python3
"""Estatística reproduzível dos JSONL produzidos pelos três cenários.

Por padrão, analisa somente o arquivo mais recente de cada cenário para evitar
misturar batches com N diferentes. Use ``--all-runs`` para uma análise agregada.
As latências são de simulação/semântica de protocolo (veja cada README), não um
benchmark físico de throughput BMv2.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
from collections import defaultdict
from pathlib import Path
from statistics import mean, stdev
from typing import Dict, Iterable, List, Sequence

import numpy as np
from scipy.stats import mannwhitneyu


ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = ("vlan_tradicional", "dot1x_peap", "colorless_tese")
RESULT_DIRS = {
    "vlan_tradicional": ROOT / "cenario1_vlan_tradicional" / "results",
    "dot1x_peap": ROOT / "cenario2_dot1x_peap" / "results",
    "colorless_tese": ROOT / "cenario3_colorless_tese" / "results",
}
TABLES_DIR = ROOT / "comparacao" / "tabelas"


def latest_result_files(all_runs: bool = False) -> Dict[str, List[Path]]:
    files: Dict[str, List[Path]] = {}
    for scenario, directory in RESULT_DIRS.items():
        candidates = sorted(directory.glob("*.jsonl"), key=lambda path: path.stat().st_mtime)
        if not candidates:
            raise FileNotFoundError(f"nenhum JSONL encontrado para {scenario}: {directory}")
        files[scenario] = candidates if all_runs else [candidates[-1]]
    return files


def load_rows(all_runs: bool = False) -> List[dict]:
    rows: List[dict] = []
    for expected_scenario, paths in latest_result_files(all_runs).items():
        for path in paths:
            with path.open(encoding="utf-8") as source:
                for line_no, line in enumerate(source, 1):
                    if not line.strip():
                        continue
                    record = json.loads(line)
                    if record.get("scenario") != expected_scenario:
                        raise ValueError(f"{path}:{line_no}: cenário inesperado")
                    required = ("schema_version", "event", "run", "latency_ms", "blocked", "ops_humanas")
                    absent = [key for key in required if key not in record]
                    if absent:
                        raise ValueError(f"{path}:{line_no}: campos ausentes {absent}")
                    record["_source"] = str(path.relative_to(ROOT))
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
    return center - radius, center + radius


def cliffs_delta(a: Sequence[float], b: Sequence[float]) -> float:
    greater = less = 0
    for left in a:
        for right in b:
            if left > right:
                greater += 1
            elif left < right:
                less += 1
    return (greater - less) / (len(a) * len(b))


def effect_label(delta: float) -> str:
    magnitude = abs(delta)
    if magnitude < 0.147: return "negligível"
    if magnitude < 0.33: return "pequeno"
    if magnitude < 0.474: return "médio"
    return "grande"


def holm_adjust(rows: List[dict]) -> None:
    """Aplica Holm dentro de cada evento sobre os três testes pareados."""
    by_event: Dict[str, List[dict]] = defaultdict(list)
    for row in rows: by_event[row["event"]].append(row)
    for event_rows in by_event.values():
        ordered = sorted(event_rows, key=lambda item: item["p_value"])
        total = len(ordered); running = 0.0
        for index, row in enumerate(ordered):
            adjusted = min(1.0, (total - index) * row["p_value"])
            running = max(running, adjusted)
            row["p_value_holm"] = running


def describe(rows: Iterable[dict]) -> List[dict]:
    grouped: Dict[tuple[str, str], List[dict]] = defaultdict(list)
    for row in rows: grouped[(row["scenario"], row["event"])].append(row)
    summary: List[dict] = []
    for (scenario, event), group in sorted(grouped.items()):
        latencies = [float(row["latency_ms"]) for row in group]
        blocked = sum(bool(row["blocked"]) for row in group)
        ci_low, ci_high = wilson_interval(blocked, len(group))
        item = {
            "scenario": scenario, "event": event, "n": len(group),
            "mean_ms": round(mean(latencies), 6),
            "std_ms": round(stdev(latencies), 6) if len(latencies) > 1 else 0.0,
            "min_ms": round(min(latencies), 6), "p50_ms": round(percentile(latencies, 50), 6),
            "p90_ms": round(percentile(latencies, 90), 6), "p95_ms": round(percentile(latencies, 95), 6),
            "p99_ms": round(percentile(latencies, 99), 6), "max_ms": round(max(latencies), 6),
            "blocked_count": blocked, "blocked_rate": round(blocked / len(group), 6),
            "blocked_wilson_low": round(ci_low, 6), "blocked_wilson_high": round(ci_high, 6),
            "mean_ops_humanas": round(mean(float(row["ops_humanas"]) for row in group), 4),
        }
        end_to_end = [float(row["end_to_end_reaction_ms"]) for row in group if "end_to_end_reaction_ms" in row]
        if end_to_end:
            item["end_to_end_reaction_p50_ms"] = round(percentile(end_to_end, 50), 6)
        summary.append(item)
    return summary


def comparisons(rows: Iterable[dict]) -> List[dict]:
    grouped: Dict[tuple[str, str], List[float]] = defaultdict(list)
    for row in rows: grouped[(row["event"], row["scenario"])].append(float(row["latency_ms"]))
    output: List[dict] = []
    for event in ("E-A", "E-B", "E-C", "E-D"):
        available = [(scenario, grouped[(event, scenario)]) for scenario in SCENARIOS if grouped[(event, scenario)]]
        for index, (left_name, left) in enumerate(available):
            for right_name, right in available[index + 1:]:
                result = mannwhitneyu(left, right, alternative="two-sided", method="auto")
                delta = cliffs_delta(left, right)
                output.append({
                    "event": event, "scenario_a": left_name, "scenario_b": right_name,
                    "n_a": len(left), "n_b": len(right), "u_statistic": round(float(result.statistic), 6),
                    "p_value": float(result.pvalue), "cliffs_delta_a_minus_b": round(delta, 6),
                    "effect_magnitude": effect_label(delta),
                })
    holm_adjust(output)
    return output


def write_csv(path: Path, rows: List[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        return
    headers = sorted({key for row in rows for key in row})
    with path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=headers)
        writer.writeheader(); writer.writerows(rows)


def run(all_runs: bool = False, tables_dir: Path = TABLES_DIR) -> dict:
    rows = load_rows(all_runs)
    descriptive = describe(rows)
    inferential = comparisons(rows)
    write_csv(tables_dir / "comparacao_cenarios.csv", descriptive)
    write_csv(tables_dir / "mann_whitney_holm.csv", inferential)
    sources = {key: [str(path.relative_to(ROOT)) for path in value] for key, value in latest_result_files(all_runs).items()}
    manifest = {"rows": len(rows), "all_runs": all_runs, "sources": sources,
                "method": "percentis, Wilson 95%, Mann-Whitney U bilateral, Cliff's delta, Holm por evento"}
    (tables_dir / "manifesto_analise.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"manifest": manifest, "descriptive": descriptive, "inferential": inferential}


def main() -> int:
    parser = argparse.ArgumentParser(description="Analisa JSONL dos três cenários")
    parser.add_argument("--all-runs", action="store_true", help="combina todos os JSONL de cada cenário")
    parser.add_argument("--tables-dir", type=Path, default=TABLES_DIR)
    args = parser.parse_args()
    result = run(args.all_runs, args.tables_dir)
    print(json.dumps(result["manifest"], ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
