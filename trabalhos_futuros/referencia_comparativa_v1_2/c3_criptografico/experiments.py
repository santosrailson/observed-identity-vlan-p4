#!/usr/bin/env python3
"""Compatibilidade para executar as variantes C3.

O D2/ML legado permanece no diretório para reprodução da tese, mas a coleta
comparável oficial é agora a matriz comum: C3-v0 é a ablação do token,
C3-v1 é o fluxo challenge-response com sessão ligada à porta e C3-agentless
é a alternativa zero-touch baseada em fingerprint observado no servidor.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common.matrix import run_matrix, select_cells  # noqa: E402


SCENARIOS_BY_MODE = {
    "all": ("C3-v0", "C3-v1", "C3-agentless"),
    "crypto": ("C3-v0", "C3-v1"),
    "agentless": ("C3-agentless",),
}
EVENTS = sorted({cell.event for cell in select_cells(SCENARIOS_BY_MODE["all"])})


def run_experiments(
    repetitions: int,
    seed: int,
    only_event: str | None = None,
    *,
    mode: str = "all",
) -> Path:
    scenarios = SCENARIOS_BY_MODE[mode]
    experiments = None
    if only_event:
        experiments = [
            cell.experiment
            for cell in select_cells(scenarios)
            if cell.event == only_event
        ]
        if not experiments:
            raise ValueError(f"nenhuma célula C3 no modo {mode} para {only_event}")
    result, _, _ = run_matrix(
        blocks=repetitions,
        seed=seed,
        phase="pilot" if repetitions <= 20 else "main",
        scenarios=scenarios,
        experiments=experiments,
    )
    print(f"coleta SDD 1.2 C3 ({mode}): {result}")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Experimentos C3: criptográfico e zero-touch agentless")
    parser.add_argument("--runs", type=int, default=20, help="blocos por célula")
    parser.add_argument("--quick", action="store_true", help="equivale a --runs 5")
    parser.add_argument("--seed", type=int, default=20260829)
    parser.add_argument(
        "--mode",
        choices=tuple(SCENARIOS_BY_MODE),
        default="all",
        help="all compara as três variantes; agentless não requer credencial no endpoint",
    )
    parser.add_argument("--event", choices=EVENTS)
    parser.add_argument(
        "--report",
        action="store_true",
        help="gera PNG, PDF e CSV legíveis a partir do JSONL desta execução",
    )
    parser.add_argument("--report-dir", type=Path, help="diretório opcional do relatório visual")
    args = parser.parse_args()
    result = run_experiments(5 if args.quick else args.runs, args.seed, args.event, mode=args.mode)
    if args.report:
        from comparacao.relatorio_cenario import generate_report

        artifacts = generate_report(result, output_dir=args.report_dir)
        print(f"relatório PNG: {artifacts.png}")
        print(f"relatório PDF: {artifacts.pdf}")
        print(f"tabela CSV: {artifacts.csv}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
