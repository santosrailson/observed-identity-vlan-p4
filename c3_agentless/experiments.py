#!/usr/bin/env python3
"""Executa E13--E17 e gera os artefatos estatísticos do C3-agentless."""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
from pathlib import Path
from typing import Sequence


PROJECT_DIR = Path(__file__).resolve().parent
ROOT = PROJECT_DIR.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common.agentless_matrix import CELLS, run_experiments  # noqa: E402
from common.agentless_reporting import generate_report  # noqa: E402


def run(
    *,
    blocks: int,
    seed: int,
    phase: str,
    experiments: list[str] | None,
    output_dir: Path,
    publish_readme: bool,
) -> tuple[Path, Path, object]:
    """Gera uma coleta canônica sem acumular diretórios por cenário."""

    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".c3-agentless-", dir=destination) as temporary:
        staging = Path(temporary)
        raw, manifest, _ = run_experiments(
            blocks=blocks,
            seed=seed,
            phase=phase,
            experiments=experiments,
            output=staging / "dados_brutos.jsonl",
        )
        raw_final = destination / "dados_brutos.jsonl"
        manifest_final = destination / "manifesto_coleta.json"
        os.replace(raw, raw_final)
        os.replace(manifest, manifest_final)
    publish_dir = ROOT / "figuras" / "estatisticas" if publish_readme else None
    artifacts = generate_report(raw_final, output_dir=destination, publish_dir=publish_dir)
    return raw_final, manifest_final, artifacts


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Matriz estatística exclusiva do C3-agentless")
    parser.add_argument("--blocks", type=int, default=30, help="blocos por experimento; padrão: 30")
    parser.add_argument("--quick", action="store_true", help="equivale a cinco blocos")
    parser.add_argument("--seed", type=int, default=20260909)
    parser.add_argument("--phase", choices=("pilot", "main"), default="main")
    parser.add_argument("--experiment", choices=tuple(cell.experiment for cell in CELLS), action="append")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "resultados")
    parser.add_argument(
        "--publish-readme",
        action="store_true",
        help="atualiza figuras/estatisticas/ para uso direto no README",
    )
    args = parser.parse_args(argv)
    raw, manifest, artifacts = run(
        blocks=5 if args.quick else args.blocks,
        seed=args.seed,
        phase=args.phase,
        experiments=args.experiment,
        output_dir=args.output_dir,
        publish_readme=args.publish_readme,
    )
    print(f"dados brutos: {raw}")
    print(f"manifesto: {manifest}")
    for artifact in (
        artifacts.descriptive_csv,
        artifacts.dissertation_csv,
        artifacts.dissertation_markdown,
        artifacts.formulas_markdown,
        artifacts.manifest_json,
        *artifacts.figures,
        *artifacts.published,
    ):
        print(artifact)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
