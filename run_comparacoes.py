#!/usr/bin/env python3
"""Executa a matriz completa e materializa o relatório único de comparações."""

from __future__ import annotations

import argparse
import os
import tempfile
from pathlib import Path
from typing import Sequence

from common.matrix import run_matrix
from comparacao.avaliacao_unificada import DEFAULT_OUTPUT_DIR, EvaluationArtifacts, generate_artifacts


def run(
    *,
    blocks: int = 20,
    seed: int = 20260829,
    phase: str = "pilot",
    output_dir: Path = DEFAULT_OUTPUT_DIR,
) -> tuple[Path, Path, EvaluationArtifacts]:
    """Executa uma matriz comum e substitui somente os artefatos canônicos.

    A coleta é primeiro gravada numa área temporária dentro do diretório final.
    Depois de completa, dados e manifesto substituem os arquivos da última
    execução; não são criadas pastas de resultado por cenário ou por gráfico.
    """

    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".avaliacao-", dir=destination) as temporary:
        staging = Path(temporary)
        raw_staging = staging / "dados_brutos.jsonl"
        raw_path, manifest_path, _ = run_matrix(
            blocks=blocks,
            seed=seed,
            phase=phase,
            output=raw_staging,
        )
        raw_final = destination / "dados_brutos.jsonl"
        manifest_final = destination / "manifesto_coleta.json"
        os.replace(raw_path, raw_final)
        os.replace(manifest_path, manifest_final)
    artifacts = generate_artifacts(raw_final, output_dir=destination)
    return raw_final, manifest_final, artifacts


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Executa as seis comparações e grava todos os resultados em resultados/"
    )
    parser.add_argument("--blocks", type=int, default=20, help="blocos pareados por célula")
    parser.add_argument("--quick", action="store_true", help="equivale a cinco blocos")
    parser.add_argument("--seed", type=int, default=20260829)
    parser.add_argument("--phase", choices=("pilot", "main"), default="pilot")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    args = parser.parse_args(argv)
    blocks = 5 if args.quick else args.blocks
    raw, manifest, artifacts = run(
        blocks=blocks,
        seed=args.seed,
        phase=args.phase,
        output_dir=args.output_dir,
    )
    print(f"dados brutos: {raw}")
    print(f"manifesto: {manifest}")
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
