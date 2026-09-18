#!/usr/bin/env python3
"""Executa a comparação de gestão C3-agentless × Juniper 802.1X/RADIUS."""

from __future__ import annotations

import argparse
import os
import tempfile
from pathlib import Path
from typing import Sequence

from common.management_comparison import CELLS, run_comparison
from common.management_reporting import generate_report


ROOT = Path(__file__).resolve().parent


def run(
    *,
    blocks: int,
    seed: int,
    phase: str,
    experiments: list[str] | None,
    output_dir: Path,
    publish_readme: bool,
) -> tuple[Path, Path, object]:
    """Atualiza uma coleta canônica sem acumular resultados intermediários."""

    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".management-comparison-", dir=destination) as temporary:
        staging = Path(temporary)
        raw, manifest, _ = run_comparison(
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
    publish_dir = ROOT / "figuras" / "gestao" if publish_readme else None
    artifacts = generate_report(raw_final, output_dir=destination, publish_dir=publish_dir)
    return raw_final, manifest_final, artifacts


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Comparação de gestão C3-agentless × Juniper Colorless 802.1X/RADIUS")
    parser.add_argument("--blocks", type=int, default=30, help="blocos por caso e variante; padrão: 30")
    parser.add_argument("--quick", action="store_true", help="equivale a cinco blocos")
    parser.add_argument("--seed", type=int, default=20260917)
    parser.add_argument("--phase", choices=("pilot", "main"), default="main")
    parser.add_argument("--experiment", choices=tuple(cell.experiment for cell in CELLS), action="append")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "resultados" / "gestao")
    parser.add_argument(
        "--publish-readme",
        action="store_true",
        help="publica CSV, metodologia e figuras em figuras/gestao/ para o README",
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
        artifacts.comparison_markdown,
        artifacts.methodology_markdown,
        artifacts.manifest_json,
        *artifacts.figures,
        *artifacts.published,
    ):
        print(artifact)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
