#!/usr/bin/env python3
"""Compila exclusivamente a pipeline P4 do C3-agentless para BMv2."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


PROJECT_DIR = Path(__file__).resolve().parents[1]
ROOT = PROJECT_DIR.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common.p4runtime.toolchain import P4Program, compile_program, detect_toolchain  # noqa: E402


PROGRAM = ("C3-agentless", PROJECT_DIR / "p4" / "c3_agentless.p4", "c3_agentless")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compila C3-agentless para JSON BMv2 e P4Info")
    parser.add_argument("--output-dir", type=Path, default=PROJECT_DIR / "p4" / "build")
    args = parser.parse_args(argv)
    toolchain = detect_toolchain()
    if not toolchain.compiler:
        print("[erro] p4c/p4c-bm2-ss não encontrado", file=sys.stderr)
        return 2
    scenario, source, stem = PROGRAM
    args.output_dir.mkdir(parents=True, exist_ok=True)
    try:
        result = compile_program(
            P4Program(
                name=scenario,
                source=source,
                json_output=args.output_dir / f"{stem}.json",
                p4info_output=args.output_dir / f"{stem}.p4info.txt",
            ),
            compiler=toolchain.compiler,
        )
    except (FileNotFoundError, RuntimeError) as exc:
        print(f"[erro] {exc}", file=sys.stderr)
        return 1
    manifest_path = args.output_dir / "compile_manifest.json"
    manifest_path.write_text(
        json.dumps(
            {"schema_version": "1.2", "compiler": toolchain.compiler, "program": result},
            ensure_ascii=False,
            indent=2,
            default=str,
        )
        + "\n",
        encoding="utf-8",
    )
    print(json.dumps({"scenario": scenario, "source": str(source), "output_dir": str(args.output_dir)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
