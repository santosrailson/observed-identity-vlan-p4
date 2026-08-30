#!/usr/bin/env python3
"""Compila os pipelines P4 do laboratório para JSON BMv2 + P4Info.

Uso no container ``p4lang/p4c``:

    python3 scripts/compile_bmv2.py --program c3-v1
    python3 scripts/compile_bmv2.py --all

``--all`` é uma verificação de portabilidade dos cenários. Os profiles reais
do Compose exercitam tanto C3-v1 quanto a variante C3-agentless zero-touch.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path


PROJECT_DIR = Path(__file__).resolve().parents[1]
ROOT = PROJECT_DIR.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common.p4runtime.toolchain import P4Program, compile_program, detect_toolchain  # noqa: E402


PROGRAMS = {
    "c1": ("C1", ROOT / "cenario1_vlan_tradicional/p4/static_vlan.p4", "static_vlan"),
    "c2": ("C2", ROOT / "cenario2_dot1x_peap/p4/dot1x.p4", "dot1x"),
    "c3-v0": ("C3-v0", PROJECT_DIR / "p4/colorless.p4", "colorless_v0"),
    "c3-v1": ("C3-v1", PROJECT_DIR / "p4/colorless_v1.p4", "colorless_v1"),
    "c3-agentless": ("C3-agentless", PROJECT_DIR / "p4/colorless_agentless.p4", "colorless_agentless"),
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compila fontes P4 para BMv2")
    parser.add_argument(
        "--program",
        choices=tuple(PROGRAMS),
        default="c3-v1",
        help="pipeline a compilar; use --all para todos",
    )
    parser.add_argument("--all", action="store_true", help="compila C1, C2, C3-v0, C3-v1 e C3-agentless")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=PROJECT_DIR / "p4/build",
        help="diretório para JSON, P4Info e manifestos",
    )
    args = parser.parse_args(argv)
    selected = tuple(PROGRAMS) if args.all else (args.program,)
    toolchain = detect_toolchain()
    if not toolchain.compiler:
        print("[erro] p4c/p4c-bm2-ss não encontrado", file=sys.stderr)
        return 2

    args.output_dir.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, object] = {
        "schema_version": "1.2",
        "compiler": toolchain.compiler,
        "programs": [],
    }
    for key in selected:
        scenario, source, stem = PROGRAMS[key]
        program = P4Program(
            name=scenario,
            source=source,
            json_output=args.output_dir / f"{stem}.json",
            p4info_output=args.output_dir / f"{stem}.p4info.txt",
        )
        print(f"[p4c] {scenario}: {source}", flush=True)
        try:
            result = compile_program(program, compiler=toolchain.compiler)
        except (FileNotFoundError, RuntimeError) as exc:
            print(f"[erro] {exc}", file=sys.stderr)
            return 1
        manifest["programs"].append(result)

    manifest_path = args.output_dir / "compile_manifest.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")
    print(json.dumps({"output_dir": str(args.output_dir), "programs": list(selected)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
