#!/usr/bin/env python3
"""Compila o programa P4 para BMv2 e grava o JSON, o P4Info e um manifesto."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

P4_DIR = Path(__file__).resolve().parent
SOURCE = P4_DIR / "identidade_observada.p4"
BUILD_DIR = P4_DIR / "build"
DEVICE_CONFIG = BUILD_DIR / "identidade_observada.json"
P4INFO = BUILD_DIR / "identidade_observada.p4info.txt"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compile_program() -> dict[str, str]:
    compiler = shutil.which("p4c-bm2-ss")
    options = []
    if compiler is None:
        compiler = shutil.which("p4c")
        options = ["--target", "bmv2"]
    if compiler is None:
        raise FileNotFoundError("p4c não encontrado; use avaliacao/bmv2/executar.sh, que compila em contêiner")
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    command = [compiler, *options, "--arch", "v1model", "--p4runtime-files", str(P4INFO), "-o", str(DEVICE_CONFIG), str(SOURCE)]
    subprocess.run(command, check=True)
    version = subprocess.run([compiler, "--version"], capture_output=True, text=True, check=False).stdout.strip()
    manifest = {
        "compiler": " ".join(version.split()),
        "source_sha256": _sha256(SOURCE),
        "device_config_sha256": _sha256(DEVICE_CONFIG),
        "p4info_sha256": _sha256(P4INFO),
    }
    (BUILD_DIR / "manifesto.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> int:
    try:
        print(json.dumps(compile_program()))
    except (FileNotFoundError, subprocess.CalledProcessError) as exc:
        print(f"[erro] {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
