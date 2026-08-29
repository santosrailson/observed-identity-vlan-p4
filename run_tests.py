#!/usr/bin/env python3
"""Executa toda a suíte, preservando o contexto de imports de cada cenário."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent
COMMANDS = (
    (ROOT, [sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests", "-v"]),
    (ROOT / "cenario1_vlan_tradicional", [sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests", "-v"]),
    (ROOT / "cenario2_dot1x_peap", [sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests", "-v"]),
    (ROOT / "cenario3_colorless_tese", [sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests", "-v"]),
)


def main() -> int:
    for directory, command in COMMANDS:
        print(f"\n== {directory.relative_to(ROOT) or '.'} ==", flush=True)
        completed = subprocess.run(command, cwd=directory)
        if completed.returncode:
            return completed.returncode
    print("\n[ok] suíte completa", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
