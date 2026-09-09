#!/usr/bin/env python3
"""Executa exclusivamente os testes do C3-agentless principal."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def main() -> int:
    completed = subprocess.run(
        [sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests", "-v"],
        cwd=ROOT,
    )
    if completed.returncode == 0:
        print("\n[ok] suíte C3-agentless", flush=True)
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
