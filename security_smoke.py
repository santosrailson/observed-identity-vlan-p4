#!/usr/bin/env python3
"""Executa A1–A10 e falha se um critério de segurança não passar."""

from __future__ import annotations

import json

from common.security import run_security_smoke


def main() -> int:
    checks = run_security_smoke()
    payload = [check.as_dict() for check in checks]
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0 if all(check.passed for check in checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
