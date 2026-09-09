#!/usr/bin/env python3
"""Provisiona Kd sem colocar segredo no Git."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common.provision import provision_device  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Provisiona Kd de um dispositivo C3-v1")
    parser.add_argument("--device-id", required=True)
    parser.add_argument("--mac", required=True)
    parser.add_argument("--class", dest="device_class", default="user")
    parser.add_argument("--vlan", type=int, default=10)
    parser.add_argument("--controller-file", type=Path, default=ROOT / "cenario3_colorless_tese" / "secrets.json")
    parser.add_argument("--endpoint-file", type=Path)
    parser.add_argument("--rotate", action="store_true")
    args = parser.parse_args()
    result = provision_device(
        args.device_id,
        args.mac,
        controller_file=args.controller_file,
        endpoint_file=args.endpoint_file,
        device_class=args.device_class,
        vlan=args.vlan,
        rotate=args.rotate,
    )
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
