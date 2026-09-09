"""Provisionamento de Kd conforme a seção 5.2.1 do SDD."""

from __future__ import annotations

import json
import os
import secrets
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .simulators import DOMAIN


def _write_private(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    temporary = Path(temporary_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            json.dump(value, output, ensure_ascii=False, indent=2, sort_keys=True)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    finally:
        if temporary.exists():
            temporary.unlink()


def provision_device(
    device_id: str,
    mac: str,
    *,
    controller_file: Path,
    endpoint_file: Path | None = None,
    device_class: str = "user",
    vlan: int = 10,
    rotate: bool = False,
) -> dict[str, object]:
    """Gera uma Kd de 256 bits e grava cópias privadas no laboratório.

    O arquivo de controlador pode conter várias identidades. Sem ``rotate`` a
    operação é idempotente para uma identidade já provisionada e recusa uma
    sobrescrita acidental.
    """

    data: dict[str, object] = {
        "schema_version": "1.2",
        "domain": DOMAIN.decode("ascii"),
        "devices": {},
    }
    if controller_file.exists():
        with controller_file.open("r", encoding="utf-8") as source:
            data = json.load(source)
    devices = data.setdefault("devices", {})
    if device_id in devices and not rotate:
        raise FileExistsError(f"Kd já provisionada para {device_id}; use --rotate explicitamente")
    kd = secrets.token_bytes(32)
    issued_at = datetime.now(timezone.utc).isoformat()
    entry = {
        "device_id": device_id,
        "mac": mac.lower(),
        "device_class": device_class,
        "vlan": int(vlan),
        "kd_hex": kd.hex(),
        "issued_at": issued_at,
        "key_version": int(devices.get(device_id, {}).get("key_version", 0)) + 1 if device_id in devices else 1,
    }
    devices[device_id] = entry
    _write_private(controller_file, data)
    if endpoint_file is not None:
        _write_private(
            endpoint_file,
            {
                "schema_version": "1.2",
                "domain": DOMAIN.decode("ascii"),
                "device_id": device_id,
                "kd_hex": kd.hex(),
                "key_version": entry["key_version"],
            },
        )
    return {"device_id": device_id, "controller_file": str(controller_file), "endpoint_file": str(endpoint_file) if endpoint_file else None, "key_version": entry["key_version"]}
