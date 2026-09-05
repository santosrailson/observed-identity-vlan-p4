"""Schema e persistência dos resultados experimentais.

O schema é deliberadamente pequeno, mas preserva os campos que permitem
auditar uma execução: bloco, seed, relógio, hashes, configuração, resultado e
causa da falha. A simulação usa um domínio monotônico virtual; uma execução
real deve substituir somente o relógio/adaptador de rede.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Mapping


SCHEMA_VERSION = "1.2"

REQUIRED_FIELDS = (
    "schema_version",
    "run_id",
    "block_id",
    "scenario",
    "variant",
    "experiment",
    "event",
    "seed",
    "device_id",
    "t_down_ns",
    "t0_linkup_ns",
    "success",
    "segment_correct",
    "blocked",
    "failure_reason",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    """Calcula o hash de um arquivo, retornando um identificador explícito."""
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


def source_tree_hash(root: Path) -> str:
    """Hash estável dos fontes versionáveis do projeto.

    O HEAD do Git sozinho não identifica alterações locais ainda não commitadas;
    por isso o manifest também incorpora conteúdo e caminho dos arquivos.
    """
    digest = hashlib.sha256()
    ignored_parts = {".git", "results", "resultados", "figuras", "tabelas", "__pycache__"}
    ignored_names = {".DS_Store", "secrets.json", "inventory.json", "policy.json", "behavior_tree.json"}
    paths: list[Path] = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        if any(part in ignored_parts for part in relative.parts):
            continue
        if path.name in ignored_names or path.suffix in {".pyc", ".pyo"}:
            continue
        if "ml" in relative.parts and "models" in relative.parts:
            continue
        paths.append(path)
    for path in sorted(paths):
        relative = path.relative_to(root).as_posix().encode("utf-8")
        digest.update(len(relative).to_bytes(4, "big"))
        digest.update(relative)
        with path.open("rb") as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(chunk)
    return f"tree:{digest.hexdigest()}"


def controller_hash(root: Path) -> str:
    """Retorna HEAD + hash do working tree para rastreabilidade."""
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
            timeout=2,
        )
        commit = completed.stdout.strip() if completed.returncode == 0 else "unknown"
    except (OSError, subprocess.SubprocessError):
        commit = "unknown"
    return f"git:{commit};{source_tree_hash(root)}"


def software_versions() -> dict[str, str]:
    """Versões declaradas, incluindo dependências externas não executadas."""
    return {
        "python": sys.version.split()[0],
        "runner": "common-reference-testbed-1.2",
        "measurement": "simulated_monotonic_ns",
        "bmv2": "not-run-reference",
        "p4c": "not-run-reference",
        "p4runtime": "adapter-optional",
        "freeradius": "not-run-reference",
        "hostapd": "not-run-reference",
        "wpa_supplicant": "not-run-reference",
    }


def new_run_id(phase: str, block_id: int, experiment: str, seed: int) -> str:
    """Identificador único, legível e não reutilizável."""
    nonce = uuid.uuid4().hex[:12]
    return f"{phase}-b{block_id:04d}-{experiment.lower()}-{seed}-{nonce}"


def validate_record(record: Mapping[str, object]) -> None:
    """Valida invariantes do schema antes de persistir um registro."""
    missing = [field for field in REQUIRED_FIELDS if field not in record]
    if missing:
        raise ValueError(f"campos obrigatórios ausentes: {missing}")
    if record["schema_version"] != SCHEMA_VERSION:
        raise ValueError(f"schema incompatível: {record['schema_version']}")
    if not record["run_id"]:
        raise ValueError("run_id não pode ser vazio")
    if not isinstance(record["block_id"], int) or record["block_id"] < 0:
        raise ValueError("block_id deve ser inteiro não negativo")
    if not isinstance(record["seed"], int):
        raise ValueError("seed deve ser inteiro")
    for field in ("success", "segment_correct", "blocked"):
        if not isinstance(record[field], bool):
            raise ValueError(f"{field} deve ser booleano")
    if not isinstance(record["t_down_ns"], int) or not isinstance(record["t0_linkup_ns"], int):
        raise ValueError("timestamps devem ser inteiros em ns")
    if record["t0_linkup_ns"] < record["t_down_ns"]:
        raise ValueError("t0_linkup_ns não pode preceder t_down_ns")
    success = record["success"]
    if success and record.get("t2_segment_ok_ns") is None:
        raise ValueError("sucesso exige t2_segment_ok_ns")
    if success and not record["segment_correct"]:
        raise ValueError("sucesso exige segment_correct=true")
    if success and (not isinstance(record.get("t2_segment_ok_ns"), int) or record["t2_segment_ok_ns"] < record["t0_linkup_ns"]):
        raise ValueError("t2_segment_ok_ns inválido")
    if not success and record.get("failure_reason") in (None, ""):
        raise ValueError("falha exige failure_reason")
    if not success and record.get("t_segment_ok_ns") is not None:
        raise ValueError("falha não pode ter T_segment_ok observado")
    if record.get("metric_ms") is not None and float(record["metric_ms"]) < 0:
        raise ValueError("metric_ms não pode ser negativo")


def write_jsonl_atomic(records: Iterable[Mapping[str, object]], destination: Path) -> None:
    """Escreve JSONL sem sobrescrever uma coleta anterior."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        raise FileExistsError(f"resultado já existe: {destination}")
    temporary = destination.with_name(f".{destination.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("w", encoding="utf-8") as output:
            for record in records:
                validate_record(record)
                output.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, destination)
    finally:
        if temporary.exists():
            temporary.unlink()


def write_json_atomic(value: Mapping[str, object], destination: Path) -> None:
    """Escreve um manifesto sem sobrescrever uma coleta anterior."""

    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        raise FileExistsError(f"manifesto já existe: {destination}")
    temporary = destination.with_name(f".{destination.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("w", encoding="utf-8") as output:
            json.dump(value, output, ensure_ascii=False, indent=2, sort_keys=True)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, destination)
    finally:
        if temporary.exists():
            temporary.unlink()
