"""Detecção e compilação reprodutível de pipelines P4 para BMv2.

Este módulo é deliberadamente pequeno: a camada de domínio continua em
``common.simulators`` e este arquivo só implementa o adapter de infraestrutura
que produz o JSON BMv2 e o P4Info consumidos pelo P4Runtime.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from ..schema import sha256_file


@dataclass(frozen=True)
class P4Program:
    """Descrição de uma fonte P4 e dos artefatos derivados esperados."""

    name: str
    source: Path
    json_output: Path
    p4info_output: Path


@dataclass(frozen=True)
class P4Toolchain:
    """Executáveis descobertos para a etapa real."""

    compiler: str | None
    switch: str | None
    p4runtime_python: bool

    @property
    def available(self) -> bool:
        return bool(self.compiler and self.switch)


def _which_or_candidates(names: Sequence[str], candidates: Sequence[Path] = ()) -> str | None:
    for name in names:
        resolved = shutil.which(name)
        if resolved:
            return resolved
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def detect_toolchain() -> P4Toolchain:
    """Detecta p4c, simple_switch_grpc e p4runtime-shell sem executar nada."""

    compiler = _which_or_candidates(
        ("p4c-bm2-ss", "p4c"),
        (
            Path("/p4c/build/p4c"),
            Path("/usr/local/bin/p4c"),
            Path("/usr/bin/p4c"),
        ),
    )
    switch = _which_or_candidates(
        ("simple_switch_grpc",),
        (
            Path("/usr/local/bin/simple_switch_grpc"),
            Path("/usr/bin/simple_switch_grpc"),
        ),
    )
    try:
        import p4runtime_sh  # type: ignore  # noqa: F401
    except ImportError:
        p4runtime_python = False
    else:
        p4runtime_python = True
    return P4Toolchain(compiler, switch, p4runtime_python)


def _run_version(executable: str) -> str:
    completed = subprocess.run(
        [executable, "--version"],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    output = (completed.stdout or completed.stderr).strip().splitlines()
    return output[0] if output else "unknown"


def _compiler_command(
    compiler: str,
    source: Path,
    json_output: Path,
    p4info_output: Path,
) -> list[str]:
    executable_name = Path(compiler).name
    if executable_name == "p4c-bm2-ss":
        return [
            compiler,
            "--arch",
            "v1model",
            "--p4runtime-files",
            str(p4info_output),
            "-o",
            str(json_output),
            str(source),
        ]
    return [
        compiler,
        "--target",
        "bmv2",
        "--arch",
        "v1model",
        "--p4runtime-files",
        str(p4info_output),
        "-o",
        str(json_output),
        str(source),
    ]


def compile_program(program: P4Program, *, compiler: str | None = None) -> dict[str, object]:
    """Compila uma fonte P4 e grava um manifesto de artefatos.

    O JSON e o P4Info são derivados e podem ser regenerados. A compilação é
    falha-dura: nenhum resultado real é publicado se um dos dois artefatos não
    for produzido pelo compilador.
    """

    resolved_compiler = compiler or detect_toolchain().compiler
    if not resolved_compiler:
        raise FileNotFoundError(
            "p4c não encontrado; use a imagem p4lang/p4c ou instale p4c-bm2-ss"
        )
    if not program.source.exists():
        raise FileNotFoundError(f"fonte P4 ausente: {program.source}")

    program.json_output.parent.mkdir(parents=True, exist_ok=True)
    program.p4info_output.parent.mkdir(parents=True, exist_ok=True)
    command = _compiler_command(
        resolved_compiler,
        program.source,
        program.json_output,
        program.p4info_output,
    )
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()
        raise RuntimeError(
            f"falha ao compilar {program.name} com {resolved_compiler}: {detail}"
        )
    missing = [
        path
        for path in (program.json_output, program.p4info_output)
        if not path.exists() or path.stat().st_size == 0
    ]
    if missing:
        raise RuntimeError(
            f"p4c terminou sem gerar os artefatos de {program.name}: "
            + ", ".join(str(path) for path in missing)
        )

    manifest = {
        "schema_version": "1.2",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "program": asdict(program),
        "program_source": str(program.source),
        "compiler": resolved_compiler,
        "compiler_version": _run_version(resolved_compiler),
        "command": command,
        "source_sha256": sha256_file(program.source),
        "json_sha256": sha256_file(program.json_output),
        "p4info_sha256": sha256_file(program.p4info_output),
        "stdout": completed.stdout[-4000:],
        "stderr": completed.stderr[-4000:],
    }
    manifest_path = program.json_output.with_suffix(".compile.json")
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            dir=manifest_path.parent,
            prefix=f".{manifest_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as output:
            temporary = Path(output.name)
            json.dump(manifest, output, ensure_ascii=False, indent=2, default=str)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, manifest_path)
    finally:
        if temporary and temporary.exists():
            temporary.unlink()
    return manifest
