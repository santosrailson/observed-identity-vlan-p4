#!/usr/bin/env bash
# Prepara o C3-agentless sem instalar agentes ou credenciais em endpoints.
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if command -v p4c-bm2-ss >/dev/null 2>&1 || command -v p4c >/dev/null 2>&1; then
  python3 "${PROJECT_DIR}/scripts/compile_bmv2.py"
else
  test -f "${PROJECT_DIR}/p4/c3_agentless.p4"
  echo "[aviso] p4c não encontrado; a fonte P4 foi preservada e Docker pode compilar o pipeline."
fi
python3 "${PROJECT_DIR}/../run_tests.py"
echo "[ok] C3-agentless preparado."
