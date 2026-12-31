#!/usr/bin/env bash
# Compila o programa P4, inicia switch e controladora e executa os dois testes.
# Uso: bash avaliacao/bmv2/executar.sh            (30 repetições)
#      REPETICOES=3 bash avaliacao/bmv2/executar.sh
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"
if ! docker info >/dev/null 2>&1; then
  echo "[erro] o Docker não está em execução" >&2
  exit 2
fi
trap 'docker compose down --remove-orphans >/dev/null 2>&1 || true' EXIT

docker compose up --build --detach --remove-orphans
status=0
docker compose wait testes >/dev/null || status=$?
docker compose logs --no-log-prefix testes
if [ "${status}" -ne 0 ]; then
  docker compose logs --no-log-prefix controladora >&2
  echo "[erro] os testes terminaram com status ${status}" >&2
  exit 1
fi
echo "[ok] resultados em resultados/bmv2/"
