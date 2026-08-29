#!/usr/bin/env bash
# Orquestra compilação, simple_switch_grpc, P4Runtime e a sonda Ethernet.
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_FILE="${PROJECT_DIR}/docker-compose.yml"
export REAL_RUN_ID="${REAL_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-$$}"

if ! command -v docker >/dev/null 2>&1; then
  echo "[erro] Docker CLI não encontrado" >&2
  exit 2
fi
if ! docker info >/dev/null 2>&1; then
  echo "[erro] Docker daemon indisponível; inicie Docker Desktop ou um daemon Linux" >&2
  exit 2
fi

status=1
cleanup() {
  docker compose -f "${COMPOSE_FILE}" --profile real down --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

set +e
docker compose -f "${COMPOSE_FILE}" --profile real up \
  --build --detach --remove-orphans
start_status=$?
if [ "${start_status}" -eq 0 ]; then
  docker compose -f "${COMPOSE_FILE}" --profile real wait packet-probe
  wait_status=$?
  probe_id="$(docker compose -f "${COMPOSE_FILE}" --profile real ps -aq packet-probe)"
  if [ "${wait_status}" -eq 0 ] && [ -n "${probe_id}" ]; then
    status="$(docker inspect --format '{{.State.ExitCode}}' "${probe_id}")"
  else
    status="${wait_status}"
  fi
else
  status="${start_status}"
fi
set -e
exit "${status}"
