#!/usr/bin/env bash
# Sobe simple_switch_grpc e deixa o pipeline ser carregado por P4Runtime.
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
P4_JSON="${P4_JSON:-${PROJECT_DIR}/p4/build/c3_agentless.json}"
SWITCH_BIN="${SWITCH_BIN:-$(command -v simple_switch_grpc || true)}"

if [[ -z "${SWITCH_BIN}" ]]; then
  echo "[erro] simple_switch_grpc não encontrado" >&2
  exit 2
fi
if [[ ! -s "${P4_JSON}" ]]; then
  echo "[erro] JSON BMv2 ausente: ${P4_JSON}" >&2
  exit 2
fi
if ! command -v ip >/dev/null 2>&1; then
  echo "[erro] iproute2 é necessário para criar as portas veth da sonda" >&2
  exit 2
fi

delete_if_present() {
  ip link del "$1" 2>/dev/null || true
}

for iface in p4h1 p4h2 p4h3; do
  delete_if_present "${iface}"
done
ip link add p4h1 type veth peer name p4s1
ip link add p4h2 type veth peer name p4s2
ip link add p4h3 type veth peer name p4s3
for iface in p4h1 p4h2 p4h3 p4s1 p4s2 p4s3; do
  ip link set "${iface}" up
done

exec "${SWITCH_BIN}" \
  --no-p4 \
  --device-id 0 \
  -i 1@p4s1 \
  -i 2@p4s2 \
  -i 3@p4s3 \
  -- \
  --grpc-server-addr 0.0.0.0:9559 \
  --cpu-port 255
