#!/usr/bin/env bash
# Sobe uma instância BMv2 real com P4Runtime. O pipeline é carregado depois
# pelo controlador, conforme recomendado pelo simple_switch_grpc.
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
P4_JSON="${P4_JSON:-${PROJECT_DIR}/p4/build/colorless_v1.json}"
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
  local name="$1"
  ip link del "${name}" 2>/dev/null || true
}

# Os nomes são exclusivos desta instância e nunca apontam para uma interface
# do host fora do container privilegiado.
delete_if_present p4h1
delete_if_present p4h2
delete_if_present p4h3
ip link add p4h1 type veth peer name p4s1
ip link add p4h2 type veth peer name p4s2
ip link add p4h3 type veth peer name p4s3
for iface in p4h1 p4h2 p4h3 p4s1 p4s2 p4s3; do
  ip link set "${iface}" up
done

echo "[bmv2] ${SWITCH_BIN} aguardando pipeline P4Runtime em 0.0.0.0:9559" >&2
exec "${SWITCH_BIN}" \
  --no-p4 \
  --device-id 0 \
  -i 1@p4s1 \
  -i 2@p4s2 \
  -i 3@p4s3 \
  -- \
  --grpc-server-addr 0.0.0.0:9559 \
  --cpu-port 255
