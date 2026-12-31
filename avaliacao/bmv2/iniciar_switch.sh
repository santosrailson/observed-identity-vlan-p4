#!/usr/bin/env bash
# Cria quatro portas veth e inicia o simple_switch_grpc sem programa P4.
# O pipeline é carregado depois, pela controladora, via P4Runtime.
set -euo pipefail

ports=(1 2 3 4)
interfaces=()
for port in "${ports[@]}"; do
  ip link del "p4h${port}" 2>/dev/null || true
  ip link add "p4h${port}" type veth peer name "p4s${port}"
  # Sem IPv6, as interfaces não geram quadros próprios durante o teste.
  sysctl -qw "net.ipv6.conf.p4h${port}.disable_ipv6=1" "net.ipv6.conf.p4s${port}.disable_ipv6=1" 2>/dev/null || true
  ip link set "p4h${port}" up
  ip link set "p4s${port}" up
  interfaces+=(-i "${port}@p4s${port}")
done

exec simple_switch_grpc --no-p4 --device-id 0 "${interfaces[@]}" -- \
  --grpc-server-addr 127.0.0.1:9559 --cpu-port 255
