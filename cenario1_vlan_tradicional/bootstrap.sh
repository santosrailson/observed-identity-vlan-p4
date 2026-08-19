#!/usr/bin/env bash
# Preparação idempotente no container deste cenário.
set -euo pipefail

mkdir -p results figuras

if ! command -v mn >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
  apt-get update -qq || echo '[aviso] apt update falhou; continuando com ferramentas já disponíveis.'
  # O post-install de OVS/Mininet pode retornar não-zero no Docker Desktop
  # mesmo após desembrulhar os binários necessários. Não interrompa a suíte.
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq mininet iproute2 ethtool python3-pip \
    || echo '[aviso] instalação Mininet/OVS retornou aviso; verificando ferramentas disponíveis.'
fi

if command -v p4c-bm2-ss >/dev/null 2>&1; then
  p4c-bm2-ss --arch v1model -o p4/static_vlan.json p4/static_vlan.p4
elif command -v p4c >/dev/null 2>&1; then
  p4c --target bmv2 --arch v1model -o p4 p4/static_vlan.p4
else
  test -f p4/static_vlan.json
  echo '[ok] usando JSON BMv2 pré-compilado (p4c ausente no runtime).'
fi

python3 -m unittest discover -s tests -v
echo '[ok] cenário 1 preparado.'
