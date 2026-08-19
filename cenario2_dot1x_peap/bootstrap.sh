#!/usr/bin/env bash
set -euo pipefail
mkdir -p build results figuras
if ! command -v mn >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
  apt-get update -qq || echo '[aviso] apt update falhou; continuando com ferramentas já disponíveis.'
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq mininet iproute2 ethtool python3-pip \
    || echo '[aviso] instalação Mininet/OVS retornou aviso; verificando ferramentas disponíveis.'
fi
if command -v p4c-bm2-ss >/dev/null 2>&1; then
  p4c-bm2-ss --arch v1model -o build/dot1x.json p4/dot1x.p4
elif command -v p4c >/dev/null 2>&1; then
  p4c --target bmv2 --arch v1model -o build p4/dot1x.p4
else
  test -f p4/dot1x.json
  echo '[ok] usando JSON BMv2 pré-compilado (p4c ausente no runtime).'
fi
python3 authenticator.py init-db --reset
python3 -m unittest discover -s tests -v
echo '[ok] cenário 2 preparado.'
