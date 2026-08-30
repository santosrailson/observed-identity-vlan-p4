#!/usr/bin/env bash
set -euo pipefail
mkdir -p results figuras ml/models
if ! command -v mn >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
  apt-get update -qq || echo '[aviso] apt update falhou; continuando com ferramentas já disponíveis.'
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq mininet iproute2 ethtool python3-pip \
    || echo '[aviso] instalação Mininet/OVS retornou aviso; verificando ferramentas disponíveis.'
fi
python3 -m pip install --break-system-packages --quiet --no-cache-dir numpy scikit-learn scapy
if command -v p4c-bm2-ss >/dev/null 2>&1 || command -v p4c >/dev/null 2>&1; then
  python3 scripts/compile_bmv2.py --program c3-v1 --output-dir p4/build
  python3 scripts/compile_bmv2.py --program c3-agentless --output-dir p4/build
  if command -v p4c-bm2-ss >/dev/null 2>&1; then
    p4c-bm2-ss --arch v1model -o p4/colorless_d1d2.generated.json p4/colorless.p4
  else
    p4c --target bmv2 --arch v1model -o p4/colorless_d1d2.generated.json p4/colorless.p4
  fi
else
  test -f p4/colorless_d1d2.generated.json || test -f p4/colorless_d1d2.json
  test -f p4/colorless_v1.p4
  test -f p4/colorless_agentless.p4
  echo '[ok] usando JSON legado e fontes C3-v1/C3-agentless (p4c ausente no runtime).'
fi
python3 -m unittest discover -s tests -v
echo '[ok] cenário 3 preparado.'
