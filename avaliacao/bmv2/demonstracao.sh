#!/usr/bin/env bash
# Demonstração do primeiro acesso: switch BMv2, controladora e painel.
#
#   bash avaliacao/bmv2/demonstracao.sh iniciar
#   bash avaliacao/bmv2/demonstracao.sh conectar 1      (porta 1 ou 4)
#   bash avaliacao/bmv2/demonstracao.sh desconectar 1
#   bash avaliacao/bmv2/demonstracao.sh parar           (apaga o inventário)
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"
estado="${XDG_RUNTIME_DIR:-/tmp}/identidade-observada-demo.env"
compose=(docker compose -f docker-compose.yml -f docker-compose.painel.yml)
[ ! -f "${estado}" ] || { set -a; . "${estado}"; set +a; }

case "${1:-}" in
  iniciar)
    if [ ! -f "${estado}" ]; then
      (umask 077
       echo "CONTROLADORA_SERVER_KEY=$(head -c 32 /dev/urandom | base64)"
       echo "PAINEL_ADMIN_PASSWORD=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')") > "${estado}"
      chmod 600 "${estado}"
      set -a; . "${estado}"; set +a
    fi
    "${compose[@]}" up --build --detach painel
    echo "[ok] painel em http://127.0.0.1:8080 (senha: ${PAINEL_ADMIN_PASSWORD})"
    ;;
  conectar | desconectar)
    "${compose[@]}" run --rm --no-deps testes python3 -B avaliacao/bmv2/dispositivo.py "$@"
    ;;
  parar)
    "${compose[@]}" down --volumes --remove-orphans
    rm -f "${estado}"
    ;;
  *)
    sed -n '2,7p' "${BASH_SOURCE[0]}"
    exit 2
    ;;
esac
