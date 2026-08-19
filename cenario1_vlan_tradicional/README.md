# Cenário 1 — VLAN tradicional por porta

Este laboratório representa a configuração clássica de switching: a VLAN é
propriedade da porta física. Há dois switches BMv2 ligados por trunk 802.1Q,
seis hosts e uma ligação alternativa pré-cabeada de `h1` para repetir E-B;
as portas de acesso são configuradas manualmente com `admin_cli.py`.

O P4 em `p4/static_vlan.p4` aplica quatro controles: porta access/trunk,
allow-list de VLAN, ACL de origem manual e encaminhamento L2 estático. Quadros
marcados em portas access e quadros sem tag no trunk são descartados.

![Arquitetura VLAN estática](figuras/arquitetura.png)

## Executar isoladamente

```bash
cd cenario1_vlan_tradicional
docker compose up -d
docker compose exec vlan-lab bash bootstrap.sh
docker compose exec vlan-lab python3 experiments.py --quick
# Para N=30:
docker compose exec vlan-lab python3 experiments.py --runs 30
docker compose down
```

O container se chama `cenario1-vlan`; os resultados aparecem em `results/` no
host pelo bind mount. Para visualizar o desenho sem subir Mininet:

```bash
docker compose exec vlan-lab python3 topo.py --json
docker compose exec vlan-lab python3 admin_cli.py show
```

`topo.py --mininet` é reservado a Linux nativo/VM com namespaces de rede
habilitados. No Docker Desktop macOS, o programa detecta a ausência de
`CAP_NET_ADMIN` e orienta a usar o manifesto/experimentos em vez de falhar
durante a criação das interfaces Mininet.

O JSON BMv2 `p4/static_vlan.json` já vem pré-compilado. O bootstrap o verifica
e só recompila se um `p4c` estiver instalado.

## Eventos E-A a E-D

| Evento | Comportamento demonstrado | Operação humana |
|---|---|---:|
| E-A | Um IoT entra em porta VLAN 10, precisa mudar a porta para VLAN 20. | 1 |
| E-B | Um PC troca de porta; a porta antiga é limpa e a nova é reconfigurada. | 2 |
| E-C | Port scan exige ACL de origem digitada manualmente. | 1 |
| E-D | MAC desconhecido herda a VLAN da porta: não é bloqueado. | 0 |

`latency_ms` representa o tempo operacional lógico das etapas de atendimento,
CLI e verificação; `wallclock_ms` é separado e mede somente o custo do
simulador. Portanto, os dados validam a semântica/software do processo, não a
capacidade física de um switch.

## Testes

```bash
python3 -m unittest discover -s tests -v
```

Eles verificam a herança de VLAN por equipamento desconhecido, a necessidade
de duas mudanças na mobilidade e a validação de VLAN.
