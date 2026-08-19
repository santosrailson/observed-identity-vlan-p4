# Laboratório comparativo de controle de acesso em redes P4

Este repositório reúne três laboratórios independentes para comparar o
provisionamento e a segurança de acesso em switches BMv2/P4:

| Cenário | Modelo de acesso | Container |
| --- | --- | --- |
| [VLAN tradicional](cenario1_vlan_tradicional/) | VLAN estática por porta e ACL manual | `cenario1-vlan` |
| [802.1X/PEAP](cenario2_dot1x_peap/) | Autenticação semântica EAP/PEAP/RADIUS, VLAN dinâmica e CoA | `cenario2-dot1x` |
| [Colorless (tese)](cenario3_colorless_tese/) | Identidade HMAC/epoch, RF/DT em P4 e quarentena D2 | `cenario3-colorless` |

Cada laboratório tem seu próprio `docker-compose.yml`, pipeline P4, testes e
diretório `results/`. Eles podem ser executados separadamente e em qualquer
ordem. A raiz concentra a comparação estatística e esta documentação.

> O PoC histórico da raiz foi removido após a extração dos artefatos úteis para
> o cenário 3. Não há dependência operacional dos três cenários em arquivos
> legados da raiz.

## Estrutura

```text
.
├── cenario1_vlan_tradicional/   # VLAN por porta
├── cenario2_dot1x_peap/         # NAC 802.1X/PEAP/RADIUS semântico
├── cenario3_colorless_tese/     # proposta Identity-Defined Colorless Ports
├── comparacao/                  # estatísticas, tabelas e figuras
└── README.md                    # documentação consolidada
```

## Pré-requisitos

- Docker Desktop ou Docker Engine com Docker Compose v2;
- aproximadamente 1–2 GB livres para a imagem `p4lang/behavioral-model` na
  primeira execução;
- Python 3.10+ no host para a análise (`numpy`, `scipy` e `matplotlib`,
  instaláveis com `comparacao/requirements.txt`).

Os containers usam `linux/amd64`, `privileged: true` e BMv2 em espaço de
usuário. Os JSONs P4 já acompanham os cenários; o bootstrap só recompila se
`p4c` estiver disponível no container.

No Docker Desktop para macOS, o hypervisor pode bloquear a criação dos
namespaces/veths necessários ao Mininet. Os runners, testes, BMv2 e análise
continuam utilizáveis; execute `topo.py --mininet` em Linux nativo ou VM com
`CAP_NET_ADMIN` para a topologia Mininet interativa.

## Protocolo experimental comum

Os três cenários registram JSONL com o mesmo esquema lógico, incluindo
`scenario`, `event`, `run`, `latency_ms`, `blocked`, `ops_humanas`, VLAN,
estados e evidências de validação.

```json
{
  "schema_version": "1.0",
  "scenario": "dot1x_peap",
  "event": "E-A",
  "run": 1,
  "latency_ms": 29.2,
  "blocked": false,
  "ops_humanas": 0
}
```

| Evento | Pergunta avaliada |
| --- | --- |
| **E-A** | Quanto esforço/tempo é necessário para autorizar um equipamento novo? |
| **E-B** | O que ocorre quando um dispositivo muda de porta? |
| **E-C** | Quanto tempo até a quarentena após um port scan? |
| **E-D** | Qual a taxa de bloqueio para tentativa sem identidade ou credencial válida? |

`latency_ms` representa a latência lógica do fluxo de controle/protocolo e
`wallclock_ms` é armazenada separadamente. Os dados validam os artefatos e as
invariantes de software; não representam um benchmark físico de hardware ou
throughput de BMv2 sob carga.

## Cenário 1 — VLAN tradicional por porta

O primeiro laboratório representa switching convencional: a VLAN pertence à
porta física. Dois switches BMv2 são conectados por trunk 802.1Q, seis hosts
usam portas access e uma ligação alternativa pré-cabeada de `h1` permite
repetir a troca de porta. O pipeline `p4/static_vlan.p4` valida o papel da
porta, allow-list de VLAN, ACL manual e encaminhamento L2 estático. Quadros
marcados em porta access e quadros sem tag no trunk são descartados.

![Arquitetura VLAN tradicional](cenario1_vlan_tradicional/figuras/arquitetura.png)

### Executar

```bash
cd cenario1_vlan_tradicional
docker compose up -d
docker compose exec vlan-lab bash bootstrap.sh
docker compose exec vlan-lab python3 experiments.py --quick

# Batch estatístico nominal (N=30 por evento)
docker compose exec vlan-lab python3 experiments.py --runs 30
docker compose down
```

Para inspecionar a configuração sem iniciar Mininet:

```bash
docker compose exec vlan-lab python3 topo.py --json
docker compose exec vlan-lab python3 admin_cli.py show
docker compose exec vlan-lab python3 -m unittest discover -s tests -v
```

| Evento | Demonstração | Operações humanas |
| --- | --- | ---: |
| E-A | Um IoT chega a uma porta VLAN 10 e precisa que ela seja alterada para VLAN 20. | 1 |
| E-B | Um PC troca de porta; a anterior é limpa e a nova é reconfigurada. | 2 |
| E-C | Um port scan exige uma ACL de origem inserida manualmente. | 1 |
| E-D | Um MAC desconhecido herda a VLAN da porta e não é bloqueado. | 0 |

Isso evidencia a dependência da localização física: equipamentos em VLANs
distintas exigem reconfiguração manual ao entrar ou mudar de porta.

## Cenário 2 — 802.1X/PEAP com VLAN dinâmica

O segundo laboratório modela uma arquitetura NAC associada a switches Cisco,
Juniper e Aruba. Há supplicant, authenticator, RADIUS e atribuição dinâmica de
VLAN. O P4 `p4/dot1x.p4` aplica *default deny*; antes da autenticação, apenas
EAPOL (`EtherType 0x888e`) é aceito. Um `Access-Accept` instala uma entrada
`(porta, MAC) → VLAN` em `session_policy`.

`authenticator.py` implementa uma máquina de estados semântica
EAP/PEAP/MSCHAPv2, com atributos RADIUS e `CoA` para VLAN 999. A base SQLite
`users.db` usa PBKDF2-SHA256 com salt; não armazena senhas em claro. Este é um
modelo determinístico de protocolo, não uma implementação interoperável de
TLS, FreeRADIUS, hostapd ou PEAP/MSCHAPv2 de produção.

![Arquitetura 802.1X/PEAP](cenario2_dot1x_peap/figuras/arquitetura.png)

### Executar

```bash
cd cenario2_dot1x_peap
docker compose up -d
docker compose exec dot1x-lab bash bootstrap.sh
docker compose exec dot1x-lab python3 experiments.py --quick

# Batch estatístico nominal (N=30 por evento)
docker compose exec dot1x-lab python3 experiments.py --runs 30
docker compose down
```

Um fluxo didático individual pode ser inspecionado assim:

```bash
docker compose exec dot1x-lab python3 supplicant.py \
  --user alice --password alice-demo-2026 \
  --mac 02:00:00:00:00:01 --port 1
docker compose exec dot1x-lab python3 -m unittest discover -s tests -v
```

```text
UNAUTHORIZED → IDENTITY → PEAP_TLS → MSCHAP_CHALLENGE → AUTHORIZED
AUTHORIZED → QUARANTINED (CoA) | DISCONNECTED (mudança de porta)
```

| Evento | Demonstração |
| --- | --- |
| E-A | Autenticação, `Tunnel-Private-Group-ID` e VLAN dinâmica. |
| E-B | Revogação da sessão na porta antiga e reautenticação completa na nova. |
| E-C | CoA autenticado move a sessão para a VLAN de quarentena 999. |
| E-D | MAC spoofado sem credencial válida recebe `Access-Reject`. |

O cenário demonstra que apenas trocar o MAC não basta para acessar a rede. Ele
não deve ser interpretado como proteção contra roubo de credenciais.

## Cenário 3 — Portas Colorless definidas por identidade

O terceiro laboratório materializa o núcleo da tese **Identity-Defined
Colorless Ports**: token HMAC de 64 bits com epoch (Estágio A), Random Forest
temporal com 13 atributos destilado em árvore P4 (Estágio B) e quarentena
autônoma por limiar no plano de dados (Estágio C/D2). Os componentes usados
ficam autocontidos em `p4/`, `control_plane.py`, `identity_client.py`,
`admission.py`, `device_registry.py`, `registrar.py` e `ml/`.

O experimento comparativo usa um switch BMv2 e quatro portas, o que permite
validar A/B/C/D2 sem depender do caminho histórico D1/VXLAN. A topologia
inter-switch/VXLAN não é usada como evidência, pois o PoC de origem removia o
*identity shim* antes da entrega remota.

![Arquitetura Colorless](cenario3_colorless_tese/figuras/arquitetura.png)

### Executar

```bash
cd cenario3_colorless_tese
docker compose up -d
docker compose exec colorless-lab bash bootstrap.sh
docker compose exec colorless-lab python3 experiments.py --quick

# Batch estatístico nominal (N=30 por evento)
docker compose exec colorless-lab python3 experiments.py --runs 30
docker compose down
```

Para verificar a topologia e o pipeline:

```bash
docker compose exec colorless-lab python3 topo.py --json
docker compose exec colorless-lab python3 topo.py --verify-pipeline
docker compose exec colorless-lab python3 -m unittest discover -s tests -v
```

| Evento | Demonstração |
| --- | --- |
| E-A | Perfil temporal é admitido, recebe token HMAC/epoch e VLAN sem operação humana. |
| E-B | A mesma identidade muda de porta sem reconfigurar portas. |
| E-C | O limiar D2 grava `quarantine_state` e força VLAN 999 sem controlador. |
| E-D | Token ausente ou inválido fica isolado das VLANs produtivas em VLAN 999. |

O D2 usa `WINDOW_DURATION_US = 60_000_000`. Assim, em E-C,
`reaction_enforcement_ms` mede a ação após o limiar, enquanto
`end_to_end_reaction_ms` inclui a janela de observação. Ambos devem ser
considerados ao interpretar os resultados.

Limites conhecidos: o token é validado por `(token, epoch)`, sem vinculação ao
MAC de origem; um token capturado pode sofrer replay durante o mesmo epoch.
Em E-D, `blocked` significa sem acesso às VLANs produtivas, e não ausência
absoluta de entrega a um domínio/sink de quarentena.

## Executar a comparação completa

Rode primeiro os três batches (ou `--quick` para validação). Cada execução
grava um JSONL imutável dentro de `results/`, por bind mount no host. Então,
na raiz do repositório:

```bash
python3 -m pip install -r comparacao/requirements.txt
python3 comparacao/stats.py
MPLBACKEND=Agg python3 comparacao/figuras.py
```

Por padrão, os scripts escolhem o JSONL mais recente de cada cenário, evitando
misturar batches com tamanhos de amostra distintos. Use `--all-runs` para
agregar todos os arquivos disponíveis.

### Saídas geradas

- [`comparacao/tabelas/comparacao_cenarios.csv`](comparacao/tabelas/comparacao_cenarios.csv): N, média ± DP, mínimo/máximo, p50/p90/p95/p99, taxa de bloqueio e intervalo de Wilson de 95%.
- [`comparacao/tabelas/mann_whitney_holm.csv`](comparacao/tabelas/mann_whitney_holm.csv): Mann–Whitney U bilateral, Cliff's delta e correção Holm por evento.
- [`comparacao/figuras/boxplots_comparativos.png`](comparacao/figuras/boxplots_comparativos.png): boxplots de E-A/E-B/E-C em escala logarítmica.
- [`comparacao/figuras/taxa_bloqueio_e_d.png`](comparacao/figuras/taxa_bloqueio_e_d.png): taxa de bloqueio do evento E-D.
- [`comparacao/figuras/reacao_e_c_ponta_a_ponta.png`](comparacao/figuras/reacao_e_c_ponta_a_ponta.png): separa a ação D2 da janela de detecção.

![Boxplots comparativos](comparacao/figuras/boxplots_comparativos.png)

![Taxa de bloqueio E-D](comparacao/figuras/taxa_bloqueio_e_d.png)

## Como interpretar os resultados

- **E-A e E-B:** compare latência, `ops_humanas` e estado final. VLAN
  tradicional exige atuação administrativa; 802.1X troca isso por
  autenticação; Colorless usa identidade independente da porta.
- **E-C:** compare a ação de enforcement e a reação ponta a ponta. A
  quarentena D2 pode ser rápida após o limiar, mas a detecção depende da janela
  de observação configurada.
- **E-D:** é uma métrica binária; use a taxa de bloqueio e seu intervalo de
  Wilson, não boxplots. No cenário VLAN, a herança por porta é a vulnerabilidade
  demonstrada; nos outros dois, o objetivo é impedir acesso às VLANs
  produtivas.
- **Testes estatísticos:** Mann–Whitney e Cliff's delta com Holm mostram
  diferenças de distribuição nos eventos de latência. Eles não convertem uma
  simulação semântica em medida de desempenho de hardware.

## Encerrar e limpar resultados locais

Para encerrar um cenário, execute `docker compose down` dentro do diretório
dele. Os arquivos de resultados são preservados no host e ignorados pelo Git;
remova-os manualmente apenas se desejar iniciar uma nova coleta limpa.

As documentações operacionais detalhadas permanecem em
[`cenario1_vlan_tradicional/README.md`](cenario1_vlan_tradicional/README.md),
[`cenario2_dot1x_peap/README.md`](cenario2_dot1x_peap/README.md) e
[`cenario3_colorless_tese/README.md`](cenario3_colorless_tese/README.md).
