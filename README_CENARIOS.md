# Laboratório comparativo: VLAN × 802.1X/PEAP × Colorless

Esta extensão preserva os arquivos originais da raiz como backup. Os novos
laboratórios são independentes, cada um com seu próprio `docker-compose.yml`,
P4, testes e diretório `results/`:

| Diretório | Modelo de acesso | Container |
|---|---|---|
| `cenario1_vlan_tradicional/` | VLAN estática por porta e ACL manual | `cenario1-vlan` |
| `cenario2_dot1x_peap/` | 802.1X/PEAP semântico, RADIUS e CoA | `cenario2-dot1x` |
| `cenario3_colorless_tese/` | HMAC + RF/DT P4 + D2 autônomo | `cenario3-colorless` |

Todos usam runtime BMv2 em `linux/amd64`. Os JSONs P4 já foram compilados com
o toolchain oficial `p4lang/p4app`; a imagem de runtime
`p4lang/behavioral-model` contém `simple_switch`, mas não P4C/Mininet. O
bootstrap instala as dependências de laboratório e usa o JSON pré-compilado.
Em Docker Desktop macOS, a criação de network namespaces para Mininet pode ser
bloqueada pelo hypervisor; os runners, testes, BMv2 e análise continuam
executáveis, enquanto `topo.py --mininet` deve ser reservado a Linux
nativo/VM com `CAP_NET_ADMIN`.

## Protocolo comum

Cada cenário emite o mesmo schema JSONL (`schema_version=1.0`):

```json
{
  "scenario": "dot1x_peap",
  "event": "E-A",
  "run": 1,
  "latency_ms": 0,
  "blocked": false,
  "ops_humanas": 0
}
```

Os quatro eventos são:

| Evento | Pergunta experimental |
|---|---|
| E-A | Quanto tempo/procedimento é necessário para um equipamento novo ter tráfego autorizado? |
| E-B | Como a rede reage à troca de porta? |
| E-C | Quanto demora até isolamento após um port scan? |
| E-D | Qual a taxa de bloqueio de tentativa sem identidade/credencial válida? |

As linhas carregam componentes de latência, estado final, VLAN e evidências do
fluxo. `latency_ms` é uma latência lógica de processo/protocolo com jitter
determinístico; `wallclock_ms` é registrada separadamente. Estes resultados
validam artefatos e invariantes em software, **não** substituem um benchmark
de latência/throughput de hardware ou BMv2 sob carga.

## Execução

Em terminais separados ou sequencialmente:

```bash
cd cenario1_vlan_tradicional && docker compose up -d
docker compose exec vlan-lab bash bootstrap.sh
docker compose exec vlan-lab python3 experiments.py --quick

cd ../cenario2_dot1x_peap && docker compose up -d
docker compose exec dot1x-lab bash bootstrap.sh
docker compose exec dot1x-lab python3 experiments.py --quick

cd ../cenario3_colorless_tese && docker compose up -d
docker compose exec colorless-lab bash bootstrap.sh
docker compose exec colorless-lab python3 experiments.py --quick
```

Troque `--quick` por `--runs 30` para o batch nominal. Cada execução grava um
arquivo imutável em `results/`. Para encerrar os containers:

```bash
docker compose down
```

## Estatística e figuras

No diretório raiz, após executar os três cenários:

```bash
# se necessário: python3 -m pip install -r comparacao/requirements.txt
python3 comparacao/stats.py
MPLBACKEND=Agg python3 comparacao/figuras.py
```

Por padrão, os scripts usam o JSONL mais recente de cada cenário, evitando
misturar batches com N diferente. `--all-runs` agrega todos os arquivos. A
saída contém:

- `comparacao/tabelas/comparacao_cenarios.csv`: N, média±DP, mínimo/máximo,
  p50/p90/p95/p99, taxa de bloqueio e intervalo de Wilson 95%.
- `comparacao/tabelas/mann_whitney_holm.csv`: Mann–Whitney U bilateral,
  Cliff's delta e correção Holm por evento.
- `comparacao/figuras/boxplots_comparativos.png`: latências E-A/E-B/E-C em
  escala logarítmica.
- `comparacao/figuras/taxa_bloqueio_e_d.png`: bloqueio E-D.
- `comparacao/figuras/reacao_e_c_ponta_a_ponta.png`: deixa visível a janela
  temporal D2 no cenário Colorless.
- `comparacao/figuras/arquitetura_*.png`: diagramas das três arquiteturas.

Na primeira análise E-C, compare tanto `reaction_enforcement_ms` quanto
`end_to_end_reaction_ms`: o primeiro mostra a vantagem de enforcement no plano
de dados; o segundo inclui o tempo necessário para acumular o sinal de
detecção.

## Limites de interpretação

- O cenário 2 representa a semântica PEAP/MSCHAPv2/RADIUS, não uma pilha
  interoperável FreeRADIUS/hostapd/TLS.
- O cenário 3 exercita A/B/C/D2 em um switch; o D1/VXLAN copiado requer
  correção do shim antes de ser usado como evidência de mobilidade interswitch.
- O JSON de VLAN 999 é tratado como domínio de quarentena. "Bloqueado" em E-D
  significa bloqueado das VLANs produtivas.
- N=30 melhora a comparação de distribuições, mas não transforma dados
  sintéticos/semânticos em medição física. Para uma avaliação de desempenho,
  repita o protocolo com probes de pacotes, timestamps BMv2 e carga controlada.
