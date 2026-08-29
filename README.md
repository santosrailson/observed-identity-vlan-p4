# Laboratório comparativo de segmentação e controle de acesso em P4

Este repositório implementa uma demonstração reproduzível dos cenários
definidos em [`SDD_Identity_Defined_Colorless_Ports_v1_2.md`](SDD_Identity_Defined_Colorless_Ports_v1_2.md).
O caminho oficial de comparação é o runner comum em `common/`: ele usa
eventos discretos com relógio monotônico virtual, não confunde tempo de
simulador com benchmark de hardware e grava resultados no schema SDD 1.2.
O cenário C3 é apresentado editorialmente como **Segmentação de VLANs por
Identidade Criptográfica em Plano de Dados P4**; os nomes históricos do SDD,
dos diretórios e dos arquivos P4 são mantidos para preservar a reprodução.

| Cenário | O que é demonstrado |
| --- | --- |
| C1 | VLAN estática por porta e falha de mobilidade quando a porta é incompatível |
| C2 | PEAP, EAP-TLS full, EAP-TLS resumed, MAB e clone de MAC |
| C3-v0 | Ablação do token HMAC/epoch, incluindo replay aceito |
| C3-v1 | Challenge-response HMAC, sessão `(porta, device_id, session_id)`, fast path e replay bloqueado |

## As três arquiteturas na prática

As figuras abaixo usam a mesma linguagem visual e mostram a diferença
operacional entre localização física, autenticação centralizada e identidade
criptográfica aplicada no caminho rápido.

Os endpoints e servidores das três figuras usam ícones de
[computador portátil](https://www.flaticon.com/br/icone-gratis/computador-portatil_10609758)
e [servidor](https://www.flaticon.com/br/icone-gratis/servidor_11148066)
criados por Aranagraphics no Flaticon. A atribuição e o escopo de uso dos
assets locais estão registrados em
[`comparacao/assets/flaticon/ATTRIBUTION.md`](comparacao/assets/flaticon/ATTRIBUTION.md).

### C1 · VLAN estática por porta

![Arquitetura prática de VLAN estática por porta](cenario1_vlan_tradicional/figuras/arquitetura.png)

### C2 · 802.1X/PEAP com VLAN dinâmica

![Arquitetura prática de 802.1X com VLAN dinâmica](cenario2_dot1x_peap/figuras/arquitetura.png)

### C3 · Segmentação de VLANs por Identidade Criptográfica em Plano de Dados P4

![Arquitetura prática da segmentação de VLANs por identidade criptográfica em plano de dados P4](cenario3_colorless_tese/figuras/arquitetura.png)

## Execução recomendada

Pré-requisitos: Python 3.10+ e `numpy`, `scipy` e `matplotlib` conforme
[`comparacao/requirements.txt`](comparacao/requirements.txt). Docker/BMv2 e
permissões de rede são opcionais para o caminho de referência; o profile real
é ativado separadamente.

```bash
# Piloto SDD: 20 blocos, todas as células E1–E12
python3 run_matrix.py --phase pilot --blocks 20 --seed 20260829

# Resumo estatístico da última coleta
python3 comparacao/stats.py

# Figuras compactas da mesma coleta
MPLBACKEND=Agg python3 comparacao/figuras.py

# Suíte unitária + integração de todos os cenários
python3 run_tests.py
```

Para uma coleta principal, use uma nova seed e o número de blocos definido
após o piloto, por exemplo `--phase main --blocks 30`. O runner nunca
sobrescreve JSONL ou manifesto existentes.

## Executar e testar cada cenário

Em cada bloco, o primeiro comando executa uma demonstração rápida e o segundo
roda os testes automatizados isolados daquele cenário.

### C1 · VLAN estática por porta

```bash
python3 cenario1_vlan_tradicional/experiments.py --quick
(cd cenario1_vlan_tradicional && python3 -B -m unittest discover -s tests -v)
```

### C2 · 802.1X/PEAP com VLAN dinâmica

```bash
python3 cenario2_dot1x_peap/experiments.py --quick
(cd cenario2_dot1x_peap && python3 -B -m unittest discover -s tests -v)
```

### C3 · Segmentação de VLANs por Identidade Criptográfica em Plano de Dados P4

```bash
python3 cenario3_colorless_tese/experiments.py --quick
(cd cenario3_colorless_tese && python3 -B -m unittest discover -s tests -v)
```

Para executar toda a suíte, incluindo integração e contrato P4Runtime, use
`python3 run_tests.py`. As demonstrações rápidas geram células parciais em
`results/raw/`; para estatística comparativa use o `run_matrix.py` da raiz,
que garante blocos equivalentes para todos os cenários.

## Matriz implementada

Cada bloco reutiliza os mesmos `device_id`, classe, MAC e chaves de laboratório
e apenas embaralha a ordem das células. A seed do bloco é registrada. As
células são:

| Experimento | Fluxo | Resultado esperado |
| --- | --- | --- |
| E1 / E1b | C1 porta incompatível / compatível | falha de segmento / sucesso |
| E2–E5 | C2 PEAP / TLS full / TLS resume / MAB | autenticação e VLAN dinâmica |
| E6 / E7 | C3-v1 secure reattach / fast path | sessão válida e caminho rápido |
| E8 | C3-v0 fast token | ablação de desempenho |
| E9 | MAB com MAC clonado | falsa aceitação registrada |
| E10 / E11 | replay C3-v0 / C3-v1 | aceito em v0 / bloqueado em v1 |
| E12 | C3-v1 sob carga e miss-flood | reattach válido + rate limit |

O caso C3-v1 é separado em duas camadas: o controlador verifica HMAC com a
`Kd` do dispositivo; o P4 aplica a sessão por match exato. O arquivo
[`cenario3_colorless_tese/p4/colorless_v1.p4`](cenario3_colorless_tese/p4/colorless_v1.p4)
documenta esse contrato de enforcement. O P4 não recebe a `Kd`.

## Dados e estatística

Cada linha de `results/raw/*.jsonl` contém, entre outros campos:

```json
{
  "schema_version": "1.2",
  "block_id": 14,
  "scenario": "C3-v1",
  "variant": "secure-reattach",
  "experiment": "E6",
  "t_down_ns": 14000000000000,
  "t0_linkup_ns": 14000100000000,
  "t_segment_ok_ns": 6200000,
  "auth_messages": 3,
  "control_bytes": 160,
  "segment_correct": true,
  "success": true,
  "failure_reason": null,
  "p4_program_hash": "sha256:...",
  "controller_git_hash": "git:...;tree:..."
}
```

O `t0_linkup_ns` só é aceito depois do debounce de 100 ms. Campos não
aplicáveis ficam `null`. `metric_name` e `metric_ms` impedem misturar tempo de
segmento com tempo de decisão de segurança.

`comparacao/stats.py` produz:

- `resumo_descritivo.csv`: média, mediana, IQR, P95, bootstrap 95% e taxas;
- `corretude_e_seguranca.csv`: sucesso, bloqueio, falha e falsa aceitação;
- `comparacoes_globais.csv`: Friedman por família;
- `comparacoes_pareadas.csv`: Wilcoxon signed-rank nas hipóteses planejadas,
  correção de Holm e rank-biserial pareado;
- `manifesto_analise.json`: fontes, método e número de blocos.

`comparacao/figuras.py` mantém sete PNGs editoriais em
`comparacao/figuras/` e dez PDFs rastreáveis em `results/figures/` (ECDF,
P50/P95, drift por bloco, sucesso, overhead, corretude C1, FAR/bloqueio,
perdas e sensibilidade de carga).

O resumo não usa Mann–Whitney nem combina amostras independentes: comparações
de latência são feitas por diferenças dentro do mesmo bloco. C1 é interpretado
separadamente por corretude e recuperação operacional; segurança é avaliada
por bloqueio e falsa aceitação, não por boxplot de latência.

### Visualizações estatísticas geradas

As três figuras abaixo são regeneradas com `MPLBACKEND=Agg python3
comparacao/figuras.py` a partir da coleta disponível em `results/raw/`.

#### Distribuições por célula

![Distribuições por célula, com C2, C3 e casos de segurança](comparacao/figuras/boxplots_comparativos.png)

#### Corretude e segurança

![Taxa de bloqueio observada nos casos de corretude e segurança](comparacao/figuras/taxa_bloqueio_e_d.png)

#### Tempo por fluxo

![Tempo registrado por fluxo, sem misturar a janela D2](comparacao/figuras/reacao_e_c_ponta_a_ponta.png)

## Provisionamento de `Kd`

Para uma identidade real de laboratório:

```bash
python3 cenario3_colorless_tese/scripts/provision.py \
  --device-id dev-pc-01 --mac 02:00:00:00:00:01 \
  --class user --vlan 10 \
  --controller-file cenario3_colorless_tese/secrets.json \
  --endpoint-file /tmp/dev-pc-01-secret.json
```

O script usa 256 bits de CSPRNG, grava os arquivos com modo 600 e recusa
sobrescrita sem `--rotate`. `secrets.json` é ignorado pelo Git. A cópia direta
ao endpoint é uma pré-condição confiável do laboratório, não parte do modelo
de ameaça.

## P4/BMv2 real e limites

Os artefatos P4 históricos de cada cenário permanecem disponíveis para
inspeção e testes. O caminho real está implementado no profile Docker de
C3-v1 e foi validado end-to-end neste ambiente com `p4c`,
`simple_switch_grpc`, P4Runtime e duas veths:

```bash
# Compila C3-v1, sobe simple_switch_grpc e instala C3Ingress.session_policy via P4Runtime.
# A sonda prova forwarding válido, descarte de sessão desconhecida e binding
# da sessão à porta de ingresso.
bash cenario3_colorless_tese/scripts/run_real_bmv2.sh

# Verifica compilabilidade dos quatro fontes P4 no container p4c.
docker compose --profile real -f cenario3_colorless_tese/docker-compose.yml \
  run --rm p4c-v1 \
  python3 scripts/compile_bmv2.py --all
```

Os artefatos reais ficam em `results/real_bmv2/` (`p4runtime_controller_*.json`
e `packet_probe_*.json`) e contêm hashes do P4Info, JSON e da evidência de
leitura da tabela. A última execução validada, em 2026-08-29, apresentou:

| Evidência | Resultado |
| --- | ---: |
| Entradas instaladas / lidas de volta | 30 / 30 |
| Forwarding válido | 30 / 30 (100%) |
| Falsa aceitação: sessão desconhecida | 0 / 30 |
| Falsa aceitação: porta de ingresso errada | 0 / 30 |
| Latência dataplane p50 / p95 | 0,959 / 1,581 ms |
| Instalação P4Runtime p50 / p95 | 0,280 / 0,645 ms |

O smoke usa `kd_source=ephemeral_lab_only` por padrão; para uma identidade
provisionada, passe o arquivo de segredos ao controlador. Esses números são
uma amostra funcional do BMv2 nesta máquina e não devem ser apresentados como
desempenho de ASIC. O runner comum não mistura esse relógio
`host_monotonic_ns` com `reference_discrete_event_simulation`:
`comparacao/stats.py` particiona ambos por `measurement_mode`. O BMv2 é um
switch de referência para desenvolvimento e validação funcional; tempos de
controle e forwarding físico devem ser reportados separadamente dos resultados
simulados.

Os detalhes específicos continuam nos READMEs de
[`C1`](cenario1_vlan_tradicional/README.md),
[`C2`](cenario2_dot1x_peap/README.md) e
[`C3`](cenario3_colorless_tese/README.md).
