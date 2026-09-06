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
| C3-v1 | Challenge-response HMAC, sessão `(porta, MAC de origem, device_id, session_id)`, fast path; o enlace de acesso suportado é confiável e ponto a ponto |
| C3-agentless | Classificação central por MAC, DHCP, fabricante e tráfego; inventário SQLite privado, aprovação única, lease P4 `(porta, MAC)`, VLAN 802.1Q access/trunk, quarentena e contenção de duplicidade |

## As três arquiteturas na prática

As figuras abaixo usam a mesma linguagem visual e mostram a diferença
operacional entre localização física, autenticação centralizada e decisão de
identidade aplicada no caminho rápido. Em C3, a figura separa explicitamente
o modo zero-touch `C3-agentless` da referência criptográfica `C3-v1`.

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

**Referências de arquitetura.** C2 usa a composição padronizada de
autenticador, RADIUS e atributos de túnel para atribuição dinâmica de VLAN.

- [1] Juniper Networks. [*Dynamic VLAN Assignment for Colorless Ports — Junos OS TechLibrary*](https://www.juniper.net/documentation/us/en/software/junos/user-access/topics/concept/dynamic-vlan-assignment-colorless-ports.html), 2024.
- [2] Rigney, C.; Willens, S.; Rubens, A.; Simpson, W. [*RFC 2865: Remote Authentication Dial In User Service (RADIUS)*](https://www.rfc-editor.org/rfc/rfc2865), 2000.
- [3] Congdon, P.; Aboba, B.; Smith, A.; Zorn, G.; Roese, J. [*RFC 3580: IEEE 802.1X RADIUS Usage Guidelines*](https://www.rfc-editor.org/rfc/rfc3580), 2003.

### C3 · Segmentação de VLANs por Identidade Criptográfica em Plano de Dados P4

![Arquitetura prática da segmentação de VLANs por identidade criptográfica em plano de dados P4](cenario3_colorless_tese/figuras/arquitetura.png)

**Dois modos C3, com propriedades distintas.** `C3-agentless` não exige
agente, `device_id` ou `Kd` no endpoint: a controladora correlaciona sinais
que já observa — MAC, fingerprint DHCP quando disponível, fabricante/OUI,
perfil de tráfego e extensões futuras — e resolve um `fingerprint_tag` opaco
somente no inventário. O tag é `HMAC(K_servidor, record_uuid_privado)`: não é
transportado pelo endpoint e não é recalculado diretamente dos sinais. O
inventário aprovado fica no SQLite local da controladora; `K_servidor` vem de
um cofre/variável de ambiente e não é gravado no banco. Depois da decisão, o
P4 aplica uma lease efêmera por `(ingress_port, source_mac)`. Isso aumenta a
compatibilidade com dispositivos fechados, mas é classificação de risco, não
prova criptográfica de posse.

`C3-v1` é a referência criptográfica de posse: o endpoint ou
`identity-adapter` possui `Kd`, e a prova HMAC inclui
`device_id`, o MAC de origem observado, os dois nonces, `session_id` e
o domínio. Depois da aprovação, o P4 aplica a sessão por
`(ingress_port, source_mac, device_id, session_id)`.

**VLAN completa no C3-agentless.** Após a classificação, `p1` (endpoint) e
`p2` (destino local) são portas access; `p3` é um trunk 802.1Q sem VLAN nativa.
O P4 atribui a VLAN pela lease `(porta, MAC)`, encaminha unicast por
`(VLAN, MAC_destino)`, restringe o trunk por allow-list e aplica a apresentação
no egress: remove a tag para access e insere/preserva `0x8100` para trunk.
ARP/broadcast é replicado apenas às portas daquela VLAN e unicast desconhecido
falha fechado. A sonda real também prova que tag inserida em access, MAC sem
lease, porta errada e destino de outra VLAN são descartados.

**Referências de arquitetura e precedentes.** As fontes abaixo sustentam os
elementos de portas colorless, autenticação leve e enforcement em plano de
dados programável. Elas não afirmam que C3-v1 ou C3-agentless sejam uma
reprodução literal de outro sistema.

- [1] Juniper Networks. [*Dynamic VLAN Assignment for Colorless Ports — Junos OS TechLibrary*](https://www.juniper.net/documentation/us/en/software/junos/user-access/topics/concept/dynamic-vlan-assignment-colorless-ports.html), 2024.
- [4] Almaini, A.; Al-Dubai, A.; Romdhani, I.; Schramm, M. *Delegation of Authentication to the Data Plane in Software-Defined Networks*. IEEE IUCC/DSCI/SmartCNS, 2019.
- [5] Almaini, A.; Al-Dubai, A.; Romdhani, I.; Schramm, M.; Alsarhan, A. [*Lightweight edge authentication for software defined networks*](https://doi.org/10.1007/s00607-020-00835-4). *Computing*, 103(2), 2021.
- [6] Kang, Q. et al. [*Poise: Programmable In-Network Security for Context-aware BYOD Policies*](https://www.usenix.org/system/files/sec20-kang.pdf). USENIX Security, 2020.
- [7] Hauser, F.; Häberle, M.; Menth, M. *P4sec: Automated Deployment of 802.1X, IPsec, and MACsec Network Protection in P4-Based SDN*. *IEEE Access*, 2023.
- [8] Scholz, D. et al. *Cryptographic Hashing in P4 Data Planes*. ANCS/P4 Workshop, 2019.
- [9] Kfoury, E.; Crichigno, J.; Bou-Harb, E. [*An Exhaustive Survey on P4 Programmable Data Plane Switches*](https://arxiv.org/abs/2102.00643). *IEEE Access*, 2021.

**Precisão da proposta C3-v1.** O `epoch` pertence somente à ablação C3-v0.
No mecanismo principal, a prova é um HMAC de `device_id`, MAC de origem,
`client_nonce`, `server_nonce`, `session_id` e `domain`; o desafio é
consumido depois do uso e a sessão instalada fica vinculada à porta e ao MAC de
ingresso. O controlador valida a prova com a `Kd`; o P4 aplica, por pacote,
apenas o match da sessão já aceita.

**Escopo obrigatório do enlace C3-v1.** A porta de acesso C3-v1 deve ser um
enlace direto, confiável e ponto a ponto entre o endpoint/adaptador e o switch
P4. Um hub, switch não gerenciado ou segmento com múltiplos emissores atrás da
mesma porta não é uma topologia suportada. A vinculação ao MAC bloqueia a cópia
de `device_id` e `session_id` enviada com MAC diferente, mas não distingue
um invasor que também falsifique o MAC legítimo no mesmo domínio Ethernet: o
fast path não recalcula HMAC por pacote. E18 registra ambos os subcasos; para
resistir a esse segundo caso é necessário proteger o enlace, por exemplo com
MACsec ou outra integridade L2 autenticada.

**Duplicidade e histórico no C3-agentless.** Se duas observações resolvem para
o mesmo `fingerprint_tag` enquanto ambas as portas estão ativas, ou se o mesmo
MAC aparece simultaneamente em portas distintas, a controladora remove as
leases P4, mantém `default drop` e gera um conflito com portas, MACs, tags,
horários e a conexão ativa mais antiga. O histórico persistente fica no SQLite;
JSONL é apenas export opcional. Ele contém apenas mudanças de porta, colisões e
resoluções; conexões normais não são registradas. O caso E15 demonstra a
colisão de tag; o demo `duplicate-mac` demonstra a contenção independente de
MAC. O caso E17 é deliberadamente diferente: se a porta original sofreu
link-down e um clone reproduz todos os sinais, ele pode parecer uma mobilidade
legítima; essa inferência é registrada como limitação residual, não omitida.

## Execução recomendada

Pré-requisitos: Python 3.10+ e `numpy`, `scipy` e `matplotlib` conforme
[`comparacao/requirements.txt`](comparacao/requirements.txt). Docker/BMv2 e
permissões de rede são opcionais para o caminho de referência; o profile real
é ativado separadamente.

```bash
# Execução única: matriz bloqueada + seis comparações + tabelas + figuras
python3 run_comparacoes.py --phase pilot --blocks 20 --seed 20260829

# Demonstração rápida: cinco blocos e os mesmos artefatos
python3 run_comparacoes.py --quick

# Suíte unitária + integração de todos os cenários
python3 run_tests.py
```

Para uma coleta principal, use uma nova seed e o número de blocos definido
após o piloto, por exemplo `--phase main --blocks 30`. A execução substitui
somente os arquivos canônicos da última coleta em `resultados/`, sem criar
pastas por cenário, tabela ou figura.

## Executar e testar cada cenário

Em cada bloco, o primeiro comando executa uma demonstração rápida e o segundo
roda os testes automatizados isolados daquele cenário.

### C1 · VLAN estática por porta

```bash
python3 cenario1_vlan_tradicional/experiments.py --quick --report
(cd cenario1_vlan_tradicional && python3 -B -m unittest discover -s tests -v)
```

### C2 · 802.1X/PEAP com VLAN dinâmica

```bash
python3 cenario2_dot1x_peap/experiments.py --quick --report
(cd cenario2_dot1x_peap && python3 -B -m unittest discover -s tests -v)
```

### C3 · Segmentação de VLANs por Identidade Criptográfica em Plano de Dados P4

```bash
# Comparação completa: C3-v0, C3-v1 e C3-agentless
python3 cenario3_colorless_tese/experiments.py --quick --report

# Apenas os fluxos criptográficos (ablação + C3-v1)
python3 cenario3_colorless_tese/experiments.py --mode crypto --quick --report

# Zero-touch: endpoint sem credencial persistente; gera relatório E13–E17
python3 cenario3_colorless_tese/experiments.py --mode agentless --quick --report

# Demonstra a contenção pelo mesmo fingerprint_tag e persiste somente o evento relevante
python3 cenario3_colorless_tese/scripts/agentless_identity_demo.py --case duplicate

# Mesmo MAC em duas portas: bloqueia ambos e registra qual conexão é a mais antiga
python3 cenario3_colorless_tese/scripts/agentless_identity_demo.py \
  --case duplicate-mac --history-log resultados/agentless-history.jsonl

(cd cenario3_colorless_tese && python3 -B -m unittest discover -s tests -v)
```

Para cadastrar uma impressora, notebook ou IoT uma única vez no inventário
persistente da controladora, use
[`agentless_inventory.py`](cenario3_colorless_tese/scripts/agentless_inventory.py).
O fluxo completo — variável de segredo, SQLite privado, suspensão/revogação e
uso pelo controlador P4Runtime — está em
[`cenario3_colorless_tese/README.md`](cenario3_colorless_tese/README.md#inventário-persistente-da-controladora).

Para executar toda a suíte, incluindo integração e contrato P4Runtime, use
`python3 run_tests.py`. Os comandos individuais continuam úteis para depuração,
mas a evidência comparativa oficial é produzida por `run_comparacoes.py` em
`resultados/`, usando os mesmos blocos para todos os cenários.

### Artefatos de uma execução

Cada execução oficial substitui, no diretório plano `resultados/`:

- `dados_brutos.jsonl` e `manifesto_coleta.json`;
- `estatisticas_descritivas.csv`, `comparacoes_pareadas.csv` e
  `tabela_para_trabalho.csv`;
- `tabela_para_trabalho.md` e `formulas_estatisticas.md`;
- seis PNGs, um para cada comparação planejada.

Cada PNG reúne ECDF, boxplot, barras de média/mediana/P95 e linha por bloco.
As comparações C1 contra C2/C3 são explicitamente descritivas, pois E1 mede
recuperação manual; as demais usam diferenças pareadas quando a métrica é
equivalente.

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
| E13 / E14 | C3-agentless reattach / fast path | nova lease ou lookup por `(porta, MAC)` após classificação no servidor |
| E15 | C3-agentless com o mesmo `fingerprint_tag` em duas portas | leases removidas, portas reportadas, conexão mais antiga e bloqueio |
| E16 | C3-agentless com fingerprint desconhecido | quarentena recomendada (VLAN 999) ou `default drop` |
| E17 | clone sequencial C3-agentless | falsa aceitação registrada como risco residual |
| E18 | C3-v1, sequestro de sessão na mesma porta | MAC divergente bloqueado; MAC falsificado registrado como falsa aceitação residual |

O caso C3-v1 é separado em duas camadas: o controlador verifica o HMAC com a
`Kd` do dispositivo e consome o challenge; o P4 aplica a sessão por match
exato em `(ingress_port, source_mac, device_id, session_id)`. Não há
`epoch` no HMAC de C3-v1. O arquivo
[`cenario3_colorless_tese/p4/colorless_v1.p4`](cenario3_colorless_tese/p4/colorless_v1.p4)
documenta esse contrato de enforcement. O P4 não recebe a `Kd`.

No `C3-agentless`, [`common/agentless.py`](common/agentless.py) resolve um
`fingerprint_tag` HMAC que existe apenas no servidor. Ele deriva de um
`record_uuid` privado no
[`SQLiteIdentityStore`](common/agentless_store.py); os sinais observáveis
apenas escolhem o registro candidato. Uma aprovação humana é reutilizada em
outras portas automaticamente; após reinício, o perfil é recarregado, mas a
lease P4 é reavaliada em `default drop` antes de ser reinstalada. A política
configurável do testbed
combina MAC (0,45), fingerprint DHCP (0,20), fabricante/OUI (0,15) e perfil de
tráfego (0,20), exige confiança mínima 0,80 e pelo menos dois sinais
secundários. Esses pesos são parâmetros de laboratório, não uma alegação de
precisão universal. O contrato P4 em
[`colorless_agentless.p4`](cenario3_colorless_tese/p4/colorless_agentless.p4)
é apenas `(ingress_port, ethernet.src_addr) → forward/VLAN`; o switch não vê
`fingerprint_tag`, fingerprint, `device_id` ou `Kd`.

O fingerprint DHCP é opcional em uma implantação: o piloto de referência usa
perfis determinísticos para exercitar a lógica e manter reprodutibilidade; uma
rede com IP estático deve substituí-lo por sinais efetivamente observados ou
reduzir a confiança. A coleta de DHCP, inventário e telemetria deve ocorrer em
serviços confiáveis da controladora, não ser declarada pelo endpoint como prova.
O backend aceita uma observação completa no formato
[`agentless_observation_pc01.json`](cenario3_colorless_tese/examples/agentless_observation_pc01.json),
que funciona como fronteira explícita para um coletor DHCP/telemetria real.

## Dados e estatística

Cada linha de `resultados/dados_brutos.jsonl` contém, entre outros campos:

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

`run_comparacoes.py` concentra todos os artefatos em `resultados/`:

- `estatisticas_descritivas.csv`: média, desvio-padrão, mínimo, P25, mediana,
  P75, P90, P95, P99, máximo, IQR, IC bootstrap e taxas;
- `comparacoes_pareadas.csv`: diferença por bloco, Wilcoxon, Holm e
  rank-biserial quando a métrica é comparável;
- `tabela_para_trabalho.csv` e `tabela_para_trabalho.md`: valores prontos
  para reutilização na escrita;
- `formulas_estatisticas.md`: fórmulas e limites de interpretação;
- seis figuras com ECDF, boxplot, barras e série temporal por bloco.

O resumo não usa Mann–Whitney nem combina amostras independentes. C1 é
reportado como custo operacional e corretude; segurança continua sendo avaliada
por bloqueio e falsa aceitação, não por uma única latência.

### Visualizações estatísticas geradas

O comando abaixo gera seis figuras de alta resolução, sem edição manual:

```bash
python3 run_comparacoes.py --phase pilot --blocks 20 --seed 20260829
```

| Comparação | Figura |
| --- | --- |
| C1 vs C2 | `comparacao_c1_vs_c2.png` |
| C1 vs C3-v1 | `comparacao_c1_vs_c3.png` |
| C2 vs C3-v1 | `comparacao_c2_vs_c3.png` |
| C3-v0 vs C3-v1 | `comparacao_c3_v0_vs_c3_v1.png` |
| C3-v0 vs C3-agentless | `comparacao_c3_v0_vs_c3_agentless.png` |
| C3-v1 vs C3-agentless | `comparacao_c3_v1_vs_c3_agentless.png` |

Todas ficam em `resultados/` e usam somente um `measurement_mode` por
execução. E15, E16, E17 e E18 continuam registrados nos dados brutos e tabelas de
segurança; eles não são escondidos por uma figura de latência.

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
inspeção e testes. Há dois profiles Docker independentes: `real` para C3-v1 e
`agentless` para a variante zero-touch. Ambos usam `p4c`,
`simple_switch_grpc` e P4Runtime; o C3-v1 usa duas veths e o C3-agentless usa
três (access, access e trunk):

```bash
# Compila C3-v1, sobe simple_switch_grpc e instala C3Ingress.session_policy via P4Runtime.
# A sonda prova forwarding válido, descarte de sessão desconhecida, binding de
# porta e MAC, e expõe o risco residual de MAC falsificado no mesmo ingresso.
bash cenario3_colorless_tese/scripts/run_real_bmv2.sh

# Compila C3-agentless, instala papel de porta, lease, FDB e membership VLAN.
# A sonda verifica access sem tag, trunk 802.1Q, broadcast e todos os drops.
bash cenario3_colorless_tese/scripts/run_real_agentless_bmv2.sh

# Verifica compilabilidade dos cinco fontes P4 no container p4c.
docker compose --profile real -f cenario3_colorless_tese/docker-compose.yml \
  run --rm p4c-v1 \
  python3 scripts/compile_bmv2.py --all
```

Os artefatos reais ficam em `resultados/` (`p4runtime_controller_*.json`,
`packet_probe_*.json`, `agentless_p4runtime_controller_*.json` e
`agentless_packet_probe_*.json`) e contêm hashes do P4Info, JSON e da evidência
de leitura da tabela. A execução C3-v1 registrada em 2026-08-29 é uma
evidência histórica anterior ao E18. A execução atual, em 2026-09-06, compilou
o pipeline novo, instalou a entrada com MAC exato e executou 30 repetições da
sonda no BMv2:

| Evidência | Resultado |
| --- | ---: |
| Entradas instaladas / lidas de volta | 30 / 30 |
| Forwarding válido | 30 / 30 (100%) |
| Falsa aceitação: sessão desconhecida | 0 / 30 |
| Falsa aceitação: porta de ingresso errada | 0 / 30 |
| Sessão copiada na mesma porta com MAC diferente | 0 / 30 encaminhados |
| Sessão copiada na mesma porta com MAC falsificado | 30 / 30 encaminhados — limitação residual exposta |
| Latência dataplane p50 / p95 | 1,419 / 1,734 ms |
| Instalação P4Runtime p50 / p95 | 0,292 / 0,418 ms |

A execução C3-agentless de VLAN registrada em 2026-08-30 validou o contrato
sem identidade no fio:

| Evidência C3-agentless | Resultado |
| --- | ---: |
| Entradas de política VLAN instaladas / lidas | 15 / 15 + 1 grupo multicast |
| `p1` access → `p2` access, sem tag | 30 / 30 (100%) |
| `p1` access → `p3` trunk, 802.1Q VLAN 10 | 30 / 30 (100%) |
| `p3` trunk VLAN 10 → `p2` access, tag removida | 30 / 30 (100%) |
| Broadcast VLAN 10 para access + trunk | 30 / 30 em cada saída |
| Falsa aceitação: MAC desconhecido, porta errada, tag em access, outra VLAN e VLAN trunk não permitida | 0 / 30 em cada caso |
| Latência p50 / p95: access, trunk e trunk→access | 1,268 / 1,907 · 1,257 / 1,513 · 1,297 / 1,924 ms |
| Write P4Runtime p50 | 0,388 ms (16 operações) |

No C3-v1, o smoke usa `kd_source=ephemeral_lab_only` por padrão; para uma
identidade provisionada, passe o arquivo de segredos ao controlador **somente
no C3-v1**.
O C3-agentless não gera nem recebe `Kd`; ele usa sinais do inventário do
servidor e deixa explícitos no JSON `endpoint_credentials_required=false` e
`fingerprint_tag_server_side`. O SQLite persiste eventos de mudança de porta,
colisão e resolução; JSONL é export opcional. Conexões normais não entram nesse
histórico.
Esses números são amostras funcionais do BMv2 nesta máquina, não uma comparação
de desempenho entre variantes nem desempenho de ASIC. O runner comum não
mistura esse relógio
`host_monotonic_ns` com `reference_discrete_event_simulation`:
`run_comparacoes.py` exige um único `measurement_mode` por avaliação. O BMv2
é um switch de referência para desenvolvimento e validação funcional; tempos de
controle e forwarding físico devem ser reportados separadamente dos resultados
simulados.

Os detalhes específicos continuam nos READMEs de
[`C1`](cenario1_vlan_tradicional/README.md),
[`C2`](cenario2_dot1x_peap/README.md) e
[`C3`](cenario3_colorless_tese/README.md).

## Recortes do diferencial no plano de dados P4

Os trechos abaixo mostram onde a decisão já validada pela controladora vira
enforcement no switch. São recortes, não substituem os arquivos completos
vinculados em cada subtítulo.

### C3-v1 — sessão criptográfica vinculada à porta e ao MAC

O controlador verifica o challenge-response HMAC com a `Kd` **antes** de
instalar esta entrada. O P4 não recebe a chave nem recalcula o HMAC: no caminho
rápido, ele só aceita a sessão exata e aplica a VLAN/porta autorizadas.
([fonte P4](cenario3_colorless_tese/p4/colorless_v1.p4), [instalação P4Runtime](cenario3_colorless_tese/scripts/p4runtime_controller.py))

```p4
action forward(bit<9> egress_port, bit<12> vlan_id) {
    standard_metadata.egress_spec = egress_port;
    meta.assigned_vlan = vlan_id;
    if (hdr.vlan.isValid()) {
        hdr.vlan.vid = vlan_id;
    }
}

table session_policy {
    key = {
        standard_metadata.ingress_port : exact;
        hdr.ethernet.src_addr : exact;
        hdr.identity.device_id : exact;
        hdr.identity.session_id : exact;
    }
    actions = { forward; drop; }
    default_action = drop();
}
```

```python
# Após _admit_session(...) aceitar o HMAC, o controlador materializa a sessão.
entry = sh.TableEntry("C3Ingress.session_policy")(action="C3Ingress.forward")
entry.match["standard_metadata.ingress_port"] = str(args.ingress_port)
entry.match["hdr.ethernet.src_addr"] = source_mac_p4
entry.match["hdr.identity.device_id"] = identity_device_id
entry.match["hdr.identity.session_id"] = current_session
entry.action["egress_port"] = str(args.egress_port)
entry.action["vlan_id"] = str(args.vlan_id)
entry.insert()
```

### C3-agentless — identidade observada, VLAN e trunk no mesmo pipeline

No modo zero-touch, `fingerprint_tag`, `K_servidor`, DHCP e telemetria ficam
na controladora. A lease entregue ao switch continua deliberadamente pequena:
ela dá uma VLAN à combinação `(porta, MAC)`. A comutação subsequente é isolada
por VLAN e a apresentação 802.1Q acontece no egress.
([fonte P4](cenario3_colorless_tese/p4/colorless_agentless.p4), [plano P4Runtime](cenario3_colorless_tese/scripts/agentless_p4runtime_controller.py))

```p4
table observed_identity_policy {
    key = {
        standard_metadata.ingress_port : exact;
        hdr.ethernet.src_addr : exact;
    }
    actions = { authorize_access_vlan; drop; }
    default_action = drop();
}

table l2_forward {
    key = {
        meta.assigned_vlan : exact;
        hdr.ethernet.dst_addr : exact;
    }
    actions = { forward; drop; }
    default_action = drop();
}
```

```p4
action emit_trunk() {
    if (hdr.vlan.isValid()) {
        hdr.vlan.vid = meta.assigned_vlan;
    } else {
        hdr.vlan.setValid();
        hdr.vlan.pcp = 0;
        hdr.vlan.cfi = 0;
        hdr.vlan.vid = meta.assigned_vlan;
        hdr.vlan.ether_type = hdr.ethernet.ether_type;
        hdr.ethernet.ether_type = ETHERTYPE_VLAN;
    }
}

table egress_vlan_membership {
    key = {
        standard_metadata.egress_port : exact;
        meta.assigned_vlan : exact;
    }
    actions = { emit_access; emit_trunk; drop; }
    default_action = drop();
}
```
