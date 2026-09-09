# Material arquivado — C3-v0/C3-v1 e comparação histórica

> Este conteúdo foi preservado para consulta e possíveis trabalhos futuros.
> A implementação ativa, os testes oficiais e a dissertação usam somente o
> [`C3-agentless`](../../../../README.md). Os caminhos internos abaixo refletem
> a estrutura anterior e não integram o runner da raiz.

# Cenário 3 — Segmentação de VLANs por Identidade Criptográfica em Plano de Dados P4

O C3 agora reúne três variantes comparáveis, sem confundir seus níveis de
segurança:

- `C3-v0`: token HMAC/epoch reutilizável, preservado como ablação e demonstração
  de replay;
- `C3-v1`: challenge-response HMAC com `Kd`, MAC de origem, nonces,
  `session_id`, revogação por link-down e enforcement em
  `(ingress_port, source_mac, device_id, session_id)`;
- `C3-agentless`: modo zero-touch para equipamentos sem agente, segredo ou
  armazenamento local. A controladora correlaciona sinais observados e instala
  uma lease P4 em `(ingress_port, source_mac)`, que atribui VLAN, comuta L2
  por VLAN e aplica access/trunk 802.1Q no próprio plano de dados.

![Arquitetura prática do C3: modo agentless e referência criptográfica](figuras/arquitetura.png)

## C3-v1: contrato de sessão e escopo de acesso

No C3-v1, o MAC de origem observado integra a prova HMAC e a chave da entrada
P4Runtime. Isso impede que um emissor na mesma porta reutilize apenas
`device_id` e `session_id` capturados usando o próprio MAC. O MAC é
contexto de sessão, não uma nova credencial secreta nem prova autônoma de
identidade.

O mecanismo requer enlace de acesso direto, confiável e ponto a ponto entre o
endpoint ou `identity-adapter` e a porta P4. Hub, switch não gerenciado ou
qualquer segmento compartilhado atrás da porta ficam fora da topologia
suportada. Se um invasor conseguir observar os identificadores e também
falsificar o MAC legítimo no mesmo domínio Ethernet, o fast path não o
distingue, pois não executa HMAC por pacote. E18 mostra os dois resultados:
MAC divergente é bloqueado; MAC falsificado é uma falsa aceitação residual que
exige proteção do enlace, como MACsec, para ser mitigada.

## C3-agentless: o que fica — e o que não fica — no dispositivo

O endpoint não carrega `device_id`, `fingerprint_tag`, `Kd`, agente ou
configuração específica do C3. Ele usa Ethernet e DHCP normais. O
`fingerprint_tag` canônico existe somente no inventário da controladora: ele é
gerado como `HMAC(K_servidor, record_uuid_privado)` durante o enrollment e é
resolvido por uma decisão de confiança a partir de sinais observáveis:

- MAC e fabricante/OUI correlacionado;
- fingerprint de opções DHCP, quando DHCP estiver disponível;
- perfil de tráfego (por exemplo, interativo ou periódico);
- sinais futuros coletados por telemetria, inventário ou DHCP snooping.

`K_servidor` fica no serviço de inventário/gerenciador de segredos, nunca no
endpoint nem no P4. O prefixo `ft:v1:` permite versionar o tag e planejar
rotação controlada sem mudar o contrato do dataplane.

### Inventário persistente da controladora

O cadastro aprovado não depende da porta nem de armazenamento no endpoint. O
adaptador [`common/agentless_store.py`](../common/agentless_store.py) usa
SQLite local à controladora como fonte de verdade de perfis aprovados,
conflitos pendentes e histórico seletivo. Ele armazena o `record_uuid` privado,
o `fingerprint_tag`, a classe e a política VLAN; **não armazena**
`K_servidor`, `Kd` ou credenciais do endpoint.

O fluxo administrativo acontece apenas no primeiro cadastro. Quando o ativo
reaparece em outra porta, a controladora localiza o perfil já aprovado pelos
sinais e instala automaticamente a mesma política na nova porta. Não existe
novo pedido humano. Perfis, conflitos e histórico sobrevivem ao reinício; as
leases P4 não são restauradas deliberadamente, pois são efêmeras. No reinício,
o adaptador deve reconciliar/remover entradas antigas do switch e manter
`default drop` até receber uma nova observação completa — que é reclassificada
automaticamente, sem novo enrollment.

```bash
# Execute no host da controladora. A chave vem do cofre/secret do serviço;
# use uma string base64 com no mínimo 32 bytes após decodificação.
export C3_AGENTLESS_SERVER_KEY='<segredo-base64-entregue-pelo-cofre>'

# O diretório state/ é ignorado pelo Git e criado com acesso privado.
python3 scripts/agentless_inventory.py \
  --database ../state/agentless_controller.sqlite3 init

# Uma aprovação administrativa: exemplo de impressora na VLAN 30.
python3 scripts/agentless_inventory.py \
  --database ../state/agentless_controller.sqlite3 enroll \
  --device-class printer --vlan 30 --mac 02:00:00:00:30:01 \
  --dhcp-fingerprint '1,3,6,15,31,33,43,44' \
  --manufacturer office-printer --traffic-profile periodic-printing

# Saída administrativa sem UUID privado e sem segredo.
python3 scripts/agentless_inventory.py \
  --database ../state/agentless_controller.sqlite3 list
```

Para suspender ou revogar um ativo, use o `fingerprint_tag` devolvido pelo
enrollment; a evidência histórica não é apagada:

```bash
python3 scripts/agentless_inventory.py \
  --database ../state/agentless_controller.sqlite3 set-status \
  --fingerprint-tag 'ft:v1:…' --status suspended
```

O SQLite é uma escolha comum para uma controladora única e usa transações,
consultas parametrizadas, `WAL`, `synchronous=FULL`, `foreign_keys`,
`trusted_schema=OFF`, `secure_delete` e permissões `0600` para banco e
arquivos auxiliares. Ele não fornece criptografia em repouso por si só: em
produção, mantenha o host e o volume criptografados ou use SQLCipher, limite o
serviço ao usuário da controladora e injete `K_servidor` por um gerenciador de
segredos — nunca por arquivo versionado.

No testbed, os pesos são MAC 0,45, DHCP 0,20, fabricante 0,15 e tráfego 0,20;
a decisão exige confiança mínima 0,80 e dois sinais secundários. São parâmetros
reproduzíveis de laboratório, não uma prova de identidade nem um modelo pronto
para produção. Redes com IP estático devem fornecer outros sinais observados ou
reduzir a confiança: um campo DHCP fictício não deve ser tratado como evidência.
O testbed correlaciona um `link_down` com reaparecimento do mesmo tag por até
24 horas; esse intervalo está em `common/config.json` e pode ser ajustado pela
política de correlação operacional.

O contrato de entrada do coletor é exemplificado em
[`examples/agentless_observation_pc01.json`](examples/agentless_observation_pc01.json).
Ele exige os quatro sinais completos; em produção, DHCP snooping, inventário e
telemetria devem produzir esse JSON ou chamar a mesma interface, sem completar
evidência ausente a partir de um perfil esperado.

Os sinais não geram o tag diretamente; eles selecionam o registro privado que
já possui aquele tag. Depois da classificação, o P4 não recebe o fingerprint
nem o `fingerprint_tag`. Ele
recebe somente a decisão de VLAN e aplica:

```text
(ingress_port, ethernet.src_addr) -> VLAN atribuída
(VLAN, ethernet.dst_addr) -> porta de saída
(porta de saída, VLAN) -> access sem tag | trunk 802.1Q
default_action -> drop
```

O arquivo [`p4/colorless_agentless.p4`](p4/colorless_agentless.p4) registra esse
contrato. Portanto, C3-agentless melhora compatibilidade e disponibilidade, mas
não substitui C3-v1 quando for necessário provar posse de uma credencial.

## VLAN 802.1Q no plano de dados agentless

O C3-agentless implementa a segmentação VLAN completa no BMv2, sem colocar um
identificador de identidade no quadro. A controladora mantém o inventário e
traduz uma decisão aprovada em cinco políticas P4Runtime:

| Política no P4 | Função demonstrada |
| --- | --- |
| `ingress_port_role` | declara `p1`/`p2` como access e `p3` como trunk; não há VLAN nativa implícita |
| `observed_identity_policy` | associa somente `(porta de entrada, MAC de origem)` à VLAN aprovada |
| `vlan_allow` | aceita em cada porta trunk apenas VLANs explicitamente permitidas |
| `l2_forward` e `broadcast_flood` | isolam unicast conhecido e ARP/broadcast pela chave VLAN; unicast desconhecido falha fechado |
| `egress_vlan_membership` | remove 802.1Q para access e insere/preserva a tag no trunk, inclusive nas réplicas multicast |

No smoke padrão, `p1` é o endpoint agentless, `p2` é um destino local access
na VLAN 10 e `p3` representa um uplink trunk. Um quadro Ethernet comum vindo
de `p1` só recebe a VLAN 10 depois da lease; em `p2` ele sai sem tag e em `p3`
sai com `0x8100`/VID 10. Quadros tagueados que entram em uma porta access são
descartados, assim como trunk sem tag, VLAN não permitida, MAC de origem sem
lease, destino de outra VLAN e unicast desconhecido. Essa política reduz o
risco de VLAN hopping no escopo do laboratório; o trunk continua sendo uma
porta de infraestrutura confiável e, em produção, deve usar allow-list,
controle de acesso e gerência P4Runtime autenticada.

O FDB do smoke é estático e instalado pela controladora para tornar a evidência
repetível; ele não implementa aprendizado MAC. Broadcast/ARP usa um grupo PRE
por `(VLAN, porta de ingresso)` e não retorna para a porta de origem. O
comportamento é intencionalmente mais restritivo que um switch de campus:
unicast desconhecido é `drop` em vez de flood.

## Mobilidade e colisão de identidade

```text
link-up -> coleta de sinais -> classificação no controlador
        -> fingerprint_tag somente no inventário -> Write P4Runtime (porta, MAC)

link-down -> Delete P4Runtime da lease daquela porta
```

Se duas observações resolvem para o mesmo `fingerprint_tag` enquanto as duas
portas continuam ativas, ou se o mesmo MAC é visto em portas diferentes,
`AgentlessIdentityEngine` executa a contenção abaixo:

1. remove as leases P4 ativas afetadas;
2. não instala lease na nova porta; `default drop` bloqueia ambas;
3. registra `conflict_id`, tags, MACs, portas, horário monotônico/UTC e a
   conexão ativa mais antiga;
4. mantém `blocked_pending_operator_review` até `resolve_conflict()` e nova
   observação.

O SQLite é a trilha de auditoria canônica; o JSONL é um export opcional para
SIEM. Uma conexão normal e seu link-down não são persistidos como histórico. O
evento só é salvo quando o mesmo tag reaparece em outra porta, quando há
colisão de tag/MAC ou quando o operador resolve uma colisão. Isso preserva a
evidência necessária para investigação sem criar uma trilha de navegação ou
inventário de todas as conexões.

O demo imprime a evidência que o operador precisa para investigar as duas
portas:

```bash
python3 scripts/agentless_identity_demo.py --case duplicate

# Persiste a linha de evidência de colisão no caminho escolhido
python3 scripts/agentless_identity_demo.py \
  --case duplicate-mac --history-log ../resultados/agentless-history.jsonl
```

Há uma limitação deliberadamente mensurada. Se a porta legítima sofreu
link-down, a lease é revogada e um clone que reproduza todos os sinais pode ser
classificado como o mesmo ativo na nova porta. O caso `sequential-clone` é
marcado como falsa aceitação residual — não é divulgado como bloqueio:

```bash
python3 scripts/agentless_identity_demo.py --case sequential-clone
```

## Coleta demonstrável

Na raiz, a matriz completa inclui C3-v0, C3-v1 e C3-agentless:

```bash
python3 run_comparacoes.py --phase pilot --blocks 20 --seed 20260829
```

Dentro deste diretório:

```bash
# Todas as variantes C3
python3 experiments.py --quick --report

# Apenas a referência criptográfica
python3 experiments.py --mode crypto --quick --report

# Apenas C3-agentless: E13–E17 e figura/tabela legíveis
python3 experiments.py --mode agentless --quick --report
```

Os JSONLs, tabelas e figuras vão para `../resultados/`, sem subpastas por
cenário. O modo de referência mantém tempos sintéticos separados do backend
BMv2; ele não é benchmark de hardware.

## Células C3

| Experimento | Fluxo | Resultado esperado |
| --- | --- | --- |
| E6 | C3-v1 secure reattach | novo desafio, sessão instalada e segmento correto |
| E7 | C3-v1 fast path | lookup rápido sem prova por pacote |
| E8 | token C3-v0 | ablação de desempenho |
| E10 | replay do token v0 | falsa aceitação registrada |
| E11 | replay do challenge v1 | bloqueio por desafio consumido |
| E12 | C3-v1 sob carga/miss-flood | reattach válido e rate limit observável |
| E13 | C3-agentless reattach | lease anterior revogada; nova lease `(porta, MAC)` |
| E14 | C3-agentless fast path | lookup da lease ativa sem novo fingerprint |
| E15 | mesmo `fingerprint_tag` simultâneo em duas portas | leases removidas, ambas bloqueadas e conexão mais antiga reportada |
| E16 | fingerprint desconhecido | quarentena recomendada (VLAN 999) ou `default drop` |
| E17 | clone sequencial | falsa aceitação residual explicitamente registrada |
| E18 | sequestro C3-v1 na mesma porta | MAC divergente bloqueado; MAC falsificado exposto como risco residual |

## Backend real p4c/simple_switch_grpc

O profile `real` executa C3-v1. O profile `agentless` é independente e executa
`colorless_agentless.p4`, portanto nenhum pacote contém `device_id`,
`session_id` ou `Kd`.

```bash
# C3-v1: sessão HMAC e chave (porta, MAC, device_id, session_id)
bash scripts/run_real_bmv2.sh

# C3-agentless: classificação no servidor e chave (porta, MAC)
bash scripts/run_real_agentless_bmv2.sh

# Smoke usando um inventário SQLite já aprovado e sinais realmente observados.
# A controladora reusa a política cadastrada, sem novo pedido ao administrador.
python3 scripts/agentless_p4runtime_controller.py \
  --inventory-db ../state/agentless_controller.sqlite3 \
  --observed-mac 02:00:00:00:30:01 \
  --dhcp-fingerprint '1,3,6,15,31,33,43,44' \
  --manufacturer office-printer --traffic-profile periodic-printing \
  --ingress-port 1 --egress-port 2 --trunk-port 3 \
  --allow-vlan 20

# Compilação de todos os cinco fontes P4
docker compose --profile real -f docker-compose.yml run --rm p4c-v1 \
  python3 scripts/compile_bmv2.py --all
```

O smoke C3-agentless instala e relê a lease, os papéis de porta, a allow-list,
o FDB VLAN e o grupo multicast. A sonda verifica 30 vezes: access sem tag,
trunk com VID 802.1Q, broadcast para as duas saídas corretas, além de zero
aceitações para MAC desconhecido, MAC na porta errada, tag injetada em access e
destino conhecido somente em outra VLAN. A captura considera tanto a tag no
quadro quanto `PACKET_AUXDATA`, pois algumas interfaces Linux normalizam a
VLAN em metadados auxiliares. Os valores de latência são evidência funcional
do BMv2, não comparação de desempenho com C3-v1, C2 ou ASIC.

Resultado de referência da execução de 2026-08-30 (`vlan-final-v2`):

| Verificação real BMv2/P4Runtime | Resultado |
| --- | ---: |
| Entradas VLAN lidas após `Write` | 15 / 15 + 1 grupo multicast |
| `p1` access → `p2` access sem tag | 30 / 30 |
| `p1` access → `p3` trunk com VLAN 10 | 30 / 30 |
| `p3` trunk VLAN 10 → `p2` access sem tag | 30 / 30 |
| Broadcast para `p2` access e `p3` trunk | 30 / 30 em cada |
| Aceitação indevida nos cinco bloqueios | 0 / 30 em cada |
| P50/P95 access · trunk · trunk→access | 1,268/1,907 · 1,257/1,513 · 1,297/1,924 ms |

Os cinco bloqueios são: MAC sem lease, MAC autorizado na porta errada, tag
injetada em access, lookup de FDB em outra VLAN e VLAN 4094 não permitida no
trunk. Os JSONs dessa execução permanecem em `../resultados/`, que é
intencionalmente ignorado pelo Git para não versionar amostras de medição.

Os JSONs auditáveis ficam em `../resultados/`; eles registram hash dos
artefatos P4, leitura de tabela, `endpoint_credentials_required=false`,
`fingerprint_tag_server_side` e as taxas da sonda. Com `--inventory-db`, o
motor usa o SQLite da controladora para perfis, conflitos e eventos de
movimento/colisão, sem registrar conexões normais; `--history-log` continua
como export JSONL opcional. A contenção de duas portas é exercitada pela matriz
E15 e pelos demos, porque requer estado de múltiplos eventos e revisão de
operador, não apenas um pacote isolado.

O profile de laboratório usa gRPC local dentro da rede Docker. Uma implantação
operacional deve proteger o canal P4Runtime com TLS mútuo, RBAC/election ID e
segregação da rede de gerência; as decisões de inventário e as allow-lists de
trunk não devem ser expostas a endpoints.

## `Kd` existe somente em C3-v1

```bash
python3 scripts/provision.py --device-id dev-pc-01 \
  --mac 02:00:00:00:00:01 --class user --vlan 10 \
  --controller-file secrets.json \
  --endpoint-file /tmp/dev-pc-01-secret.json
```

Esse provisionamento não participa do C3-agentless. Para C3-v1, a `Kd` é de
256 bits, fica no controlador e no `identity-client` ou `identity-adapter` e
nunca entra no P4. O canal de provisionamento é uma pré-condição confiável do
laboratório.

## Testes e artefatos legados

```bash
python3 -B -m unittest discover -s tests -v
python3 topo.py --json
python3 topo.py --verify-pipeline
```

`colorless.p4`, `control_plane.py`, `admission.py`, `ml/` e manifests antigos
permanecem para reprodução da tese/D2. C3-v0 não deve ser usado como mecanismo
de segurança; C3-agentless não deve ser apresentado como prova criptográfica.
