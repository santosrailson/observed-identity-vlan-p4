# Cenário 3 — Segmentação de VLANs por Identidade Criptográfica em Plano de Dados P4

O C3 agora reúne três variantes comparáveis, sem confundir seus níveis de
segurança:

- `C3-v0`: token HMAC/epoch reutilizável, preservado como ablação e demonstração
  de replay;
- `C3-v1`: challenge-response HMAC com `Kd`, nonces, `session_id`, revogação por
  link-down e enforcement em `(ingress_port, device_id, session_id)`;
- `C3-agentless`: modo zero-touch para equipamentos sem agente, segredo ou
  armazenamento local. A controladora correlaciona sinais observados e instala
  uma lease P4 em `(ingress_port, source_mac)`.

![Arquitetura prática do C3: modo agentless e referência criptográfica](figuras/arquitetura.png)

## C3-agentless: o que fica — e o que não fica — no dispositivo

O endpoint não carrega `device_id`, `asset_id`, `Kd`, agente ou configuração
específica do C3. Ele usa Ethernet e DHCP normais. O `asset_id` canônico existe
somente no inventário da controladora e é obtido por uma decisão de confiança a
partir de sinais observáveis:

- MAC e fabricante/OUI correlacionado;
- fingerprint de opções DHCP, quando DHCP estiver disponível;
- perfil de tráfego (por exemplo, interativo ou periódico);
- sinais futuros coletados por telemetria, inventário ou DHCP snooping.

No testbed, os pesos são MAC 0,45, DHCP 0,20, fabricante 0,15 e tráfego 0,20;
a decisão exige confiança mínima 0,80 e dois sinais secundários. São parâmetros
reproduzíveis de laboratório, não uma prova de identidade nem um modelo pronto
para produção. Redes com IP estático devem fornecer outros sinais observados ou
reduzir a confiança: um campo DHCP fictício não deve ser tratado como evidência.

O contrato de entrada do coletor é exemplificado em
[`examples/agentless_observation_pc01.json`](examples/agentless_observation_pc01.json).
Ele exige os quatro sinais completos; em produção, DHCP snooping, inventário e
telemetria devem produzir esse JSON ou chamar a mesma interface, sem completar
evidência ausente a partir de um perfil esperado.

Depois da classificação, o P4 não recebe o fingerprint nem o `asset_id`. Ele
aplica somente:

```text
(ingress_port, ethernet.src_addr) -> forward(egress_port, vlan_id)
default_action -> drop
```

O arquivo [`p4/colorless_agentless.p4`](p4/colorless_agentless.p4) registra esse
contrato. Portanto, C3-agentless melhora compatibilidade e disponibilidade, mas
não substitui C3-v1 quando for necessário provar posse de uma credencial.

## Mobilidade e colisão de identidade

```text
link-up -> coleta de sinais -> classificação no controlador
        -> asset_id somente no inventário -> Write P4Runtime (porta, MAC)

link-down -> Delete P4Runtime da lease daquela porta
```

Se duas observações resolvem para o mesmo `asset_id` enquanto as duas portas
continuam ativas, `AgentlessIdentityEngine` executa a contenção abaixo:

1. remove todas as leases P4 já ativas daquele ativo;
2. não instala lease na nova porta; `default drop` bloqueia ambas;
3. registra `conflict_id`, `asset_id`, portas, MACs/digests e horário;
4. mantém `blocked_pending_operator_review` até `resolve_conflict()` e nova
   observação.

O demo imprime a evidência que o operador precisa para investigar as duas
portas:

```bash
python3 scripts/agentless_identity_demo.py --case duplicate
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
python3 run_matrix.py --scenario C3 --phase pilot --blocks 20 --seed 20260829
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

Os JSONLs vão para `../results/raw/`; `--report` gera PNG, PDF e CSV em
`../results/figures/relatorios/`. O modo de referência mantém tempos sintéticos
separados do backend BMv2; ele não é benchmark de hardware.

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
| E15 | ativo simultâneo em duas portas | ambas bloqueadas e portas reportadas |
| E16 | fingerprint desconhecido | quarentena recomendada (VLAN 999) ou `default drop` |
| E17 | clone sequencial | falsa aceitação residual explicitamente registrada |

## Backend real p4c/simple_switch_grpc

O profile `real` executa C3-v1. O profile `agentless` é independente e executa
`colorless_agentless.p4`, portanto nenhum pacote contém `device_id`,
`session_id` ou `Kd`.

```bash
# C3-v1: sessão HMAC e chave (porta, device_id, session_id)
bash scripts/run_real_bmv2.sh

# C3-agentless: classificação no servidor e chave (porta, MAC)
bash scripts/run_real_agentless_bmv2.sh

# Compilação de todos os cinco fontes P4
docker compose --profile real -f docker-compose.yml run --rm p4c-v1 \
  python3 scripts/compile_bmv2.py --all
```

O smoke C3-agentless validado neste ambiente instalou e releu uma lease,
encaminhou 30/30 quadros Ethernet autorizados e obteve zero encaminhamentos
para MAC desconhecido e para o MAC autorizado na porta errada. A mediana/P95
de forwarding foi 1,344/1,528 ms; a inserção P4Runtime única foi 14,532 ms.
Esses valores são evidência funcional BMv2, não comparação de desempenho com
C3-v1, C2 ou ASIC.

Os JSONs auditáveis ficam em `../results/real_bmv2/`; eles registram hash dos
artefatos P4, leitura de tabela, `endpoint_credentials_required=false` no modo
agentless e as taxas da sonda. A contenção de duas portas é exercitada pelo
motor de identidade, pela matriz E15 e pelo demo, porque ela requer estado de
múltiplos eventos e revisão de operador, não apenas um pacote isolado.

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
