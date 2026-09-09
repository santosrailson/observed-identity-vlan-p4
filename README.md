# C3-agentless — Segmentação de VLANs por Identidade Observada em Plano de Dados P4

Este repositório implementa um mecanismo de segmentação de rede **zero-touch**
para dispositivos finais. A controladora correlaciona sinais já observáveis —
MAC, fingerprint DHCP, fabricante/OUI e perfil de tráfego —, consulta um
inventário SQLite privado e instala no switch P4 uma lease efêmera:

```text
(ingress_port, source_mac) → VLAN
```

O endpoint não recebe agente, `device_id`, `Kd`, `fingerprint_tag` nem
configuração C3. O `fingerprint_tag` é um pseudônimo HMAC de um UUID privado e
existe somente no servidor da controladora. Portanto, esta proposta é uma
**classificação de confiança com contenção**, não uma prova criptográfica de
posse de identidade.

![Arquitetura do C3-agentless](figuras/arquitetura_c3_agentless.svg)

## O que o switch P4 aplica

Após a decisão da controladora, o plano de dados executa VLAN 802.1Q completa:

- portas access recebem quadros sem tag; um endpoint não escolhe a própria VLAN;
- a lease é casada por porta de ingresso e MAC de origem observado;
- FDB, unicast e broadcast são isolados por VLAN;
- trunk só aceita VLANs da allow-list e sai com tag 802.1Q;
- qualquer porta, VLAN, MAC ou destino não autorizado cai em `default drop`.

O diferencial aparece na tabela P4
[`observed_identity_policy`](c3_agentless/p4/c3_agentless.p4):

```p4
table observed_identity_policy {
    key = {
        standard_metadata.ingress_port : exact;
        hdr.ethernet.src_addr          : exact;
    }
    actions = { authorize_access_vlan; drop; }
    default_action = drop();
}
```

O controlador transforma a classificação em uma entrada P4Runtime e também
programa roles access/trunk, allow-list, FDB e grupo multicast por VLAN. Veja
o plano em
[`agentless_p4runtime_controller.py`](c3_agentless/scripts/agentless_p4runtime_controller.py).

## Experimentos e métricas

Os testes são concentrados em uma única matriz reproduzível. Cada bloco
randomiza E13–E17, preserva seed, hashes do P4 e do código de controle e grava
JSONL, CSV, fórmulas e figuras em `resultados/`.

| Experimento | Objetivo | Resultado esperado |
| --- | --- | --- |
| E13 | Reentrada de ativo já aprovado em outra porta | nova classificação, lease reinstalada e VLAN correta |
| E14 | Fast path após lease ativa | lookup P4 por `(porta, MAC)` |
| E15 | Mesmo `fingerprint_tag` em duas portas | remoção das leases, bloqueio das duas portas e histórico |
| E16 | Fingerprint desconhecido | quarentena recomendada na VLAN 999 ou `default drop` |
| E17 | Clone sequencial após `link-down` | falsa aceitação residual declarada, nunca omitida |

Os artefatos incluem média, mediana, desvio-padrão, mínimo, máximo, P5, P25,
P50, P75, P90, P95, P99, IQR, IC bootstrap de 95%, ECDF, boxplot, barras e
série temporal por bloco. As fórmulas ficam em `resultados/formulas_estatisticas.md`.

### Evidência estatística de referência

As figuras abaixo são geradas pela coleta principal com 30 blocos e seed
versionada. Os valores são do modelo de referência com relógio monotônico
virtual; não representam benchmark de ASIC ou hardware de produção.

![ECDF, boxplot, média, mediana, P95 e série por bloco](figuras/estatisticas/latencia_operacional.png)

![Taxas de operação aceita, bloqueio, quarentena e risco residual](figuras/estatisticas/seguranca_contencao.png)

![Tabela de resultados pronta para a dissertação](figuras/estatisticas/tabela_resultados.png)

| Experimento | n | Média ± DP (ms) | Mediana (ms) | P95 (ms) | Resultado |
| --- | ---: | ---: | ---: | ---: | --- |
| E13 · Reentrada | 30 | 4,716 ± 0,060 | 4,709 | 4,805 | sucesso: 100% |
| E14 · Fast path | 30 | 0,382 ± 0,014 | 0,381 | 0,402 | sucesso: 100% |
| E15 · Duplicidade simultânea | 30 | 1,042 ± 0,035 | 1,039 | 1,101 | bloqueio: 100% |
| E16 · Fingerprint desconhecido | 30 | 1,045 ± 0,036 | 1,041 | 1,094 | quarentena/bloqueio: 100% |
| E17 · Clone sequencial | 30 | 1,054 ± 0,037 | 1,068 | 1,101 | falsa aceitação residual: 100% |

Os CSVs equivalentes, o manifesto e as fórmulas estão em
[`figuras/estatisticas/`](figuras/estatisticas/). Assim, uma tabela no texto da
dissertação pode ser criada sem transcrever valores da imagem.

## Execução

Pré-requisito para as figuras estatísticas: Python 3.10+ e Matplotlib.

```bash
python3 -m pip install -r requirements.txt

# Demonstração rápida: cinco blocos, JSONL, CSV, fórmulas e três figuras
python3 run_experiments.py --quick --phase pilot

# Coleta principal para a dissertação: 30 blocos e atualização das figuras do README
python3 run_experiments.py --blocks 30 --phase main --seed 20260909 --publish-readme

# Apenas um experimento, útil na depuração
python3 run_experiments.py --quick --experiment E15

# Demonstração sem BMv2: reentrada, fast path, duplicidade, quarentena e clone
python3 c3_agentless/scripts/agentless_identity_demo.py --case all

# Suíte automatizada exclusiva do C3-agentless
python3 run_tests.py
```

Para verificar a implementação real com `p4c`, `simple_switch_grpc`,
P4Runtime e Ethernet, use Docker:

```bash
bash c3_agentless/scripts/run_real_agentless_bmv2.sh
```

O smoke real compila `c3_agentless.p4`, carrega o pipeline via P4Runtime e
prova: entrega access sem tag, entrega trunk com 802.1Q, descarte de MAC sem
lease, descarte de porta errada, descarte de tag injetada em access e
isolamento entre VLANs.

## Inventário e aprovação única

O inventário SQLite fica na controladora e a chave `K_servidor` nunca é gravada
no banco ou enviada ao P4. Para cadastrar um ativo real, o administrador
fornece a chave via variável de ambiente:

```bash
export C3_AGENTLESS_SERVER_KEY="<base64-de-ao-menos-32-bytes>"

python3 c3_agentless/scripts/agentless_inventory.py init
python3 c3_agentless/scripts/agentless_inventory.py enroll \
  --device-class printer --vlan 30 --mac 02:00:00:00:30:01 \
  --dhcp-fingerprint '1,3,6,15,31,33,43,44' \
  --manufacturer office-printer --traffic-profile periodic-printing
```

Depois de aprovado, o dispositivo pode mudar de porta sem novo pedido humano:
a nova observação é correlacionada ao perfil aprovado e uma nova lease é
instalada. A controladora persiste somente mudanças de porta, colisões e suas
resoluções; conexões normais não entram no histórico.

## Limites declarados

- MAC, DHCP, OUI e tráfego podem ser reproduzidos; não são credenciais secretas.
- Um clone sequencial que reproduza todos os sinais depois do `link-down` pode
  parecer mobilidade legítima. E17 mede e declara esse risco residual.
- Dois ativos simultâneos com o mesmo tag ou MAC são bloqueados, e o histórico
  informa portas, horários e a conexão mais antiga para investigação.
- O P4 controla apenas as portas que o atravessam. Para switches convencionais
  posteriores, a controladora precisa de integração adicional (NETCONF,
  RESTCONF, API do fabricante, 802.1X/NAC etc.).

## Trabalhos futuros e referência histórica

Os cenários C1, C2, C3-v0, C3-v1, comparações cruzadas, SDD v1.2 e experimentos
de Random Forest foram preservados em
[`trabalhos_futuros/`](trabalhos_futuros/). Eles não fazem parte do runner,
dos testes nem da arquitetura principal deste repositório.
