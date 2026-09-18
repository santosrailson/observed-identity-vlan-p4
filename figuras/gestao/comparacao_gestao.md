# Comparação de gestão — C3 × C2 (Juniper Colorless 802.1X/RADIUS)

Os números abaixo são uma execução do modelo de workflow versionado. Eles não são benchmark de Junos, RADIUS, BMv2, P4Runtime, ASIC ou equipamento comercial.

| Caso | Abordagem | n | Mediana (ms) | P95 (ms) | Ações humanas no evento | Pré-requisitos no endpoint | Mensagens de controle | Auditoria persistente | Resultado |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| G01 · Reentrada em nova porta | C3 · identidade observada (P4) | 30 | 4.864 | 4.924 | 0.00 | 0.00 | 2.00 | 1.00 | autorização 100.0% |
| G01 · Reentrada em nova porta | C2 · Juniper Colorless (802.1X/RADIUS) | 30 | 8.128 | 8.207 | 0.00 | 2.00 | 7.00 | 2.00 | autorização 100.0% |
| G02 · Clone simultâneo | C3 · identidade observada (P4) | 30 | 1.806 | 1.825 | 0.00 | 0.00 | 2.00 | 1.00 | bloqueio 100.0% |
| G02 · Clone simultâneo | C2 · Juniper Colorless (802.1X/RADIUS) | 30 | 3.089 | 3.146 | 0.00 | 2.00 | 5.00 | 1.00 | bloqueio 100.0% |
| G03 · Clone sequencial sem credencial | C3 · identidade observada (P4) | 30 | 3.611 | 3.679 | 0.00 | 0.00 | 2.00 | 1.00 | falsa aceitação residual 100.0% |
| G03 · Clone sequencial sem credencial | C2 · Juniper Colorless (802.1X/RADIUS) | 30 | 3.107 | 3.164 | 0.00 | 2.00 | 5.00 | 2.00 | bloqueio 100.0% |
| G04 · Revogação pós-incidente | C3 · identidade observada (P4) | 30 | 0.950 | 0.967 | 1.00 | 0.00 | 1.00 | 1.00 | revogação 100.0% |
| G04 · Revogação pós-incidente | C2 · Juniper Colorless (802.1X/RADIUS) | 30 | 1.706 | 1.723 | 1.00 | 2.00 | 3.00 | 2.00 | revogação 100.0% |

## Leitura correta

- Em G01, C3 e C2 são zero-touch do ponto de vista do operador **depois da preparação inicial**: não há ação humana durante a troca de porta. A diferença demonstrada é administrativa: C3 não requer supplicant/credencial no endpoint e tem menos etapas de controle no modelo; C2 entrega validação de credencial, atributos de VLAN dinâmica e Accounting.
- Em G02 a contenção do C3 remove as leases das duas portas (fail-closed). O baseline RADIUS recusa a nova sessão porque a política `deny_new` foi escolhida explicitamente no servidor/NAC; essa política não é atribuída como padrão universal de Junos.
- Em G03 o C3 aceita o clone sequencial quando todos os sinais observáveis são reproduzidos após `link-down`; isso é um risco residual, não uma vitória. O baseline 802.1X bloqueia apenas o clone sem credencial válida. O caso não representa roubo de credencial, certificado ou chave privada.
- Em G04 ambos exigem uma decisão administrativa de revogação. C3 remove a lease P4 pelo inventário; o baseline usa revogação no AAA seguida de Disconnect/CoA e Accounting-Stop.
