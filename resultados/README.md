# Resultados

Arquivo gerado por `python3 -m avaliacao.relatorio`. Não editar à mão.

## BMv2: teste funcional

| Quadro | Entregas |
| --- | --- |
| access para access, saída p4h2 | 30/30 |
| access para trunk, saída p4h3 | 30/30 |
| trunk para access, saída p4h2 | 30/30 |
| broadcast, saída p4h2 | 30/30 |
| broadcast, saída p4h3 | 30/30 |

| Quadro que deve ser descartado | Vazamentos |
| --- | --- |
| MAC desconhecido | 0/30 |
| MAC autorizado em outra porta | 0/30 |
| quadro marcado em access | 0/30 |
| destino em outra VLAN | 0/30 |
| VLAN não permitida no trunk | 0/30 |

| Caminho | P50 (ms) | P95 (ms) |
| --- | --- | --- |
| access para access | 1,32 | 1,56 |
| access para trunk | 1,35 | 1,48 |
| trunk para access | 1,32 | 1,51 |

## BMv2: ciclo de vida da lease

Tempos em ms, mediana e P95 entre parênteses. *Retirada* termina quando o switch confirma a remoção da entrada. *Recusa* e *readmissão* são vistas pelas sondas, enviadas a cada 1 ms. *Conforme previsto* inclui a falsa aceitação de C05, que é um limite declarado da proposta.

| Caso | Evento | Conforme previsto | Tempos | Sondas aceitas |
| --- | --- | --- | --- | --- |
| C00 | controle sem evento de enlace | 30/30 | sem retirada | porta antiga: 7348 de 7348 |
| C01 | mudança de porta | 30/30 | retirada 2,12 (2,93); readmissão 6,71 (7,40) | porta antiga: 0 de 9203; porta nova antes da lease: 0 |
| C02 | expiração | 30/30 | retirada 2,43 (3,00); recusa 2,20 (2,80) | – |
| C03 | revogação | 30/30 | retirada 2,22 (2,49); recusa 1,98 (2,10) | – |
| C04 | clone simultâneo | 30/30 | retirada 2,77 (3,03); recusa 2,45 (2,66) | clone: 0 |
| C05 | clone sequencial e retorno do legítimo | 30/30 | admissão do clone 5,49 (6,74); recusa do clone após o retorno 2,15 (2,72) | legítimo no retorno: 0 |

![Retirada da lease no BMv2](figuras/retirada_da_lease.png)

## Modelo de eventos do motor

| Caso | Evento | Decisão | Portas autorizadas | Histórico | Falsa aceitação |
| --- | --- | --- | --- | --- | --- |
| E13 | Reentrada em outra porta | autoriza | 4 | `port_change` | 0/30 |
| E14 | Caminho rápido com lease ativa | autoriza | 1 | – | 0/30 |
| E15 | Duplicidade simultânea | drop | nenhuma | `identity_collision` | 0/30 |
| E16 | Identidade desconhecida | quarantine | nenhuma | – | 0/30 |
| E17 | Clone sequencial | autoriza | 4 | `port_change` | 30/30 |

## Modelo de gestão

| Caso | Cenário | Pré-requisitos no dispositivo | Operações de controle | Ações humanas no evento | Registros de auditoria | Resultado |
| --- | --- | --- | --- | --- | --- | --- |
| G01 Reentrada | Identidade observada | 0 | 2 | 0 | 1 | Autorização (30/30) |
| G01 Reentrada | 802.1X/RADIUS | 2 | 7 | 0 | 2 | Autorização (30/30) |
| G02 Clone simultâneo | Identidade observada | 0 | 2 | 0 | 1 | Bloqueio da identidade (30/30) |
| G02 Clone simultâneo | 802.1X/RADIUS | 2 | 5 | 0 | 1 | Recusa da sessão nova (30/30) |
| G03 Clone sequencial | Identidade observada | 0 | 2 | 0 | 1 | Falsa aceitação (30/30) |
| G03 Clone sequencial | 802.1X/RADIUS | 2 | 5 | 0 | 2 | Recusa sem credencial válida (30/30) |
| G04 Revogação | Identidade observada | 0 | 1 | 1 | 1 | Revogação (30/30) |
| G04 Revogação | 802.1X/RADIUS | 2 | 3 | 1 | 2 | Revogação (30/30) |

![Contagens do modelo de gestão](figuras/gestao.png)
