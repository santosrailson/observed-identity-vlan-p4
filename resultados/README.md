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
| access para access | 1,23 | 1,52 |
| access para trunk | 1,30 | 1,52 |
| trunk para access | 1,26 | 1,49 |

## BMv2: ciclo de vida da lease

Tempos em ms, mediana e P95 entre parênteses. *Retirada* termina quando o switch confirma a remoção da entrada. *Recusa* e *readmissão* são vistas pelas sondas, enviadas a cada 1 ms. *Conforme previsto* inclui a falsa aceitação de C05, que é um limite declarado da proposta.

| Caso | Evento | Conforme previsto | Tempos | Sondas aceitas |
| --- | --- | --- | --- | --- |
| C00 | controle sem evento de enlace | 30/30 | sem retirada | porta antiga: 7352 de 7352 |
| C01 | mudança de porta | 30/30 | retirada 2,07 (3,00); readmissão 6,38 (7,77) | porta antiga: 0 de 9190; porta nova antes da lease: 0 |
| C02 | expiração | 30/30 | retirada 2,48 (3,03); recusa 2,16 (2,78) | – |
| C03 | revogação | 30/30 | retirada 2,25 (2,59); recusa 2,01 (2,23) | – |
| C04 | clone simultâneo | 30/30 | retirada 2,65 (3,42); recusa 2,52 (3,30) | clone: 0 |
| C05 | clone sequencial e retorno do legítimo | 30/30 | admissão do clone 5,44 (6,69); recusa do clone após o retorno 2,09 (2,86) | legítimo no retorno: 0 |
| R01 | 802.1X: mudança de porta | 30/30 | retirada 2,21 (2,88); readmissão 18,31 (22,46) | porta antiga: 0 de 41537; porta nova antes da lease: 0 |
| R03 | 802.1X: revogação | 30/30 | retirada 2,25 (3,61); recusa 1,87 (2,67) | – |
| R04 | 802.1X: clone simultâneo sem credencial | 30/30 | sem retirada | clone: 0; legítimo durante a tentativa: 69963 de 69963 |
| R05 | 802.1X: clone sequencial sem credencial e retorno do legítimo | 30/30 | readmissão do legítimo 18,23 (26,58) | clone: 0 |

![Retirada da lease no BMv2](figuras/retirada_da_lease.png)

## BMv2: comparação com 802.1X/RADIUS

Os casos R01, R03, R04 e R05 usam FreeRADIUS 3.2.5, hostapd 2.10, wpa_supplicant 2.10, com EAP-TLS, no mesmo switch e nos mesmos blocos. O clone copia o MAC e o nome do dispositivo, mas não tem a credencial. As mensagens foram contadas nas interfaces. Na reentrada, o tempo começa na observação ou no EAPOL-Start e termina na primeira entrega. O da identidade observada não inclui a coleta dos sinais, que são fornecidos à controladora. Na revogação, começa no pedido à controladora ou no Disconnect-Request e termina na retirada confirmada.

| Evento | Cenário | Exige no dispositivo | EAPOL | RADIUS | Ações humanas | Tempo (ms) | Resultado |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Reentrada | Identidade observada | nada | 0 | 0 | 0 | 6,38 (7,77) | Autorizado na porta nova (30/30) |
| Reentrada | 802.1X/RADIUS | suplicante e credencial | 14 | 14 | 0 | 18,31 (22,46) | Autorizado na porta nova (30/30) |
| Clone simultâneo | Identidade observada | nada | 0 | 0 | 0 | – | Clone recusado; legítimo perde o acesso (30/30) |
| Clone simultâneo | 802.1X/RADIUS | suplicante e credencial | 10 | 8 | 0 | – | Clone recusado; legítimo mantém o acesso (30/30) |
| Clone sequencial | Identidade observada | nada | 0 | 0 | 0 | – | Clone aceito (30/30) |
| Clone sequencial | 802.1X/RADIUS | suplicante e credencial | 10 | 8 | 0 | – | Clone recusado; legítimo volta a ter acesso (30/30) |
| Revogação | Identidade observada | nada | 0 | 0 | 1 | 2,25 (2,59) | Acesso retirado (30/30) |
| Revogação | 802.1X/RADIUS | suplicante e credencial | 0 | 4 | 1 | 2,25 (3,61) | Acesso retirado (30/30) |

![Tempos nos dois cenários](figuras/comparacao.png)

## Modelo de eventos do motor

| Caso | Evento | Decisão | Portas autorizadas | Histórico | Falsa aceitação |
| --- | --- | --- | --- | --- | --- |
| E13 | Reentrada em outra porta | autoriza | 4 | `port_change` | 0/30 |
| E14 | Caminho rápido com lease ativa | autoriza | 1 | – | 0/30 |
| E15 | Duplicidade simultânea | drop | nenhuma | `identity_collision` | 0/30 |
| E16 | Identidade desconhecida | quarantine | nenhuma | – | 0/30 |
| E17 | Clone sequencial | autoriza | 4 | `port_change` | 30/30 |
