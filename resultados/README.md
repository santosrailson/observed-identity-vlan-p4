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
| access para access | 1,31 | 1,84 |
| access para trunk | 1,37 | 1,60 |
| trunk para access | 1,32 | 1,54 |

## BMv2: ciclo de vida da lease

Tempos em ms, mediana e P95 entre parênteses. *Retirada* termina quando o switch confirma a remoção da entrada. *Recusa* e *readmissão* são vistas pelas sondas, enviadas a cada 1 ms. *Conforme previsto* inclui a entrada do clone em C05 enquanto o legítimo está ausente, que é um limite declarado da proposta. Em C04, C05, C07 e C08, uma conexão anterior de 400 ms forma o histórico, com tempo mínimo reduzido de cinco minutos para 300 ms. O acesso provisório é reduzido de um dia para 200 ms em C08. Em C09, a porta antiga soma 1000 ms e a nova, 500 ms, com meia-vida de 150 ms no lugar de sete dias. Conexões, eventos e revogações são gravados em SQLite.

| Caso | Evento | Conforme previsto | Tempos | Sondas aceitas |
| --- | --- | --- | --- | --- |
| C00 | controle sem evento de enlace | 30/30 | sem retirada | porta antiga: 7348 de 7348 |
| C01 | mudança de porta | 30/30 | retirada 2,55 (3,51); readmissão 7,67 (9,46) | porta antiga: 0 de 9389; porta nova antes da lease: 0 |
| C02 | expiração | 30/30 | retirada 2,59 (3,20); recusa 2,25 (2,80) | – |
| C03 | revogação | 30/30 | retirada 5,37 (6,19); recusa 5,01 (5,79) | – |
| C04 | clone simultâneo, com histórico | 30/30 | resposta da controladora 4,64 (5,73) | clone: 0; legítimo durante a tentativa: 7492 de 7492 |
| C05 | clone sequencial e retorno do legítimo | 30/30 | retirada 2,98 (3,63); readmissão do legítimo 10,27 (11,76); admissão do clone 6,00 (7,15); recusa do clone após o retorno 2,38 (2,93) | clone, em outro destino: 0 |
| C06 | clone simultâneo, sem histórico suficiente | 30/30 | retirada 6,69 (7,65); recusa 6,09 (7,28) | clone: 0 |
| C07 | mudança da porta habitual, com aprovação | 30/30 | acesso ao destino essencial 6,33 (7,95); liberação confirmada 5,06 (5,83); acesso completo após a liberação 5,75 (7,57) | outro destino antes da liberação: 0 de 7901; destino essencial: 15222 de 15222 |
| C08 | mudança da porta habitual, com liberação por prazo | 30/30 | acesso ao destino essencial 6,19 (7,50); liberação confirmada 5,35 (5,97); acesso completo após a liberação 5,80 (7,45) | outro destino antes da liberação: 0 de 6011; destino essencial: 13350 de 13350 |
| C09 | clone na porta antiga, com histórico recente na nova | 30/30 | resposta da controladora 4,74 (7,43) | clone: 0; legítimo durante a tentativa: 7495 de 7495 |
| R01 | 802.1X: mudança de porta | 30/30 | retirada 2,50 (3,41); readmissão 21,75 (25,90) | porta antiga: 0 de 46443; porta nova antes da lease: 0 |
| R03 | 802.1X: revogação | 30/30 | retirada 2,44 (3,46); recusa 1,93 (2,96) | – |
| R04 | 802.1X: clone simultâneo sem credencial | 30/30 | sem retirada | clone: 0; legítimo durante a tentativa: 69849 de 69849 |
| R05 | 802.1X: clone sequencial sem credencial e retorno do legítimo | 30/30 | readmissão do legítimo 20,19 (23,23) | clone: 0 |

![Retirada da lease no BMv2](figuras/retirada_da_lease.png)

## BMv2: comparação com 802.1X/RADIUS

Os casos R01, R03, R04 e R05 usam FreeRADIUS 3.2.5, hostapd 2.10, wpa_supplicant 2.10, com EAP-TLS, no mesmo switch e nos mesmos blocos. O clone copia o MAC e o nome do dispositivo, mas não tem a credencial. As mensagens foram contadas nas interfaces. Na reentrada e no clone sequencial, o tempo começa na observação ou no EAPOL-Start do dispositivo legítimo e termina na primeira entrega. O da identidade observada não inclui a coleta dos sinais, que são fornecidos à controladora. Na revogação, começa no pedido à controladora, que inclui a gravação em disco, ou no Disconnect-Request, enviado depois da remoção da credencial, e termina na retirada confirmada.

| Evento | Cenário | Exige no dispositivo | EAPOL | RADIUS | Ações humanas | Tempo (ms) | Resultado |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Reentrada | Identidade observada | nada | 0 | 0 | 0 | 7,67 (9,46) | Autorizado na porta nova (30/30) |
| Reentrada | 802.1X/RADIUS | suplicante e credencial | 14 | 14 | 0 | 21,75 (25,90) | Autorizado na porta nova (30/30) |
| Clone simultâneo | Identidade observada | nada | 0 | 0 | 0 | – | Clone recusado; legítimo mantém o acesso (30/30) |
| Clone simultâneo | 802.1X/RADIUS | suplicante e credencial | 10 | 8 | 0 | – | Clone recusado; legítimo mantém o acesso (30/30) |
| Clone sequencial | Identidade observada | nada | 0 | 0 | 0 | 10,27 (11,76) | Clone aceito só no destino essencial, até o legítimo voltar à porta habitual (30/30) |
| Clone sequencial | 802.1X/RADIUS | suplicante e credencial | 10 | 8 | 0 | 20,19 (23,23) | Clone recusado; legítimo volta a ter acesso (30/30) |
| Revogação | Identidade observada | nada | 0 | 0 | 1 | 5,37 (6,19) | Acesso retirado (30/30) |
| Revogação | 802.1X/RADIUS | suplicante e credencial | 0 | 4 | 1 | 2,44 (3,46) | Acesso retirado (30/30) |

![Tempos nos dois cenários](figuras/comparacao.png)

## Modelo de eventos do motor

| Caso | Evento | Decisão | Portas autorizadas | Acesso | Histórico | Falsa aceitação |
| --- | --- | --- | --- | --- | --- | --- |
| E13 | Reentrada em outra porta | autoriza | 4 | completo | `port_change` | 0/30 |
| E14 | Caminho rápido com lease ativa | autoriza | 1 | completo | – | 0/30 |
| E15 | Duplicidade com histórico | drop | 1 | completo | `clone_refused` | 0/30 |
| E16 | Identidade desconhecida | quarantine | nenhuma | – | – | 0/30 |
| E17 | Clone sequencial | autoriza | 4 | completo | `port_change` | 30/30 |
| E18 | Duplicidade sem histórico suficiente | drop | nenhuma | – | `identity_collision` | 0/30 |
| E19 | Retorno à porta habitual com clone ativo | autoriza | 1 | completo | `provisional_access port_change clone_refused` | 0/30 |
| E20 | Mudança a partir da porta habitual | autoriza | 4 | provisório | `provisional_access port_change` | 0/30 |
| E21 | Mudança aprovada pelo operador | autoriza | 4 | completo | `provisional_access port_change access_released` | 0/30 |
| E22 | Duplicidade na porta antiga, com hábito recente na nova | drop | 4 | completo | `provisional_access port_change access_released clone_refused` | 0/30 |
