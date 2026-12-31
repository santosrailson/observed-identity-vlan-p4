# Resultados

Arquivo gerado por `python3 -m avaliacao.relatorio`. Não editar à mão.

Os códigos dos casos (E01, C01, R01, M01) são explicados em [`avaliacao/README.md`](../avaliacao/README.md).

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
| DHCP de dispositivo sem lease | 0/30 |

| Caminho | P50 (ms) | P95 (ms) |
| --- | --- | --- |
| access para access | 1,40 | 1,58 |
| access para trunk | 1,39 | 1,57 |
| trunk para access | 1,37 | 1,59 |

## BMv2: ciclo de vida da lease

Tempos em ms, mediana e P95 entre parênteses. *Retirada* termina quando o switch confirma a remoção da entrada. *Recusa* e *readmissão* são vistas pelas sondas, enviadas a cada 1 ms. *Conforme previsto* inclui a entrada do clone em C05 enquanto o legítimo está ausente, que é um limite declarado da proposta, e os clones aceitos pelo MAB. A admissão começa com um DHCPDISCOVER enviado pelo dispositivo, coletado pelo switch. Em C04, C05, C07 e C08, uma conexão anterior de 400 ms forma o histórico, com tempo mínimo reduzido de cinco minutos para 300 ms. O acesso provisório é reduzido de um dia para 200 ms em C08. Em C09, a porta antiga soma 1000 ms e a nova, 500 ms, com meia-vida de 150 ms no lugar de sete dias. Conexões, eventos e revogações são gravados em SQLite.

| Caso | Evento | Conforme previsto | Tempos | Sondas aceitas |
| --- | --- | --- | --- | --- |
| C00 | controle sem evento de enlace | 30/30 | sem retirada | porta antiga: 7351 de 7351 |
| C01 | mudança de porta | 30/30 | retirada 2,67 (3,36); readmissão 8,49 (9,43) | porta antiga: 0 de 9508; porta nova antes da lease: 0 |
| C02 | expiração | 30/30 | retirada 2,55 (3,24); recusa 1,86 (2,82) | – |
| C03 | revogação | 30/30 | retirada 5,80 (6,67); recusa 5,04 (6,19) | – |
| C04 | clone simultâneo, com histórico | 30/30 | resposta da controladora 2,76 (3,57) | clone: 0; legítimo durante a tentativa: 7731 de 7731 |
| C05 | clone sequencial e retorno do legítimo | 30/30 | retirada 4,75 (6,19); readmissão do legítimo 11,82 (14,09); admissão do clone 7,75 (9,33); recusa do clone após o retorno 3,97 (5,23) | clone, em outro destino: 0 |
| C06 | clone simultâneo, sem histórico suficiente | 30/30 | retirada 7,85 (9,21); recusa 7,56 (9,10) | clone: 0 |
| C07 | mudança da porta habitual, com aprovação | 30/30 | acesso ao destino essencial 7,34 (9,52); liberação confirmada 5,17 (5,82); acesso completo após a liberação 5,48 (6,52) | outro destino antes da liberação: 0 de 8038; destino essencial: 15340 de 15340 |
| C08 | mudança da porta habitual, com liberação por prazo | 30/30 | acesso ao destino essencial 7,84 (8,75); liberação confirmada 5,49 (6,20); acesso completo após a liberação 5,96 (7,49) | outro destino antes da liberação: 0 de 6057; destino essencial: 13362 de 13362 |
| C09 | clone na porta antiga, com histórico recente na nova | 30/30 | resposta da controladora 2,79 (3,65) | clone: 0; legítimo durante a tentativa: 7708 de 7708 |
| C10 | primeiro acesso, com aprovação do operador | 30/30 | aviso ao operador 2,56 (3,04); acesso após a aprovação 10,36 (11,84); acesso em outra porta, sem nova aprovação 7,28 (8,70) | antes da aprovação: 0 de 9404 |
| C11 | rajada de solicitações DHCP | 30/30 | sem retirada | legítimo durante a tentativa: 29840 de 29840 |
| C12 | clone só do MAC | 30/30 | sem retirada | clone: 0 |
| R01 | 802.1X: mudança de porta | 30/30 | retirada 2,54 (3,25); readmissão 22,07 (24,82) | porta antiga: 0 de 50144; porta nova antes da lease: 0 |
| R03 | 802.1X: revogação | 30/30 | retirada 2,59 (3,34); recusa 2,01 (3,30) | – |
| R04 | 802.1X: clone simultâneo sem credencial | 30/30 | sem retirada | clone: 0; legítimo durante a tentativa: 70622 de 70622 |
| R05 | 802.1X: clone sequencial sem credencial e retorno do legítimo | 30/30 | readmissão do legítimo 19,83 (23,07) | clone: 0 |
| M01 | MAB com profiling: mudança de porta | 30/30 | retirada 2,65 (3,46); readmissão 10,70 (12,36) | porta antiga: 0 de 9479 |
| M03 | MAB com profiling: revogação | 30/30 | retirada 2,14 (2,56); recusa 1,59 (2,16) | – |
| M04 | MAB com profiling: clone simultâneo, sessão movida | 30/30 | sem retirada | clone: 7549; legítimo durante a tentativa: 0 de 6779; clone, em outro destino: 7541 |
| M05 | MAB com profiling: clone sequencial, sessão movida | 30/30 | readmissão do legítimo 13,23 (16,02) | legítimo durante a tentativa: 0 de 6751; clone, em outro destino: 9579; clone, depois da volta do legítimo: 6752 |
| M06 | MAB com profiling: clone simultâneo, porta nova recusada | 30/30 | sem retirada | clone: 0; legítimo durante a tentativa: 7064 de 7064; clone, em outro destino: 0 |
| M07 | MAB com profiling: clone sequencial, porta nova recusada | 30/30 | sem retirada | legítimo durante a tentativa: 0 de 6747; clone, em outro destino: 17229; clone, depois da volta do legítimo: 6659 |
| M08 | MAB com profiling: clone só do MAC | 30/30 | sem retirada | clone: 0 |

Em C11, uma porta enviou 1000 solicitações DHCP, cada uma com um MAC, em cerca de um segundo. O limite do switch deixou passar 14 ou 15, e a lista de espera parou em 8 dispositivos.

![Retirada da lease no BMv2](figuras/retirada_da_lease.png)

## BMv2: comparação com MAB e com 802.1X/RADIUS

Os casos R01, R03, R04 e R05 usam FreeRADIUS 3.2.5, hostapd 2.10, wpa_supplicant 2.10, com EAP-TLS, no mesmo switch e nos mesmos blocos. O clone copia o MAC e o nome do dispositivo, mas não tem a credencial.

Os casos M01 e M03 a M08 usam MAB com profiling no mesmo FreeRADIUS. É uma versão própria e aberta do mecanismo, não um produto comercial: o servidor confere o MAC e as opções 55 e 60 do DHCP, os mesmos sinais da identidade observada. Quando o MAC aparece em outra porta, a sessão é movida ou a porta nova é recusada, as duas configurações comuns em switches. Aqui, o clone copia o MAC e os sinais. Em C12 e M08, ele copia só o MAC e é recusado.

As mensagens EAPOL e RADIUS foram contadas nas interfaces, e no clone sequencial referem-se à tentativa do clone. Na reentrada e na volta do legítimo, o tempo começa no DHCPDISCOVER ou no EAPOL-Start do dispositivo e termina na primeira entrega. Na revogação, começa no pedido à controladora, que inclui a gravação em disco, ou no Disconnect-Request, enviado depois do bloqueio no servidor, e termina na retirada confirmada.

| Evento | Cenário | Exige no dispositivo | EAPOL | RADIUS | Ações humanas | Tempo (ms) | Resultado |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Reentrada | Identidade observada | nada | 0 | 0 | 0 | 8,49 (9,43) | Autorizado na porta nova (30/30) |
| Reentrada | MAB com profiling | nada | 0 | 2 | 0 | 10,70 (12,36) | Autorizado na porta nova (30/30) |
| Reentrada | 802.1X/RADIUS | suplicante e credencial | 14 | 14 | 0 | 22,07 (24,82) | Autorizado na porta nova (30/30) |
| Clone simultâneo | Identidade observada | nada | 0 | 0 | 0 | – | Clone recusado; legítimo mantém o acesso (30/30) |
| Clone simultâneo | MAB com profiling, sessão movida | nada | 0 | 2 | 0 | – | Clone aceito com acesso completo; legítimo perde o acesso (30/30) |
| Clone simultâneo | MAB com profiling, porta nova recusada | nada | 0 | 0 | 0 | – | Clone recusado; legítimo mantém o acesso (30/30) |
| Clone simultâneo | 802.1X/RADIUS | suplicante e credencial | 10 | 8 | 0 | – | Clone recusado; legítimo mantém o acesso (30/30) |
| Clone sequencial | Identidade observada | nada | 0 | 0 | 0 | 11,82 (14,09) | Clone aceito só no destino essencial, até o legítimo voltar à porta habitual (30/30) |
| Clone sequencial | MAB com profiling, sessão movida | nada | 0 | 2 | 0 | 13,23 (16,02) | Clone aceito com acesso completo; legítimo volta, mas perde o acesso quando o clone insiste (30/30) |
| Clone sequencial | MAB com profiling, porta nova recusada | nada | 0 | 2 | 0 | – | Clone aceito com acesso completo; legítimo é recusado ao voltar (30/30) |
| Clone sequencial | 802.1X/RADIUS | suplicante e credencial | 10 | 8 | 0 | 19,83 (23,07) | Clone recusado; legítimo volta a ter acesso (30/30) |
| Revogação | Identidade observada | nada | 0 | 0 | 1 | 5,80 (6,67) | Acesso retirado (30/30) |
| Revogação | MAB com profiling | nada | 0 | 2 | 1 | 2,14 (2,56) | Acesso retirado (30/30) |
| Revogação | 802.1X/RADIUS | suplicante e credencial | 0 | 4 | 1 | 2,59 (3,34) | Acesso retirado (30/30) |

![Tempos nos três cenários](figuras/comparacao.png)

## Modelo de eventos do motor

| Caso | Evento | Decisão | Portas autorizadas | Acesso | Histórico | Falsa aceitação |
| --- | --- | --- | --- | --- | --- | --- |
| E01 | Reentrada em outra porta | autoriza | 4 | completo | `port_change` | 0/30 |
| E02 | Caminho rápido com lease ativa | autoriza | 1 | completo | – | 0/30 |
| E03 | Duplicidade com histórico | drop | 1 | completo | `clone_refused` | 0/30 |
| E04 | Identidade desconhecida | quarantine | nenhuma | – | – | 0/30 |
| E05 | Clone sequencial | autoriza | 4 | completo | `port_change` | 30/30 |
| E06 | Duplicidade sem histórico suficiente | drop | nenhuma | – | `identity_collision` | 0/30 |
| E07 | Retorno à porta habitual com clone ativo | autoriza | 1 | completo | `provisional_access port_change clone_refused` | 0/30 |
| E08 | Mudança a partir da porta habitual | autoriza | 4 | provisório | `provisional_access port_change` | 0/30 |
| E09 | Mudança aprovada pelo operador | autoriza | 4 | completo | `provisional_access port_change access_released` | 0/30 |
| E10 | Duplicidade na porta antiga, com hábito recente na nova | drop | 4 | completo | `provisional_access port_change access_released clone_refused` | 0/30 |
