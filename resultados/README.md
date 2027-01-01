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
| access para access | 1,06 | 1,24 |
| access para trunk | 1,14 | 1,69 |
| trunk para access | 1,15 | 1,29 |

## BMv2: ciclo de vida da lease

Tempos em ms, mediana e P95 entre parênteses. *Retirada* termina quando o switch confirma a remoção da entrada. *Recusa* e *readmissão* são vistas pelas sondas, enviadas a cada 1 ms. *Conforme previsto* inclui a entrada do clone em C05 enquanto o legítimo está ausente, que é um limite declarado da proposta, e os clones aceitos pelo MAB. A admissão começa com um DHCPDISCOVER enviado pelo dispositivo, coletado pelo switch. Em C04, C05, C07, C08 e C13, uma conexão anterior de 400 ms forma o histórico, com tempo mínimo reduzido de cinco minutos para 300 ms. O acesso provisório é reduzido de um dia para 200 ms em C08. Em C09, o legítimo soma 1000 ms na porta antiga e o clone fica cerca de 1200 ms na nova, com acesso provisório de 600 ms e meia-vida de 150 ms no lugar de sete dias. Conexões, eventos e revogações são gravados em SQLite.

| Caso | Evento | Conforme previsto | Tempos | Sondas aceitas |
| --- | --- | --- | --- | --- |
| C00 | controle sem evento de enlace | 30/30 | sem retirada | porta antiga: 7355 de 7355 |
| C01 | mudança de porta | 30/30 | retirada 1,86 (2,36); readmissão 7,24 (8,47) | porta antiga: 0 de 9424; porta nova antes da lease: 0 |
| C02 | expiração | 30/30 | retirada 2,00 (2,67); recusa 1,79 (2,72) | – |
| C03 | revogação | 30/30 | retirada 4,17 (5,05); recusa 3,98 (5,01) | – |
| C04 | clone simultâneo, com histórico | 30/30 | resposta da controladora 2,24 (2,48) | clone: 0; legítimo durante a tentativa: 7788 de 7788 |
| C05 | clone sequencial e retorno do legítimo | 30/30 | retirada 3,36 (4,69); readmissão do legítimo 8,66 (12,07); admissão do clone 6,03 (7,25); recusa do clone após o retorno 3,19 (3,72) | clone, em outro destino: 0 |
| C06 | clone simultâneo, sem histórico suficiente | 30/30 | retirada 6,40 (7,90); recusa 6,25 (7,30) | clone: 0 |
| C07 | mudança da porta habitual, com aprovação | 30/30 | acesso ao destino essencial 5,93 (6,88); liberação confirmada 3,93 (4,28); acesso completo após a liberação 4,50 (5,14) | outro destino antes da liberação: 0 de 8000; destino essencial: 15261 de 15261 |
| C08 | mudança da porta habitual, com liberação por prazo | 30/30 | acesso ao destino essencial 6,14 (7,13); liberação confirmada 4,35 (5,11); acesso completo após a liberação 4,86 (5,73) | outro destino antes da liberação: 0 de 6048; destino essencial: 13335 de 13335 |
| C09 | retorno do legítimo depois de o clone ficar mais tempo | 30/30 | retirada 3,49 (4,60); readmissão do legítimo 9,08 (11,19); recusa do clone após o retorno 3,33 (4,21) | legítimo durante a tentativa: 7420 de 7420; clone, em outro destino: 1621; outro destino antes da liberação: 0 de 8557 |
| C10 | primeiro acesso, com aprovação do operador | 30/30 | aviso ao operador 2,06 (2,43); acesso após a aprovação 8,18 (9,45); acesso em outra porta, sem nova aprovação 5,83 (6,76) | antes da aprovação: 0 de 9406 |
| C11 | rajada de solicitações DHCP | 30/30 | sem retirada | legítimo durante a tentativa: 29858 de 29858 |
| C12 | clone só do MAC | 30/30 | sem retirada | clone: 0 |
| C13 | clone na porta antiga, depois de mudança aprovada | 30/30 | resposta da controladora 2,28 (2,69) | clone: 0; legítimo durante a tentativa: 7792 de 7792 |
| R01 | 802.1X: mudança de porta | 30/30 | retirada 1,91 (2,83); readmissão 16,55 (25,29) | porta antiga: 0 de 54051; porta nova antes da lease: 0 |
| R03 | 802.1X: revogação | 30/30 | retirada 1,91 (2,61); recusa 1,70 (2,41) | – |
| R04 | 802.1X: clone simultâneo sem credencial | 30/30 | sem retirada | clone: 0; legítimo durante a tentativa: 70475 de 70475 |
| R05 | 802.1X: clone sequencial sem credencial e retorno do legítimo | 30/30 | readmissão do legítimo 15,83 (20,80) | clone: 0 |
| M01 | MAB com profiling: mudança de porta | 30/30 | retirada 1,78 (2,51); readmissão 8,58 (11,80) | porta antiga: 0 de 9403 |
| M03 | MAB com profiling: revogação | 30/30 | retirada 1,61 (1,92); recusa 1,35 (1,77) | – |
| M04 | MAB com profiling: clone simultâneo, sessão movida | 30/30 | sem retirada | clone: 7620; legítimo durante a tentativa: 0 de 6846; clone, em outro destino: 7618 |
| M05 | MAB com profiling: clone sequencial, sessão movida | 30/30 | readmissão do legítimo 10,56 (13,51) | legítimo durante a tentativa: 0 de 6752; clone, em outro destino: 9743; clone, depois da volta do legítimo: 6753 |
| M06 | MAB com profiling: clone simultâneo, porta nova recusada | 30/30 | sem retirada | clone: 0; legítimo durante a tentativa: 7109 de 7109; clone, em outro destino: 0 |
| M07 | MAB com profiling: clone sequencial, porta nova recusada | 30/30 | sem retirada | legítimo durante a tentativa: 0 de 6751; clone, em outro destino: 17214; clone, depois da volta do legítimo: 6753 |
| M08 | MAB com profiling: clone só do MAC | 30/30 | sem retirada | clone: 0 |

Em C11, uma porta enviou 1000 solicitações DHCP, cada uma com um MAC, em cerca de um segundo. O limite do switch deixou passar 15, e a lista de espera parou em 8 dispositivos.

![Retirada da lease no BMv2](figuras/retirada_da_lease.png)

## BMv2: comparação com MAB e com 802.1X/RADIUS

Os casos R01, R03, R04 e R05 usam FreeRADIUS 3.2.5, hostapd 2.10, wpa_supplicant 2.10, com EAP-TLS, no mesmo switch e nos mesmos blocos. O clone copia o MAC e o nome do dispositivo, mas não tem a credencial.

Os casos M01 e M03 a M08 usam MAB com profiling no mesmo FreeRADIUS. É uma versão própria e aberta do mecanismo, não um produto comercial: o servidor confere o MAC e as opções 55 e 60 do DHCP, os mesmos sinais da identidade observada. Quando o MAC aparece em outra porta, a sessão é movida ou a porta nova é recusada, as duas configurações comuns em switches. Aqui, o clone copia o MAC e os sinais. Em C12 e M08, ele copia só o MAC e é recusado.

As mensagens EAPOL e RADIUS foram contadas nas interfaces, e no clone sequencial referem-se à tentativa do clone. Na reentrada e na volta do legítimo, o tempo começa no DHCPDISCOVER ou no EAPOL-Start do dispositivo e termina na primeira entrega. Na revogação, começa no pedido à controladora, que inclui a gravação em disco, ou no Disconnect-Request, enviado depois do bloqueio no servidor, e termina na retirada confirmada.

| Evento | Cenário | Exige no dispositivo | EAPOL | RADIUS | Ações humanas | Tempo (ms) | Resultado |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Reentrada | Identidade observada | nada | 0 | 0 | 0 | 7,24 (8,47) | Autorizado na porta nova (30/30) |
| Reentrada | MAB com profiling | nada | 0 | 2 | 0 | 8,58 (11,80) | Autorizado na porta nova (30/30) |
| Reentrada | 802.1X/RADIUS | suplicante e credencial | 14 | 14 | 0 | 16,55 (25,29) | Autorizado na porta nova (30/30) |
| Clone simultâneo | Identidade observada | nada | 0 | 0 | 0 | – | Clone recusado; legítimo mantém o acesso (30/30) |
| Clone simultâneo | MAB com profiling, sessão movida | nada | 0 | 2 | 0 | – | Clone aceito com acesso completo; legítimo perde o acesso (30/30) |
| Clone simultâneo | MAB com profiling, porta nova recusada | nada | 0 | 0 | 0 | – | Clone recusado; legítimo mantém o acesso (30/30) |
| Clone simultâneo | 802.1X/RADIUS | suplicante e credencial | 10 | 8 | 0 | – | Clone recusado; legítimo mantém o acesso (30/30) |
| Clone sequencial | Identidade observada | nada | 0 | 0 | 0 | 8,66 (12,07) | Clone aceito só no destino essencial, até o legítimo voltar à porta habitual (30/30) |
| Clone sequencial | MAB com profiling, sessão movida | nada | 0 | 2 | 0 | 10,56 (13,51) | Clone aceito com acesso completo; legítimo volta, mas perde o acesso quando o clone insiste (30/30) |
| Clone sequencial | MAB com profiling, porta nova recusada | nada | 0 | 2 | 0 | – | Clone aceito com acesso completo; legítimo é recusado ao voltar (30/30) |
| Clone sequencial | 802.1X/RADIUS | suplicante e credencial | 10 | 8 | 0 | 15,83 (20,80) | Clone recusado; legítimo volta a ter acesso (30/30) |
| Revogação | Identidade observada | nada | 0 | 0 | 1 | 4,17 (5,05) | Acesso retirado (30/30) |
| Revogação | MAB com profiling | nada | 0 | 2 | 1 | 1,61 (1,92) | Acesso retirado (30/30) |
| Revogação | 802.1X/RADIUS | suplicante e credencial | 0 | 4 | 1 | 1,91 (2,61) | Acesso retirado (30/30) |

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
| E10 | Retorno à porta antiga depois de o clone ficar 15 dias na nova | autoriza | 1 | provisório | `provisional_access port_change access_released clone_refused provisional_access` | 0/30 |
| E11 | Clone na porta antiga, mudança liberada por prazo | autoriza | 1 | provisório | `provisional_access port_change access_released clone_refused provisional_access` | 30/30 |
| E12 | Clone na porta antiga, mudança aprovada pelo operador | drop | 4 | completo | `provisional_access port_change access_released clone_refused` | 0/30 |
