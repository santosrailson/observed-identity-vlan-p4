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
| access para access | 1,29 | 1,54 |
| access para trunk | 1,38 | 1,62 |
| trunk para access | 1,33 | 1,60 |

## BMv2: ciclo de vida da lease

Tempos em ms, mediana e P95 entre parênteses. *Retirada* termina quando o switch confirma a remoção da entrada. *Recusa* e *readmissão* são vistas pelas sondas, enviadas a cada 1 ms. *Conforme previsto* inclui a entrada do clone em C05 enquanto o legítimo está ausente, que é um limite declarado da proposta. Em C04 e C05, uma conexão anterior de 400 ms forma o histórico, com tempo mínimo reduzido de cinco minutos para 300 ms. Conexões, eventos e revogações são gravados em SQLite.

| Caso | Evento | Conforme previsto | Tempos | Sondas aceitas |
| --- | --- | --- | --- | --- |
| C00 | controle sem evento de enlace | 30/30 | sem retirada | porta antiga: 7348 de 7348 |
| C01 | mudança de porta | 30/30 | retirada 2,33 (3,10); readmissão 6,74 (7,65) | porta antiga: 0 de 9361; porta nova antes da lease: 0 |
| C02 | expiração | 30/30 | retirada 2,51 (3,13); recusa 2,16 (2,95) | – |
| C03 | revogação | 30/30 | retirada 5,23 (6,61); recusa 4,95 (6,14) | – |
| C04 | clone simultâneo, com histórico | 30/30 | resposta da controladora 4,34 (5,84) | clone: 0; legítimo durante a tentativa: 7482 de 7482 |
| C05 | clone sequencial e retorno do legítimo | 30/30 | retirada 2,78 (3,35); readmissão do legítimo 10,85 (12,47); admissão do clone 5,44 (7,08); recusa do clone após o retorno 2,44 (2,98) | – |
| C06 | clone simultâneo, sem histórico suficiente | 30/30 | retirada 6,23 (7,04); recusa 5,74 (6,62) | clone: 0 |
| R01 | 802.1X: mudança de porta | 30/30 | retirada 2,32 (3,30); readmissão 19,61 (25,57) | porta antiga: 0 de 68002; porta nova antes da lease: 0 |
| R03 | 802.1X: revogação | 30/30 | retirada 2,45 (3,57); recusa 1,80 (2,83) | – |
| R04 | 802.1X: clone simultâneo sem credencial | 30/30 | sem retirada | clone: 0; legítimo durante a tentativa: 70478 de 70478 |
| R05 | 802.1X: clone sequencial sem credencial e retorno do legítimo | 30/30 | readmissão do legítimo 17,77 (21,32) | clone: 0 |

![Retirada da lease no BMv2](figuras/retirada_da_lease.png)

## BMv2: comparação com 802.1X/RADIUS

Os casos R01, R03, R04 e R05 usam FreeRADIUS 3.2.5, hostapd 2.10, wpa_supplicant 2.10, com EAP-TLS, no mesmo switch e nos mesmos blocos. O clone copia o MAC e o nome do dispositivo, mas não tem a credencial. As mensagens foram contadas nas interfaces. Na reentrada e no clone sequencial, o tempo começa na observação ou no EAPOL-Start do dispositivo legítimo e termina na primeira entrega. O da identidade observada não inclui a coleta dos sinais, que são fornecidos à controladora. Na revogação, começa no pedido à controladora, que inclui a gravação em disco, ou no Disconnect-Request, enviado depois da remoção da credencial, e termina na retirada confirmada.

| Evento | Cenário | Exige no dispositivo | EAPOL | RADIUS | Ações humanas | Tempo (ms) | Resultado |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Reentrada | Identidade observada | nada | 0 | 0 | 0 | 6,74 (7,65) | Autorizado na porta nova (30/30) |
| Reentrada | 802.1X/RADIUS | suplicante e credencial | 14 | 14 | 0 | 19,61 (25,57) | Autorizado na porta nova (30/30) |
| Clone simultâneo | Identidade observada | nada | 0 | 0 | 0 | – | Clone recusado; legítimo mantém o acesso (30/30) |
| Clone simultâneo | 802.1X/RADIUS | suplicante e credencial | 10 | 8 | 0 | – | Clone recusado; legítimo mantém o acesso (30/30) |
| Clone sequencial | Identidade observada | nada | 0 | 0 | 0 | 10,85 (12,47) | Clone aceito até o legítimo voltar à porta habitual (30/30) |
| Clone sequencial | 802.1X/RADIUS | suplicante e credencial | 10 | 8 | 0 | 17,77 (21,32) | Clone recusado; legítimo volta a ter acesso (30/30) |
| Revogação | Identidade observada | nada | 0 | 0 | 1 | 5,23 (6,61) | Acesso retirado (30/30) |
| Revogação | 802.1X/RADIUS | suplicante e credencial | 0 | 4 | 1 | 2,45 (3,57) | Acesso retirado (30/30) |

![Tempos nos dois cenários](figuras/comparacao.png)

## Modelo de eventos do motor

| Caso | Evento | Decisão | Portas autorizadas | Histórico | Falsa aceitação |
| --- | --- | --- | --- | --- | --- |
| E13 | Reentrada em outra porta | autoriza | 4 | `port_change` | 0/30 |
| E14 | Caminho rápido com lease ativa | autoriza | 1 | – | 0/30 |
| E15 | Duplicidade com histórico | drop | 1 | `clone_refused` | 0/30 |
| E16 | Identidade desconhecida | quarantine | nenhuma | – | 0/30 |
| E17 | Clone sequencial | autoriza | 4 | `port_change` | 30/30 |
| E18 | Duplicidade sem histórico suficiente | drop | nenhuma | `identity_collision` | 0/30 |
| E19 | Retorno à porta habitual com clone ativo | autoriza | 1 | `port_change clone_refused` | 0/30 |
