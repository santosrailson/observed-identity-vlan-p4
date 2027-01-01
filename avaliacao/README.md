# Casos de teste

A letra do código indica onde o caso foi executado. Cada caso tem 30 repetições, e
os resultados estão em [`resultados/`](../resultados/README.md).

| Letra | Onde o caso roda | Casos | O que verifica |
| --- | --- | --- | --- |
| **E** | modelo de eventos, só com o motor de identidade e um relógio virtual | E01 a E12 | a decisão do motor, sem medir tempo |
| **C** | *switch* BMv2, com a identidade observada | C00 a C12 | o que o *switch* aceita e em quanto tempo a autorização entra e sai |
| **R** | *switch* BMv2, com 802.1X e FreeRADIUS | R01, R03, R04 e R05 | os mesmos eventos de C01, C03, C04 e C05, com credencial |
| **M** | *switch* BMv2, com MAB e *profiling* | M01 e M03 a M08 | os mesmos eventos, com autorização pelo MAC e pelos sinais do DHCP |

Nos três cenários, os números 01, 03, 04 e 05 indicam o mesmo evento. Não há R02
nem M02 porque a expiração (C02) foi testada somente na proposta.

Nas tabelas, *legítimo* é o dispositivo aprovado, e *clone* é outro equipamento
que copia os sinais dele. A porta 1 é a antiga, e a porta 4, a nova.

## Modelo de eventos (E)

| Código | O que acontece | Decisão esperada |
| --- | --- | --- |
| E01 | o dispositivo sai da porta 1 e volta na porta 4, sem ter porta habitual | autoriza a porta 4, com acesso completo |
| E02 | o dispositivo já autorizado envia outro quadro pela mesma porta | usa a autorização que já existe, sem comparar os sinais de novo |
| E03 | o clone aparece na porta 4 com o legítimo conectado há uma hora na porta 1 | recusa o clone e mantém o legítimo |
| E04 | aparece um dispositivo que não corresponde a nenhum perfil aprovado | mantém sem acesso |
| E05 | o legítimo sai, e o clone entra na porta 4, sem que haja porta habitual | aceita o clone, com acesso completo (**falsa aceitação**, limite declarado) |
| E06 | o mesmo dispositivo aparece em duas portas, sem histórico suficiente | bloqueia as duas até a revisão do operador |
| E07 | o clone entrou na porta 4, e o legítimo volta à porta 1, que é a habitual | devolve o acesso ao legítimo e o retira do clone |
| E08 | o dispositivo sai da porta habitual e aparece na porta 4 | autoriza com acesso provisório, só aos destinos essenciais |
| E09 | o operador aprova a mudança do caso E08 | libera o acesso completo |
| E10 | o clone fica 15 dias na porta 4, é liberado por prazo, e o legítimo volta à porta 1, a mais antiga | devolve o acesso à porta 1, só aos destinos essenciais, e o retira do clone |
| E11 | o legítimo mudou para a porta 4, sem aprovação, e um clone aparece na porta 1 | a mesma decisão de E10, e o clone alcança os destinos essenciais (**falsa aceitação**, limite declarado) |
| E12 | o operador aprovou a mudança para a porta 4, e um clone aparece na porta 1 | recusa o clone e mantém o legítimo |

E01 e E05 têm os mesmos eventos. O motor não consegue distinguir uma mudança
legítima de um clone sequencial, e é isso que os dois casos mostram. E10 e E11
também têm os mesmos eventos: a porta mais antiga prevalece com acesso limitado,
e só a aprovação do operador (E12) passa essa preferência para a porta nova.

## Identidade observada no BMv2 (C)

| Código | O que acontece | Resultado esperado |
| --- | --- | --- |
| C00 | o dispositivo muda de porta, mas a controladora ignora a queda do enlace (controle) | a porta antiga continua aceitando quadros |
| C01 | o dispositivo muda da porta 1 para a porta 4 | a porta antiga recusa, e a nova aceita |
| C02 | o prazo da *lease* termina | a autorização sai do *switch* |
| C03 | o operador revoga o dispositivo | a autorização sai do *switch* |
| C04 | clone simultâneo, com histórico | só o clone é recusado |
| C05 | clone sequencial, seguido da volta do legítimo | o clone alcança só o destino essencial e perde o acesso na volta do legítimo |
| C06 | clone simultâneo, sem histórico suficiente | as duas portas são bloqueadas |
| C07 | mudança a partir da porta habitual, com aprovação do operador | acesso provisório até a aprovação |
| C08 | mudança a partir da porta habitual, sem aprovação | acesso provisório até o fim do prazo |
| C09 | o clone fica na porta 4 além do prazo, e o legítimo volta à porta 1 | o clone perde o acesso, e o legítimo volta só com os destinos essenciais |
| C10 | primeiro acesso de um dispositivo desconhecido | fica sem acesso até a aprovação do operador |
| C11 | uma porta envia 1.000 pedidos DHCP, cada um com um MAC | o *switch* limita os pedidos, e a espera para em oito |
| C12 | o clone copia só o MAC | é recusado |
| C13 | o operador aprovou a mudança para a porta 4, e um clone aparece na porta 1 | o clone é recusado |

## 802.1X com FreeRADIUS (R)

| Código | O que acontece | Resultado esperado |
| --- | --- | --- |
| R01 | o dispositivo muda de porta e se autentica de novo | a porta nova aceita |
| R03 | o operador bloqueia o usuário e encerra a sessão | a autorização sai do *switch* |
| R04 | clone simultâneo, sem a credencial | o clone é recusado, e o legítimo mantém o acesso |
| R05 | clone sequencial, sem a credencial | o clone é recusado |

## MAB com *profiling* (M)

Quando o MAC já tem sessão em outra porta, o MAB pode mover a sessão ou recusar a
porta nova. Os clones foram testados nas duas configurações.

| Código | O que acontece | Resultado esperado |
| --- | --- | --- |
| M01 | o dispositivo muda de porta | a porta nova aceita |
| M03 | o operador revoga o dispositivo | a autorização sai do *switch* |
| M04 | clone simultâneo, com a sessão movida | o clone recebe acesso completo, e o legítimo o perde |
| M05 | clone sequencial, com a sessão movida | o clone recebe acesso completo |
| M06 | clone simultâneo, com a porta nova recusada | o clone é recusado |
| M07 | clone sequencial, com a porta nova recusada | o clone recebe acesso completo, e o legítimo é recusado ao voltar |
| M08 | o clone copia só o MAC | é recusado |
