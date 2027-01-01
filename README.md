# Segmentação de VLANs por identidade observada em P4

Impressoras, câmeras e dispositivos IoT costumam não ter suplicante IEEE 802.1X
nem credencial. Este repositório traz um protótipo que atribui a VLAN desses
dispositivos a partir de sinais que a rede já observa, sem instalar nada neles.

O *switch* P4 envia à controladora os pedidos DHCP de quem ainda não tem
autorização. A controladora lê os sinais do pedido (MAC, opções DHCP e
fabricante) e os compara com perfis aprovados pelo operador. Se admitir o
dispositivo, ela instala no *switch* uma autorização temporária, a *lease*:

```text
(porta, MAC de origem) → VLAN
```

Quando a *lease* deixa de valer, a controladora retira a entrada do *switch*.
Isso acontece na queda do enlace, na expiração, na revogação e quando a porta
perde a disputa com a porta mais antiga do dispositivo.

### Primeiro acesso

1. O dispositivo desconhecido pede um endereço por DHCP. O *switch* envia o
   pedido à controladora e descarta todo o resto.
2. O painel avisa o operador e mostra a porta, o MAC e os sinais recebidos.
3. O operador confere o equipamento e aprova, com a classe e a VLAN.
4. A controladora instala a *lease* e devolve ao *switch* o pedido guardado, que
   segue para a rede.

A aprovação ocorre uma vez por dispositivo. Depois dela, a troca de porta não
exige novo cadastro.

A autorização vale para o par (porta, MAC), e uma porta pode ter mais de um
dispositivo, por exemplo, quando há um *hub* ou um *switch* comum ligado a ela.
Um equipamento malicioso também pode enviar pedidos com vários MACs falsos. Para
conter esse abuso, o *switch* aceita cinco pedidos por segundo em cada porta, e a
lista de espera guarda no máximo oito MACs por porta.

### Como o histórico limita o clone

A controladora registra cada conexão aceita: dispositivo, porta, início, fim e
causa do encerramento. Com isso, ela aprende qual é a porta habitual, sem que o
operador precise defini-la:

| Situação | Decisão |
| --- | --- |
| O dispositivo tem porta habitual e aparece em outra | acesso provisório, só aos destinos essenciais, com alerta ao operador |
| Ele aparece em duas portas ao mesmo tempo | a porta de entrada mais antiga fica com o acesso, e a outra é recusada |
| O clone entrou na ausência do dispositivo, que depois volta à porta antiga | o dispositivo recupera o acesso e o clone o perde, mesmo que tenha ficado mais tempo |
| A porta antiga vence, mas o histórico recente aponta a outra | o acesso na porta antiga é provisório até a aprovação ou o fim do prazo |
| Nenhuma das portas soma cinco minutos de conexão | as duas ficam bloqueadas até a revisão do operador |

Uma porta é habitual quando soma pelo menos cinco minutos de conexão e o dobro
do tempo da outra. As conexões recentes pesam mais, já que o tempo perde metade
do peso a cada sete dias.

A porta mais antiga é a da primeira entrada, entre as que já somam cinco minutos
com acesso completo. Uma mudança liberada só por prazo não altera essa ordem.
Quando o operador aprova a porta nova ou a confirma depois do prazo, o histórico
das outras portas é encerrado, e ela passa a ter a preferência.

O acesso provisório vira completo quando o operador aprova a mudança ou depois
de um dia de conexão sem conflito. Os destinos essenciais ficam em
[`topologia.json`](avaliacao/bmv2/topologia.json), e todos os prazos são
configuráveis.

![Arquitetura: a controladora decide e o switch P4 aplica a lease](docs/figuras/arquitetura.png)

> Os sinais observados podem ser copiados e **não provam a posse da
> identidade**. O protótipo recusa o clone simultâneo, mas aceita o clone
> sequencial enquanto o dispositivo legítimo está ausente. Esse limite é medido
> e aparece nos resultados.

## Resultados

Coleta no *switch* de software BMv2, com 30 repetições por caso. As tabelas
completas estão em [`resultados/`](resultados/README.md), e os códigos dos casos
(E01, C01, R01, M01) são explicados em [`avaliacao/`](avaliacao/README.md).

| Pergunta | Resultado |
| --- | --- |
| Os quadros autorizados chegam? | 5 entregas esperadas, 30/30 em cada uma |
| Os quadros proibidos vazam? | 6 casos, 0/30 em cada um |
| Em quanto tempo o operador é avisado de um dispositivo desconhecido? | mediana de 2,06 ms após o pedido DHCP |
| Em quanto tempo o primeiro acesso começa? | mediana de 8,18 ms após a aprovação, sem acesso antes dela (0 de 9.406 sondas) |
| Uma rajada de 1.000 pedidos DHCP sobrecarrega a controladora? | chegam 15 pedidos, e o dispositivo já conectado não perde sondas |
| Depois da mudança de porta, a porta antiga ainda aceita quadros? | 0 de 9.424 sondas |
| E se a controladora ignorar a queda do enlace? | 7.355 de 7.355 sondas aceitas |
| Em quanto tempo a autorização sai do *switch*? | medianas de 1,86 a 6,40 ms, conforme o evento |
| Em quanto tempo a porta nova funciona? | mediana de 7,24 ms após o pedido DHCP |
| O clone simultâneo recebe acesso? | não, 0 sondas aceitas, e o legítimo mantém o acesso (7.788 de 7.788 sondas) |
| E um clone que copia só o MAC? | é recusado, 30/30 |
| E se ainda não houver histórico suficiente? | o clone é recusado, mas o legítimo também é bloqueado |
| O clone sequencial recebe acesso? | **sim, 30/30**, mas só ao destino essencial, até o legítimo voltar à porta habitual |
| O acesso provisório alcança outro destino da VLAN? | 0 de 8.000 sondas antes da aprovação e 0 de 6.048 antes do prazo |
| Em quanto tempo o acesso completo começa? | medianas de 4,50 ms após a aprovação e 4,86 ms após o prazo |
| E se o clone ficar mais tempo conectado do que o legítimo? | na volta à porta antiga, o legítimo recupera o acesso ao destino essencial (mediana de 9,08 ms), e o clone é recusado, 30/30 |
| Depois de uma mudança aprovada, um clone na porta antiga recebe acesso? | não, 0 sondas aceitas, e o legítimo mantém o acesso (7.792 de 7.792 sondas) |

![Tempo até a retirada da lease, um ponto por repetição](resultados/figuras/retirada_da_lease.png)

Os tempos são do BMv2 em contêiner e não estimam o desempenho de um ASIC.

### Comparação com 802.1X/RADIUS e com MAB

A comparação usa **autenticação 802.1X real**, no mesmo *switch* e com as mesmas
sondas: `wpa_supplicant` como suplicante, `hostapd` como autenticador e
FreeRADIUS como servidor, com EAP-TLS. Como o `hostapd` não programa o BMv2, um
adaptador lê a VLAN no *Access-Accept* e pede à controladora a mesma entrada
usada pela *lease*. Muda só quem decide a autorização.

O terceiro cenário é o **MAB com *profiling***, a alternativa usual para quem não
tem suplicante. É uma versão aberta feita para este trabalho, não um produto
comercial: o mesmo FreeRADIUS confere o MAC e as opções 55 e 60 do DHCP. Quando
o MAC aparece em outra porta, há duas configurações possíveis: mover a sessão ou
recusar a porta nova.

| Evento | Identidade observada | MAB com *profiling* | 802.1X/RADIUS |
| --- | --- | --- | --- |
| Exigência no dispositivo | nenhuma | nenhuma | suplicante e credencial |
| Reentrada | acesso, 0 mensagens de autenticação | acesso, 2 mensagens RADIUS | acesso, 28 mensagens (EAPOL e RADIUS) |
| Clone simultâneo | recusado pelo histórico, e o legítimo mantém o acesso | sessão movida: **clone com acesso completo**, legítimo sem acesso; porta nova recusada: clone recusado | recusado, e o legítimo mantém o acesso |
| Clone sequencial | **aceito, 30/30**, só no destino essencial, até o legítimo voltar | **aceito, 30/30, com acesso completo**; o legítimo fica sem acesso ou o perde quando o clone insiste | recusado, 30/30 |
| Clone só do MAC | recusado, 30/30 | recusado, 30/30 | não avaliado |
| Revogação | mediana de 4,17 ms, com a gravação em disco | mediana de 1,61 ms | mediana de 1,91 ms |

![Tempos medidos nos três cenários](resultados/figuras/comparacao.png)

Na reentrada, o tempo começa no primeiro quadro que o dispositivo envia para ser
admitido: o pedido DHCP ou, no 802.1X, o *EAPOL-Start*. A identidade observada
não autentica o dispositivo, então é esperado que ela leve menos tempo do que o
802.1X, que verifica uma credencial.

![Clone simultâneo e clone sequencial](docs/figuras/clones.png)

## Como executar

Os testes e o modelo de eventos exigem Python 3.10 ou superior:

```bash
python3 -m pip install -r requirements.txt
python3 -m unittest discover -s tests -t .

python3 -m avaliacao.eventos      # casos E01 a E12
python3 -m avaliacao.relatorio    # tabelas e gráficos em resultados/
```

O teste no BMv2 exige Docker com Compose. Ele compila o programa P4, inicia o
*switch*, a controladora e os cenários 802.1X e MAB e executa os casos em cerca
de 20 minutos:

```bash
bash avaliacao/bmv2/executar.sh
REPETICOES=3 bash avaliacao/bmv2/executar.sh   # verificação rápida
```

### Demonstração do primeiro acesso

O painel web também se liga à controladora do *switch*. Este roteiro mostra um
dispositivo desconhecido, a aprovação e a troca de porta:

```bash
bash avaliacao/bmv2/demonstracao.sh iniciar        # mostra o endereço e a senha do painel
bash avaliacao/bmv2/demonstracao.sh conectar 1     # aparece um pedido no painel; aprove com a VLAN 10 e repita
bash avaliacao/bmv2/demonstracao.sh desconectar 1
bash avaliacao/bmv2/demonstracao.sh conectar 4     # entra sem nova aprovação
bash avaliacao/bmv2/demonstracao.sh parar          # encerra e apaga o inventário
```

O painel também funciona sem o *switch*, com um simulador de dispositivos:

```bash
python3 -m controladora.painel --demo --minimum-history-seconds 10 --probation-seconds 60
# http://127.0.0.1:8080
```

As duas opções reduzem o tempo mínimo de histórico e o acesso provisório para a
demonstração. A página de *leases* permite aprovar uma mudança de porta, e a de
eventos mostra o registro de conexões.

## Organização

| Pasta | Conteúdo |
| --- | --- |
| [`p4/`](p4/) | programa P4₁₆ e compilação |
| [`controladora/`](controladora/) | coleta dos sinais, motor de identidade, inventário, plano de entradas, aplicador P4Runtime, eventos de enlace, MAB e painel |
| [`avaliacao/`](avaliacao/) | modelo de eventos, testes no BMv2, cenários 802.1X/RADIUS e MAB, demonstração, geração das tabelas e [lista dos casos](avaliacao/README.md) |
| [`resultados/`](resultados/) | registros das coletas, tabelas e gráficos |
| [`tests/`](tests/) | testes automatizados |
| [`docs/`](docs/) | figuras e [apresentação](docs/apresentacao.pdf), com a [fonte em LaTeX](docs/apresentacao/apresentacao.tex) |

### Do pedido DHCP à entrada no switch

1. [`coleta.py`](controladora/coleta.py) recebe do *switch* o pedido DHCP e lê o
   MAC, a lista de opções pedidas (55) e o fabricante informado (60).
2. [`motor.py`](controladora/motor.py) decide. A admissão exige o MAC e pelo
   menos dois dos outros três sinais, com pontuação mínima de 0,80. O perfil
   de tráfego ainda não é coletado, por isso a coleta exige os outros três. Se
   houver duplicidade, a porta de entrada mais antiga prevalece. Em uma porta
   incomum, a *lease* é provisória.
3. [`plano_vlan.py`](controladora/plano_vlan.py) calcula as entradas que as
   *leases* atuais exigem.
4. [`aplicador.py`](controladora/aplicador.py) compara essas entradas com as
   instaladas e envia só a diferença. A entrada da identidade é a primeira a
   sair e a última a entrar. As conexões são gravadas depois, em
   [`inventario.py`](controladora/inventario.py).
5. [`servico.py`](controladora/servico.py) chama esses passos a cada
   pedido, queda de enlace, prazo vencido, aprovação ou revogação.

No programa [`identidade_observada.p4`](p4/identidade_observada.p4), todas as
tabelas descartam por padrão. Portas *access* recusam quadros marcados, e a
porta *trunk* aceita somente as VLANs permitidas.

O cenário 802.1X fica em [`dot1x.py`](avaliacao/bmv2/dot1x.py) e em
[`radius/`](avaliacao/bmv2/radius/), e o MAB, em
[`mab.py`](controladora/mab.py). As chaves e os certificados são gerados a
cada execução.

## Limites

- **Clone sequencial.** Quem copia o MAC e o pedido DHCP e espera a queda do enlace é
  tratado como uma mudança legítima de porta. O acesso provisório limita o
  alcance, mas um clone conectado durante todo o prazo também é liberado, até o
  dispositivo legítimo voltar à porta antiga.
- **O histórico mostra hábito, não identidade.** Sem porta habitual, o
  dispositivo e o seu clone recebem acesso completo.
- **Mudança sem aprovação.** Enquanto o operador não confirma a porta nova, um
  clone na porta antiga tira o acesso do dispositivo legítimo e alcança os
  destinos essenciais e, depois de um dia, os demais. A controladora não
  distingue esse caso da volta do legítimo, por isso alerta o operador.
- **Reinício da controladora.** Uma conexão aberta durante a parada não soma
  tempo ao histórico.
- **Mudança legítima.** O dispositivo que muda de porta também passa pelo acesso
  provisório, a menos que o operador aprove a mudança.
- **Bloqueio sem histórico.** Se nenhuma porta soma o tempo mínimo, o dispositivo
  legítimo também perde o acesso até a revisão do operador.
- **Só DHCPv4.** Um dispositivo com IP configurado manualmente não envia o pedido
  e não é admitido por este caminho. Uma reserva no servidor DHCP mantém o
  endereço fixo. O perfil de tráfego não é coletado.
- **Primeira aprovação.** O operador precisa conferir o equipamento no local. Se
  um clone pedir acesso antes do dispositivo legítimo e for aprovado, ele se
  torna o perfil de confiança. O aviso aparece somente no painel.
- **Prazo da *lease*.** A *lease* criada pela coleta vale até a queda do enlace,
  a revogação ou a disputa com outra porta. O prazo de 300 segundos se aplica
  aos sinais informados por outra fonte.
- **Vários dispositivos na mesma porta.** Com um *hub* ou *switch* comum, a
  saída de um dispositivo não derruba o enlace, e a *lease* dele continua ativa.
  Os testes no BMv2 usam um dispositivo legítimo por porta.
- **Escala.** O teste usa um *switch* BMv2, uma controladora e um dispositivo
  móvel. Os eventos de enlace são lidos das interfaces do hospedeiro, já que o
  P4Runtime não os informa.
- **Referência em software.** O 802.1X usa o `hostapd` como autenticador e não
  representa um *switch* comercial. O MAB é uma versão própria e não reproduz
  um produto.

As chaves e os identificadores do laboratório são sintéticos. A versão anterior,
com a referência criptográfica, continua no histórico, no
[commit `404364c`](https://github.com/santosrailson/observed-identity-vlan-p4/tree/404364c18529e4773ff74b38e3aca19541e896a5).

## Autores

Railson dos Santos Silva e Paulo Ditarso Maciel Júnior, PPGTI, Instituto Federal
da Paraíba (IFPB).
