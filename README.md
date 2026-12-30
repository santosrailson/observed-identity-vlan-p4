# Segmentação de VLANs por identidade observada em P4

Impressoras, câmeras e dispositivos IoT costumam não ter suplicante IEEE 802.1X
nem credencial. Este repositório traz um protótipo que atribui a VLAN desses
dispositivos a partir de sinais que a rede já observa, sem instalar nada neles.

A controladora compara quatro sinais (MAC, opções DHCP, fabricante e perfil de
tráfego) com perfis aprovados pelo operador. Se admitir o dispositivo, ela
instala no *switch* P4 uma autorização temporária, a *lease*:

```text
(porta, MAC de origem) → VLAN
```

Quando a *lease* deixa de valer, a controladora retira a entrada do *switch*.
Isso acontece na queda do enlace, na expiração, na revogação e quando a porta
perde a disputa com a porta habitual do dispositivo.

### Como o histórico limita o clone

A controladora registra cada conexão aceita: dispositivo, porta, início, fim e
causa do encerramento. Com isso, ela aprende qual é a porta habitual, sem que o
operador precise defini-la:

| Situação | Decisão |
| --- | --- |
| O dispositivo tem porta habitual e aparece em outra | acesso provisório, só aos destinos essenciais, com alerta ao operador |
| Ele aparece em duas portas, e a ativa é a habitual | ela mantém o acesso e a porta nova é recusada |
| O clone entrou primeiro e o dispositivo volta à porta habitual | a porta habitual recebe o acesso e o clone o perde |
| O histórico não decide | as duas portas ficam bloqueadas até a revisão do operador |

Uma porta é habitual quando soma pelo menos cinco minutos de conexão e o dobro
do tempo da outra. As conexões recentes pesam mais, já que o tempo perde metade
do peso a cada sete dias.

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
completas estão em [`resultados/`](resultados/README.md).

| Pergunta | Resultado |
| --- | --- |
| Os quadros autorizados chegam? | 5 entregas esperadas, 30/30 em cada uma |
| Os quadros proibidos vazam? | 5 casos, 0/30 em cada um |
| Depois da mudança de porta, a porta antiga ainda aceita quadros? | 0 de 9.389 sondas |
| E se a controladora ignorar a queda do enlace? | 7.348 de 7.348 sondas aceitas |
| Em quanto tempo a autorização sai do *switch*? | medianas de 2,55 a 6,69 ms, conforme o evento |
| Em quanto tempo a porta nova funciona após a observação? | mediana de 7,67 ms |
| O clone simultâneo recebe acesso? | não, 0 sondas aceitas, e o legítimo mantém o acesso (7.492 de 7.492 sondas) |
| E se ainda não houver histórico suficiente? | o clone é recusado, mas o legítimo também é bloqueado |
| O clone sequencial recebe acesso? | **sim, 30/30**, mas só ao destino essencial, até o legítimo voltar à porta habitual |
| O acesso provisório alcança outro destino da VLAN? | 0 de 7.901 sondas antes da aprovação e 0 de 6.011 antes do prazo |
| Em quanto tempo o acesso completo começa? | medianas de 5,75 ms após a aprovação e 5,80 ms após o prazo |
| Depois de uma mudança, um clone na porta antiga é favorecido? | não, se o histórico recente já for da porta nova (7.495 de 7.495 sondas do legítimo) |

![Tempo até a retirada da lease, um ponto por repetição](resultados/figuras/retirada_da_lease.png)

Os tempos são do BMv2 em contêiner e não estimam o desempenho de um ASIC.

### Comparação com 802.1X/RADIUS

A comparação usa **autenticação 802.1X real**, no mesmo *switch* e com as mesmas
sondas: `wpa_supplicant` como suplicante, `hostapd` como autenticador e
FreeRADIUS como servidor, com EAP-TLS. Como o `hostapd` não programa o BMv2, um
adaptador lê a VLAN no *Access-Accept* e pede à controladora a mesma entrada
usada pela *lease*. Muda só quem decide a autorização.

| Evento | Identidade observada | 802.1X/RADIUS |
| --- | --- | --- |
| Exigência no dispositivo | nenhuma | suplicante e credencial |
| Reentrada | acesso, 0 mensagens de autenticação | acesso, 28 mensagens (EAPOL e RADIUS) |
| Clone simultâneo | recusado pelo histórico, e o legítimo mantém o acesso | recusado, e o legítimo mantém o acesso |
| Clone sequencial | **aceito, 30/30**, só no destino essencial, até o legítimo voltar | recusado, 30/30 |
| Revogação | mediana de 5,37 ms, com a gravação em disco | mediana de 2,44 ms |

![Tempos medidos nos dois cenários](resultados/figuras/comparacao.png)

O tempo de acesso na porta nova não inclui a coleta dos sinais na identidade
observada, mas inclui toda a autenticação no 802.1X. Por isso, a diferença não
indica que a proposta seja mais rápida.

![Clone simultâneo e clone sequencial](docs/figuras/clones.png)

## Como executar

Os testes e o modelo de eventos exigem Python 3.10 ou superior:

```bash
python3 -m pip install -r requirements.txt
python3 -m unittest discover -s tests -t .

python3 -m avaliacao.eventos      # casos E13 a E22
python3 -m avaliacao.relatorio    # tabelas e gráficos em resultados/
```

O teste no BMv2 exige Docker com Compose. Ele compila o programa P4, inicia o
*switch*, a controladora e o cenário 802.1X e executa os casos em cerca de
quinze minutos:

```bash
bash avaliacao/bmv2/executar.sh
REPETICOES=3 bash avaliacao/bmv2/executar.sh   # verificação rápida
```

O painel web é uma demonstração opcional do inventário e do motor. Ele não
escreve no *switch*:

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
| [`controladora/`](controladora/) | motor de identidade, inventário, plano de entradas, aplicador P4Runtime, eventos de enlace e painel |
| [`avaliacao/`](avaliacao/) | modelo de eventos, testes no BMv2, cenário 802.1X/RADIUS e geração das tabelas |
| [`resultados/`](resultados/) | registros das coletas, tabelas e gráficos |
| [`tests/`](tests/) | testes automatizados |
| [`docs/`](docs/) | figuras e [apresentação](docs/apresentacao.pdf) |

### Da observação à entrada no switch

1. [`motor.py`](controladora/motor.py) decide. A admissão exige o MAC e pelo
   menos dois dos outros três sinais, com pontuação mínima de 0,80. Se
   houver duplicidade, o histórico de conexões escolhe a porta. Em uma porta
   incomum, a *lease* é provisória.
2. [`plano_vlan.py`](controladora/plano_vlan.py) calcula as entradas que as
   *leases* atuais exigem.
3. [`aplicador.py`](controladora/aplicador.py) compara essas entradas com as
   instaladas e envia só a diferença. A entrada da identidade é a primeira a
   sair e a última a entrar. As conexões são gravadas depois, em
   [`inventario.py`](controladora/inventario.py).
4. [`servico.py`](controladora/servico.py) chama esses passos a cada
   observação, queda de enlace, prazo vencido, aprovação ou revogação.

No programa [`identidade_observada.p4`](p4/identidade_observada.p4), todas as
tabelas descartam por padrão. Portas *access* recusam quadros marcados, e a
porta *trunk* aceita somente as VLANs permitidas.

O cenário 802.1X fica em [`dot1x.py`](avaliacao/bmv2/dot1x.py) e em
[`radius/`](avaliacao/bmv2/radius/). As chaves e os certificados são gerados a
cada execução.

## Limites

- **Clone sequencial.** Quem copia os quatro sinais e espera a queda do enlace é
  tratado como uma mudança legítima de porta. O acesso provisório limita o
  alcance, mas um clone conectado durante todo o prazo também é liberado.
- **O histórico mostra hábito, não identidade.** Sem porta habitual, o
  dispositivo e o seu clone recebem acesso completo. Depois de uma mudança
  liberada por prazo, a porta antiga continua favorecida por alguns dias.
- **Mudança legítima.** O dispositivo que muda de porta também passa pelo acesso
  provisório, a menos que o operador aprove a mudança.
- **Bloqueio sem histórico.** Quando o histórico não decide, o dispositivo
  legítimo também perde o acesso até a revisão do operador.
- **Coleta dos sinais.** No protótipo, os sinais são fornecidos à controladora.
  A coleta na rede não foi implementada.
- **Escala.** O teste usa um *switch* BMv2, uma controladora e um dispositivo
  móvel. Os eventos de enlace são lidos das interfaces do hospedeiro, já que o
  P4Runtime não os informa.
- **Referência em software.** O 802.1X usa o `hostapd` como autenticador e não
  representa um *switch* comercial.

As chaves e os identificadores do laboratório são sintéticos. A versão anterior,
com a referência criptográfica, continua no histórico, no
[commit `404364c`](https://github.com/santosrailson/observed-identity-vlan-p4/tree/404364c18529e4773ff74b38e3aca19541e896a5).

## Autores

Railson dos Santos Silva e Paulo Ditarso Maciel Júnior, PPGTI, Instituto Federal
da Paraíba (IFPB).
