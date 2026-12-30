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
Isso acontece na queda do enlace, na expiração, na revogação e quando a mesma
identidade aparece em duas portas.

![Arquitetura: a controladora decide e o switch P4 aplica a lease](docs/figuras/arquitetura.png)

> Os sinais observados podem ser copiados e **não provam a posse da
> identidade**. O protótipo contém o clone simultâneo, mas aceita o clone
> sequencial. Esse limite é medido e aparece nos resultados.

## Resultados

Coleta no *switch* de software BMv2, com 30 repetições por caso. As tabelas
completas estão em [`resultados/`](resultados/README.md).

| Pergunta | Resultado |
| --- | --- |
| Os quadros autorizados chegam? | 5 entregas esperadas, 30/30 em cada uma |
| Os quadros proibidos vazam? | 5 casos, 0/30 em cada um |
| Depois da mudança de porta, a porta antiga ainda aceita quadros? | 0 de 9190 sondas |
| E se a controladora ignorar a queda do enlace? | 7352 de 7352 sondas aceitas |
| Em quanto tempo a autorização sai do *switch*? | medianas de 2,07 a 2,65 ms, conforme o evento |
| Em quanto tempo a porta nova funciona após a observação? | mediana de 6,38 ms |
| O clone simultâneo recebe acesso? | não, 0 sondas aceitas, mas o legítimo também é bloqueado |
| O clone sequencial recebe acesso? | **sim, 30/30**, até o dispositivo legítimo voltar à rede |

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
| Clone simultâneo | recusado, mas o legítimo perde o acesso | recusado, e o legítimo mantém o acesso |
| Clone sequencial | **aceito, 30/30** | recusado, 30/30 |
| Revogação | mediana de 2,25 ms | mediana de 2,25 ms |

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

python3 -m avaliacao.eventos      # casos E13 a E17
python3 -m avaliacao.relatorio    # tabelas e gráficos em resultados/
```

O teste no BMv2 exige Docker com Compose. Ele compila o programa P4, inicia o
*switch*, a controladora e o cenário 802.1X e executa os casos em cerca de
doze minutos:

```bash
bash avaliacao/bmv2/executar.sh
REPETICOES=3 bash avaliacao/bmv2/executar.sh   # verificação rápida
```

O painel web é uma demonstração opcional do inventário e do motor. Ele não
escreve no *switch*:

```bash
python3 -m controladora.painel --demo          # http://127.0.0.1:8080
```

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
   menos dois dos outros três sinais, com pontuação mínima de 0,80.
2. [`plano_vlan.py`](controladora/plano_vlan.py) calcula as entradas que as
   *leases* atuais exigem.
3. [`aplicador.py`](controladora/aplicador.py) compara essas entradas com as
   instaladas e envia só a diferença. A entrada da identidade é a primeira a
   sair e a última a entrar.
4. [`servico.py`](controladora/servico.py) chama esses passos a cada
   observação, queda de enlace, prazo vencido ou revogação.

No programa [`identidade_observada.p4`](p4/identidade_observada.p4), todas as
tabelas descartam por padrão. Portas *access* recusam quadros marcados, e a
porta *trunk* aceita somente as VLANs permitidas.

O cenário 802.1X fica em [`dot1x.py`](avaliacao/bmv2/dot1x.py) e em
[`radius/`](avaliacao/bmv2/radius/). As chaves e os certificados são gerados a
cada execução.

## Limites

- **Clone sequencial.** Quem copia os quatro sinais e espera a queda do enlace é
  tratado como uma mudança legítima de porta.
- **Contenção com custo.** No clone simultâneo, o dispositivo legítimo também
  perde o acesso até a revisão do operador.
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
