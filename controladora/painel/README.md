# Painel da controladora

Interface web local do inventário e do motor de identidade. Ela funciona de dois
modos:

- **Ligada ao switch** (`--controller host:porta`): o painel envia as decisões do
  operador ao serviço da controladora (`controladora/servico.py`), que programa o
  *switch* por P4Runtime. O roteiro `avaliacao/bmv2/demonstracao.sh` inicia tudo.
- **Com o simulador** (padrão): o motor roda dentro do painel, e nada é escrito
  em um *switch*.

## Executar com o simulador

```bash
python3 -m pip install -r requirements.txt
python3 -m controladora.painel --demo
# http://127.0.0.1:8080
```

`--demo` insere apenas os perfis reprodutíveis de laboratório e usa uma chave
didática isolada para que uma aprovação possa ser demonstrada sem configuração
prévia. Para ativos reais, remova a opção e forneça
`CONTROLADORA_SERVER_KEY` no ambiente antes de aprovar o primeiro ativo.

## Aprovar um dispositivo recém-conectado

Um dispositivo desconhecido não recebe VLAN automaticamente. Ele aparece em
**Aguardando decisão humana**, com a porta, o MAC e os sinais observados, e o
*switch* continua a descartar os seus quadros. Um aviso surge na tela, e o
título da aba mostra quantos dispositivos esperam. Confira o equipamento no
local antes de aprovar, porque um clone aprovado primeiro se torna o perfil de
confiança. Clique
em **Avaliar e aprovar**, escolha a classe e a VLAN; então o backend cria o
perfil, calcula o `fingerprint_tag` no servidor e registra no motor a primeira lease
`porta + MAC → VLAN`. Se o dispositivo sair da porta, o pedido some da lista e
volta quando ele se conectar de novo.

## Simulador físico do switch

Abra `http://127.0.0.1:8080/switch-simulator` ou escolha **Switch virtual**
na navegação do painel. A segunda interface desenha 24 portas access em duas
fileiras de RJ45 e dois uplinks SFP+ trunk, sempre calculados a partir das leases, quarentenas e
bloqueios que já existem na mesma controladora.

As telas formam um único workspace de laboratório: o resumo da controladora
mostra o estado das portas físicas, os atalhos levam diretamente a inventário e
eventos e, quando abertas na mesma origem, as duas abas trocam uma notificação
de mudança pelo navegador. O polling de cinco segundos permanece como fallback
para manter a visualização consistente mesmo sem esse canal.

- Clique em uma porta livre para selecionar um ativo aprovado, preencher os
  sinais manualmente ou gerar um dispositivo aleatório.
- Um ativo aprovado recebe lease; um novo dispositivo aparece em quarentena e
  pode ser aprovado no painel principal.
- Em uma porta ocupada, mova o cabo para outra porta livre ou desconecte-o.
  A movimentação legítima envia `link-down` antes da nova observação.
- Conectar a mesma identidade em duas portas sem a desconexão anterior produz
  a recusa da porta de entrada mais recente. Se nenhuma delas tiver o tempo
  mínimo de conexão, as duas ficam bloqueadas. O registro aparece também em **Eventos**.

No simulador, uma lease criada por uma conexão física fica **vinculada ao
enlace**: ela é exibida como `enlace ativo` e não desaparece pelo TTL de cinco
minutos. Ela só é removida ao desconectar/mover o cabo, suspender ou revogar o
ativo, ou quando a mesma identidade é vista simultaneamente em outra porta e
entra em bloqueio. Observações registradas diretamente pela API mantêm o TTL
como proteção temporal normal.

O simulador é uma interface de laboratório: ele não inventa um banco paralelo
de conexões e não programa P4Runtime pelo navegador.

## Limites de responsabilidade

```text
simulador: navegador → API → inventário + motor
ligado:    navegador → API → serviço da controladora → switch P4
```

- O browser não recebe `K_servidor`, UUID privado nem acesso P4Runtime.
- O painel mostra e administra o estado efêmero das leases; após reinício da
  controladora, uma nova observação deve reinstalá-las.
- Uma descoberta pendente não cria perfil nem lease; ela exige decisão humana
  antes que qualquer regra de acesso seja planejada.
- A visualização P4 apresenta a política e a conectividade gRPC. A escrita no
  switch pertence ao aplicador da controladora, também no modo ligado.
- Sem match de `(porta de ingresso, MAC de origem)`, o programa P4 usa
  `default drop`.

## Segurança operacional

O bind padrão é `127.0.0.1`. Para exposição por proxy, use senha e segredo de
sessão em variáveis de ambiente, TLS e `--trusted-host`. A autenticação por
senha é uma proteção local de operação; uma instalação corporativa deve trocar
esse limite por SSO/OIDC e um cofre de segredos.
