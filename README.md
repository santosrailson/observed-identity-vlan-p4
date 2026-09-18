# Segmentação de VLANs por Identidade Observada em P4

Este repositório implementa um mecanismo de segmentação de rede **zero-touch**
para dispositivos finais. A controladora correlaciona sinais já observáveis —
MAC, fingerprint DHCP, fabricante/OUI e perfil de tráfego —, consulta um
inventário SQLite privado e instala no switch P4 uma lease efêmera:

```text
(ingress_port, source_mac) → VLAN
```

O endpoint não recebe agente, `device_id`, `Kd`, `fingerprint_tag` nem
configuração C3. O `fingerprint_tag` é um pseudônimo HMAC de um UUID privado e
existe somente no servidor da controladora. Portanto, esta proposta é uma
**classificação de confiança com contenção**, não uma prova criptográfica de
posse de identidade.

![Arquitetura da Segmentação de VLANs por Identidade Observada em P4](figuras/arquitetura_agentless.png)

## O que o switch P4 aplica

Após a decisão da controladora, o plano de dados executa VLAN 802.1Q completa:

- portas access recebem quadros sem tag; um endpoint não escolhe a própria VLAN;
- a lease é casada por porta de ingresso e MAC de origem observado;
- FDB, unicast e broadcast são isolados por VLAN;
- trunk só aceita VLANs da allow-list e sai com tag 802.1Q;
- qualquer porta, VLAN, MAC ou destino não autorizado cai em `default drop`.

O diferencial aparece na tabela P4
[`observed_identity_policy`](c3_agentless/p4/c3_agentless.p4):

```p4
table observed_identity_policy {
    key = {
        standard_metadata.ingress_port : exact;
        hdr.ethernet.src_addr          : exact;
    }
    actions = { authorize_access_vlan; drop; }
    default_action = drop();
}
```

O controlador transforma a classificação em uma entrada P4Runtime e também
programa roles access/trunk, allow-list, FDB e grupo multicast por VLAN. Veja
o plano em
[`agentless_p4runtime_controller.py`](c3_agentless/scripts/agentless_p4runtime_controller.py).

## Comparação confirmada: gestão C3 × C2 (Juniper Colorless 802.1X/RADIUS)

A topologia P4 existente é mantida: o mesmo endpoint sai de uma porta access
e reaparece em outra; a VLAN de destino, trunk e isolamento permanecem os
mesmos. O que muda é o fluxo de gestão que decide a autorização.

```text
endpoint ── p1/p2 access ── S1 P4 ── p3 trunk 802.1Q
                              │
                              ├── C3: sinais observados → inventário → P4Runtime → lease (porta, MAC)
                              └── C2: supplicant → 802.1X → RADIUS → VLAN dinâmica
```

C2 é o nome usado neste repositório para a referência semântica do recurso
Juniper de
[Dynamic VLAN Assignment for Colorless Ports](https://www.juniper.net/documentation/us/en/software/junos/user-access/topics/concept/dynamic-vlan-assignment-colorless-ports.html):
a porta fica sem tráfego de dados antes da autenticação 802.1X e o RADIUS pode
retornar os atributos `Tunnel-Type`, `Tunnel-Medium-Type` e
`Tunnel-Private-Group-ID` para atribuir a VLAN. O fluxo inclui os registros de
[802.1X/RADIUS Accounting](https://www.juniper.net/documentation/us/en/software/junos/user-access/topics/topic-map/802-1x-and-mac-radius-accounting.html)
e a mudança de sessão por Disconnect/CoA descrita pela documentação de
[802.1X em switches Juniper](https://www.juniper.net/documentation/us/en/software/junos/user-access/topics/topic-map/802-1x-authentication-switching-devices.html).

Não há Junos, switch Juniper, servidor RADIUS nem ASIC em execução nesta
coleta. O baseline é um modelo de workflow versionado em
[`common/juniper_colorless.py`](common/juniper_colorless.py), enquanto a
coluna C3 executa o motor de identidade deste repositório. Assim, os tempos
parametrizados descrevem etapas de gestão; não podem ser lidos como benchmark
de fabricante ou de hardware.

| Dimensão | C3 · identidade observada (P4) | C2 · Juniper Colorless (802.1X/RADIUS) |
| --- | --- | --- |
| Evidência para admitir | sinais de rede correlacionados, sem prova de posse | supplicant + credencial validada por 802.1X/RADIUS |
| Reentrada legítima | correlação da observação e nova lease P4 | nova sessão 802.1X e VLAN dinâmica pelo RADIUS |
| Pré-requisito no endpoint | nenhum agente, supplicant ou credencial C3 | supplicant e ciclo de vida de credencial |
| Auditoria | mudanças de porta e colisões relevantes | Accounting-Start/Stop e eventos AAA do fluxo modelado |
| Revogação | mudança autorizada no inventário remove a lease P4 | revogação do principal AAA + Disconnect/CoA |
| Limite de clonagem | clone sequencial que reproduz todos os sinais pode parecer mobilidade | clone L2 sem credencial válida é bloqueado; roubo de credencial não é coberto pelo experimento |

### Matriz de testes de gestão

Cada bloco randomiza G01–G04 e as duas abordagens; JSONL, seed, hashes de
fonte e manifesto ficam em `resultados/gestao/`.

| Caso | Pergunta de gestão | Resultado que o teste torna observável |
| --- | --- | --- |
| G01 | Como um ativo legítimo reentra em outra porta? | C3 e C2 autorizam sem ação humana durante o evento, depois da preparação inicial; compara pré-requisitos, mensagens e auditoria |
| G02 | Como uma identidade aparece em duas portas ao mesmo tempo? | C3 remove ambas as leases em fail-closed; C2/RADIUS recusa a sessão nova sob a política `deny_new` escolhida para o laboratório |
| G03 | O que acontece se os sinais L2 forem clonados após `link-down`? | C3 declara a falsa aceitação residual; 802.1X/RADIUS bloqueia o clone **sem** credencial válida |
| G04 | Como revogar uma autorização já ativa? | inventário C3 remove a lease P4; AAA + Disconnect/CoA encerra a sessão RADIUS |

A política `deny_new` de G02 é uma escolha explícita do servidor RADIUS/NAC
do experimento; ela não é apresentada como comportamento padrão universal de
Junos ou de todo deployment RADIUS.

### Resultados de referência (30 blocos, seed `20260917`)

| Caso | Abordagem | P50 (ms) | P95 (ms) | Ações humanas no evento | Pré-requisitos no endpoint | Mensagens de controle | Resultado |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| G01 · reentrada | C3 | 4,864 | 4,924 | 0 | 0 | 2 | autorização 100% |
| G01 · reentrada | C2 | 8,128 | 8,207 | 0 | 2 | 7 | autorização 100% |
| G02 · clone simultâneo | C3 | 1,806 | 1,825 | 0 | 0 | 2 | bloqueio fail-closed 100% |
| G02 · clone simultâneo | C2 | 3,089 | 3,146 | 0 | 2 | 5 | sessão nova bloqueada 100% |
| G03 · clone sequencial sem credencial | C3 | 3,611 | 3,679 | 0 | 0 | 2 | falsa aceitação residual 100% |
| G03 · clone sequencial sem credencial | C2 | 3,107 | 3,164 | 0 | 2 | 5 | bloqueio 100% |
| G04 · revogação | C3 | 0,950 | 0,967 | 1 | 0 | 1 | revogação 100% |
| G04 · revogação | C2 | 1,706 | 1,723 | 1 | 2 | 3 | revogação 100% |

### Conclusão para o objetivo de gestão

A comparação confirma o requisito central do projeto, com uma condição
explícita: depois da **primeira preparação aprovada**, C3 segmenta o ativo
legítimo na VLAN correta quando ele reaparece em p2, sem reconfiguração manual
da porta e sem intervenção humana durante G01. A primeira preparação no C3 é o
cadastro e a aprovação do perfil observado no inventário; ela não é escondida
pela métrica.

C2 também evita configuração manual por porta após sua própria preparação:
802.1X autentica o supplicant e o RADIUS atribui a VLAN dinâmica. Portanto, a
comparação não afirma que C2 exige configuração manual em cada reentrada. A
vantagem de gestão específica do C3 é retirar do endpoint o supplicant, a
credencial e seu ciclo de vida. No workflow declarado, isso reduz G01 de sete
para duas mensagens de controle e de dois para zero pré-requisitos no endpoint,
mantendo zero ação humana durante a reentrada nos dois fluxos.

- **Quando C3 é mais vantajoso:** parque heterogêneo ou legado, em que instalar,
  renovar e atender falhas de supplicant/certificado é o principal custo. Uma
  vez aprovado o perfil, a controladora traduz a observação em lease P4 e
  mantém a VLAN independente da porta access.

- **Quando C2 é mais vantajoso:** ambientes que precisam vincular a admissão a
  uma credencial autenticada e já operam AAA/PKI/NAC. No experimento, C2 bloqueia
  o clone L2 que não tem credencial válida e mantém Accounting/Disconnect/CoA
  para o ciclo de sessão.

- **Limite decisivo do C3:** ele não prova posse de identidade. Um clone
  sequencial capaz de reproduzir todos os sinais após `link-down` pode ser
  confundido com mobilidade legítima; G03 mostra essa falsa aceitação residual.
  Por isso, C3 não elimina a necessidade de aprovação inicial, revisão de
  colisões e, em contextos de alta garantia, de uma camada complementar como
  802.1X/MDM.

O ganho demonstrado pela proposta é, assim, de **gestão** — não uma alegação
genérica de superioridade em segurança. G03 permanece nos gráficos justamente
para tornar o contrapeso verificável.

![C3 versus C2: ECDF, boxplot, percentis e artefatos de gestão da reentrada](figuras/gestao/reentrada_comparativa.png)

![C3 versus C2: ciclo de vida, mensagens, pré-requisitos e ações humanas](figuras/gestao/gestao_operacional.png)

![C3 versus C2: clonagem, contenção e revogação com escopo explícito](figuras/gestao/clonagem_e_contencao.png)

![C3 versus C2: tabela consolidada de gestão](figuras/gestao/tabela_gestao.png)

Os CSVs, manifesto, metodologia e tabela Markdown publicados no repositório
estão em [`figuras/gestao/`](figuras/gestao/). A metodologia registra por que
percentis e IC bootstrap são descritivos e por que não há p-valor ou teste de
superioridade entre fabricantes nesse modelo.

### Validação interna do C3

E13–E17 continuam disponíveis para validar somente o mecanismo C3: reentrada,
fast path, duplicidade, desconhecido/quarentena e clone sequencial. Eles não
são usados como substituto da comparação com Juniper; em particular, a
reentrada passa a ser interpretada por G01, que preserva a mesma topologia e
inclui o fluxo 802.1X/RADIUS.

## Execução

Pré-requisito para gerar as figuras: Python 3.10+ e Matplotlib.

```bash
python3 -m pip install -r requirements.txt

# Comparação rápida: cinco blocos para G01–G04 nas duas abordagens
python3 run_management_experiments.py --quick --phase pilot

# Coleta principal: 30 blocos e publicação de CSVs, método e figuras no README
python3 run_management_experiments.py --blocks 30 --phase main --seed 20260917 --publish-readme

# Isolar um caso durante a depuração
python3 run_management_experiments.py --quick --experiment G03

# Matriz interna do C3 (E13–E17), mantida para validação do mecanismo
python3 run_experiments.py --quick --phase pilot

# Demonstração sem BMv2 do mecanismo C3
python3 c3_agentless/scripts/agentless_identity_demo.py --case all

# Suíte automatizada
python3 run_tests.py
```

Para verificar a implementação P4 real com `p4c`, `simple_switch_grpc`,
P4Runtime e Ethernet, use Docker:

```bash
bash c3_agentless/scripts/run_real_agentless_bmv2.sh
```

O smoke real compila `c3_agentless.p4`, carrega o pipeline via P4Runtime e
prova: entrega access sem tag, entrega trunk com 802.1Q, descarte de MAC sem
lease, descarte de porta errada, descarte de tag injetada em access e
isolamento entre VLANs.

## Inventário e aprovação única

O inventário SQLite fica na controladora e a chave `K_servidor` nunca é gravada
no banco ou enviada ao P4. Para cadastrar um ativo real, o administrador
fornece a chave via variável de ambiente:

```bash
export C3_AGENTLESS_SERVER_KEY="<base64-de-ao-menos-32-bytes>"

python3 c3_agentless/scripts/agentless_inventory.py init
python3 c3_agentless/scripts/agentless_inventory.py enroll \
  --device-class printer --vlan 30 --mac 02:00:00:00:30:01 \
  --dhcp-fingerprint '1,3,6,15,31,33,43,44' \
  --manufacturer office-printer --traffic-profile periodic-printing
```

Depois de aprovado, o dispositivo pode mudar de porta sem novo pedido humano:
a nova observação é correlacionada ao perfil aprovado e uma nova lease é
instalada. A controladora persiste somente mudanças de porta, colisões e suas
resoluções; conexões normais não entram no histórico.

## Painel web da controladora

O projeto também inclui uma interface web responsiva para o operador. Ela é
um plano de gestão separado: o navegador fala somente com a API local, e nunca
com SQLite, a chave do servidor ou P4Runtime diretamente.

```text
Operador no navegador → API FastAPI → inventário SQLite + motor de identidade
                                      → intenção de regra → adaptador P4Runtime → switch P4
```

O painel permite:

- visualizar ativos aprovados, leases efêmeras, VLANs, eventos e bloqueios;
- aprovar, suspender, revogar ou reaprovar ativos no inventário;
- registrar uma observação de conexão ou um `link-down` para demonstrar
  mobilidade e revogação de lease;
- manter um dispositivo ainda desconhecido visível em quarentena (VLAN 999 /
  `default drop`), com porta, MAC e sinais observados, até o operador escolher
  a classe e a VLAN para aprová-lo;
- revisar e encerrar um bloqueio por duplicidade, sempre exigindo nova
  observação antes de liberar tráfego;
- consultar a conectividade P4Runtime e as tabelas que compõem o enforcement.

Também há um **Switch virtual** em `/switch-simulator`, conectado à mesma API
e ao mesmo estado da controladora. Ele representa 24 portas access e dois
uplinks SFP+ trunk para tornar a demonstração física: uma porta livre permite
conectar um perfil aprovado, preencher sinais manualmente ou gerar um novo
dispositivo; uma porta ocupada permite mover ou desconectar o cabo. A ação de
mover gera `link-down` na origem e nova observação no destino. Tentar conectar
a mesma identidade simultaneamente em duas portas exibe o bloqueio de clone no
switch virtual e no histórico da controladora.

Para preservar a semântica física da demonstração, uma conexão criada pelo
**Switch virtual** fica vinculada ao enlace enquanto a controladora estiver em
execução: a autorização não some após cinco minutos sem interação. Ela é
removida somente por `link-down`/desconexão, mudança de porta, revogação
administrativa ou bloqueio de uma identidade simultânea. O TTL de cinco minutos
continua sendo a proteção temporal das observações normais feitas fora do
simulador.

Instale as dependências e inicie uma demonstração com inventário didático:

```bash
python3 -m pip install -r requirements.txt
python3 -m controller_web --demo
# abra http://127.0.0.1:8080
```

Em `--demo`, a aprovação de um dispositivo pendente usa exclusivamente a chave
didática do laboratório para que o fluxo seja demonstrável. Para operar com
ativos reais, deixe a chave somente no ambiente do processo e inicie o painel
sem `--demo`:

```bash
export C3_AGENTLESS_SERVER_KEY="<base64-de-ao-menos-32-bytes>"
python3 -m controller_web --database state/agentless_controller.sqlite3
```

Por padrão o processo só escuta em `127.0.0.1`, sem senha, para uso local de
laboratório. Ao expor a interface por um proxy reverso, defina uma senha e um
segredo de sessão no ambiente, use HTTPS e declare o host confiável:

```bash
export C3_WEB_ADMIN_PASSWORD="<senha-longa-do-operador>"
export C3_WEB_SESSION_SECRET="<segredo-aleatorio-com-ao-menos-32-caracteres>"
python3 -m controller_web \
  --host 0.0.0.0 --trusted-host controlador.exemplo.local --https
```

`--https` marca a sessão como `Secure`; o TLS deve ser terminado pelo proxy
reverso ou servidor web. A interface usa cookie HTTP-only, expiração de sessão,
CSRF, limite de tentativas de login, CSP e headers contra framing. Ela não
substitui SSO/OIDC, TLS e gestão de segredos em uma implantação corporativa.

## Limites declarados

- MAC, DHCP, OUI e tráfego podem ser reproduzidos; não são credenciais secretas.
- Um clone sequencial que reproduza todos os sinais depois do `link-down` pode
  parecer mobilidade legítima. G03 mede e declara esse risco residual na
  comparação; E17 o mantém coberto na validação interna do C3.
- Dois ativos simultâneos com o mesmo tag ou MAC são bloqueados, e o histórico
  informa portas, horários e a conexão mais antiga para investigação.
- G03 não testa roubo de senha, certificado ou chave privada: o bloqueio do
  baseline 802.1X/RADIUS vale somente para o clone que não possui uma
  credencial válida. Um teste de credencial comprometida exige AAA/PKI real,
  revogação e políticas de reautenticação declaradas.
- Os tempos e as contagens da coluna Juniper são um modelo semântico de gestão,
  não uma medição de Junos, RADIUS, switch comercial ou ASIC.
- O P4 controla apenas as portas que o atravessam. Para switches convencionais
  posteriores, a controladora precisa de integração adicional (NETCONF,
  RESTCONF, API do fabricante, 802.1X/NAC etc.).

## Trabalhos futuros e referência histórica

Os cenários C1, C2, C3-v0, C3-v1, comparações cruzadas, SDD v1.2 e experimentos
de Random Forest foram preservados em
[`trabalhos_futuros/`](trabalhos_futuros/). Eles não fazem parte do runner,
dos testes nem da arquitetura principal deste repositório.
