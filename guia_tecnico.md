# Portas Colorless Definidas por Identidade
## Um Guia Técnico Completo: do Zero ao Avançado

**Projeto:** Identity-Defined Colorless Ports — P4_16 / BMv2  
**Autor:** Railson dos Santos Silva  
**Instituição:** IFPB  

---

## Prefácio

Este guia nasceu da necessidade de documentar, de forma progressiva, todas as
tecnologias empregadas no laboratório de pesquisa *Identity-Defined Colorless Ports*.
O leitor não precisa de conhecimento prévio em P4 ou SDN — apenas familiaridade
básica com redes IP é suficiente para começar.

A estrutura segue uma trilha deliberada: partimos dos fundamentos de redes locais,
subimos até a programação do plano de dados com P4, passamos por criptografia aplicada
e aprendizado de máquina embarcado em switch, e chegamos às fronteiras abertas da
pesquisa. Cada capítulo termina com um glossário das siglas introduzidas.

Os trabalhos citados ao longo do texto são os mesmos que embasam o projeto:
P4sec, P4-MACsec, Poise, P4Ward, Planter/IIsy/pForest e o survey de Mazloum et al.
(2022). O último capítulo traduz as lacunas identificadas nesses trabalhos em
sugestões concretas de tese e dissertação.

---

## Capítulo 1 — Fundamentos de Redes Locais

### 1.1 O modelo em camadas e a camada 2

Redes de computadores são organizadas em camadas de abstração. O modelo OSI divide
essa pilha em sete camadas; na prática, o modelo TCP/IP agrupa-as em quatro. Para
este guia, as camadas mais relevantes são:

- **Camada 1 (Física):** transmissão de bits sobre meio físico (cabos, fibras, rádio).
- **Camada 2 (Enlace de dados):** delimitação de quadros, endereçamento por MAC,
  detecção de erros (CRC). É aqui que operam switches e VLANs.
- **Camada 3 (Rede):** endereçamento IP, roteamento, fragmentação.

Switches tradicionais trabalham na camada 2. Eles encaminham quadros Ethernet com
base no endereço MAC de destino, sem interpretar os campos IP.

### 1.2 Quadros Ethernet e endereços MAC

Um quadro Ethernet 802.3 tem a seguinte estrutura:

```
┌──────────────┬──────────────┬──────────┬───────────────┬─────┐
│ DST MAC (6B) │ SRC MAC (6B) │ Type(2B) │  Payload      │ FCS │
└──────────────┴──────────────┴──────────┴───────────────┴─────┘
```

O campo **EtherType** (ou Length) identifica o protocolo encapsulado:
- `0x0800` → IPv4
- `0x0806` → ARP
- `0x8100` → VLAN tag (802.1Q)
- `0x88B5` → usado neste projeto para o cabeçalho de identidade (*identity shim*)

O **endereço MAC** (Media Access Control) tem 48 bits (6 bytes), normalmente
representado como `aa:bb:cc:dd:ee:ff`. Os três primeiros bytes identificam o
fabricante (OUI — Organizationally Unique Identifier). O bit menos significativo do
primeiro byte, se `1`, indica endereço multicast.

### 1.3 VLANs — Redes Locais Virtuais

Uma **VLAN** (Virtual LAN) permite segmentar logicamente uma rede física em múltiplos
domínios de broadcast isolados, sem precisar de hardware dedicado para cada segmento.

O padrão **IEEE 802.1Q** define como uma tag de 4 bytes é inserida no quadro Ethernet
para identificar a VLAN:

```
┌──────────┬──────────┬──────────────┬──────────┬───────────────┬─────┐
│ DST MAC  │ SRC MAC  │ 0x8100 (2B)  │ TCI (2B) │  Payload      │ FCS │
└──────────┴──────────┴──────────────┴──────────┴───────────────┴─────┘
                           Tag Protocol ID     │
                                               ├─ PCP (3 bits) — prioridade
                                               ├─ DEI (1 bit)  — descarte
                                               └─ VID (12 bits) — ID da VLAN (0–4095)
```

Com 12 bits para o VID, é possível ter até **4094 VLANs** distintas (0 e 4095 são
reservados). Neste projeto usamos:

| VLAN | Finalidade |
|---|---|
| 10 | PCs |
| 20 | IoT |
| 30 | Impressoras |
| 200 | Staging (dispositivos aguardando admissão) |
| 210 | Access points |
| 220 | Câmeras IP |
| 999 | Quarentena |

**Portas de switch e VLANs:**
- **Porta de acesso (access):** pertence a uma única VLAN; o switch remove/insere a
  tag automaticamente. O host não sabe que está em uma VLAN.
- **Porta de tronco (trunk):** carrega múltiplas VLANs com tags. Usada em uplinks
  entre switches.

### 1.4 O conceito de "porta colorless"

Em switches empresariais (Juniper EX, Aruba, Cisco), a funcionalidade de
**porta colorless** (ou *dynamic VLAN assignment*) permite que um dispositivo
receba automaticamente a VLAN correta ao conectar-se, com base em suas
credenciais (802.1X), endereço MAC ou perfil. O switch "não tem cor" no sentido
de que qualquer porta pode receber qualquer VLAN, eliminando a necessidade de
configuração manual por porta.

O projeto vai além: em vez de usar a porta física ou o MAC (ambos facilmente
falsificáveis), usa um token criptográfico derivado de HMAC como chave de
classificação.

### 1.5 Protocolos auxiliares relevantes

**ARP (Address Resolution Protocol):** mapeia endereços IP para MAC dentro de uma
rede local. Um host envia um broadcast perguntando "quem tem o IP X?" e o dono
responde com seu MAC.

**DHCP (Dynamic Host Configuration Protocol):** atribui configurações de rede
automaticamente (IP, máscara, gateway, DNS). As opções DHCP (Option 55 — lista de
parâmetros, Option 60 — vendor class, Option 12 — hostname) funcionam como
"impressão digital" do sistema operacional ou dispositivo.

**mDNS (Multicast DNS):** permite descoberta de serviços em redes locais sem
servidor DNS central. Usado por impressoras (`_ipp._tcp`), APs Apple (`_airport`),
serviços web (`_http._tcp`). O `admission.py` monitora mDNS para identificar o tipo
de dispositivo.

**LLDP (Link Layer Discovery Protocol):** protocolo de descoberta de vizinhança da
camada 2. Switches e equipamentos enterprise enviam periodicamente quadros LLDP
com informações como nome do sistema, descrição e capacidades. Dispositivos que
emitem LLDP são quase certamente equipamentos de infraestrutura.

### 1.6 Tabelas de encaminhamento: CAM e FDB

Switches mantêm uma **tabela CAM** (Content Addressable Memory) ou **FDB**
(Forwarding Database) que mapeia `{MAC, VLAN} → porta`. Quando chega um quadro:
1. O switch aprende o MAC de origem (associa à porta de entrada).
2. Busca o MAC de destino na tabela.
3. Se encontrado, encaminha pela porta correspondente (*unicast*).
4. Se não encontrado, replica para todas as portas da VLAN (*flooding*).

Em P4, essa lógica de encaminhamento é implementada como uma tabela
`mac_forwarding` com chave `{vlan, dst_mac}`.

### Glossário do Capítulo 1

| Sigla/Termo | Significado |
|---|---|
| MAC | Media Access Control |
| VLAN | Virtual Local Area Network |
| VID | VLAN Identifier |
| OUI | Organizationally Unique Identifier |
| ARP | Address Resolution Protocol |
| DHCP | Dynamic Host Configuration Protocol |
| mDNS | Multicast DNS |
| LLDP | Link Layer Discovery Protocol |
| CAM | Content Addressable Memory |
| FDB | Forwarding Database |
| FCS | Frame Check Sequence |
| TCI | Tag Control Information |
| PCP | Priority Code Point |
| DEI | Drop Eligible Indicator |

---

## Capítulo 2 — Redes Definidas por Software (SDN)

### 2.1 O problema do hardware fixo

Até o final dos anos 2000, switches e roteadores eram equipamentos de **plano fixo**:
o fabricante definia quais protocolos o dispositivo suportava e como o tráfego era
processado. Adicionar suporte a um novo protocolo ou política exigia atualização de
firmware — quando possível — ou troca de hardware.

Essa rigidez tornava redes grandes difíceis de gerenciar, experimentar e escalar.
Pesquisadores da Stanford e Berkeley propuseram separar formalmente o **plano de
controle** (decisões: para onde encaminhar?) do **plano de dados** (execução:
encaminhar o pacote).

### 2.2 Arquitetura SDN

```
┌─────────────────────────────────────┐
│          Aplicações de rede         │  ← políticas, monitoramento, orquestração
└─────────────────────────────────────┘
              │  API Northbound
┌─────────────────────────────────────┐
│          Controlador SDN            │  ← visão global da rede, lógica centralizada
│    (ONOS, Ryu, POX, NOX, Floodlight)│
└─────────────────────────────────────┘
              │  API Southbound (OpenFlow, NETCONF, P4Runtime)
┌──────────┐  ┌──────────┐  ┌──────────┐
│ Switch 1 │  │ Switch 2 │  │ Switch 3 │  ← plano de dados, somente encaminhamento
└──────────┘  └──────────┘  └──────────┘
```

- **Plano de controle:** roda no controlador (software, pode ser centralizado ou
  distribuído). Decide as regras de encaminhamento.
- **Plano de dados:** roda no hardware do switch. Executa as regras instaladas pelo
  controlador na velocidade de linha (line rate).

### 2.3 OpenFlow

**OpenFlow** foi o primeiro protocolo padronizado de interface southbound. Permite
que o controlador instale, modifique e remova entradas em tabelas de fluxo dos
switches. Uma entrada de fluxo tem:
- **Match fields:** combinações de campos do pacote (MAC, IP, porta TCP, etc.)
- **Actions:** o que fazer (encaminhar para porta X, modificar campo, descartar)
- **Priority e counters:** para conflito e estatísticas

OpenFlow foi revolucionário, mas tinha uma limitação fundamental: o conjunto de
campos que podiam ser combinados era **fixo**, definido pela especificação do
protocolo. Não era possível processar campos de protocolos novos ou
proprietários sem revisão do padrão.

### 2.4 Limitações do OpenFlow e a motivação para P4

Em 2014, Bosshart et al. publicaram o artigo fundador do P4: *"P4: Programming
Protocol-Independent Packet Processors"*. A tese central era:

> *"O plano de dados deveria ser tão programável quanto o plano de controle."*

Com OpenFlow, o programador diz ao switch **o que fazer** com um pacote, mas não
pode mudar **como o pacote é analisado**. Com P4, o programador define:
1. Quais campos extrair do pacote (parser)
2. Quais tabelas de decisão existem (match-action tables)
3. Qual a ordem de processamento (pipeline)

Isso permite implementar protocolos completamente novos — como o cabeçalho
`identity_t` deste projeto (EtherType `0x88B5`) — direto no plano de dados.

### 2.5 O ecossistema SDN

| Componente | Papel | Exemplos |
|---|---|---|
| Controlador | lógica de controle centralizada | ONOS, Ryu, Floodlight |
| Protocolo southbound | comunicação controlador↔switch | OpenFlow, P4Runtime, NETCONF |
| Plano de dados programável | switch com pipeline configurável | BMv2, Tofino, FPGA |
| Emulador | simulação de topologias | Mininet |
| Linguagem de plano de dados | programa o comportamento do switch | P4, eBPF |

### 2.6 NFV — Virtualização de Funções de Rede

**NFV** (Network Function Virtualization) é um conceito relacionado: em vez de
hardware dedicado para cada função (firewall, balanceador, IDS), essas funções
rodam como software em servidores comuns ou contêineres. SDN e NFV são
complementares: SDN programa o encaminhamento; NFV virtualiza as funções.

### Glossário do Capítulo 2

| Sigla | Significado |
|---|---|
| SDN | Software-Defined Networking |
| NFV | Network Function Virtualization |
| ONOS | Open Network Operating System |
| OVS | Open vSwitch |
| API | Application Programming Interface |
| P4 | Programming Protocol-Independent Packet Processors |
| eBPF | Extended Berkeley Packet Filter |

---

## Capítulo 3 — A Linguagem P4

### 3.1 O que é P4

**P4** (Programming Protocol-Independent Packet Processors) é uma linguagem de
domínio específico (DSL) para programar o comportamento do plano de dados de
dispositivos de rede. A versão atual é **P4_16**, publicada em 2017 como revisão
completa da P4_14 original.

Diferente de linguagens de propósito geral, P4 foi projetada com as restrições do
hardware de rede em mente:
- Processamento **stateless** por padrão (sem memória de estado entre pacotes, exceto
  por registradores explícitos)
- Sem loops de propósito geral (o pipeline tem profundidade fixa)
- Sem alocação dinâmica de memória
- Operações executadas em **nanosegundos** (tempo de pacote em linha de 100 Gbps)

### 3.2 Arquitetura P4: o modelo PISA

P4 pressupõe um modelo de hardware chamado **PISA** (Protocol Independent Switch
Architecture):

```
                     ┌──────────────────────────────────────────┐
Pacote entrante ───► │  Parser  ──►  Match-Action Pipeline  ──► │ ──► Saída
                     │                                          │
                     │  Deparsers (remonta o pacote modificado) │
                     └──────────────────────────────────────────┘
```

1. **Parser:** extrai campos do pacote para uma estrutura de cabeçalhos (`headers`).
   Define uma máquina de estados que reconhece os protocolos.
2. **Match-Action Pipeline:** sequência de tabelas. Cada tabela combina campos do
   pacote com entradas instaladas pelo controlador e executa uma ação.
3. **Deparser:** remonta o pacote com os cabeçalhos modificados antes de enviá-lo.

### 3.3 Elementos fundamentais da linguagem P4_16

#### Cabeçalhos (headers)

```p4
header ethernet_t {
    bit<48> dst_addr;
    bit<48> src_addr;
    bit<16> ether_type;
}

header identity_t {
    bit<64> token;
    bit<8>  epoch;
    bit<8>  identity_id;
    bit<16> inner_etype;
}
```

#### Metadados

Metadados são campos internos que não fazem parte do pacote em si — são usados
para comunicação entre estágios do pipeline:

```p4
struct metadata_t {
    bit<12> assigned_vlan;
    bit<10> identity_id;
    bit<1>  is_bypass;
}
```

#### Parser

```p4
state parse_ethernet {
    packet.extract(hdr.ethernet);
    transition select(hdr.ethernet.ether_type) {
        0x8100 : parse_vlan;
        0x88B5 : parse_identity;
        default: accept;
    }
}
```

O parser é uma **máquina de estados finita** que navega pelo pacote extraindo
cabeçalhos conforme o EtherType encontrado.

#### Tabelas Match-Action

```p4
table identity_classification {
    key = {
        hdr.identity.token      : exact;
        hdr.identity.epoch      : range;   // aceita epoch atual
    }
    actions = {
        set_identity;
        drop_quarantine;
    }
    size = 1024;
    default_action = drop_quarantine();
}
```

Tipos de match disponíveis no v1model:
- `exact`: correspondência exata (como hash table)
- `lpm`: longest prefix match (para prefixos IP)
- `ternary`: máscara arbitrária (TCAM — mais lento/caro em hardware)
- `range`: intervalo de valores (implementado como ternary internamente)

#### Ações

```p4
action set_identity(bit<10> id, bit<12> vlan) {
    meta.identity_id  = id;
    meta.assigned_vlan = vlan;
}
```

#### Registradores

Registradores são arrays de memória persistente entre pacotes — o único estado
verdadeiramente stateful no modelo v1model:

```p4
register<bit<64>>(MAX_IDENTITIES) cnt_packets;

// Leitura e escrita dentro de uma ação:
cnt_packets.read(count, (bit<32>)meta.identity_id);
count = count + 1;
cnt_packets.write((bit<32>)meta.identity_id, count);
```

**Importante:** registradores no v1model não têm atomicidade garantida em hardware
real. No BMv2 (software), o processamento é single-threaded, então não há condição
de corrida.

#### Control blocks

O pipeline principal é definido como um bloco de controle:

```p4
control MyIngress(inout headers hdr,
                  inout metadata meta,
                  inout standard_metadata_t std_meta) {
    apply {
        if (hdr.identity.isValid()) {
            identity_classification.apply();
            if (meta.identity_id != 0) {
                count_features.apply();
                behavior_classifier.apply();
                check_quarantine.apply();
            }
        } else {
            mac_bypass.apply();
        }
        mac_forwarding.apply();
    }
}
```

### 3.4 O modelo v1model

O **v1model** é a arquitetura de referência para BMv2. Define:
- `standard_metadata_t`: metadados do switch (porta de entrada, porta de saída,
  tamanho do pacote, etc.)
- Funções especiais: `clone3`, `recirculate`, `resubmit`, `truncate`
- Extern objects: `counter`, `meter`, `register`, `direct_counter`

O pipeline v1model tem seis pontos de controle:
1. **Parser**
2. **Ingress** (processamento principal de entrada)
3. **Traffic Manager** (filas, multicast)
4. **Egress** (processamento de saída)
5. **Deparser**
6. **Checksum verification/update**

### 3.5 Compilação P4

O compilador de referência é o **p4c**:

```bash
p4c --target bmv2 --arch v1model colorless.p4 -o build/
```

Saídas geradas:
- `colorless.json`: representação JSON do pipeline (consumida pelo BMv2)
- `colorless.p4i`: arquivo pré-processado (útil para debug)

Para hardware Tofino (Intel), usa-se o compilador proprietário `bf-p4c`. O
código P4_16 é majoritariamente portável, mas alguns externs diferem.

### 3.6 Comunicação controlador ↔ BMv2: Thrift API

O BMv2 (`simple_switch`) expõe uma API Thrift na porta 9090 por padrão. O
`runtime_CLI.py` é um cliente interativo que permite:

```
table_add identity_classification set_identity 0xdeadbeef01020304 0x05 => 1 10
register_write current_epoch 0 5
register_read quarantine_state 2
table_clear mac_forwarding
```

O `control_plane.py` do projeto usa `subprocess` para chamar o runtime CLI
programaticamente via `run_cli(commands)`.

### Glossário do Capítulo 3

| Sigla/Termo | Significado |
|---|---|
| P4_16 | versão atual da linguagem P4 (2017) |
| DSL | Domain-Specific Language |
| PISA | Protocol Independent Switch Architecture |
| TCAM | Ternary Content Addressable Memory |
| TNA | Tofino Native Architecture |
| v1model | arquitetura de referência BMv2 |
| LPM | Longest Prefix Match |
| p4c | compilador de referência P4 |

---

## Capítulo 4 — BMv2 e Mininet

### 4.1 O que é o BMv2

O **BMv2** (Behavioral Model version 2) é uma implementação de software de um
switch P4. Ele não executa na velocidade de hardware — é lento demais para produção
— mas é perfeito para desenvolvimento, debugging e pesquisa.

O executável principal é o `simple_switch`, que aceita como entrada o JSON gerado
pelo compilador p4c:

```bash
simple_switch --thrift-port 9090 \
              -i 1@s1-eth1 -i 2@s1-eth2 -i 3@s1-eth3 \
              colorless.json
```

Flags importantes:
- `-i N@interface`: associa a interface de rede `interface` à porta P4 `N`
- `--thrift-port`: porta da API de controle
- `--log-console`: habilita logs no terminal

O arquivo `bmv2.py` no projeto é um wrapper que integra o `simple_switch` como nó
de switch no Mininet, cuidando do ciclo de vida (iniciar, parar, esperar estar
pronto).

### 4.2 simple_switch vs simple_switch_grpc

| Variante | Interface de controle | Uso |
|---|---|---|
| `simple_switch` | Thrift (porta 9090) | desenvolvimento, scripts Python |
| `simple_switch_grpc` | gRPC + P4Runtime | integração com ONOS, controladores modernos |

Este projeto usa `simple_switch` com Thrift por simplicidade.

### 4.3 Mininet

**Mininet** é um emulador de redes que cria topologias virtuais completas — hosts,
switches, links — em um único Linux usando namespaces de rede e interfaces virtuais
(veth pairs).

```python
from mininet.net import Mininet
from mininet.topo import Topo

class MyTopo(Topo):
    def build(self):
        s1 = self.addSwitch('s1')
        h1 = self.addHost('h1', mac='00:00:00:00:00:01', ip='10.0.0.1/24')
        h2 = self.addHost('h2', mac='00:00:00:00:00:02', ip='10.0.0.2/24')
        self.addLink(h1, s1)
        self.addLink(h2, s1)

net = Mininet(topo=MyTopo())
net.start()
net.interact()   # abre o CLI interativo
```

Comandos úteis no CLI do Mininet:

```
mininet> h1 ping h2          # ping entre hosts
mininet> h1 python3 client.py # executar script em um host
mininet> dump                  # listar nós e interfaces
mininet> net                   # mostrar topologia
mininet> exit                  # encerrar
```

### 4.4 Docker + Mininet

O projeto usa um contêiner Docker para encapsular todas as dependências:

```yaml
# docker-compose.yml
services:
  p4-colorless-poc:
    image: p4lang/p4app
    privileged: true          # necessário para manipular interfaces de rede
    network_mode: host        # compartilha a pilha de rede do host
    volumes:
      - .:/root/colorless_poc
```

A flag `privileged: true` é necessária porque Mininet cria namespaces e interfaces
de rede, operações que requerem capacidades de root.

### 4.5 Scapy

**Scapy** é uma biblioteca Python para criação, envio, captura e análise de pacotes
de rede. É usada em `identity_client.py`, `registrar.py` e `admission.py`:

```python
from scapy.all import Ether, sendp, AsyncSniffer

# Construir e enviar pacote com campo customizado
pkt = Ether(dst='ff:ff:ff:ff:ff:ff', type=0x88B5) / Raw(b'\xde\xad\xbe\xef')
sendp(pkt, iface='s1-eth1')

# Capturar pacotes de forma assíncrona
sniffer = AsyncSniffer(iface='s1-eth1', prn=callback, store=False)
sniffer.start()
```

### Glossário do Capítulo 4

| Sigla/Termo | Significado |
|---|---|
| BMv2 | Behavioral Model version 2 |
| gRPC | Google Remote Procedure Call |
| veth | Virtual Ethernet pair |
| CLI | Command-Line Interface |
| CRC | Cyclic Redundancy Check |

---

## Capítulo 5 — Segurança em Redes: Contexto e Ameaças

### 5.1 Por que o MAC não é suficiente

O endereço MAC foi projetado para identificação dentro de uma rede local, não como
mecanismo de segurança. Qualquer sistema operacional moderno permite alterar o MAC
de uma interface com um único comando:

```bash
ip link set dev eth0 address aa:bb:cc:dd:ee:ff
```

Isso é chamado de **MAC spoofing**. Um atacante que conhece o MAC de um dispositivo
autorizado pode se passar por ele e receber a mesma VLAN.

Sistemas baseados em porta (a configuração tradicional de switch) têm problema
semelhante: qualquer dispositivo plugado na porta 3 recebe a VLAN 10. Se o atacante
tiver acesso físico ou puder injetar quadros por outro caminho, a segurança cai.

### 5.2 IEEE 802.1X — Autenticação na borda

O **802.1X** é o padrão IEEE para controle de acesso baseado em porta usando o
protocolo EAP (Extensible Authentication Protocol). O fluxo é:

```
Dispositivo (Supplicant) ──EAP over LAN──► Switch (Authenticator) ──RADIUS──► Servidor AAA
```

1. Dispositivo conecta na porta (porta bloqueada até autenticação).
2. Switch inicia troca EAP.
3. Credenciais são verificadas pelo servidor RADIUS.
4. Se aprovado, porta é desbloqueada e VLAN atribuída dinamicamente.

**Vantagens:** credenciais fortes (certificados X.509, senhas); auditoria centralizada.

**Limitações:**
- Requer agente de software em cada dispositivo (nem todo IoT suporta 802.1X)
- Latência na autenticação inicial
- Servidor RADIUS é ponto único de falha e gargalo
- Mover dispositivo (roaming) exige re-autenticação: para revogar acesso em tempo
  real, usa-se **CoA** (Change of Authorization), um round trip adicional ao RADIUS

O projeto desta pesquisa evita o CoA: a quarentena do Estágio C é instantânea no
plano de dados, sem nenhuma mensagem ao controlador por pacote bloqueado.

### 5.3 MACsec — Segurança na camada 2

**MACsec** (IEEE 802.1AE) provê confidencialidade e autenticidade na camada 2 via
criptografia simétrica. Cada quadro é cifrado e autenticado com AES-GCM-128.

Hauser et al. (P4-MACsec, 2020; P4sec, 2023) demonstraram implementações de MACsec
inteiramente em P4, sem CPU dedicada. Isso é relevante porque mostra que
criptografia simétrica pode ser descarregada para o plano de dados — embora HMAC
computado em P4 ainda seja uma área aberta (veja Capítulo 6).

### 5.4 Ameaças relevantes no contexto do projeto

| Ameaça | Descrição | Mitigação neste projeto |
|---|---|---|
| MAC spoofing | atacante muda MAC para se passar por dispositivo autorizado | token HMAC não depende do MAC sozinho — inclui epoch rotacionado |
| Token replay | atacante captura e reenvia um token válido | verificação de epoch; tokens com epoch < current_epoch são descartados |
| ARP spoofing | envenenamento de cache ARP para interceptar tráfego | VLAN segmentação; dispositivos em VLANs diferentes não se comunicam diretamente |
| VLAN hopping | exploração de trunk ports para acessar VLANs restritas | não aplicável neste lab (Mininet controla todas as interfaces) |
| Fingerprint evasion | dispositivo malicioso imita fingerprint de dispositivo legítimo | verificação cruzada ML + registry; inconsistência → hold para revisão administrativa |

### 5.5 RADIUS e o problema do CoA

**RADIUS** (Remote Authentication Dial-In User Service, RFC 2865) é o protocolo
padrão de AAA (Authentication, Authorization, Accounting) em redes empresariais.
Quando um controlador SDN precisa alterar a autorização de um dispositivo já
autenticado — por exemplo, quarentená-lo após detectar comportamento suspeito —
precisa enviar uma mensagem **CoA** (RFC 5176) ao servidor RADIUS, que por sua vez
notifica o switch.

Essa cadeia de mensagens (controlador → RADIUS → switch) introduz latência tipicamente
na ordem de **dezenas a centenas de milissegundos**. O experimento E3 do projeto
mede essa diferença: o registrador `quarantine_state` no plano de dados reage
em **tempo de processamento de pacote** (microssegundos), sem qualquer round trip.

### Glossário do Capítulo 5

| Sigla/Termo | Significado |
|---|---|
| 802.1X | padrão IEEE de controle de acesso por porta |
| EAP | Extensible Authentication Protocol |
| RADIUS | Remote Authentication Dial-In User Service |
| AAA | Authentication, Authorization, Accounting |
| CoA | Change of Authorization |
| MACsec | Media Access Control Security (IEEE 802.1AE) |
| AES-GCM | Advanced Encryption Standard — Galois/Counter Mode |
| IDS | Intrusion Detection System |

---

## Capítulo 6 — Estágio A: Identidade Criptográfica

### 6.1 O cabeçalho identity_t

O projeto define um cabeçalho proprietário transportado com EtherType `0x88B5`
(reservado para uso experimental pelo IEEE):

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
├─────────────────────────────────────────────────────────────────┤
│                         token (64 bits)                         │
├───────────────────────┬─────────────────────────────────────────┤
│      epoch (8 bits)   │           identity_id (8 bits)          │
├───────────────────────┴─────────────────────────────────────────┤
│                    inner_etype (16 bits)                         │
└─────────────────────────────────────────────────────────────────┘
```

- **token:** os 8 bytes mais significativos do HMAC-SHA256 computado pelo controlador
- **epoch:** contador de rotação (8 bits, 0–255)
- **identity_id:** índice na tabela de identidades (usado para indexar registradores)
- **inner_etype:** EtherType do protocolo encapsulado (geralmente `0x0800` para IPv4)

### 6.2 HMAC-SHA256

**HMAC** (Hash-based Message Authentication Code) é uma construção criptográfica que
combina uma função hash com uma chave secreta para produzir um código de autenticação:

```
HMAC(K, m) = H((K ⊕ opad) || H((K ⊕ ipad) || m))
```

Onde:
- `K` é a chave secreta (master_key em `secrets.json`)
- `m` é a mensagem: `mac || epoch` (MAC do dispositivo concatenado com o epoch)
- `H` é SHA-256 (produz 32 bytes; usamos apenas os primeiros 8)
- `opad` e `ipad` são constantes de padding

**Por que HMAC e não SHA-256 puro?**  
SHA-256(K || m) é vulnerável a **extensão de comprimento** (*length extension attack*).
O HMAC elimina essa vulnerabilidade com a estrutura de duplo hash.

**Implementação em Python:**

```python
import hmac, hashlib

def compute_token(master_key: bytes, mac: str, epoch: int) -> int:
    mac_bytes = bytes.fromhex(mac.replace(':', ''))
    msg = mac_bytes + epoch.to_bytes(1, 'big')
    digest = hmac.new(master_key, msg, hashlib.sha256).digest()
    return int.from_bytes(digest[:8], 'big')
```

### 6.3 Epochs e anti-replay

Um **epoch** é um contador que muda periodicamente (rotação). Quando o controlador
rotaciona o epoch:
1. Computa novos tokens para todos os dispositivos: `token_novo = HMAC(K, mac || epoch+1)`
2. Instala os novos pares `(token_novo, epoch+1)` em `identity_classification`
3. Escreve `epoch+1` no registrador `current_epoch` do switch

O plano de dados só aceita pacotes cujo campo `epoch` seja `>= current_epoch`:

```p4
key = {
    hdr.identity.token : exact;
    hdr.identity.epoch : range;  // [current_epoch, 255]
}
```

Um atacante que capturou um pacote válido com epoch=4 não conseguirá reutilizá-lo
após a rotação para epoch=5, pois `4 < 5 = current_epoch`.

**Limitação conhecida:** a granularidade é por epoch, não por pacote. Um atacante
pode repetir qualquer pacote dentro do mesmo epoch sem ser detectado. Nonces por
pacote (como em TLS ou IPsec) seriam mais seguros, mas requerem estado
por-fluxo no plano de dados — viável com registradores, mas com custo de memória.

### 6.4 Ciclo de vida de uma identidade

```
Admin cria secrets.json (master_key aleatória)
         │
         ▼
control_plane.py enroll(mac, class)
  1. Atribui identity_id sequencial
  2. Determina VLAN pela política
  3. Computa token = HMAC(master_key, mac || current_epoch)
  4. Salva em inventory.json
  5. Instala em identity_classification via Thrift
         │
         ▼
Dispositivo envia quadros com cabeçalho identity_t
         │
         ▼
P4 faz lookup em identity_classification
  ├── match → set_identity(id, vlan) → Stage B → Stage C
  └── no match → drop / VLAN 999
```

### 6.5 identity_client.py

O `identity_client.py` é o helper de host que encapsula quadros IP no shim de
identidade. Ele carrega o token do `inventory.json` (criado pelo controlador) e
usa Scapy para construir o quadro:

```bash
# Servidor (h3)
h3 python3 identity_client.py serve

# Cliente (h1) — ping legítimo
h1 python3 identity_client.py ping --dst 10.0.0.3 -n 3

# Token adulterado — simula ataque
h1 python3 identity_client.py send --dst 10.0.0.3 --tamper-token

# Epoch antigo — simula replay
h1 python3 identity_client.py send --dst 10.0.0.3 --tamper-epoch -1
```

### Glossário do Capítulo 6

| Sigla/Termo | Significado |
|---|---|
| HMAC | Hash-based Message Authentication Code |
| SHA-256 | Secure Hash Algorithm 256-bit |
| TOTP | Time-based One-Time Password (conceito relacionado) |
| epoch | contador de rotação de chave |
| anti-replay | proteção contra reutilização de pacotes capturados |
| nonce | number used once — contador por pacote |

---

## Capítulo 7 — Estágio B: Classificação Comportamental no Plano de Dados

### 7.1 Motivação

Saber *quem* é um dispositivo (Estágio A) é necessário mas não suficiente. Um
laptop (pc) comprometido continua com token válido. A ideia do Estágio B é
monitorar *como* o dispositivo se comporta — quantos pacotes envia, quantas conexões
TCP inicia, para quantos destinos distintos — e usar esse perfil para classificar o
dispositivo em tempo real.

Isso é inspirado em trabalhos como **Poise** (Kang et al., USENIX Security 2020),
que propõe aplicar políticas de acesso baseadas em contexto comportamental
diretamente no plano de dados P4, e nos trabalhos de **Planter/IIsy/pForest**
(Zheng et al.) que demonstram como compilar modelos de ML em tabelas P4.

### 7.2 Registradores de features

O pipeline P4 mantém quatro registradores, indexados por `identity_id`:

```p4
register<bit<64>>(MAX_IDENTITIES) cnt_packets;  // total de pacotes
register<bit<64>>(MAX_IDENTITIES) cnt_bytes;    // total de bytes
register<bit<32>>(MAX_IDENTITIES) cnt_syn;      // SYNs TCP (tentativas de conexão)
register<bit<32>>(MAX_IDENTITIES) cnt_fanout;   // destinos distintos (Bloom filter)
```

Para cada pacote autenticado, o bloco `count_features` incrementa os contadores
correspondentes.

### 7.3 Filtro de Bloom para fan-out

O **filtro de Bloom** é uma estrutura de dados probabilística que responde à
pergunta "este elemento já foi visto?" com espaço muito menor que um conjunto
exato. Falsos positivos são possíveis; falsos negativos, não.

No contexto do Estágio B, o fan-out (número de destinos distintos) é uma feature
importante para detectar port scanners. Manter um conjunto exato de IPs de destino
por identidade seria inviável em memória de hardware. O filtro de Bloom resolve:

```p4
// Simplificação: hash do IP de destino em N bits de registrador
register<bit<1>>(BLOOM_SIZE) bloom_filter;  // 4096 slots por identidade

// Ao ver um novo IP de destino:
hash(h, HashAlgorithm.crc32, 0, {hdr.ipv4.dst_addr, meta.identity_id}, BLOOM_SIZE);
bloom_filter.read(already_seen, h);
if (already_seen == 0) {
    bloom_filter.write(h, 1);
    cnt_fanout.read(f, identity_id);
    cnt_fanout.write(identity_id, f + 1);
}
```

A probabilidade de falso positivo para N=4096 bits e k=2 funções hash com ~100
elementos inseridos é ≈ 0.5%. Aceitável para detecção comportamental.

### 7.4 Árvores de decisão e sua compilação para P4

Uma **árvore de decisão** é um modelo de ML interpretável: cada nó interno testa
uma feature (`cnt_fanout > 5?`), cada folha atribui uma classe (`suspect`).

O scikit-learn treina a árvore a partir de dados históricos (snapshots dos
registradores) e o `control_plane.py` compila cada **folha** em uma entrada da
tabela `behavior_classifier`:

```python
# Cada folha da árvore vira um range de regras P4
for leaf in tree.leaves:
    cmd = (
        f"table_add behavior_classifier set_class "
        f"{leaf.pkts_lo} {leaf.pkts_hi} "
        f"{leaf.bytes_lo} {leaf.bytes_hi} "
        f"{leaf.syn_lo} {leaf.syn_hi} "
        f"{leaf.fanout_lo} {leaf.fanout_hi} "
        f"=> {leaf.class_id} {leaf.priority}"
    )
```

Essa abordagem é exatamente o que **Planter** (Zheng et al.) sistematiza: compilar
florestas de árvores e outros modelos sklearn diretamente para tabelas P4 com
entradas de range.

**Por que árvore de decisão e não rede neural?**  
Redes neurais requerem multiplicações de ponto flutuante — inexistentes em hardware
P4. Árvores de decisão compilam para sequências de comparações de inteiros, que
qualquer ASIC de rede executa em um ciclo de clock.

### 7.5 Classes de comportamento

| Classe | Perfil típico |
|---|---|
| `pc` | muitos bytes, SYNs moderados, fan-out alto (navegação) |
| `iot` | poucos pacotes, bytes pequenos, fan-out baixo (sensor periódico) |
| `printer` | SYNs baixos, fan-out mínimo, bytes médios (jobs de impressão) |
| `suspect` | SYNs muito altos, fan-out muito alto (port scan, DDoS) |

### 7.6 O experimento E4: acurácia do classificador

O experimento E4 mede a **matriz de confusão** do Estágio B: durante 60 segundos,
cada host gera tráfego com um perfil rotulado e ao final compara-se a classe
predita pelo plano de dados com o rótulo verdadeiro.

```bash
python3 experiments.py e4-accuracy --duration 60
```

A saída é um arquivo `.jsonl` com snapshot dos contadores e a classe atribuída.

### Glossário do Capítulo 7

| Sigla/Termo | Significado |
|---|---|
| ML | Machine Learning |
| DT | Decision Tree |
| RF | Random Forest |
| FPR | False Positive Rate |
| fan-out | número de destinos únicos contactados |
| Bloom filter | estrutura probabilística de pertinência |
| SYN | pacote TCP de abertura de conexão (SYNchronize) |

---

## Capítulo 8 — Estágio C: Quarentena Autônoma

### 8.1 O registrador quarantine_state

O **Estágio C** é o mais inovador em termos de arquitetura: a decisão de quarentena
é tomada no controlador, mas **executada** no plano de dados sem round trip por pacote.

```p4
register<bit<1>>(MAX_IDENTITIES) quarantine_state;

// No pipeline, após classificação:
bit<1> q_bit;
quarantine_state.read(q_bit, (bit<32>)meta.identity_id);
if (q_bit == 1) {
    meta.assigned_vlan = QUARANTINE_VLAN;  // força VLAN 999
}
```

Quando o controlador decide quarentenar a identidade 2:

```bash
python3 control_plane.py quarantine --identity-id 2
# internamente: register_write quarantine_state 2 1
```

A partir desse momento, **todos os pacotes** dessa identidade vão para VLAN 999,
sem nenhuma mensagem adicional do controlador. Para liberar:

```bash
python3 control_plane.py release --identity-id 2
# internamente: register_write quarantine_state 2 0
```

### 8.2 O loop watch

O subcomando `watch` do `control_plane.py` é um daemon que:
1. Periodicamente lê os registradores de features (`read-features`)
2. Detecta desvios do perfil declarado (ex.: IoT com fan-out > 5)
3. Chama `quarantine` se necessário

```python
while True:
    features = read_all_features()
    for identity in features:
        if identity.class == 'iot' and identity.fanout > THRESHOLD_IOT_FANOUT:
            quarantine(identity.id)
            log(f"QUARANTINE id={identity.id} :: iot fanout {identity.fanout} > {THRESHOLD_IOT_FANOUT}")
    time.sleep(WATCH_INTERVAL)
```

### 8.3 Comparação com RADIUS CoA — Experimento E3

O experimento E3 mede a latência entre o início de um flood (comportamento anômalo)
e o primeiro pacote bloqueado:

```
Sem quarentena autônoma (RADIUS CoA):
  Anomalia detectada → mensagem ao RADIUS → CoA ao switch → regra instalada
  Latência: 50 ms a 500 ms (rede, processamento, round trip)

Com quarentena autônoma (Estágio C):
  Anomalia detectada → register_write (uma chamada Thrift) → próximo pacote bloqueado
  Latência: < 5 ms (local, sem rede)
```

Isso é relevante para ataques de curta duração (DDoS em rajadas, port scans rápidos)
onde milissegundos importam.

### 8.4 Limitação e extensão proposta

O **watch loop** ainda reside no controlador (software). Uma extensão natural —
citada nas limitações do projeto — seria mover a comparação de threshold diretamente
para o plano de dados P4:

```p4
// Proposta: comparar cnt_fanout com threshold no plano de dados
if (fanout > threshold_register[meta.identity_id]) {
    quarantine_state.write(meta.identity_id, 1);
}
```

Isso eliminaria completamente o round trip ao controlador para a reação, tornando
a latência estritamente limitada pelo tempo de processamento do pacote que ultrapassou
o threshold.

### Glossário do Capítulo 8

| Sigla/Termo | Significado |
|---|---|
| CoA | Change of Authorization (RFC 5176) |
| DDoS | Distributed Denial of Service |
| threshold | limiar de decisão |
| round trip | ida e volta de mensagem |

---

## Capítulo 9 — Pipeline de Admissão de Dispositivos

### 9.1 O problema da primeira conexão

Os Estágios A, B e C pressupõem que o dispositivo já está enrollado — já tem um
token instalado no switch. Mas como um dispositivo chega a esse estado pela
primeira vez?

Em ambientes controlados (laboratório, rede corporativa pequena), o administrador
pode executar `control_plane.py enroll` manualmente. Em redes maiores, é necessário
automação. O projeto implementa dois daemons:

### 9.2 device_registry.py — Pré-cadastro

O `device_registry.py` mantém um banco SQLite (`device_registry.db`) onde o
administrador registra dispositivos **antes** de conectá-los:

```bash
# Adicionar um dispositivo
python3 device_registry.py add \
    --mac aa:bb:cc:dd:ee:ff \
    --name "Laptop da Alice" \
    --class pc \
    --owner alice@empresa.com \
    --department TI \
    --expires-days 365

# Listar todos os dispositivos
python3 device_registry.py list

# Consultar um MAC
python3 device_registry.py lookup --mac aa:bb:cc:dd:ee:ff

# Desativar (dispositivo vai para quarentena)
python3 device_registry.py remove --mac aa:bb:cc:dd:ee:ff

# Auditoria
python3 device_registry.py audit --limit 100
```

O banco tem dois campos especiais:
- **`bypass_mode`:** se `1`, o dispositivo é de infraestrutura e não usa identity shim
- **`expires_at`:** timestamp Unix; após essa data, `is_valid()` retorna False

### 9.3 registrar.py — Auto-enroll por MAC

O `registrar.py` é o daemon mais simples: ele escuta todas as interfaces do switch
e, ao ver um MAC novo, consulta o registry:

```
Novo MAC detectado
    │
    ├── não está no registry? → log "DESCONHECIDO" → quarentena mantida
    ├── expirado ou inativo?  → log "NEGADO"        → quarentena mantida
    └── válido?               → control_plane.enroll() → VLAN correta ativada
```

A segurança desse modelo depende inteiramente do pré-cadastro: um dispositivo não
cadastrado nunca sai da quarentena, mesmo com MAC válido.

### 9.4 admission.py — Fingerprinting + ML

O `admission.py` é mais sofisticado e necessário quando dispositivos de
infraestrutura (APs, câmeras) chegam sem pré-cadastro. O pipeline tem 4 fases:

**Fase 1 — Detecção**  
Um `AsyncSniffer` do Scapy monitora as interfaces. Novo MAC não-broadcast → inicia
coleta de fingerprint.

**Fase 2 — Fingerprinting passivo (8 segundos)**

| Sinal | O que revela |
|---|---|
| Opções DHCP (Option 55) | SO, firmware (Linux, Windows, Cisco IOS) |
| Vendor class (Option 60) | fabricante declarado (ex.: "Cisco AP", "AXIS camera") |
| Hostname DHCP (Option 12) | nome configurado no dispositivo |
| ARP | IP do dispositivo (sem precisar de DHCP) |
| mDNS `_ipp._tcp` | impressora |
| mDNS `_airport._tcp` | AP Apple |
| LLDP presente | equipamento enterprise (switch, AP, câmera IP) |
| TTL inicial | Windows=128, Linux/Android=64, Cisco/network=255 |
| TCP window size | SO e versão do kernel |

**Fase 3 — Probe HTTP ativo**  
Após o período de coleta, tenta GET / nas portas 80, 8080, 443, 8443. O banner
HTTP (campo `Server:`) identifica muitos dispositivos (ex.: `lighttpd/1.4.53` em
câmeras Hikvision, `Boa/0.94` em roteadores domésticos).

**Fase 4 — Classificação e decisão**

```
Vetor de features → RandomForestClassifier → classe predita + confiança
        │
        ├── device_registry.db → classe esperada
        │
        └── Lógica de decisão:
            ├── registry OK + ML concorda → admit (VLAN final)
            ├── registry OK + ML discorda com alta confiança → hold (possível MAC spoof)
            ├── registry OK + ML incerto → confia no registry → admit
            ├── não cadastrado + ML confiante em classe bypass → admit automaticamente
            └── não cadastrado + ML incerto → reject (VLAN 999)
```

### 9.5 VLAN de staging (200)

Dispositivos desconhecidos (sem shim, sem registro no `mac_bypass`) recebem a
ação `set_staging_vlan()` no P4: são colocados na VLAN 200. Nessa VLAN:
- Apenas o servidor de admissão está acessível
- O dispositivo pode realizar DHCP e mDNS normalmente (sinais coletados)
- Não tem acesso à rede de produção

Após a decisão do `admission.py`, o dispositivo é enrollado e movido para a VLAN
correta (via `_partial_sync`) ou mantido na quarentena.

### 9.6 O vetor de features do RandomForest

```python
features = [
    dhcp_param_count,    # quantidade de opções DHCP solicitadas
    kw_ap,               # palavras-chave de AP no vendor/hostname
    kw_camera,           # palavras-chave de câmera
    kw_printer,          # palavras-chave de impressora
    kw_iot,              # palavras-chave de IoT
    has_lldp,            # enviou LLDP?
    mdns_ipp,            # anunciou _ipp ou _print?
    mdns_airport,        # anunciou _airport?
    mdns_http,           # anunciou _http ou _https?
    http_reachable,      # respondeu HTTP?
    http_200,            # retornou status 200?
    ttl_cat,             # categoria de TTL (0=desconhecido, 1=≤64, 2=≤128, 3=255)
    win_cat,             # categoria de TCP window (0=desconhecido, 1=pequena, 2=média, 3=grande)
]
```

Esse vetor é passado ao `RandomForestClassifier` treinado em dados sintéticos com
600 amostras (150 APs, 80 câmeras, 80 impressoras, 100 IoTs, 120 PCs).

### Glossário do Capítulo 9

| Sigla/Termo | Significado |
|---|---|
| SQLite | banco de dados relacional embarcado, baseado em arquivo |
| DHCP Option 55 | parameter request list — lista de opções que o cliente solicita |
| fingerprinting | identificação de dispositivo por características passivas |
| banner grabbing | coleta do cabeçalho Server de servidores HTTP |
| staging VLAN | VLAN de quarentena temporária para novos dispositivos |
| RandomForest | ensemble de árvores de decisão com votação por maioria |

---

## Capítulo 10 — Trabalhos Relacionados

Este capítulo revisa os seis trabalhos que formam a base bibliográfica do projeto,
situando cada um na arquitetura apresentada.

### 10.1 P4-MACsec — Hauser et al. (IEEE Access, 2020)

**Contribuição:** primeira implementação completa de MACsec (IEEE 802.1AE) em P4_16
para BMv2 e Tofino. Demonstra que AES-GCM-128 pode ser descarregado para o plano
de dados usando externs de hardware (no Tofino) ou externs de software (no BMv2).

**Relação com este projeto:** prova que operações criptográficas simétricas são
viáveis no plano de dados. A limitação de HMAC (computado no controlador aqui) é
uma lacuna direta em relação ao que P4-MACsec estabelece para cifras de bloco.
Uma extensão natural seria implementar HMAC-SHA256 como extern BMv2 (factível, como
discutido na limitação 1 do projeto).

**Conceitos-chave:** MACsec, AES-GCM, extern P4, SAK (Secure Association Key),
replay protection com PN (Packet Number).

### 10.2 P4sec — Hauser et al. (IEEE Access, 2023)

**Contribuição:** framework unificado implementando 802.1X, MACsec e IPsec em P4.
O foco é mostrar que toda a pilha de segurança de rede pode ser programada em P4,
desde a autenticação de borda até o túnel criptografado.

**Relação com este projeto:** o Estágio A deste laboratório implementa um
mecanismo de identidade alternativo ao 802.1X — sem agente de software no
dispositivo, sem servidor RADIUS. A comparação de latência com CoA (experimento E3)
é diretamente relevante ao framework P4sec.

**Conceitos-chave:** 802.1X em P4, EAP offloading, pipeline de segurança
integrada.

### 10.3 Poise — Kang et al. (USENIX Security, 2020)

**Contribuição:** sistema de controle de acesso BYOD (*Bring Your Own Device*)
sensível ao contexto, implementado em P4. A ideia central é que a política de
acesso de um dispositivo deve depender não só de *quem* ele é, mas de *o que está
fazendo* (contexto comportamental). O plano de dados P4 coleta features e aplica
políticas por contexto sem intervenção do controlador por pacote.

**Relação com este projeto:** o Estágio B é diretamente inspirado na premissa do
Poise. A diferença está na abordagem: Poise usa policies declarativas baseadas em
contexto; este projeto usa uma árvore de decisão compilada do scikit-learn.
Combinar as duas abordagens (tree-compiled policies + context engine) é uma
direção de pesquisa aberta.

**Conceitos-chave:** BYOD, context-aware access control, P4 register polling,
policy enforcement in data plane.

### 10.4 P4Ward — Fink et al. (IEEE LCN, 2025)

**Contribuição:** implementação de controle de acesso baseado em **MUD** (Manufacturer
Usage Description, RFC 8520) em P4. MUD é um padrão IETF que permite que
fabricantes de IoT descrevam, em um arquivo JSON, com quais serviços e IPs seus
dispositivos precisam se comunicar. P4Ward compila essas descrições em tabelas P4
que impõem a política no plano de dados.

**Relação com este projeto:** P4Ward resolve o "o que o dispositivo deve fazer"
usando a descrição do fabricante; este projeto resolve "o que o dispositivo está
fazendo" usando contadores em tempo real. Os dois são complementares: MUD define
a política de referência; o Estágio B detecta quando o comportamento diverge.

**Conceitos-chave:** MUD (RFC 8520), IoT access control, P4 table compilation,
allowlist/denylist dinâmica.

### 10.5 Planter / IIsy / pForest — Zheng et al.

**Planter** (2021) é um framework que compila automaticamente modelos sklearn
(Decision Tree, Random Forest, SVM linear) para tabelas P4. Dado um modelo treinado
em Python, gera código P4_16 correspondente.

**IIsy** (2022) estende o trabalho para múltiplos alvos (BMv2, Tofino, SmartNIC) e
adiciona suporte a feature hashing para compressão de tabelas.

**pForest** (2022) foca em Random Forests: compila cada árvore em tabelas P4
paralelas e combina os votos em uma tabela de agregação.

**Relação com este projeto:** o mecanismo de compilação da árvore em `control_plane.py`
replica manualmente o que o Planter faz automaticamente. Uma melhoria imediata seria
substituir o compilador manual pelo Planter, habilitando modelos mais complexos
(Random Forest com 10+ árvores) sem engenharia adicional.

**Conceitos-chave:** AutoML para P4, feature hashing, in-network ML inference,
table compression.

### 10.6 Survey de Mazloum et al. (Computer Networks, 2022)

**Contribuição:** revisão sistemática de aplicações de segurança em P4 cobrindo
~80 trabalhos. Categoriza as contribuições em: detecção de intrusão, controle de
acesso, criptografia no plano de dados, mitigação de DDoS, e anonimização.

**Posicionamento deste projeto:** segundo a taxonomia de Mazloum et al., este
laboratório contribui em **três** categorias simultaneamente:
1. Controle de acesso baseado em identidade criptográfica (Estágio A)
2. Classificação comportamental em tempo real (Estágio B)
3. Reação autônoma sem controlador (Estágio C)

A combinação das três em um único pipeline P4_16 não foi identificada como
trabalho anterior no survey — o que sustenta a novidade da pesquisa.

---

## Capítulo 11 — Sugestões de Pesquisa: Teses e Dissertações

Este capítulo transforma as lacunas identificadas ao longo do guia em propostas
de pesquisa estruturadas, indicando nível adequado (IC = Iniciação Científica,
M = Mestrado, D = Doutorado), ferramentas e possíveis veículos de publicação.

---

### P1 — HMAC como extern BMv2 para verificação no plano de dados

**Lacuna:** o HMAC é computado no controlador e instalado como entrada de tabela.
O plano de dados só verifica por correspondência exata. Se o controlador for
comprometido, tokens forjados podem ser instalados.

**Proposta:** implementar HMAC-SHA256 como extern nativo do BMv2 (em C++), de
forma que o próprio switch verifique o token a cada pacote, sem depender do
controlador para a computação.

**Metodologia:**
1. Implementar o extern seguindo a API de externs do BMv2 (bm::ExternType)
2. Medir overhead de latência (ns/pacote) no simple_switch
3. Avaliar portabilidade conceitual para Tofino (via extern de hardware AES)

**Nível:** Mestrado  
**Publicação sugerida:** IEEE/ACM SOSR (Symposium on SDN Research), IEEE LCN  
**Ferramentas:** BMv2 source (C++14), OpenSSL, p4c, Mininet

---

### P2 — Anti-replay por pacote com janela deslizante em P4

**Lacuna:** a proteção anti-replay atual usa apenas epoch (granularidade de minutos
a horas). Dentro do mesmo epoch, qualquer pacote capturado pode ser repetido.

**Proposta:** implementar um mecanismo de **janela deslizante** por identidade,
similar ao usado em IPsec (RFC 6479). Cada identidade mantém um registrador de
número de sequência e um bitmap dos últimos N pacotes aceitos.

**Desafios em P4:**
- Operações atômicas em registradores (resolvido no BMv2; complexo em hardware)
- Memória: N bits × MAX_IDENTITIES registradores
- Sincronização após perda de pacote ou reordenação

**Nível:** Mestrado  
**Publicação sugerida:** IEEE Transactions on Network and Service Management  
**Ferramentas:** P4_16, v1model registers, experimentos de injeção de replay

---

### P3 — Quarentena autônoma no plano de dados (sem round trip ao controlador)

**Lacuna (Limitação 5 do projeto):** o loop `watch` detecta anomalias no controlador
e depois escreve no registrador `quarantine_state`. O round trip (polling +
detecção + escrita Thrift) introduz latência de segundos.

**Proposta:** mover a comparação de threshold diretamente para o pipeline P4:

```p4
if (cnt_fanout[meta.identity_id] > threshold_register[meta.identity_id]) {
    quarantine_state.write(meta.identity_id, 1);
    // notifica controlador via clone/digest para logging
}
```

**Questões de pesquisa:**
- Como configurar thresholds por classe de dispositivo de forma adaptativa?
- Qual o trade-off entre falsos positivos e latência de reação?
- Como integrar com o controlador para logging sem criar gargalo?

**Nível:** Mestrado/Doutorado  
**Publicação sugerida:** IEEE INFOCOM, USENIX NSDI  
**Ferramentas:** P4 digest/clone primitives, BMv2, experimentos E3 estendidos

---

### P4 — Continuidade de identidade em topologias multi-switch

**Lacuna (Limitação 6):** o identity shim funciona dentro de um único switch. Em
redes com múltiplos switches (infraestrutura real), o shim precisa sobreviver ao
trunking entre switches, e cada switch precisa verificar o token com a mesma
master_key.

**Proposta:** arquitetura de **federação de identidade multi-switch**:
1. Um controlador central distribui a master_key para todos os switches via canal
   seguro (TLS + P4Runtime)
2. O shim é preservado em troncos inter-switch (sem decapsulaçào/reencapsulação)
3. Cada switch verifica o token de forma independente

**Questões de pesquisa:**
- Como distribuir a chave sem expô-la em memória de switches não-confiáveis?
- O que acontece quando a chave precisa ser rotacionada em múltiplos switches
  simultaneamente? (problema de consistência distribuída)

**Nível:** Doutorado  
**Publicação sugerida:** IEEE/ACM Transactions on Networking, IEEE S&P  
**Ferramentas:** P4Runtime (gRPC), Mininet multi-switch, protocolo de acordo de chave

---

### P5 — MUD + Estágio B: política declarativa + detecção comportamental

**Lacuna:** P4Ward (MUD em P4) define a política de referência mas não detecta
desvios em tempo real. O Estágio B detecta desvios mas não tem uma definição
formal de política por dispositivo.

**Proposta:** combinar os dois:
1. Arquivo MUD do fabricante → política de referência (quais IPs/portas são permitidos)
2. Estágio B → desvio comportamental (quantos SYNs, fan-out)
3. Plano de dados: verifica MUD **e** monitora contadores
4. Se comportamento diverge do MUD → quarentena autônoma (Estágio C)

**Contribuição esperada:** pipeline P4 que integra conformidade com política
estática (MUD) e detecção comportamental dinâmica em um único plano de dados.

**Nível:** Doutorado  
**Publicação sugerida:** IEEE/ACM IMC, ACM CCS  
**Ferramentas:** RFC 8520 parser Python, P4Ward codebase, este projeto

---

### P6 — RandomForest multi-árvore com Planter para fingerprinting em P4

**Lacuna:** o `admission.py` usa RandomForest no controlador (software). Para
ambientes de alta velocidade, seria desejável rodar a inferência diretamente no
switch.

**Proposta:** usar o framework **Planter** (Zheng et al.) para compilar o
RandomForest de fingerprinting (13 features, 5 classes) em tabelas P4. Comparar:
1. Acurácia: RF em Python vs. RF compilado em P4 (possível perda por quantização)
2. Latência de decisão: Python (ms) vs. P4 in-network (µs)
3. Taxa de throughput suportada

**Desafio:** as features do `admission.py` são coletadas ao longo de 8 segundos
(passivo + ativo). Uma versão P4 precisaria de uma abordagem incremental em registradores.

**Nível:** Mestrado  
**Publicação sugerida:** IEEE GLOBECOM, IEEE LCN  
**Ferramentas:** Planter framework, P4_16, BMv2, dataset de fingerprints reais

---

### P7 — Dataset real de fingerprints para treinamento do admission.py

**Lacuna (Limitação 7):** o RandomForest do `admission.py` é treinado em dados
sintéticos (vetores construídos manualmente). Em produção, dispositivos reais
têm comportamento mais ruidoso e variado.

**Proposta:** construir um **dataset real** de fingerprints capturados em ambiente
controlado:
1. Coletar tráfego de ≥ 20 dispositivos de cada classe (PCs, IoTs, impressoras,
   APs, câmeras)
2. Rotular manualmente cada dispositivo
3. Extrair o vetor de 13 features do `admission.py`
4. Treinar e avaliar RF, Gradient Boosting, e SVM com validação cruzada
5. Quantificar o impacto de features ausentes (dispositivo sem DHCP, sem mDNS)

**Contribuição:** dataset público + benchmark de classificadores para fingerprinting
passivo de dispositivos em redes IEEE 802.3.

**Nível:** IC/Mestrado  
**Publicação sugerida:** IEEE NetSoft, SBRC (Simpósio Brasileiro de Redes)  
**Ferramentas:** Scapy, scikit-learn, pandas, Wireshark/tcpdump

---

### P8 — Avaliação de portabilidade para Tofino e comparação de desempenho

**Lacuna:** todo o desenvolvimento usa BMv2, que não é representativo de hardware
real em termos de desempenho e restrições de memória.

**Proposta:** portar o pipeline `colorless.p4` para a arquitetura **TNA** (Tofino
Native Architecture) e medir:
1. Throughput máximo (Mpps) em Tofino vs. BMv2
2. Latência de processamento por pacote
3. Impacto do Bloom filter no uso de SRAM do Tofino
4. Limitações de TNA que exigem refatoração do P4

**Restrições conhecidas de TNA:**
- Sem `range` match nativo (simular com ternary ou multiplas entradas exact)
- Externs diferentes para registradores
- Acesso a registradores mais restrito (stateful ALU)

**Nível:** Doutorado  
**Publicação sugerida:** IEEE/ACM SOSR, USENIX NSDI  
**Ferramentas:** Intel Tofino SDK, p4i (IDE Tofino), laboratório de hardware

---

### P9 — Extensão para redes sem fio (Wi-Fi) com 802.11r/802.11i

**Lacuna:** o pipeline assume conectividade cabeada. Em redes Wi-Fi, a mobilidade
(roaming entre APs) e a troca de chaves 802.11i (4-way handshake WPA2/WPA3)
interagem com o mecanismo de identity shim de formas não endereçadas.

**Proposta:**
1. Modelar como o identity shim se comporta quando um cliente Wi-Fi faz roaming
   (muda de AP, obtém novo IP)
2. Investigar se o epoch pode ser sincronizado com a troca de PTK (Pairwise
   Transient Key) do 802.11i
3. Implementar em Mininet-WiFi

**Questões de pesquisa:**
- O epoch compartilhado entre múltiplos APs introduz janela de replay?
- Como coordenar a rotação de epoch com o handshake WPA2 sem interrupção de serviço?

**Nível:** Doutorado  
**Publicação sugerida:** IEEE INFOCOM, IEEE Transactions on Wireless Communications  
**Ferramentas:** Mininet-WiFi, hostapd, P4 para APs virtuais

---

### P10 — Integração com SIEM e análise forense de quarentenas

**Lacuna:** o projeto produz logs locais (stdout + audit_log do device_registry),
mas não integra com sistemas de gerenciamento de eventos de segurança (SIEM).

**Proposta:** construir um pipeline de telemetria:
1. O controlador exporta eventos de quarentena, anomalias e admissões em formato
   **OpenTelemetry** ou **syslog estruturado**
2. Integração com Elastic Stack (Elasticsearch + Kibana) ou Grafana
3. Dashboard em tempo real: identidades ativas, distribuição de classes, eventos
   de quarentena, latência de admissão
4. Análise forense: correlação de eventos (quando h2 foi quarentenado, que tráfego
   estava gerando?)

**Contribuição:** prova de conceito de observabilidade end-to-end para redes
definidas por identidade.

**Nível:** IC/Mestrado  
**Publicação sugerida:** SBRC, IEEE NetSoft, SBSEG (Simpósio Brasileiro de Segurança)  
**Ferramentas:** OpenTelemetry SDK Python, Elastic Stack, Grafana, Prometheus

---

## Conclusão

Este guia percorreu, de forma progressiva, todas as camadas tecnológicas do
projeto *Identity-Defined Colorless Ports*:

- **Redes locais:** VLANs, MACs, protocolos de descoberta
- **SDN e P4:** separação de planos, pipeline match-action, registradores
- **Segurança aplicada:** HMAC, anti-replay por epoch, comparação com 802.1X e CoA
- **Machine Learning em redes:** árvores de decisão compiladas para P4, RandomForest
  para fingerprinting de dispositivos
- **Admissão automatizada:** pré-cadastro, auto-enroll por MAC, fingerprinting passivo/ativo

Os três estágios do pipeline (A: identidade criptográfica, B: classificação
comportamental, C: quarentena autônoma) não existem juntos na literatura existente
— conforme o survey de Mazloum et al. (2022) indica. Isso posiciona o projeto como
ponto de partida para múltiplas contribuições acadêmicas.

As dez sugestões de pesquisa do Capítulo 11 cobrem um espectro de complexidade:
das mais acessíveis (P7 — dataset de fingerprints, P10 — integração com SIEM) às
mais avançadas (P4 — federação multi-switch, P8 — portagem Tofino, P9 — extensão
Wi-Fi). Qualquer uma delas, desenvolvida com rigor experimental e comparação com a
literatura, tem potencial para gerar publicações em conferências e periódicos
nacionais e internacionais de redes de computadores e segurança.

---

## Referências

1. Hauser, F. et al. **P4-MACsec: Dynamic Topology Monitoring and Encryption in
   P4-Based SDN**. IEEE Access, 2020.

2. Hauser, F. et al. **P4sec: Automated Enablement of 802.1X, MACsec and IPsec
   Protection in P4-Based SDN Networks**. IEEE Access, 2023.

3. Kang, N. et al. **Poise: Balancing User Privacy and Usefulness of Wearable
   IoT Applications in Wireless Networks**. USENIX Security Symposium, 2020.

4. Fink, I. et al. **P4Ward: Using P4 to Implement MUD-Based Network Access
   Control for IoT Devices**. IEEE LCN, 2025.

5. Zheng, R. et al. **Planter: Seeding Trees within Switches**. ACM SIGCOMM
   Workshop on Secure Programmable Network Infrastructure (SPIN), 2021.

6. Zheng, R. et al. **IIsy: Practical In-Network Classification**. arXiv, 2022.

7. Zheng, R. et al. **pForest: In-Network Inference with Random Forests**.
   arXiv, 2022.

8. Mazloum, T. et al. **A Survey on P4 Security Applications**. Computer
   Networks, Elsevier, 2022.

9. Bosshart, P. et al. **P4: Programming Protocol-Independent Packet Processors**.
   ACM SIGCOMM Computer Communication Review, 2014.

10. McKeown, N. et al. **OpenFlow: Enabling Innovation in Campus Networks**.
    ACM SIGCOMM Computer Communication Review, 2008.

11. IEEE Std 802.1Q. **Bridges and Bridged Networks** (VLANs). IEEE, 2022.

12. IEEE Std 802.1X. **Port-Based Network Access Control**. IEEE, 2020.

13. IEEE Std 802.1AE. **MAC Security (MACsec)**. IEEE, 2018.

14. RFC 2865. **Remote Authentication Dial In User Service (RADIUS)**. IETF, 2000.

15. RFC 5176. **Dynamic Authorization Extensions to RADIUS**. IETF, 2008.

16. RFC 8520. **Manufacturer Usage Description Specification (MUD)**. IETF, 2019.

17. Kreibich, C.; Crowcroft, J. **Honeycomb: Creating Intrusion Detection
    Signatures Using Honeypots**. ACM SIGCOMM, 2004.

---

*Documento gerado em maio de 2026. Versão 1.0.*
