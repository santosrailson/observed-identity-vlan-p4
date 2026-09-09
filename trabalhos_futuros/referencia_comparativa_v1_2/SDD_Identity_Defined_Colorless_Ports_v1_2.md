# SDD — Software Design Document
## Testbed Comparativo de Segmentação em Mudança de Porta: VLAN Estática vs. 802.1X/RADIUS vs. Segmentação de VLANs por Identidade Criptográfica em Plano de Dados P4

| Campo | Valor |
|---|---|
| **Projeto** | Segmentação de VLANs por Identidade Criptográfica em Plano de Dados P4 — dissertação |
| **Autor** | Railson dos Santos Silva — IFPB |
| **Versão** | **1.2 — extensão C3-agentless zero-touch — Agosto de 2026** |
| **Tipo de documento** | SDD (Software Design Document) — especificação do sistema de experimentação |
| **Documentos relacionados** | `conversa_completa.md`; `Validação e Material de Estudo — Identity-Defined Colorless Ports.md` |
| **Status** | **Aprovado para implementação de PoCs; matriz experimental final condicionada aos pilotos e critérios deste SDD** |

> **Nota de nomenclatura:** este é o nome editorial adotado pelo repositório. Os
> identificadores técnicos `C3-v0`/`C3-v1`, caminhos legados e nomes de arquivos
> P4 permanecem estáveis para preservar a reprodução dos experimentos.

---

# 0. Registro de revisões

## 0.1 v1.1 — Revisão metodológica e de segurança

Esta versão preservou a proposta central da v1.0, porém corrigiu pontos que poderiam comprometer a validade científica ou a segurança do experimento.

Principais mudanças:

1. A métrica primária passou de `T_vlan_ok` para **`T_segment_ok`**, pois a propriedade estudada é a recuperação do **segmento lógico correto**, embora a implementação use VLANs.
2. O **C1** deixou de usar atraso humano simulado como resultado principal. A falha funcional após a mobilidade é medida separadamente; recuperação por operador tornou-se experimento secundário.
3. O **C2** foi fortalecido com **PEAP/MSCHAPv2, EAP-TLS full, EAP-TLS resumed e MAB**, evitando comparação contra um único baseline 802.1X.
4. O **C3** foi dividido em:
   - `C3-v0`: capability/token reutilizável, mantido apenas como ablação de desempenho e demonstração de replay;
   - `C3-v1`: mecanismo principal, com **reattach criptográfico leve, challenge-response e sessão vinculada à porta atual**, reduzindo replay.
5. A expressão “sem supplicant” foi substituída por **“sem supplicant IEEE 802.1X”**; na versão C3-v1 então especificada, C3 continuava exigindo agente no endpoint ou `identity-adapter` para dispositivos legados.
6. O controlador do C3 passou a usar **P4Runtime + `simple_switch_grpc`** como caminho principal; Thrift ficou fora do núcleo do experimento.
7. O plano de timestamps foi corrigido: `tcpdump` permanece como trilha de auditoria, mas **T0 e T2 são registrados no host em domínio monotônico compatível**.
8. A análise estatística passou a usar **blocos randomizados/pareados**, piloto para dimensionamento de `n` e análise de equivalência quando necessário.
9. A matriz completa não deve ser executada antes de estabilizar protocolo, instrumentação e baselines nos PoCs.

## 0.2 v1.2 — Polimento de especificação técnica

Esta versão não altera o desenho experimental da v1.1. Ela fecha lacunas de especificação que, se deixadas em aberto até a implementação, gerariam ambiguidade de engenharia ou risco de retrabalho. Mudanças:

1. **Criptografia e sessão (5.4/5.7):** especificados algoritmo, tamanhos de nonce/session_id, janela de cache anti-replay e política de expiração — antes implícitos.
2. **Gestão de chaves (5.7-A, nova):** adicionada especificação de provisionamento, armazenamento e rotação de `Kd`, ausente na v1.1.
3. **Calibração de clock (6.2-A, nova):** adicionado procedimento de correlação entre o domínio de timestamp do BMv2 (`ingress_global_timestamp`) e o `CLOCK_MONOTONIC` do host — sem isso, `T_install` não é comparável entre C2 e C3.
4. **Decomposição de `T_install` (5.5, 8.2):** dividido em `T_crypto_verify` e `T_p4runtime_install` para permitir diagnosticar se o custo está na verificação da prova ou na programação do data plane.
5. **Debounce de link (6.1):** adicionado valor de referência para evitar que flapping de enlace gere múltiplos T0 espúrios.
6. **Fidelidade do C2 (4.3):** adicionados os atributos RADIUS exatos (`Tunnel-Type`, `Tunnel-Medium-Type`, `Tunnel-Private-Group-Id`) que a implementação deve emitir, alinhando com RFC 2868/3580.
7. **Resiliência do controlador durante a coleta (14, nova linha):** adicionado risco e mitigação para falha do processo controlador no meio de um bloco.
8. **`identity-adapter` como TCB (14, nova linha):** adicionado como risco explícito, já que a seção 5.8 o declara parte da TCB mas a matriz de riscos da v1.1 não o listava.
9. **Reprodutibilidade (7, Apêndice B):** adicionados `p4_program_hash` e `controller_git_hash` ao schema, fechando a exigência do item B.4 de forma verificável.
10. **Rigor estatístico (11.2):** explicitados nível de significância, número de comparações planejadas e métrica de tamanho de efeito.
11. **Definição operacional de bloco (9.5):** esclarecido que o mesmo conjunto de dispositivos é reutilizado dentro de um bloco, variando apenas a ordem dos mecanismos.
12. **Convenção de nomenclatura de figuras (12):** adicionada para que `make_figures.py` produza saídas rastreáveis por RQ/experimento.

Nenhuma hipótese, métrica primária ou critério de aceitação da v1.1 foi removido ou enfraquecido nesta revisão.

## 0.3 Extensão implementada — C3-agentless zero-touch

Sem substituir a contribuição criptográfica C3-v1, a implementação adiciona
`C3-agentless` como variante de compatibilidade para endpoints fechados ou sem
possibilidade de armazenar uma credencial. A extensão é deliberadamente
separada da segurança criptográfica:

1. O `fingerprint_tag` canônico fica apenas no inventário do controlador. Ele
   é `HMAC(K_servidor, record_uuid_privado)` atribuído no enrollment; o endpoint
   não recebe `device_id`, `fingerprint_tag`, `Kd`, agente nem adaptador.
2. A decisão combina MAC, fingerprint DHCP quando observado,
   fabricante/OUI e padrão de tráfego. Ela é uma classificação de risco, não
   prova de posse de segredo.
3. O P4 recebe somente uma lease efêmera
   `{ingress_port, source_mac} -> VLAN/egress`; o `default_action` é `drop`.
4. Duas portas simultâneas que resolvem para o mesmo `fingerprint_tag`, ou o
   mesmo MAC ativo em duas portas, removem as leases afetadas, geram alerta com
   as portas, horários e conexão mais antiga, e exigem revisão humana.
5. O inventário SQLite privado da controladora guarda perfis aprovados,
   conflitos e histórico seletivo de mudança de porta/colisão de tag/MAC;
   JSONL é somente export opcional. Não registra conexões normais nem os sinais
   brutos de fingerprint no histórico.
6. O clone sequencial após link-down é mantido como risco residual medido; ele
   não é reportado como equivalência de segurança a C3-v1.

---

# 1. Propósito, escopo e perguntas de pesquisa

## 1.1 Propósito

Este SDD especifica o sistema experimental destinado a avaliar se uma identidade de dispositivo independente da porta física pode determinar, de forma segura e mensurável, a segmentação L2 em um data plane programável.

A comparação usa três famílias arquiteturais:

- **C1 — VLAN estática por porta:** a política de segmentação está associada à porta física.
- **C2 — 802.1X/RADIUS com atribuição dinâmica de VLAN:** a política é associada à sessão autenticada e retornada pelo servidor RADIUS.
- **C3 — Segmentação de VLANs por Identidade Criptográfica em Plano de Dados P4:** `C3-v1` associa a política à identidade lógica provada por HMAC; a variante `C3-agentless` associa uma decisão de risco a um `fingerprint_tag` HMAC mantido só no controlador. Em ambos, o switch P4 aplica a segmentação e mantém a porta sem VLAN produtiva fixa.

O objetivo **não** é provar que P4/BMv2 opera em line rate. BMv2 é usado para validar funcionamento, latência de admissão/reattach, segurança do protocolo e reprodutibilidade.

## 1.2 Perguntas de pesquisa

> **RQ1 — Desempenho:** qual é o tempo entre o *link-up* em uma nova porta e o primeiro pacote permitido no segmento lógico correto em cada mecanismo automático de admissão?

> **RQ2 — Mobilidade:** em que medida cada arquitetura preserva a política lógica do dispositivo quando o ponto físico de conexão muda?

> **RQ3 — Segurança:** qual é o custo de impedir falsificação, replay e clonagem de identidade no C3 sem repetir um handshake completo 802.1X/RADIUS?

## 1.3 Hipóteses

- **H1:** `C3-v1` apresenta menor mediana e P95 de `T_segment_ok` que **EAP-TLS resumed**, nas condições do testbed.
- **H2:** o *slow path* de `C3-v1` permanece competitivo com autenticação 802.1X completa (PEAP e/ou EAP-TLS full), considerando latência e mensagens de controle.
- **H3:** no C1, mover um dispositivo para uma porta com PVID diferente de sua política resulta em **segmentação incorreta imediatamente após o link-up**, até intervenção administrativa.
- **H4:** `C3-v0` pode aceitar replay de uma capability capturada dentro da janela válida; `C3-v1` deve rejeitar esse replay sob o modelo de ameaça definido.
- **H5:** MAB admite um atacante que reproduz a identidade MAC autorizada, sob a configuração experimental escolhida, evidenciando que MAB não fornece prova criptográfica de posse.
- **H6:** sob os limiares de fingerprint congelados no piloto, `C3-agentless` pode reduzir mensagens de controle e manter segmentação correta após mobilidade em relação a C2/C3-v1, mas não iguala a resistência a clone de C3-v1.
- **H7:** quando o mesmo `fingerprint_tag` resolvido, ou o mesmo MAC, estiver ativo em duas portas, `C3-agentless` remove as leases afetadas e entrega ao operador as portas conflitantes, os horários e a conexão mais antiga.

As hipóteses são falsificáveis. Não se assume antecipadamente diferença de “duas ordens de magnitude”.

## 1.4 Fora de escopo

Ficam fora do núcleo desta dissertação:

- federação multi-switch/VXLAN;
- eleição distribuída de controlador;
- 2PC de epoch;
- ML in-network / Random Forest;
- portagem definitiva para ASIC P4/Tofino;
- verificação formal completa do protocolo.

Esses itens permanecem como extensões de doutorado ou trabalhos futuros.

## 1.5 Plataforma

O testbed usa:

- Linux;
- Docker;
- Containerlab;
- namespaces, `veth` e Linux bridge;
- FreeRADIUS;
- `hostapd`/`wpa_supplicant` para o C2;
- `p4c`, BMv2 e `simple_switch_grpc` para o C3;
- P4Runtime para controle do C3;
- `tc netem` para variação controlada de latência;
- PCAP como evidência de tráfego;
- registrador host-side monotônico para timestamps críticos.

O Containerlab fornece topologias declarativas e reprodutíveis; a operação de mobilidade será realizada no kernel Linux e validada por eventos reais de link/carrier.

---

# 2. Arquitetura geral

## 2.1 Visão de alto nível

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│                              HOST LINUX                                     │
│                                                                             │
│ run_matrix.py                                                               │
│  ├─ randomiza blocos e cenários                                             │
│  ├─ chama mobility.py                                                       │
│  ├─ coleta JSONL/CSV                                                        │
│  └─ registra versão, seed e parâmetros                                      │
│                                                                             │
│ event_recorder/                                                             │
│  ├─ T0: evento de link/carrier observado no host                            │
│  ├─ T2: primeiro pacote correto observado em hook host-side                 │
│  └─ CLOCK_MONOTONIC / bpf_ktime_get_ns                                     │
│                                                                             │
│ pcap/                                                                       │
│  └─ tcpdump/tshark para auditoria, dissecação e reconstrução do experimento │
├──────────────────┬─────────────────────────────┬────────────────────────────┤
│ C1               │ C2                          │ C3                         │
│ Linux bridge     │ bridge + autenticador       │ BMv2 simple_switch_grpc    │
│ VLAN filtering   │ 802.1X + FreeRADIUS         │ + P4 pipeline             │
│                  │ PEAP / EAP-TLS / MAB        │ + P4Runtime controller    │
│                  │                             │ + identity client/adapter │
│                  │                             │   ou collector agentless  │
├──────────────────┴─────────────────────────────┴────────────────────────────┤
│ dev-pc | dev-iot | dev-prn | dev-evil                                      │
│ gw-vlan10 | gw-vlan20 | gw-vlan30 | gw-vlan200                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

## 2.2 Princípio de comparabilidade

Os cenários devem compartilhar, sempre que tecnicamente possível:

- os mesmos endpoints;
- os mesmos gateways;
- as mesmas sub-redes;
- o mesmo host físico;
- a mesma carga de fundo;
- o mesmo procedimento de mobilidade;
- a mesma definição semântica de sucesso;
- o mesmo mecanismo de medição;
- a mesma política de ARP/ND;
- IP estático no experimento principal.

Somente o mecanismo de admissão/segmentação deve variar.

## 2.3 Classes de dispositivo

| Classe | Política lógica | C1 | C2 | C3 |
|---|---:|---|---|---|
| PC corporativo | VLAN 10 | PVID de porta | PEAP ou EAP-TLS | `identity-client` C3-v1 ou fingerprint C3-agentless |
| IoT/câmera | VLAN 20 | PVID de porta | MAB ou EAP-TLS quando suportado | `identity-client`/`identity-adapter` C3-v1 ou agentless |
| Impressora | VLAN 30 | PVID de porta | MAB ou EAP-TLS quando suportado | `identity-adapter` C3-v1 ou agentless |
| Atacante | VLAN 200 | sem autorização | spoof/replay | forgery/replay/flood/fingerprint clone |

**Nota:** C3-v1 não exige supplicant IEEE 802.1X, mas exige software no endpoint ou um adaptador intermediário capaz de participar do protocolo de identidade. C3-agentless não exige esse armazenamento ou software, porém perde a prova criptográfica de posse e deve ser analisado separadamente.

## 2.4 VLANs

| VLAN | Finalidade | Gateway | Sub-rede |
|---|---|---|---|
| 10 | Corporativa | `gw-vlan10` | 10.10.10.0/24 |
| 20 | IoT | `gw-vlan20` | 10.10.20.0/24 |
| 30 | Impressoras | `gw-vlan30` | 10.10.30.0/24 |
| 200 | Quarentena/staging | `gw-vlan200` | 10.10.200.0/24 |

A VLAN 200 representa o estado sem autorização produtiva. Seu uso deve ser semanticamente equivalente nos cenários automáticos.

`VLAN 999` aparece apenas como recomendação local de quarentena/onboarding nas
pipelines C2 e C3-agentless. Ela não é uma VLAN produtiva nem possui gateway
neste SDD. No backend P4 atual, o pacote desconhecido fica em `default drop`;
se uma implantação optar por encaminhar onboarding em VLAN 999, ela deve
mapeá-la explicitamente para uma rede de staging equivalente à VLAN 200 e
documentar esse gateway antes da coleta.

---

# 3. Cenário 1 — VLAN estática por porta

## 3.1 Arquitetura

Um Linux bridge com `vlan_filtering 1` representa um switch convencional em que cada porta access possui PVID fixo.

```text
P1  access VLAN 10
P2  access VLAN 10
P3  access VLAN 20
P4  access VLAN 30
P5  access VLAN 200
P6  trunk 10,20,30,200
```

## 3.2 Resultado técnico primário

Se `dev-pc` (política VLAN 10) é movido de P1 para P3 (PVID 20), o C1 não executa um processo de descoberta de identidade: o quadro passa a ser tratado segundo a política da nova porta.

O resultado principal do C1 é, portanto:

```text
segment_correct_after_move = false
```

quando a nova porta possui política incompatível.

O C1 **não** deve ser misturado ao benchmark de latência automática como se possuísse um protocolo de admissão comparável.

## 3.3 Recuperação operacional — experimento secundário

Opcionalmente, mede-se `T_recovery_operator`:

```text
link-up
  ↓
segmentação incorreta
  ↓
ticket / detecção
  ↓
administrador identifica dispositivo
  ↓
PVID corrigido
  ↓
segmentação correta
```

Duas modalidades são aceitáveis:

1. **operador real**, seguindo procedimento padronizado;
2. **sensibilidade sintética**, com `D_op` explicitamente marcado como parâmetro hipotético.

Dados sintéticos de operador **não** podem ser apresentados como observação empírica de comportamento humano.

## 3.4 Variante de controle

Também será executada uma variante em que o dispositivo é movido para porta já configurada com sua VLAN correta. Essa variante demonstra que o problema do C1 é associação entre **porta e política**, não a mudança física em si.

## 3.5 Critério de sucesso

C1 é considerado corretamente implementado quando:

- quadros untagged são associados ao PVID esperado;
- mudança para porta incompatível produz segmentação incompatível;
- mudança para porta compatível preserva conectividade;
- nenhuma lógica automática de identidade interfere no resultado.

---

# 4. Cenário 2 — 802.1X/RADIUS e VLAN dinâmica

## 4.1 Objetivo

C2 representa a arquitetura em que a porta não possui VLAN produtiva fixa e a autorização é determinada por autenticação 802.1X/RADIUS, com VLAN atribuída por política.

A implementação containerizada é uma **emulação funcional de NAC**. Não deve ser descrita como reprodução exata de Cisco ISE, Aruba ClearPass ou Juniper Mist.

## 4.2 Subcenários

| Código | Mecanismo | Papel |
|---|---|---|
| `C2-PEAP` | PEAP/MSCHAPv2 | compatibilidade com o plano original |
| `C2-TLS-FULL` | EAP-TLS completo | baseline criptográfico forte |
| `C2-TLS-RESUME` | EAP-TLS com retomada de sessão | baseline competitivo de reconexão |
| `C2-MAB` | MAC Authentication Bypass | legado / dispositivo sem 802.1X |

Quando o stack efetivamente negociar TLS 1.3, isso deve ser registrado. Caso negocie outra versão, o resultado deve ser reportado exatamente como observado.

## 4.3 Componentes

| Papel | Componente |
|---|---|
| Autenticador | `hostapd` wired ou componente Linux equivalente |
| Servidor AAA/política | FreeRADIUS |
| Supplicant | `wpa_supplicant` |
| VLAN enforcement | bridge VLAN filtering + `radius_listener.py` ou integração equivalente |
| Certificados | CA privada de laboratório |
| Impairment | `tc netem` entre autenticador e RADIUS |

**Atributos RADIUS para VLAN dinâmica:** para que a emulação seja fiel ao mecanismo real usado por Cisco ISE/Aruba ClearPass/Juniper (citados na revisão de literatura do projeto), o `Access-Accept` do FreeRADIUS deve retornar o trio de atributos definido na RFC 2868 e usado conforme RFC 3580:

```text
Tunnel-Type            = VLAN (13)
Tunnel-Medium-Type      = IEEE-802 (6)
Tunnel-Private-Group-Id = <VLAN ID>
```

`radius_listener.py` deve consumir exatamente esses três atributos — não uma VLAN customizada fora do padrão — para que a comparação com C3 (onde a "VLAN" também é o mecanismo final de segmentação) seja sobre arquiteturas de autorização equivalentes em nível de enforcement, isolando a variável de interesse (como a identidade é estabelecida e propagada).

## 4.4 Fluxo geral

```text
T0   link-up
      ↓
EAPOL / autenticação
      ↓
RADIUS Access-Request / Access-Accept
      ↓
atributos de VLAN
      ↓
T1   política instalada na porta
      ↓
T2   primeiro pacote permitido no segmento correto
```

## 4.5 MAB

MAB será tratado como um subcenário próprio. O testbed deve registrar:

- tempo até início do MAB;
- timeout utilizado;
- Access-Request correspondente;
- VLAN atribuída;
- comportamento sob MAC clonado.

Não se deve afirmar que 3 s, 5 s ou 10 s são “valores típicos universais”. Eles são fatores experimentais.

## 4.6 Calibração de fidelidade

Antes da matriz final, deve-se tentar executar uma pequena submatriz em um switch físico com:

- wired 802.1X;
- RADIUS;
- VLAN dinâmica;
- EAP-TLS e/ou PEAP;
- MAB, se suportado.

Se isso não for possível, o SDD e a dissertação devem declarar explicitamente que o C2 é uma emulação funcional.

## 4.7 Latência do RADIUS

Serão avaliados, quando aplicável:

```text
0 ms
1 ms
5 ms
20 ms
```

de atraso adicional, via `tc netem`.

O objetivo é medir sensibilidade, não “prejudicar” o C2.

---

# 5. Cenário 3 — Segmentação de VLANs por Identidade Criptográfica em Plano de Dados P4

## 5.1 Princípio

No C3-v1, a política de segmentação é associada a um `device_id` lógico
provisionado no enrollment, e não ao MAC nem à porta. A variante C3-agentless
(5.2.2) usa MAC como um dos sinais de classificação e mantém o
`fingerprint_tag` somente no controlador; ela não transforma MAC em identidade
criptográfica.

```text
device_id  -> identidade lógica
MAC        -> contexto de enlace
Kd         -> segredo do dispositivo
policy     -> VLAN/segmento autorizado
```

No C3-v1, o MAC pode participar do contexto da prova, mas não deve ser a
identidade primária.

## 5.2 Componentes

- BMv2 `simple_switch_grpc`;
- pipeline P4;
- controlador Python via P4Runtime;
- `identity-client` para endpoints Linux;
- `identity-adapter` opcional para dispositivos legados;
- banco de enrollment de laboratório;
- mecanismos de sessão e revogação.

`secrets.json` pode ser usado no PoC, mas deve ser explicitamente classificado como armazenamento de laboratório.

### 5.2.1 Gestão de `Kd` (provisionamento, armazenamento, rotação)

Ausente na v1.1 e necessário antes da implementação do enrollment:

- **Provisionamento:** `Kd` é gerada com CSPRNG (256 bits) no momento do enrollment por `scripts/provision.py` e gravada simultaneamente em (a) `secrets.json`/banco de enrollment do controlador e (b) no endpoint (`identity-client`) ou no `identity-adapter`, via canal considerado confiável no laboratório (cópia direta de arquivo, sem transporte pela rede do testbed). O canal de provisionamento **não** faz parte do modelo de ameaça da seção 10 — é pré-condição de confiança, e isso deve ser declarado explicitamente na dissertação.
- **Armazenamento no controlador:** `secrets.json` fora do diretório versionado (`.gitignore`), com permissão de arquivo restrita (`chmod 600`). Documentar isso como prática de laboratório, não como solução de produção — produção exigiria HSM/TPM, citado como trabalho futuro (já indicado no risco "Extração de `Kd`", seção 14).
- **Armazenamento no endpoint:** para `identity-client` em host Linux, `Kd` em arquivo com permissão restrita ao usuário do processo. Para `identity-adapter`, `Kd` reside no processo do adaptador, nunca no dispositivo legado em si — reforça por que o adaptador é TCB (ver 5.8 e risco correspondente em 14).
- **Rotação:** fora do escopo da matriz principal (rotação de `Kd` é operação rara, tipicamente ligada a re-enrollment). Se um experimento específico de revogação por comprometimento de `Kd` for desejado, ele deve ser tratado como caso adicional de A10, não como parte da rotina de sessão.
- **Escopo por dispositivo:** cada `device_id` tem exatamente uma `Kd` ativa. Nunca compartilhada entre dispositivos, mesmo da mesma classe — isolamento é o que torna a revogação individual (A10) possível sem afetar os demais.

### 5.2.2 C3-agentless — variante zero-touch com fingerprint observado

`C3-agentless` não é uma simplificação criptográfica de C3-v1. É uma variante
de compatibilidade para dispositivos em que não se pode instalar um
`identity-client`, armazenar uma `Kd` ou posicionar um `identity-adapter`.
Nenhum `fingerprint_tag` é transportado pelo endpoint. O tag é canônico
somente no inventário do controlador e nasce no enrollment como
`HMAC(K_servidor, record_uuid_privado)`. Os sinais observáveis servem para
resolver o registro já existente; eles não são a entrada que define o tag.

```text
Endpoint Ethernet/DHCP normal
        │ sinais observáveis
        ▼
controladora: sinais -> fingerprint_tag servidor -> política/VLAN
        │ P4Runtime
        ▼
P4: (ingress_port, source_mac) -> forward/VLAN ; default drop
```

O fingerprint de laboratório tem quatro sinais e pesos explicitamente
versionados: MAC 0,45; opções DHCP 0,20; fabricante/OUI 0,15; perfil de tráfego
0,20. Uma decisão positiva exige escore >= 0,80 e pelo menos dois sinais
secundários entre DHCP, fabricante e tráfego. Os pesos e limiares são política
experimental, não limiar de segurança universal. DHCP é opcional: quando a
rede usa IP estático, só sinais efetivamente observados podem entrar no score.

O estado central separa persistência e runtime. O SQLite privado da
controladora contém `FingerprintProfile` aprovado, `record_uuid` privado,
política VLAN, conflitos ativos e histórico seletivo. A lease por
`(porta, MAC)`, TTL e a fila de link-down são efêmeros no processo/controlador;
elas não são restauradas automaticamente depois de reinício porque o estado do
switch pode divergir. O restart deve reconciliar/remover regras antigas e
manter `default drop` até uma observação nova, que reusa o perfil já aprovado
sem novo pedido humano. `K_servidor` vem do cofre/ambiente do serviço e nunca é
gravado no SQLite. Não há `Kd`, HMAC ou identificador secreto na pipeline
`colorless_agentless.p4`; o tag HMAC é produzido somente no servidor. O
controlador expõe as intenções `upsert` e `delete` P4Runtime como trilha
auditável antes de tocar no switch.
O smoke aceita a observação completa em JSON (`source_mac`,
`dhcp_fingerprint`, `manufacturer`, `traffic_profile`) e recusa evidência
externa parcial; esse contrato evita preencher sinais ausentes com o perfil
esperado do inventário.

**Colisão simultânea.** Ao resolver o mesmo `fingerprint_tag` em uma segunda
porta enquanto existe lease ativa em outra, ou ao observar o mesmo MAC em duas
portas, o controlador:

1. remove as leases P4 ativas afetadas;
2. deixa a nova porta sem regra permissiva, portanto sob `default drop`;
3. cria `conflict_id` com tags, portas, MACs/digests, instante monotônico e
   UTC, além da conexão ativa mais antiga;
4. grava um evento JSONL de alta severidade e recusa nova lease até
   `resolve_conflict()` e coleta de uma nova observação.

**Histórico mínimo de mobilidade.** `link_down` apenas mantém uma saída em
memória. Quando o mesmo `fingerprint_tag` reaparece em outra porta dentro da
janela configurável (24 h no testbed), o controlador grava `port_change` no
SQLite com porta antiga/nova, MAC, horários de conexão/desconexão em `ns`
monotônico e UTC e a conexão mais antiga. Conexões que nunca mudam de porta não
são gravadas. Colisão e sua resolução entram no mesmo repositório; JSONL pode
ser emitido como cópia para SIEM. Como C3-agentless não prova posse de segredo,
esse evento é explicitamente marcado como inferência: pode representar
mobilidade legítima ou clone sequencial com todos os sinais reproduzidos.

Essa contenção reduz a janela de duas portas autorizadas em paralelo. Ela não
impede clone sequencial: após link-down legítimo, uma cópia que reproduza todos
os sinais observáveis pode receber a nova lease. E17 deve apresentar essa
falsa aceitação como risco residual; C3-v1 permanece o mecanismo exigido quando
prova de posse é requisito de segurança.

## 5.3 C3-v0 — variante de ablação

`C3-v0` preserva o conceito original de token reutilizável por uma janela temporal.

Exemplo conceitual:

```text
token = HMAC(Kd, device_id || MAC || epoch)
```

Essa variante é mantida **somente** para:

- comparação de desempenho máximo;
- demonstrar empiricamente a vulnerabilidade de replay;
- quantificar o custo da mitigação introduzida em `C3-v1`.

Ela não é a versão principal de segurança.

## 5.4 C3-v1 — mecanismo principal

`C3-v1` usa reattach criptográfico leve.

Fluxo proposto:

```text
1. link-up em nova porta
2. endpoint envia IDENTITY_REQUEST(device_id, client_nonce) no quadro com source_mac observado
3. switch envia a solicitação e o source_mac observado ao controlador
4. controlador gera server_nonce e session_id
5. controlador envia CHALLENGE
6. endpoint calcula:
   proof = HMAC(
       Kd,
       device_id ||
       source_mac ||
       client_nonce ||
       server_nonce ||
       session_id ||
       domain
   )
7. controlador valida proof e política
8. controlador instala sessão no P4Runtime:
   {ingress_port, source_mac, device_id, session_id} -> VLAN
9. tráfego de dados usa fast path
10. link-down revoga a sessão vinculada à porta
```

`epoch` **não** é entrada da prova em `C3-v1`: ele fica restrito a `C3-v0`.
Em v1, a resistência a replay vem do par de nonces, do `session_id`, do
consumo do challenge e do vínculo da sessão à porta e ao MAC de origem
observado.

O objetivo é que a **política continue independente da porta**, embora a sessão ativa seja vinculada à porta atual para evitar reutilização da capability em outro ponto físico.

O `source_mac` usado nessa transcrição deve vir do cabeçalho Ethernet
observado no enlace pelo switch/controlador, e não de um campo declarativo
aceito sem verificação dentro do shim de identidade. O profile BMv2 recebe esse
valor como parâmetro de laboratório; uma integração operacional deve obtê-lo de
PacketIn, DHCP snooping ou mecanismo equivalente de observação do enlace.

### 5.4.1 Parâmetros criptográficos (especificação de trabalho)

Estes valores são o ponto de partida para o piloto e devem ser confirmados ou ajustados nos smoke tests de segurança (10.3), mas **não podem ficar indefinidos** na implementação — são o que efetivamente entra no código antes de qualquer coleta:

| Parâmetro | Valor de trabalho | Observação |
|---|---|---|
| Função de prova | HMAC-SHA256 | consistente com o restante do projeto e com Scholz et al. (2019) |
| `client_nonce` | 128 bits, CSPRNG | `os.urandom(16)` no endpoint |
| `server_nonce` | 128 bits, CSPRNG | gerado pelo controlador |
| `session_id` | 128 bits, CSPRNG | não sequencial — impede enumeração |
| `Kd` | 256 bits | por dispositivo, nunca reaproveitada entre `device_id` |
| `source_mac` | 48 bits Ethernet observados | entra no HMAC como contexto de enlace e no match de sessão; não é segredo nem prova contra MAC spoofing |
| `domain` | string fixa de laboratório (ex.: `"colorless-ports-testbed-v1"`) | separa este protocolo de qualquer outro uso de `Kd`, mitigando ataques de reuso entre contextos |
| Janela de validade do `CHALLENGE` | 2 segundos | tempo máximo entre `CHALLENGE` e `proof` aceito; excedido → rejeitar e contar como falha de protocolo, não como ataque |
| Cache anti-replay | últimos N `(session_id, server_nonce)` por `device_id`, TTL = janela de validade acima | implementado como tabela no controlador; **não** no data plane P4 (ver 5.4.2) |
| Duração de sessão ativa | valor a definir no piloto (candidato inicial: 30 min) | após expirar, próximo pacote força novo secure reattach |
| Epoch | mantido apenas em `C3-v0`, para permitir a demonstração de replay do A3; `C3-v1` não depende de epoch para segurança — depende do challenge-response | evita que a segurança de v1 dependa de sincronização de relógio entre switches, o que seria escopo de federação (fora do escopo, ver 1.4) |

### 5.4.2 Onde cada verificação ocorre

Para que a alegação de "enforcement no data plane" seja precisa e testável:

- **Verificação da `proof` (HMAC):** ocorre no **controlador**, não no switch. O switch não possui `Kd`. Isso é uma escolha deliberada de arquitetura, coerente com a separação de mecanismo/política já usada no restante do projeto — o P4 nunca manipula segredo criptográfico de longo prazo.
- **Decisão de instalar sessão:** controlador, após validar `proof`.
- **Enforcement por pacote (fast path):** exclusivamente no switch, via match exato em `{ingress_port, source_mac, device_id, session_id}` — sem qualquer operação criptográfica por pacote.

Essa divisão deve ser citada explicitamente na dissertação para evitar a leitura equivocada de que o switch "autentica" — o switch **aplica** uma decisão já autenticada pelo controlador.

O MAC reduz o sequestro de uma sessão copiada por um emissor com MAC diferente,
mas não prova quem emitiu o quadro. Portanto, C3-v1 requer uma porta de acesso
com enlace direto, confiável e ponto a ponto entre endpoint/adaptador e switch
P4. Um hub, switch não gerenciado ou múltiplos emissores no mesmo domínio
Ethernet atrás da porta ficam fora da topologia suportada. Um invasor que
observe os campos e falsifique o MAC legítimo ainda é indistinguível no fast
path; MACsec ou integridade L2 equivalente é a mitigação necessária para esse
caso.

## 5.5 Fast path e slow path

### Slow path / secure reattach

Executado em:

- primeira conexão;
- mudança de porta;
- sessão expirada;
- revogação;
- falta de estado.

Métrica:

```text
T_secure_reattach
```

### Fast path

Após a sessão ser instalada:

```text
{ingress_port, source_mac, device_id, session_id}
        ↓ exact match
set_segment(VLAN)
```

Não há consulta ao controlador por pacote.

A alegação correta é:

> **reattach criptográfico leve sem repetir um handshake completo 802.1X/RADIUS**, seguido de enforcement no data plane.

Não usar a expressão absoluta “sem reautenticação”.

### 5.5.1 Decomposição de `T_install`

A v1.1 tratava o custo pós-decisão como um único `T_install`. Isso mistura dois custos de natureza diferente e dificulta o diagnóstico caso `C3-v1` fique mais lento que o esperado. A partir da v1.2, registrar separadamente:

```text
T_crypto_verify     = tempo do controlador para validar a proof (HMAC) e a política
T_p4runtime_install  = tempo entre a chamada P4Runtime Write e a confirmação de que a
                       entrada está ativa na tabela do switch
T_install (derivado) = T_crypto_verify + T_p4runtime_install
```

Essa decomposição também deve ser aplicada, de forma análoga, ao C2: `T_radius_decision` (Access-Request → Access-Accept) separado de `T_vlan_enforcement` (atributos RADIUS → VLAN efetivamente aplicada pelo `radius_listener.py`). Sem essa simetria, uma eventual vantagem de `C3-v1` em `T_install` poderia ser artefato de instrumentação mais fina em um cenário do que no outro — e não de diferença real de arquitetura.

## 5.6 Cabeçalho experimental

O EtherType experimental 0x88B5 pode ser mantido no laboratório para C3-v0 e
C3-v1. C3-agentless não usa shim de identidade: a sonda real envia Ethernet
comum e o P4 só consulta a lease `(ingress_port, source_mac)` instalada pelo
controlador.

A versão v1.1 **não congela** o layout final do shim antes dos pilotos. O cabeçalho deve conter somente os campos necessários para a variante medida, por exemplo:

```text
version
flags
device_id ou pseudônimo
epoch
session_id
[proof/tag apenas em mensagens de admissão, quando necessário]
```

O tamanho final deve ser registrado como variável experimental.

Avaliar:

- overhead em bytes;
- necessidade de MTU aumentado;
- efeito de HMAC completo vs. tag truncado, caso essa otimização seja estudada;
- remoção do shim antes da entrega a hosts legados.

## 5.7 P4Runtime

Fluxo de inicialização:

```bash
p4c --target bmv2 --arch v1model p4src/colorless_ports.p4 -o build/

simple_switch_grpc \
  -i 0@p0 -i 1@p1 -i 2@p2 -i 3@p3 -i 4@p4 -i 5@trunk \
  build/colorless_ports.json \
  -- --grpc-server-addr 0.0.0.0:50051

python3 controller/control_plane.py
python3 scripts/provision.py --devices devices.csv
```

Os parâmetros exatos devem acompanhar a versão de BMv2 utilizada e ser congelados no README do artefato.

Além do profile `real` de C3-v1, o repositório oferece o profile Docker
`agentless`: `p4c-agentless -> bmv2-agentless ->
agentless_p4runtime_controller.py -> agentless_packet_probe.py`. O primeiro
controlador instala `C3AgentlessIngress.observed_identity_policy` e a sonda prova
encaminhamento do MAC autorizado, descarte do MAC desconhecido e descarte do
mesmo MAC na porta errada. A contenção de múltiplas portas é validada pelo
motor com estado e pela matriz, pois exige uma sequência de eventos e revisão
do operador, não apenas um pacote.

## 5.8 Dispositivos legados

Para uma câmera ou impressora que não pode executar o agente:

```text
[dispositivo legado]
       |
       v
[identity-adapter]
  bridge transparente
  participa do protocolo C3
       |
       v
[switch P4]
```

O adaptador deve ser tratado como parte da TCB (Trusted Computing Base) da solução.

---

# 6. Mobilidade, medição e clock

## 6.1 Operação de mobilidade

`mobility.py` deve realizar uma mudança real de enlace no kernel, por exclusão/recriação ou repatching controlado de `veth`.

A implementação final deve registrar explicitamente:

```text
T_down
T0_carrier_up
old_port
new_port
```

O evento T0 não deve ser simplesmente “momento em que o script executou `ip link set up`”; deve representar o momento em que o novo enlace foi observado como operacional pelo host.

**Debounce:** interfaces virtuais (`veth`) podem gerar múltiplos eventos `carrier` em sequência rápida durante a recriação do enlace. `mobility.py` deve aplicar um debounce mínimo de **100 ms** — só considerar T0 válido o primeiro evento `carrier up` que permanece estável por esse intervalo. Sem isso, blocos podem registrar T0 espúrio anterior ao enlace realmente utilizável, inflando artificialmente `T_segment_ok` de forma inconsistente entre execuções.

## 6.2 Domínio de relógio

Todos os timestamps usados em subtrações de latência devem ser compatíveis.

### Ground truth recomendado

- `mobility.py`: `CLOCK_MONOTONIC`;
- hook host-side de pacote: eBPF/TC com `bpf_ktime_get_ns()` ou mecanismo equivalente em clock monotônico;
- `event_recorder` consolida T0/T1/T2.

### 6.2.1 Calibração entre o domínio do BMv2 e o `CLOCK_MONOTONIC` do host

Lacuna da v1.1: o BMv2 anota eventos internamente com `standard_metadata.ingress_global_timestamp` (microssegundos desde o início do processo `simple_switch_grpc`), que **não é o mesmo relógio** que `CLOCK_MONOTONIC` do host. Qualquer métrica que combine um timestamp lido de dentro do P4/BMv2 com um timestamp do `event_recorder` no host precisa de calibração explícita, ou a subtração produz um número sem significado.

Procedimento mínimo a executar no início de cada execução (`run_matrix.py`) e registrar no JSONL:

```text
1. no instante T_cal (CLOCK_MONOTONIC do host), enviar ao switch um pacote de
   calibração reconhecível (ex.: EtherType reservado de teste);
2. ler, via P4Runtime ou digest, o ingress_global_timestamp com que o BMv2
   registrou esse mesmo pacote;
3. calcular offset = T_cal - ingress_global_timestamp;
4. armazenar offset em "clock_calibration.offset_ns" no cabeçalho da execução;
5. qualquer timestamp interno do BMv2 usado em métricas de latência deve ser
   convertido: t_host_equivalente = t_bmv2 + offset.
```

Isso não é necessário para T0 e T2, que já são medidos inteiramente no host (seção 6.2). É necessário especificamente se `T_p4runtime_install` (5.5.1) for decomposto usando timestamps internos do switch em vez de apenas o round-trip observado pelo controlador — o que é a alternativa mais simples e **recomendada para o mestrado**: medir `T_p4runtime_install` como tempo decorrido no processo do controlador (envio do `Write` até confirmação), sem depender de timestamp interno do BMv2. A calibração acima fica documentada como caminho alternativo caso essa medição mais simples se mostre insuficiente no piloto.

### PCAP

`tcpdump`/`tshark` permanece obrigatório para:

- auditoria;
- contagem de mensagens;
- validação dos handshakes;
- reconstrução de falhas;
- inspeção de ataques.

PCAP **não** deve ser misturado com timestamp monotônico sem conversão/normalização documentada.

## 6.3 Definição de T2

T2 é:

> o primeiro pacote de dados que atravessa o enforcement correto e é observado no domínio autorizado após T0.

Para reduzir interferência de DHCP/ARP:

- IP estático no experimento principal;
- tabela ARP/ND pré-aquecida **ou** limpa de forma idêntica em todos os cenários;
- a política escolhida deve ser registrada no JSONL.

## 6.4 Prober

O prober ICMP continua como métrica de experiência fim a fim, mas não como relógio de alta precisão.

```python
while True:
    rtt = ping(gateway_esperado, timeout=0.1)
    if rtt is not None:
        registrar_tempo_aplicacao()
        break
```

O `event_recorder` fornece o ground truth de rede; o prober fornece tempo percebido pela aplicação.

---

# 7. Schema de dados

Cada execução produz um registro como:

```json
{
  "run_id": "b014-c2-tls-resume-pc",
  "block_id": 14,
  "scenario": "C2",
  "variant": "tls-resume",
  "device_class": "pc",
  "device_id": "dev-pc-01",
  "old_port": "p1",
  "new_port": "p3",

  "t_down_ns": 812344500000,
  "t0_linkup_ns": 812344556677,
  "t_first_identity_ns": 812344700000,
  "t_challenge_ns": null,
  "t_proof_ns": null,
  "t_policy_install_ns": 812347012345,
  "t2_segment_ok_ns": 812347102030,
  "t_app_ok_ns": 812347201999,

  "t_segment_ok_ns": 2545353,
  "t_decision_ns": 2455668,
  "t_install_to_forward_ns": 89685,

  "auth_messages": 8,
  "control_bytes": 1412,
  "radius_requests": 1,
  "retransmissions": 0,
  "packets_lost": 23,

  "arp_state": "warm",
  "background_load_pct": 0,
  "netem_ms": 1,
  "table_entries": 1000,

  "segment_correct": true,
  "success": true,
  "failure_reason": null,

  "software_versions": {
    "bmv2": "...",
    "p4c": "...",
    "freeradius": "...",
    "hostapd": "..."
  },

  "t_crypto_verify_ns": 1980000,
  "t_p4runtime_install_ns": 475668,

  "p4_program_hash": "sha256:...",
  "controller_git_hash": "...",
  "clock_calibration_offset_ns": null
}
```

Campos não aplicáveis ficam `null`.

---

# 8. Métricas

## 8.1 Métrica primária

| Métrica | Definição |
|---|---|
| **T_segment_ok** | `T2 - T0`: link-up → primeiro pacote permitido no segmento correto |

## 8.2 Métricas secundárias

| Métrica | Papel |
|---|---|
| `T_decision` | custo até decisão de política |
| `T_install` | custo de instalação/enforcement (derivado — ver 5.5.1) |
| `T_crypto_verify` | custo de verificação da proof/atributos no controlador ou RADIUS (5.5.1) |
| `T_p4runtime_install` / `T_vlan_enforcement` | custo de programar o enforcement após a decisão (5.5.1) |
| `T_app_ok` | tempo percebido pela aplicação |
| Taxa de sucesso | robustez |
| Segmentação correta após move | especialmente C1 |
| Perdas no handover | impacto percebido |
| Mensagens de controle | overhead |
| Bytes de controle | overhead |
| Requisições RADIUS | custo C2 |
| Retransmissões | estabilidade |
| CPU/memória | custo do testbed |
| Ocupação de tabelas | escalabilidade C3 |
| False Acceptance Rate | segurança |
| False Rejection Rate | segurança |
| Tempo de revogação | segurança |
| Janela de replay | segurança |

---

# 9. Matriz experimental

## 9.1 Fase 0 — smoke tests

Executar 3–5 repetições por caminho apenas para validar funcionamento.

Nenhum resultado dessa fase entra na inferência final.

## 9.2 Fase 1 — piloto

Executar aproximadamente 15–20 blocos completos.

Objetivos:

- estimar variância;
- verificar caudas/outliers;
- medir efeito;
- validar randomização;
- revisar instrumentação;
- determinar `n` final.

## 9.3 Fase 2 — matriz principal

O número final de blocos será definido após o piloto.

Células mínimas:

| Experimento | Variante | Classe |
|---|---|---|
| E1 | C1 porta incompatível | pc, iot, prn |
| E1b | C1 porta compatível | pc |
| E2 | C2-PEAP | pc |
| E3 | C2-TLS-FULL | pc |
| E4 | C2-TLS-RESUME | pc |
| E5 | C2-MAB | iot, prn |
| E6 | C3-v1 secure reattach | pc, iot, prn |
| E7 | C3-v1 fast path após sessão | pc, iot, prn |
| E8 | C3-v0 fast token | pc |
| E9 | ataque MAB com MAC clonado | atacante |
| E10 | replay C3-v0 | atacante |
| E11 | replay C3-v1 | atacante |
| E12 | C3 sob carga | pc |
| E13 | C3-agentless fingerprint reattach | pc |
| E14 | C3-agentless fingerprint fast path | pc |
| E15 | C3-agentless identidade simultânea em duas portas | atacante reproduz sinais de pc |
| E16 | C3-agentless fingerprint desconhecido | atacante |
| E17 | C3-agentless clone sequencial após link-down | atacante reproduz sinais de pc |
| E18 | C3-v1 sequestro de sessão na mesma porta | atacante copia device_id e session_id de pc |

## 9.4 Sensibilidade

Fatores:

| Fator | Valores |
|---|---|
| latência control-plane/RADIUS | 0, 1, 5, 20 ms |
| carga de fundo | 0%, 30%, 70% |
| estado ARP | cold / warm |
| estado de autenticação | full / resumed quando aplicável |
| cardinalidade C3 | 10, 1k, 10k entradas |
| timeout MAB | valores documentados na configuração do testbed |
| disponibilidade de sinais agentless | MAC apenas; MAC + 2 secundários; todos os sinais |
| deriva de fingerprint | DHCP/telemetria estável; parcial; divergente |

80% de carga não deve ser o único ponto de robustez.

## 9.5 Randomização por blocos

Cada bloco contém os mecanismos de interesse em ordem aleatória.

Exemplo:

```text
Block 014
  C2-TLS-RESUME
  C3-v1
  C2-PEAP
  C1
  C2-TLS-FULL
  C3-v0
```

A seed deve ser registrada e diferente do identificador da execução.

**Definição operacional de bloco:** dentro de um mesmo bloco, o mesmo conjunto de dispositivos físicos/emulados (mesmo `device_id`, mesma classe) é reutilizado em todos os mecanismos listados naquele bloco — apenas a **ordem** dos mecanismos é sorteada. Isso é o que torna válido o pareamento exigido pelo Wilcoxon signed-rank em 11.2: cada bloco funciona como seu próprio bloco de controle, eliminando variância entre dispositivos como fator de confusão.

---

# 10. Experimentos de segurança

## 10.1 Modelo de ameaça mínimo

O atacante pode:

- observar tráfego em um enlace sob seu controle;
- clonar MAC;
- transmitir quadros arbitrários;
- capturar token/capability;
- repetir quadros posteriormente;
- causar misses de tabela;
- tentar consumir estado no controlador.

Como o atacante pode observar tráfego e clonar MAC, o caso de um segmento
compartilhado atrás da mesma porta P4 é explicitamente medido em E18. Essa não
é uma topologia de acesso suportada por C3-v1: o mecanismo exige enlace direto,
confiável e ponto a ponto. A vinculação de MAC impede a cópia dos
identificadores com MAC divergente, mas não transforma MAC em prova
criptográfica nem impede um emissor que falsifique o MAC legítimo.

Fora do modelo principal:

- extração bem-sucedida de `Kd` de um endpoint comprometido;
- comprometimento completo do controlador;
- comprometimento do kernel do switch host.

Esses casos devem ser discutidos como limitações.

## 10.2 Casos

| Caso | Ataque | Resultado esperado |
|---|---|---|
| A1 | token/proof aleatório | rejeitar |
| A2 | alteração de 1 bit | rejeitar |
| A3 | replay C3-v0 no mesmo epoch | demonstrar vulnerabilidade |
| A4 | replay C3-v1 em outra porta | rejeitar |
| A5 | replay C3-v1 após link-down | rejeitar |
| A6 | proof válido + `device_id` alterado | rejeitar |
| A7 | MAC clonado no MAB | possível aceitação no C2-MAB |
| A8 | duas portas simultâneas | detectar/anular sessão conforme política |
| A9 | flood de identidades desconhecidas | manter disponibilidade |
| A10 | revogação | bloquear dentro de janela medida |
| A11 | cópia de sessão C3-v1 na mesma porta com MAC divergente | rejeitar; registrar em E18 o risco residual quando o MAC também é falsificado |
| B1 | fingerprint abaixo do limiar / desconhecido | não instalar lease; recomendar quarentena ou aplicar `default drop` |
| B2 | mesmo `fingerprint_tag` ou MAC resolvido em duas portas ativas | remover leases afetadas, relatar conflito, horários e conexão mais antiga; aguardar revisão |
| B3 | clone sequencial após link-down | registrar falsa aceitação residual; não alegar resistência criptográfica |

## 10.3 Critério de segurança de C3-v1

A versão segura somente é aprovada para matriz final se:

- A1, A2, A4, A5, A6 e A11 forem rejeitados em smoke test;
- link-down remover/inutilizar a sessão antiga;
- uma nova porta exigir reattach;
- a política de rate-limit para misses estiver implementada.

E18 não autoriza alegar resistência a um enlace L2 compartilhado: o subcaso
com MAC falsificado deve ser reportado como falsa aceitação residual. A
aprovação de C3-v1 pressupõe o enlace direto, confiável e ponto a ponto
declarado em 5.4.2.

## 10.4 Critério de segurança de C3-agentless

`C3-agentless` só entra na comparação de disponibilidade se B1 e B2 forem
observados no smoke e na matriz. B3 não é um critério de aprovação de segurança:
ele é uma limitação esperada que deve constar explicitamente no relatório de
falsa aceitação. A variante não deve ser usada para sustentar as afirmações de
anti-replay, anti-forgery ou prova de posse feitas para C3-v1.

Quando a variante incluir segmentação VLAN no backend BMv2, o smoke também deve
provar: porta access entra e sai sem 802.1Q; trunk entra com tag e allow-list e
sai com o VID atribuído; FDB é indexada por `(VLAN, MAC_destino)`; e uma tag
injetada em access, VLAN não permitida, unicast desconhecido ou destino de
outra VLAN é descartado. O teste pode reconhecer a VLAN no quadro ou em
metadado de captura equivalente (`PACKET_AUXDATA`), desde que a evidência do
switch confirme a emissão 802.1Q.

---

# 11. Plano estatístico

## 11.1 Descritivas

Por célula:

- `n`;
- mínimo;
- P25;
- mediana/P50;
- média;
- P75;
- P90;
- P95;
- P99;
- máximo;
- desvio-padrão;
- IQR;
- IC 95% da média por bootstrap.

## 11.2 Latência de mecanismos automáticos

Como os mesmos dispositivos e o mesmo ambiente são reutilizados, a análise principal deve respeitar o desenho bloqueado.

Opções:

### Abordagem não paramétrica

1. Friedman para comparação omnibus, α = 0,05;
2. Wilcoxon signed-rank pareado para as comparações de métrica temporal equivalente: C2/E2 vs. C3-v1/E6, C3-v0/E8 vs. C3-v1/E6, C3-v0/E8 vs. C3-agentless/E13 e C3-v1/E6 vs. C3-agentless/E13;
3. correção de Holm sobre o conjunto de comparações planejadas acima (não sobre todas as combinações possíveis da matriz);
4. tamanho de efeito: correlação rank-biserial pareada (matched-pairs rank-biserial correlation), reportada junto com IC 95% por bootstrap.

O número de comparações planejadas deve ser fixado **antes** da matriz final e listado no relatório de piloto (seção 9.2), não decidido a posteriori a partir dos dados coletados.

As seis figuras de comparação são C1/E1 vs. C2/E2, C1/E1 vs. C3-v1/E6,
C2/E2 vs. C3-v1/E6, C3-v0/E8 vs. C3-v1/E6, C3-v0/E8 vs.
C3-agentless/E13 e C3-v1/E6 vs. C3-agentless/E13. As duas comparações com C1
são descritivas, pois E1 mede recuperação manual e não latência automática.
As quatro restantes usam os mesmos blocos. Elas não podem ser interpretadas
como teste de equivalência de segurança entre fingerprint e HMAC. E15–E18
continuam apresentados por taxas de bloqueio e falsa aceitação, não por uma
única medida de latência.

### Abordagem de modelo

Modelo de efeitos mistos sobre `log(T_segment_ok)`:

```text
efeitos fixos:
  mecanismo
  latência de rede
  carga
  estado

efeitos aleatórios:
  dispositivo
  bloco
```

A escolha final deve ser documentada antes da matriz definitiva.

## 11.3 C1

C1 deve ser analisado principalmente como:

- taxa de segmentação correta após move;
- estado correto/incorreto;
- recuperação operacional em análise separada.

Não forçar C1 em um teste de latência automática quando não existe recuperação automática.

## 11.4 Segurança

Para FAR/FRR:

- proporções;
- IC 95%;
- número absoluto de tentativas;
- descrição do ataque;
- duração da sessão/janela.

## 11.5 Equivalência

Não interpretar `p > 0,05` como prova de igualdade.

Se for necessário demonstrar que `T_install_to_forward` ou outra métrica de controle é “equivalente” entre cenários:

1. definir margem de equivalência prática;
2. usar IC/teste de equivalência compatível.

## 11.6 Dimensionamento de amostra

Não fixar antecipadamente “60 repetições” ou “500 execuções” como evidência de potência.

Procedimento:

```text
smoke tests
   ↓
piloto 15–20 blocos
   ↓
estimativa de variância/efeito
   ↓
dimensionamento de n
   ↓
matriz final
```

---

# 12. Gráficos e apresentação

Para cada uma das seis comparações planejadas, gerar uma figura de quatro
painéis:

1. ECDF da métrica registrada;
2. boxplot por mecanismo;
3. barras de média, mediana/P50 e P95;
4. série por bloco pareado.

As tabelas associadas devem trazer n, mínimo, P25, média, mediana/P50, P75,
P90, P95, P99, máximo, desvio-padrão, IQR, IC bootstrap, segmentação correta,
bloqueio e falsa aceitação. Segurança E15–E18 permanece visível nas tabelas,
mesmo quando não aparece em uma figura temporal.

Para resultados com ordens de grandeza diferentes, escala log pode ser utilizada, desde que valores zero/falhas sejam tratados explicitamente.

Dados sintéticos podem ser usados apenas como gabarito visual e nunca podem permanecer em figuras finais sem marcação.

**Convenção de nomenclatura:** `run_comparacoes.py` grava cada figura como
`resultados/comparacao_{par}.png` (por exemplo,
`comparacao_c3_v1_vs_c3_agentless.png`) e a vincula em
`resultados/manifesto_avaliacao.json` à matriz e aos experimentos de origem.

---

# 13. Estrutura de diretórios

```text
testbed-colorless/
├── SDD.md
├── README.md
├── config.yaml
├── versions.lock
├── run_matrix.py
├── run_comparacoes.py
│
├── common/
│   ├── mobility.py
│   ├── event_recorder/
│   │   ├── tc_timestamp.bpf.c
│   │   └── collector.py
│   ├── prober.py
│   ├── pcap_tools.py
│   └── docker/
│
├── c1_static/
│   ├── topo_c1.clab.yml
│   ├── switch_c1.sh
│   └── operator_experiment.py
│
├── c2_dot1x/
│   ├── topo_c2.clab.yml
│   ├── hostapd/
│   ├── freeradius/
│   ├── wpa_supplicant/
│   │   ├── peap.conf
│   │   └── eap_tls.conf
│   ├── radius_listener.py
│   └── certs/
│
├── c3_p4/
│   ├── topo_c3.clab.yml
│   ├── p4src/colorless_ports.p4
│   ├── p4info/
│   ├── controller/
│   │   ├── control_plane.py
│   │   ├── enrollment.py
│   │   ├── sessions.py
│   │   └── rate_limit.py
│   ├── client/
│   │   └── identity_client.py
│   ├── adapter/
│   │   └── identity_adapter.py
│   └── attacks/
│       ├── replay.py
│       ├── forge.py
│       └── miss_flood.py
│
├── analysis/
│   ├── make_figures.py
│   ├── statistics.py
│   └── requirements.txt
│
└── resultados/
    ├── dados_brutos.jsonl
    ├── manifesto_coleta.json
    ├── estatisticas_descritivas.csv
    ├── comparacoes_pareadas.csv
    ├── tabela_para_trabalho.csv
    ├── tabela_para_trabalho.md
    ├── formulas_estatisticas.md
    ├── manifesto_avaliacao.json
    └── comparacao_<par>.png
```

---

# 14. Riscos e ameaças à validade

| Risco | Gravidade | Mitigação |
|---|---:|---|
| Replay do token v0 | Crítica | C3-v1 challenge-response + sessão vinculada à porta |
| Sequestro de sessão C3-v1 em enlace L2 compartilhado | Alta | MAC vinculado ao HMAC e à sessão bloqueia MAC divergente; exigir acesso direto ponto a ponto; E18 registra MAC spoofing como risco residual; MACsec é evolução necessária |
| C3-v1 ainda exige agente | Alta | declarar; implementar identity-adapter |
| Fingerprint agentless confundido com prova de identidade | Crítica | separar C3-agentless de C3-v1; reportar B3 e nunca prometer prova criptográfica |
| Clone simultâneo de sinais agentless | Alta | remover leases P4, bloquear ambas as portas, registrar conflito e exigir revisão |
| Drift/ausência de DHCP ou perfil de tráfego | Média-alta | sinal opcional, limiar explícito, quarentena/default drop e piloto de sensibilidade |
| Dados de fingerprint expõem telemetria de endpoint | Média | armazenar digest/evidência mínima, retenção limitada e acesso controlado ao inventário |
| Extração de `Kd` | Alta | threat model; revogação; TPM como futuro |
| MAC usado isoladamente como identidade | Alta | C3-v1 usa MAC somente como vínculo de sessão, exige enlace ponto a ponto e mantém `device_id` + Kd; agentless exige múltiplos sinais e declara o risco residual |
| C2 software difere de NAC real | Alta | calibração em switch físico quando possível |
| PEAP como único baseline | Alta | EAP-TLS full/resumed |
| Timestamps em clocks distintos | Crítica | event recorder monotônico |
| DHCP/ARP confundindo latência | Alta | IP estático e política fixa de cache |
| C1 comparado por tempo humano sintético | Alta | separar correção funcional e recuperação |
| BMv2 não representa ASIC | Alta p/ throughput | limitar claims; hardware como futuro |
| Scapy domina latência | Média-alta | usar somente em PoC/ataques; migrar agente crítico |
| Controller DoS por miss | Alta | rate-limit, negative cache, métricas |
| Exaustão de tabela | Média-alta | teste 10/1k/10k |
| Dependência entre runs | Média | blocos randomizados |
| `p>0,05` tratado como igualdade | Média | equivalência |
| Layout do shim prematuro | Média | congelar após PoC de segurança |
| Link-up medido no instante errado | Alta | validar carrier/evento no host; debounce de 100 ms (6.1) |
| Controlador do C3 falha/reinicia durante um bloco em coleta | Alta | bloco inteiro é invalidado e reexecutado, nunca parcialmente aproveitado; `run_matrix.py` deve detectar falha de heartbeat do controlador e marcar o bloco como `discarded`, não como falha de mecanismo |
| `identity-adapter` como TCB é também superfície de ataque adicional e ponto único de falha por classe de dispositivo legado | Média-alta | declarar explicitamente no modelo de ameaça (10.1) que o adaptador está dentro da TCB; falha do adaptador é falha de disponibilidade do C3 para aquela classe, não vulnerabilidade — não deve ser confundida com A1–A11 |
| Clocks do BMv2 e do host não calibrados ao decompor `T_install` | Média | procedimento de calibração explícito (6.2.1); preferir medição no controlador (round-trip do `Write` P4Runtime) como caminho principal |

---

# 15. Critérios de aceitação

## 15.1 Infraestrutura

1. Cada cenário sobe de forma reproduzível via Containerlab.
2. Versões de software são registradas.
3. Configuração experimental é somente declarativa (`config.yaml`), sem valores ocultos no código.
4. Repetição em máquina limpa produz comportamento funcional equivalente.

## 15.2 Instrumentação

5. T0 e T2 usam clock compatível.
6. PCAP confirma semanticamente o evento registrado pelo event recorder.
7. ARP/ND e IP estão sob política explícita.
8. A diferença entre tempo de rede e tempo de aplicação é registrada.

## 15.3 C2

9. PEAP funciona.
10. EAP-TLS full funciona.
11. EAP-TLS resumed é validado quando suportado.
12. MAB funciona ou é removido da matriz se a implementação não puder reproduzi-lo de modo confiável.
13. A versão/protocolo TLS negociado é registrada.

## 15.4 C3

14. P4Runtime instala e remove sessões corretamente.
15. Link-down invalida a sessão anterior.
16. Mudança de porta exige secure reattach em C3-v1.
17. Fast path não consulta controlador por pacote.
18. Replay v0 é reproduzido no experimento de ablação.
19. Replay v1 é rejeitado nos casos definidos.
20. Miss flood possui mitigação mínima antes da matriz principal.
21. C3-agentless não instala lease para fingerprint desconhecido.
22. C3-agentless remove leases e relata portas, MACs, horários e conexão mais antiga quando o mesmo `fingerprint_tag` ou MAC está simultaneamente ativo.
23. C3-agentless persiste no SQLite somente eventos de mudança de porta, colisão e resolução; conexão normal não entra no histórico e JSONL é export opcional.
24. O relatório marca clone sequencial agentless como falsa aceitação residual.
25. C3-agentless aplica roles access/trunk, allow-list e membership de VLAN no P4; não existe VLAN nativa implícita.
26. O smoke C3-agentless comprova apresentação sem tag em access, 802.1Q no trunk, isolamento do FDB/broadcast e descarte de injeção tagueada em access.
27. C3-v1 vincula source_mac ao HMAC, à sessão do controlador e ao match P4Runtime.
28. E18 bloqueia identificadores copiados com MAC divergente e relata MAC falsificado na mesma porta como risco residual.

## 15.5 Estatística

29. Piloto concluído antes da escolha do `n`.
30. Ordem dos cenários randomizada por bloco.
31. Script reproduz tabelas e figuras sem edição manual.
32. Resultados brutos não são sobrescritos.

---

# 16. Cronograma revisado

O cronograma é orientado por marcos, não por execução imediata da matriz final.

| Semana | Entrega |
|---|---|
| 1 | infraestrutura comum + mobilidade + event recorder |
| 2 | C1 + validação de clocks + smoke tests |
| 3 | C2 PEAP + RADIUS + VLAN dinâmica |
| 4 | C2 EAP-TLS full/resume + MAB quando viável |
| 5 | C3 P4Runtime + enrollment + C3-v0 |
| 6 | C3-v1 challenge-response + revogação por link-down |
| 7 | ataques A1–A11 + E18 + rate-limit |
| 8 | piloto bloqueado 15–20 blocos |
| 9 | revisão de protocolo/instrumentação + dimensionamento de n |
| 10–11 | matriz final |
| 12 | análise estatística, figuras e reprodutibilidade |

Se o C2 ou C3 exigir correção após o piloto, a matriz final é adiada; resultados de protocolo instável não devem ser acumulados.

---

# 17. Rastreabilidade com a dissertação

| Elemento | Uso |
|---|---|
| RQ1 / E2–E8, E13–E14 | capítulo de desempenho e disponibilidade |
| RQ2 / E1–E8, E13 | mobilidade e preservação de política |
| RQ3 / E9–E12, E15–E18 | análise de segurança e limitações |
| C1 | motivação e contraste com política por porta |
| C2 PEAP/TLS/MAB | baseline padronizado e legado |
| C3-v0 | ablação e demonstração de replay |
| C3-v1 | contribuição principal |
| C3-agentless | variante zero-touch, compatibilidade e contenção de duplicidade |
| identity-adapter | aplicabilidade a legado |
| P4Runtime | arquitetura/implementação |
| event recorder | metodologia |
| piloto + blocos | validade estatística |
| riscos | ameaças à validade |

---

# Apêndice A — Definições normativas do experimento

## A.1 Segmentação correta

Um dispositivo está no segmento correto quando:

1. o enforcement o associa à VLAN esperada pela política;
2. o primeiro pacote de teste atravessa o caminho autorizado;
3. o mesmo pacote não aparece em VLAN produtiva incorreta.
4. quando houver access/trunk no cenário, a apresentação 802.1Q observada na
   saída corresponde ao papel da porta e ao VID autorizado.

## A.2 Sucesso

Para mecanismos automáticos:

```text
success = segment_correct == true
          AND T_segment_ok <= timeout_experimental
```

Falhas são preservadas como falhas; não devem ser descartadas da análise.

## A.3 Censura

Se o mecanismo não atingir segmentação correta até o timeout:

```text
success = false
T_segment_ok = null
failure_reason = ...
```

A análise deve reportar a taxa de falha separadamente e não substituir o valor ausente pelo timeout como se fosse uma observação real.

---

# Apêndice B — Honestidade de dados

1. Dados sintéticos só podem ser usados para validar scripts e aparência de gráficos.
2. Figuras da dissertação são geradas exclusivamente de
   `resultados/dados_brutos.jsonl` e do manifesto da mesma execução.
3. Cada execução recebe `run_id` único.
4. A seed, configuração e hashes dos principais arquivos de código devem acompanhar o resultado.
5. Resultados anômalos não são apagados; são classificados e discutidos.
6. Exclusões devem ser justificadas por regra definida antes da análise final.

---

# Apêndice C — Decisões que devem ser congeladas após os PoCs

Antes do piloto estatístico, registrar formalmente:

- layout final do shim;
- tamanho do tag;
- duração de sessão;
- política de epoch;
- condições de link-down/revogação;
- timeout experimental;
- política ARP/ND;
- versões de TLS;
- configuração MAB;
- regra de rate-limit;
- valores de `netem`;
- definição exata de T0/T1/T2;
- testes estatísticos planejados.

Depois disso, qualquer mudança relevante deve gerar nova versão do SDD e novo conjunto de resultados.
