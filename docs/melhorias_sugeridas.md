# Melhorias Sugeridas — Identity-Defined Colorless Ports

**Projeto:** Identity-Defined Colorless Ports — P4_16 / BMv2  
**Autor:** Railson dos Santos Silva  
**Instituição:** IFPB  
**Data:** 2026-05-31

---

## 1. Limitações técnicas documentadas

Levantadas no `README.md` e em `docs/D1_D2_design.md`.

| # | Problema | O que corrigir |
|---|---|---|
| L1 | **HMAC não computado no plano de dados** — apenas match exato de token pré-computado; controlador comprometido pode instalar tokens forjados | Implementar HMAC-SHA256 como extern BMv2 (C++) para verificação por pacote |
| L2 | **Anti-replay grosseiro** — só o `epoch` é verificado; replay dentro do mesmo epoch é possível | Janela deslizante por identidade (nonce + bitmap, similar ao IPsec RFC 6479) |
| L3 | **Bloom filter superdimensionado** — 4096 bits × 1024 identidades aceitável no BMv2, inviável em Tofino | Redimensionar para SRAM real do Tofino, aceitando taxa maior de falsos positivos |
| L4 | **Árvore de decisão treinada offline** — sem atualização online no plano de dados | Arquitetural; padrão na área (Planter, IIsy, pForest) — não muda para BMv2 |
| L5 | **Trigger de quarentena Estágio C ainda no controlador** (loop `watch`) | Mover comparação feature vs. threshold para dentro do P4 (já parcialmente feito no D2) |
| L6 | **Identidade não sobrevive ao hop de tronco inter-switch** | Federação multi-switch (já parcialmente feito no D1 com VXLAN) |
| L7 | **RF do `admission.py` treinado com dados sintéticos** | Dataset real de capturas rotuladas de ≥ 20 dispositivos por classe |
| L8 | **Caminho `mac_bypass` sem proteção criptográfica** — APs/câmeras admitidos só por MAC suscetíveis a spoofing | A verificação RF vs. registry (confiança ≥ 85%) é mitigação parcial; mTLS seria a solução completa |
| L9 | **Digest por polling** — `digest_pending` puxado pelo controlador a cada 2 s, não push nativo | Migrar para `bm_learning_get_digest` (Thrift nativo) ou P4Runtime; aumenta complexidade |
| L10 | **Overflow de timestamp em ASIC de 32 bits** — `2³² µs ≈ 71,6 min` | Controlador deve resetar `first_seen[id]` antes desse limite em hardware real |
| L11 | **Bully tem O(n²) mensagens e split-brain em partição assimétrica** | Trocar por Raft/Paxos para N > 3 switches |
| L12 | **HMAC do anel com chave compartilhada** — não há autenticação por peer; nó comprometido forja mensagens válidas | mTLS com certificados por nó (documentado em `docs/D1_D2_design.md`) |
| L13 | **Sem P4Runtime** — Thrift exclusivo limita interoperabilidade | Migrar para `simple_switch_grpc` + protobufs (trabalho futuro explícito) |

---

## 2. Propostas de pesquisa estruturadas

Levantadas no Capítulo 11 do `guia_tecnico.md`. Nível: IC = Iniciação Científica, M = Mestrado, D = Doutorado.

| Proposta | Título | Nível | Status |
|---|---|---|---|
| **P1** | HMAC como extern BMv2 — verificação no plano de dados | M | Aberta |
| **P2** | Anti-replay por janela deslizante em P4 (IPsec-style) | M | Aberta |
| **P3** | Quarentena autônoma no plano de dados | M/D | **Implementado (D2)** |
| **P4** | Federação de identidade em topologias multi-switch | D | **Implementado (D1)** |
| **P5** | MUD + Estágio B — política declarativa + detecção comportamental | D | Aberta |
| **P6** | Random Forest multi-árvore com Planter compilado para P4 | M | Aberta |
| **P7** | Dataset real de fingerprints para `admission.py` | IC/M | Aberta |
| **P8** | Portabilidade para Tofino (TNA) com comparação de desempenho | D | Aberta |
| **P9** | Extensão para redes sem fio (802.11r/802.11i, Mininet-WiFi) | D | Aberta |
| **P10** | Integração com SIEM — telemetria OpenTelemetry + Kibana/Grafana | IC/M | Aberta |
| **P11** | Avaliação RF temporal: sintético vs. real vs. misto (E6) | M | Aberta |
| **P12** | mTLS entre ctrl_nodes — autenticação mútua no anel de controle | M | Parcialmente implementado (HMAC feito; mTLS documentado) |
| **P13** | Escalabilidade Bully para N > 3 switches — análise de convergência | D | Aberta |

### Detalhamento das propostas abertas

#### P1 — HMAC como extern BMv2

**Lacuna:** o HMAC é computado no controlador e instalado como entrada de tabela. O plano de dados só verifica por correspondência exata. Se o controlador for comprometido, tokens forjados podem ser instalados.

**Proposta:** implementar HMAC-SHA256 como extern nativo do BMv2 (em C++), de forma que o próprio switch verifique o token a cada pacote, sem depender do controlador para a computação.

**Metodologia:**
1. Implementar o extern seguindo a API de externs do BMv2 (`bm::ExternType`)
2. Medir overhead de latência (ns/pacote) no `simple_switch`
3. Avaliar portabilidade conceitual para Tofino (via extern de hardware AES)

**Publicação sugerida:** IEEE/ACM SOSR, IEEE LCN  
**Ferramentas:** BMv2 source (C++14), OpenSSL, p4c, Mininet

---

#### P2 — Anti-replay por janela deslizante em P4

**Lacuna:** a proteção anti-replay atual usa apenas epoch (granularidade de minutos a horas). Dentro do mesmo epoch, qualquer pacote capturado pode ser repetido.

**Proposta:** implementar um mecanismo de janela deslizante por identidade, similar ao usado em IPsec (RFC 6479). Cada identidade mantém um registrador de número de sequência e um bitmap dos últimos N pacotes aceitos.

**Desafios em P4:**
- Operações atômicas em registradores (resolvido no BMv2; complexo em hardware)
- Memória: N bits × MAX_IDENTITIES registradores
- Sincronização após perda de pacote ou reordenação

**Publicação sugerida:** IEEE Transactions on Network and Service Management  
**Ferramentas:** P4_16, v1model registers, experimentos de injeção de replay

---

#### P3 — Quarentena autônoma no plano de dados ✅ Implementado em D2

**Status:** implementado em `p4src/colorless.p4`. O pipeline compara fanout/SYN com registradores de threshold dentro da janela temporal e aciona `quarantine_state[id] = 1` sem round trip.

**Questões de pesquisa abertas (pós-implementação):**
- Qual o ganho real de latência vs. watch loop? (Experimento E7 em `experiments_d1.py`)
- Como adaptar thresholds por classe sem retreinar o RF inteiro?
- Comportamento em tráfego em rajada que cruza o limite da janela temporal?

**Publicação sugerida:** IEEE INFOCOM, USENIX NSDI  
**Ferramentas:** `p4src/colorless.p4`, `ml/rf_trainer.py`, experimentos E5–E7

---

#### P4 — Federação de identidade em topologias multi-switch ✅ Implementado em D1

**Status:** implementado em `topology_d1.py`. Três switches BMv2 em anel com VTEPs VXLAN transportam o identity shim intacto entre switches. O `ctrl_node.py` propaga enroll, quarentena e epoch via TCP ring.

**Questões de pesquisa abertas (pós-implementação):**
- Como escalar o anel de controle para N > 3 switches sem degradação de eleição?
- Segurança do canal TCP ring: falta autenticação mútua TLS entre ctrl_nodes.
- Trade-off de consistência em redes particionadas: Bully vs. Raft/Paxos.

**Publicação sugerida:** IEEE/ACM Transactions on Networking, IEEE S&P  
**Ferramentas:** `ctrl_node.py`, `topology_d1.py`, experimentos E8–E12

---

#### P5 — MUD + Estágio B: política declarativa + detecção comportamental

**Lacuna:** P4Ward (MUD em P4) define a política de referência mas não detecta desvios em tempo real. O Estágio B detecta desvios mas não tem uma definição formal de política por dispositivo.

**Proposta:**
1. Arquivo MUD do fabricante → política de referência (quais IPs/portas são permitidos)
2. Estágio B → desvio comportamental (quantos SYNs, fan-out)
3. Plano de dados: verifica MUD **e** monitora contadores
4. Se comportamento diverge do MUD → quarentena autônoma (Estágio C)

**Publicação sugerida:** IEEE/ACM IMC, ACM CCS  
**Ferramentas:** RFC 8520 parser Python, P4Ward codebase, este projeto

---

#### P6 — RandomForest multi-árvore com Planter para fingerprinting em P4

**Lacuna:** o `admission.py` usa RandomForest no controlador (software). Para ambientes de alta velocidade, seria desejável rodar a inferência diretamente no switch.

**Proposta:** usar o framework Planter (Zheng et al.) para compilar o RandomForest de fingerprinting (13 features, 5 classes) em tabelas P4. Comparar:
1. Acurácia: RF em Python vs. RF compilado em P4
2. Latência de decisão: Python (ms) vs. P4 in-network (µs)
3. Taxa de throughput suportada

**Publicação sugerida:** IEEE GLOBECOM, IEEE LCN  
**Ferramentas:** Planter framework, P4_16, BMv2, dataset de fingerprints reais

---

#### P7 — Dataset real de fingerprints para treinamento do admission.py

**Lacuna:** o RandomForest do `admission.py` é treinado em dados sintéticos. Em produção, dispositivos reais têm comportamento mais ruidoso e variado.

**Proposta:**
1. Coletar tráfego de ≥ 20 dispositivos de cada classe (PCs, IoTs, impressoras, APs, câmeras)
2. Rotular manualmente cada dispositivo
3. Extrair o vetor de 13 features do `admission.py`
4. Treinar e avaliar RF, Gradient Boosting e SVM com validação cruzada
5. Quantificar o impacto de features ausentes (dispositivo sem DHCP, sem mDNS)

**Publicação sugerida:** IEEE NetSoft, SBRC  
**Ferramentas:** Scapy, scikit-learn, pandas, Wireshark/tcpdump

---

#### P8 — Avaliação de portabilidade para Tofino e comparação de desempenho

**Lacuna:** todo o desenvolvimento usa BMv2, que não é representativo de hardware real em termos de desempenho e restrições de memória.

**Proposta:** portar o pipeline `colorless.p4` para a arquitetura TNA (Tofino Native Architecture) e medir:
1. Throughput máximo (Mpps) em Tofino vs. BMv2
2. Latência de processamento por pacote
3. Impacto do Bloom filter no uso de SRAM do Tofino
4. Limitações de TNA que exigem refatoração do P4

**Restrições conhecidas de TNA:**
- Sem `range` match nativo (simular com ternary ou múltiplas entradas exact)
- Externs diferentes para registradores
- Acesso a registradores mais restrito (stateful ALU)

**Publicação sugerida:** IEEE/ACM SOSR, USENIX NSDI  
**Ferramentas:** Intel Tofino SDK, p4i (IDE Tofino), laboratório de hardware

---

#### P9 — Extensão para redes sem fio (Wi-Fi) com 802.11r/802.11i

**Lacuna:** o pipeline assume conectividade cabeada. Em redes Wi-Fi, a mobilidade (roaming entre APs) e a troca de chaves 802.11i (4-way handshake WPA2/WPA3) interagem com o mecanismo de identity shim de formas não endereçadas.

**Proposta:**
1. Modelar como o identity shim se comporta quando um cliente Wi-Fi faz roaming
2. Investigar se o epoch pode ser sincronizado com a troca de PTK (Pairwise Transient Key) do 802.11i
3. Implementar em Mininet-WiFi

**Questões de pesquisa:**
- O epoch compartilhado entre múltiplos APs introduz janela de replay?
- Como coordenar a rotação de epoch com o handshake WPA2 sem interrupção de serviço?

**Publicação sugerida:** IEEE INFOCOM, IEEE Transactions on Wireless Communications  
**Ferramentas:** Mininet-WiFi, hostapd, P4 para APs virtuais

---

#### P10 — Integração com SIEM e análise forense de quarentenas

**Lacuna:** o projeto produz logs locais (stdout + audit_log do device_registry), mas não integra com sistemas de gerenciamento de eventos de segurança (SIEM).

**Proposta:**
1. O controlador exporta eventos de quarentena, anomalias e admissões em formato OpenTelemetry ou syslog estruturado
2. Integração com Elastic Stack (Elasticsearch + Kibana) ou Grafana
3. Dashboard em tempo real: identidades ativas, distribuição de classes, eventos de quarentena, latência de admissão
4. Análise forense: correlação de eventos

**Publicação sugerida:** SBRC, IEEE NetSoft, SBSEG  
**Ferramentas:** OpenTelemetry SDK Python, Elastic Stack, Grafana, Prometheus

---

#### P11 — Avaliação de precisão do RF temporal: sintético vs. real vs. misto

**Contexto:** o `TemporalRFTrainer` é inicializado com dados sintéticos e refinado incrementalmente com snapshots reais dos registradores BMv2. A qualidade desse processo não foi mensurada sistematicamente.

**Proposta (Experimento E6 em `experiments_d1.py`):**
1. Treinar três versões do modelo: 100% sintético, 100% real, 50% sintético + 50% real
2. Avaliar precisão, recall e F1 por classe em tráfego real não-visto
3. Medir o ponto de cruzamento: a partir de quantas amostras reais o modelo misto supera o sintético puro
4. Estudar o efeito do drift após 10 rotações de epoch

**Publicação sugerida:** IEEE GLOBECOM, IEEE LCN, SBRC  
**Ferramentas:** `ml/rf_trainer.py`, `experiments_d1.py` (E6), Mininet com tráfego real

---

#### P12 — Segurança do anel de controle: autenticação mútua TLS entre ctrl_nodes

**Status:** HMAC-SHA256 com anti-replay por timestamp implementado (`ctrl_node.py`). mTLS documentado em `docs/D1_D2_design.md` como caminho de produção, mas não codificado.

**Proposta:**
1. Substituir TCP puro por TLS 1.3 com certificados por nó (X.509 autoassinados ou via CA interna)
2. Adicionar autenticação mútua (mTLS): cada ctrl_node verifica o certificado do par
3. Medir overhead de latência na propagação de `enroll` e `epoch_commit` com TLS vs. sem TLS
4. Discutir rotação de certificados em paralelo com rotação de epoch

**Publicação sugerida:** IEEE S&P (workshop), SBSEG  
**Ferramentas:** Python `ssl` module, OpenSSL, `ctrl_node.py`, experimentos E9/E11

---

#### P13 — Escalabilidade do Bully para N > 3 switches com análise de convergência

**Contexto:** a eleição Bully foi validada com exatamente 3 nós. O algoritmo tem complexidade de mensagens O(n²) e tolerância a falhas menor que Raft ou Paxos.

**Proposta:**
1. Estender `topology_d1.py` para 5 e 7 switches em anel
2. Medir tempo de convergência da eleição como função de n
3. Simular falhas parciais: dois nós caem simultaneamente
4. Comparar com uma implementação mínima de Raft em termos de convergência e número de mensagens

**Questão de pesquisa:** existe um valor de n a partir do qual o overhead do Bully torna inviável usar o projeto em redes de campus reais?

**Publicação sugerida:** IEEE/ACM Transactions on Networking, IFIP Networking  
**Ferramentas:** `ctrl_node.py`, Mininet, tcpdump para contagem de mensagens

---

## 3. Resumo por prioridade de impacto

| Prioridade | Itens | Justificativa |
|---|---|---|
| **Alta** — corretude e segurança | L2, L1, L12, L8 | Anti-replay, HMAC no plano de dados, mTLS no anel, mac_bypass sem cripto |
| **Média** — completude acadêmica | P11, P7, P3 (questões abertas), P13 | Avaliação RF, dataset real, latência E7, escala Bully |
| **Longa prazo** — contribuição nova | P5, P6, P8, P9 | MUD+B, Planter, Tofino, Wi-Fi |
