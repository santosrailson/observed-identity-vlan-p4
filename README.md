# Portas Colorless Definidas por Identidade — Laboratório de Pesquisa P4_16 / BMv2

Este repositório começou como um PoC didático de "portas colorless" — atribuição
dinâmica de VLAN em um switch de acesso — mas foi reescrito como um laboratório de
pesquisa que explora três ideias que vão além da funcionalidade colorless comercial
encontrada em produtos Juniper / Aruba / Cisco / Fortinet:

- **Estágio A — Identidade criptográfica (em vez de MAC).** A chave de classificação
  não é mais a porta de entrada nem o MAC de origem, mas um token de 64 bits vinculado
  por HMAC transportado em um cabeçalho L2 shim (EtherType `0x88B5`). O plano de
  controle computa `HMAC-SHA256(master_key, mac || epoch)` offline e instala o token
  resultante no plano de dados. Epochs desatualizados são rejeitados.

- **Estágio B — Classificação comportamental no plano de dados.** O pipeline mantém
  registradores por identidade — pacotes, bytes, TCP SYNs, fan-out de destino (filtro
  de Bloom) — e executa uma pequena árvore de decisão compilada do scikit-learn em uma
  tabela ternária indexada por `range`. A saída é uma classe de dispositivo
  (`pc | iot | printer | suspect`).

- **Estágio C — Quarentena autônoma.** Um registrador `quarantine_state`, indexado por
  `identity_id`, pode forçar qualquer identidade para a VLAN 999 sem nenhuma ida e
  volta ao controlador por pacote. O controlador vira o bit quando uma identidade
  monitorada diverge do seu perfil declarado.

O objetivo deste laboratório é **pesquisa**, não produção. O HMAC é computado no
controlador; o plano de dados apenas faz verificação por correspondência exata, pois
é isso que o hardware classe P4 / Tofino consegue fazer na velocidade de linha hoje.

---

## Estrutura do repositório

### PoC base (1 switch)

| Arquivo | Função |
|---|---|
| `colorless.p4` | Pipeline P4_16 — Estágios A + B + C, `mac_bypass`, VLAN de staging (intocado) |
| `control_plane.py` | Controlador de identidade: HMAC, tokens, árvore, quarentena, enroll, `digest-poll` |
| `identity_client.py` | Helper scapy para hosts Mininet — encapsula quadros em `identity_t` |
| `topo.py` | Topologia Mininet de 1 switch + 3 hosts (intocada) |
| `bmv2.py` | Wrapper BMv2/Mininet (ONF, Apache 2.0) |
| `device_registry.py` | Banco SQLite de pré-cadastro: MACs, responsáveis, classe, validade, `bypass_mode` |
| `registrar.py` | Daemon de auto-enroll por registry |
| `admission.py` | Daemon de controle de admissão: fingerprinting passivo → RF → admit/reject/hold |
| `experiments.py` | Experimentos E1–E4 (1 switch) |
| `_smoketest.py` | Smoke test automatizado — 8 verificações, `8 / 8 checks passed` |
| `bootstrap_container.sh` | Instala dependências Python no container |
| `docker-compose.yml` | Container `p4lang/behavioral-model`, privilegiado, bind-mounted |

### Extensões D1/D2/Resiliência

| Arquivo | Função |
|---|---|
| `p4src/colorless.p4` | Pipeline estendido: VXLAN (D1) + registradores temporais + quarentena autônoma (D2) |
| `p4src/colorless_d1d2.json` | Pipeline compilado (182 KB) — gerado por `p4c-bm2-ss --arch v1model` |
| `ml/rf_trainer.py` | `TemporalRFTrainer`: RF 13 features → DT 4 features raw → regras P4 range |
| `ml/models/` | Snapshots versionados do modelo (JSON, gerados em execução) |
| `ctrl_node.py` | Controlador autônomo: eleição Bully, papéis Global/Local, anel TCP, heartbeat UDP |
| `topology_d1.py` | Topologia Mininet em anel: 3 switches BMv2 + 6 hosts, Thrift 9090/9091/9092 |
| `experiments_d1.py` | Experimentos E8–E12 (mobility, epoch, quarantine, failover, reentry) |
| `run_tests_d1d2.py` | Suite integrada — sobe anel + E8/E9/E10 + ML — `9 / 9 checks passed` |
| `config_s1.json` | Config do nó 1: thrift=9090, heartbeat=9191, control=9292 |
| `config_s2.json` | Config do nó 2: thrift=9091, heartbeat=9192, control=9293 |
| `config_s3.json` | Config do nó 3: thrift=9092, heartbeat=9193, control=9294 |
| `colorless-controller.service` | Unit systemd para auto-restart do ctrl_node |
| `docs/D1_D2_design.md` | Decisões arquiteturais: digest por polling, VXLAN header swap, Bully vs Raft, etc. |

### Artefatos gerados (ignorados pelo git)

| Arquivo | Conteúdo |
|---|---|
| `policy.json` | Perfis de VLAN, epoch atual |
| `inventory.json` | Dispositivos enrollados, tokens, identity_ids |
| `secrets.json` | Chave mestra HMAC (**chmod 600**) |
| `behavior_tree.json` | Última DT compilada |
| `device_registry.db` | Banco SQLite de pré-cadastro |
| `results/<ts>/*.jsonl` | Resultados de experimentos, legíveis por máquina |

> O antigo `Colorless_Ports_PoC_Relatorio_Tecnico.pdf` e `generate_pdf.py` descrevem
> o pipeline anterior baseado em porta e são mantidos apenas como referência histórica.

---

## Pipeline de admissão de dispositivos

O projeto agora suporta dois caminhos de encaminhamento distintos e uma VLAN de
staging pré-admissão, tornando o laboratório mais próximo de um fluxo real de
onboarding empresarial.

### Mapa de VLANs

| VLAN | Finalidade |
|---|---|
| 10 | Dispositivos de usuário final (pc) |
| 20 | Dispositivos IoT |
| 30 | Impressoras |
| 200 | **Staging** — dispositivos desconhecidos aguardam aqui até o `admission.py` decidir |
| 210 | Pontos de acesso (caminho bypass) |
| 220 | Câmeras IP (caminho bypass) |
| 999 | Quarentena — tokens adulterados, epochs desatualizados, dispositivos rejeitados |

### Classes de dispositivos

| Classe | Caminho de enroll | Observações |
|---|---|---|
| `pc` | identity shim (Estágios A/B/C) | Token HMAC obrigatório |
| `iot` | identity shim (Estágios A/B/C) | Token HMAC obrigatório |
| `printer` | identity shim (Estágios A/B/C) | Token HMAC obrigatório |
| `accesspoint` | tabela `mac_bypass` | Sem identity shim; admitido por MAC |
| `camera` | tabela `mac_bypass` | Sem identity shim; admitido por MAC |
| `suspect` | quarentena | Sinalizado pelo watcher do Estágio C |

### Decisão de encaminhamento (por pacote)

```
Quadro recebido
    │
    ├─ tem identity shim? ──► identity_classification (Estágio A)
    │                               │
    │                         token + epoch válidos?
    │                           ├── sim ──► contadores Estágio B → verificação quarentena Estágio C
    │                           └── não ──► VLAN 999
    │
    └─ sem shim ─────────────► tabela mac_bypass
                                    ├── MAC bypass conhecido ──► VLAN 210 / 220 / ...
                                    └── MAC desconhecido     ──► VLAN 200 (staging)
                                                                        │
                                                                 admission.py decide
                                                                   ├── admit  → enroll() → VLAN final
                                                                   ├── reject → VLAN 999
                                                                   └── hold   → permanece na VLAN 200
```

### Daemons de enroll

Dois daemons opcionais cobrem o fluxo de auto-enroll. Escolha conforme o
nível de confiança na rede:

**`registrar.py`** — leve, somente registry. Pré-cadastre os dispositivos em
`device_registry.db` antes de conectá-los. O daemon fareja novos MACs e os
enrolla imediatamente se aparecerem no banco.

```bash
# Pré-cadastrar um dispositivo
python3 device_registry.py add \
    --mac aa:bb:cc:dd:ee:ff --name "Notebook-Alice" \
    --class pc --owner alice@exemplo.com --expires-days 365

# Iniciar o daemon
sudo python3 registrar.py --ifaces s1-eth1 s1-eth2 s1-eth3
```

**`admission.py`** — fingerprinting completo + ML. Adequado quando os dispositivos
não estão pré-cadastrados. Coleta 8 segundos de sinais passivos (opções DHCP,
ARP, mDNS, LLDP, pilha TCP/IP), depois sonda banners HTTP, executa um classificador
RandomForest e verifica com `device_registry.db` antes de decidir.

```bash
sudo python3 admission.py --ifaces s1-eth1 s1-eth2 s1-eth3
# opcional: sudo python3 admission.py --ifaces s1-eth1 --collect-window 15 --report
```

Os dois daemons são independentes; `admission.py` substitui `registrar.py`
para dispositivos de infraestrutura (`accesspoint`, `camera`) nos quais o
identity shim não é viável.

---

## Início rápido

### PoC base (1 switch)

```bash
# Sobe o container (bind-mount nesta pasta)
docker compose up -d
docker exec -it p4-colorless-poc bash

# Dentro do container
cd /root/colorless_poc
apt-get install -y -q mininet iproute2 iputils-ping python3-pip
python3 -m pip install mininet scapy scikit-learn numpy
p4c --target bmv2 --arch v1model colorless.p4   # ou use colorless.json já compilado
python3 topo.py
```

`topo.py` enrolla h1=pc, h2=iot, h3=printer, cria tokens HMAC, carrega a DT bootstrap
em `behavior_classifier`, configura grupos multicast e abre o CLI do Mininet.

### Extensões D1/D2 (anel de 3 switches)

O pipeline estendido já está compilado em `p4src/colorless_d1d2.json`. Para rodar
a suite de testes integrada diretamente:

```bash
docker exec -it p4-colorless-poc bash -c \
  "cd /root/colorless_poc && pkill -9 simple_switch 2>/dev/null; mn -c >/dev/null 2>&1; \
   python3 run_tests_d1d2.py"
```

Para subir o anel interativamente e explorar com o CLI:

```bash
docker exec -it p4-colorless-poc bash
cd /root/colorless_poc
pkill -9 simple_switch 2>/dev/null; mn -c >/dev/null 2>&1
python3 topology_d1.py   # sobe 3 switches + 6 hosts e abre CLI do Mininet
```

---

## Cenários de demonstração

Antes de executar qualquer cenário, limpe o estado de execuções anteriores:

```bash
pkill -9 simple_switch 2>/dev/null; mn -c >/dev/null 2>&1
rm -f policy.json inventory.json secrets.json behavior_tree.json
python3 topo.py
```

Em seguida, dentro do CLI do Mininet (`mininet> `):

### Cenário 1 — Tráfego legítimo com identity tag

```bash
# dentro do CLI do Mininet
h3 python3 identity_client.py serve &
h1 python3 identity_client.py ping --dst 10.0.0.3 -n 3
```

`h3` deve receber o identity shim e o IP interno. Os pings funcionam porque tanto
`h1` quanto `h3` estão enrollados e na VLAN 10.

### Cenário 2 — Adulteração de token (defesa do Estágio A)

```bash
h1 python3 identity_client.py send --dst 10.0.0.3 --tamper-token
```

O token não corresponde mais a `identity_classification`, então o pacote é forçado
para a VLAN de quarentena (999) e descartado em `mac_forwarding` (sem regra para
VLAN 999 + dstMAC, ação padrão `flood`, mas essa VLAN não tem peers).

### Cenário 3 — Replay de epoch desatualizado

```bash
# no host (fora do Mininet), rotacione o epoch:
docker exec -it p4-colorless-poc python3 /root/colorless_poc/control_plane.py rotate-epoch
docker exec -it p4-colorless-poc python3 /root/colorless_poc/control_plane.py sync

# dentro do Mininet, replaye um pacote com epoch antigo:
h1 python3 identity_client.py send --dst 10.0.0.3 --tamper-epoch -1
```

O registrador `current_epoch` agora é maior que o `epoch` reproduzido. O pacote é
colocado em quarentena.

### Cenário 4 — Reação autônoma do Estágio C

```bash
# Terminal 1 (host): inicia o watcher autônomo
docker exec -it p4-colorless-poc python3 /root/colorless_poc/control_plane.py watch

# Terminal 2 (dentro do Mininet): h2 está enrollado como IoT mas começa
# a se comportar como um port scanner
mininet> h2 python3 identity_client.py flood --syn -n 600 -i 0
```

Em poucos segundos o watcher deve imprimir algo como:

```
[12:04:11] QUARANTINE id=2 mac=00:00:00:00:00:02 :: iot fanout 73 > 5
```

Os pacotes subsequentes de `h2` vão para a VLAN 999. Para liberar:

```bash
python3 control_plane.py release --identity-id 2
```

### Cenário 5 — Aprendizado comportamental contínuo

Enquanto o laboratório está em execução, é possível retreinar a árvore a partir do
estado atual dos registradores:

```bash
python3 control_plane.py train --max-depth 4
```

A árvore é carregada ao vivo em `behavior_classifier`. As folhas são salvas em
`behavior_tree.json` para inspeção do que foi aprendido.

---

## Experimentos (para o artigo acadêmico)

Cada experimento exige um estado limpo do laboratório. Reinicie antes de cada execução:

```bash
pkill -9 simple_switch 2>/dev/null; mn -c >/dev/null 2>&1
rm -f policy.json inventory.json secrets.json behavior_tree.json
python3 topo.py
```

Em seguida, em um segundo terminal (ou pelo CLI do Mininet):

```bash
docker exec -it p4-colorless-poc bash
cd /root/colorless_poc
```

`experiments.py` grava resultados legíveis por máquina em `results/<run>/*.jsonl`.

| Experimento | Pergunta respondida | Comando |
|---|---|---|
| E1 — correção de token | Quantos pacotes adulterados / desatualizados o Estágio A realmente bloqueia? | `python3 experiments.py e1-token --dst 10.0.0.3 --repeat 100` |
| E2 — impacto da rotação | Qual é a perda de pacotes durante uma rotação de epoch? | `python3 experiments.py e2-rotation --identity-id 1 --observe-seconds 5` |
| E3 — latência de reação | Quão rápida é a quarentena autônoma comparada a um round trip RADIUS+CoA? | `python3 experiments.py e3-reaction --identity-id 2 --flood-count 600` |
| E4 — acurácia do classificador | Qual é a matriz de confusão do Estágio B sob tráfego rotulado? | `python3 experiments.py e4-accuracy --duration 60` |

Para E4, conduza cada host com um perfil de tráfego rotulado (um terminal por host)
usando `identity_client.py` e pós-processe os snapshots offline.

---

## Testes automatizados

### Smoke test — PoC base (1 switch)

`_smoketest.py` sobe o laboratório, executa oito verificações, imprime PASS/FAIL para
cada uma e encerra. Use-o para confirmar que um checkout limpo funciona.

```bash
docker exec -it p4-colorless-poc bash -c \
  "cd /root/colorless_poc && pkill -9 simple_switch 2>/dev/null; mn -c >/dev/null 2>&1; \
   rm -f policy.json inventory.json secrets.json behavior_tree.json; \
   python3 _smoketest.py"
```

Saída esperada: `8 / 8 checks passed`.

| # | Verificação | Estágio |
|---|-------------|---------|
| 1 | ICMP com identity tag válido chega ao destino | A |
| 2 | Token adulterado não incrementa contadores de Stage B | A |
| 3 | Epoch desatualizado é rejeitado sem exceção | A |
| 4 | Flood de h2: contador de pkts sobe ≥ 50 | B |
| 5 | Flood de h2: contador de SYNs sobe ≥ 30 | B |
| 6 | Flood de h2: fan-out via Bloom sobe ≥ 5 | B |
| 7 | Identidade em quarentena não incrementa Stage B | C |
| 8 | Rotação de epoch incrementa `current_epoch` para 2 | — |

---

### Testes D1/D2/Resiliência — anel de 3 switches

`run_tests_d1d2.py` sobe a topologia em anel (`topology_d1.py`), executa E8/E9/E10 e
os testes de ML D2, e encerra com PASS/FAIL por verificação.

```bash
docker exec -it p4-colorless-poc bash -c \
  "cd /root/colorless_poc && pkill -9 simple_switch 2>/dev/null; mn -c >/dev/null 2>&1; \
   python3 run_tests_d1d2.py"
```

Saída esperada: `9 / 9 checks passed`.

| # | Verificação | Resultado obtido |
|---|-------------|-----------------|
| 1 | E8 executou sem erro | — |
| 2 | E8 — h1 detectado em s3 após migração | 0.118 s (baseline EAP: 2.0 s, **17× mais rápido**) |
| 3 | E9 — `current_epoch` atualizado nos 3 switches | epoch 3 → 4 em s1, s2, s3 |
| 4 | E10 — quarentena propagada nos 3 switches | s1=0.16 s, s2=0.20 s, s3=0.24 s (< 1 ciclo HB de 2 s) |
| 5 | RF treinou com dados sintéticos | 160 amostras, 50 árvores |
| 6 | DT destilado gerou regras P4 | 2 regras de range compiladas |
| 7 | Thresholds computados (fanout 95p) | threshold\_fanout=40, threshold\_syn=5 |
| 8 | Links físicos s1↔s2↔s3 estabelecidos | veth pairs criados |
| 9 | `identity_client` h1 → h3 cross-switch | frame com identity shim enviado |

---

### Experimentos E11/E12 — failover e reentrada (requer ctrl_node)

E11 (eleição Bully) e E12 (reentrada com state_dump) precisam de três instâncias de
`ctrl_node.py` rodando em paralelo. Após subir a topologia:

```bash
# Terminal 1 — s1 (nó 1, inicia como Local)
docker exec -it p4-colorless-poc bash -c \
  "cd /root/colorless_poc && python3 ctrl_node.py config_s1.json"

# Terminal 2 — s2 (nó 2, torna-se Global após eleição)
docker exec -it p4-colorless-poc bash -c \
  "cd /root/colorless_poc && python3 ctrl_node.py config_s2.json"

# Terminal 3 — s3 (nó 3, Global inicial — maior node_id)
docker exec -it p4-colorless-poc bash -c \
  "cd /root/colorless_poc && python3 ctrl_node.py config_s3.json"
```

Em seguida, em outro terminal:

```bash
# E11 — mata o Global (s3) e mede tempo de eleição
docker exec -it p4-colorless-poc bash -c \
  "cd /root/colorless_poc && python3 experiments_d1.py e11-failover \
   --h1-mac 00:00:00:01:00:01"

# E12 — reinicia s3 com state_dump para recuperar estado consistente
docker exec -it p4-colorless-poc bash -c \
  "cd /root/colorless_poc && python3 ctrl_node.py config_s3.json \
   --request-state-dump && \
   python3 experiments_d1.py e12-reentry"
```

Comportamento esperado para E11: novo Global eleito em < 9 s (3 × heartbeat\_timeout).
Comportamento esperado para E12: s3 entra como Local sem sobrescrever o estado do novo Global.

---

## Limitações e notas honestas de escopo

1. **HMAC não é computado no plano de dados.** P4_16 / v1model não tem criptografia
   nativa. O plano de dados faz apenas verificação por correspondência exata de um
   token pré-computado. Isso é portável para Tofino. Colocar o HMAC dentro do binário
   BMv2 (extern) é viável, mas não portaria para hardware e é portanto considerado um
   beco sem saída para este trabalho.
2. **Anti-replay é grosseiro.** Apenas o `epoch` é verificado; nonces por pacote seriam
   a contramedida adequada. Isso fica como trabalho futuro.
3. **Dimensionamento do filtro de Bloom** em `colorless.p4` é generoso (4096 bits ×
   1024 identidades) porque o BMv2 não tem pressão de memória. Uma portagem para Tofino
   reduziria isso e aceitaria a taxa mais alta de falsos positivos.
4. **A árvore de decisão é treinada offline.** Essa é a escolha arquitetural correta
   para P4 — veja Planter, IIsy, pForest. Treinamento online no plano de dados não é
   realista com os alvos atuais.
5. **A reação do Estágio C vive atualmente no controlador** (loop `watch`). Mover o
   gatilho completamente para o plano de dados (ex.: comparar uma feature com um
   registrador de limiar por classe e virar `quarantine_state` em P4) é uma extensão
   pequena mas bem delimitada que empurraria a contribuição além da literatura existente.
6. **Switch único.** A continuidade de identidade entre switches (o identity shim
   sobrevive a um hop de tronco?) não é abordada. Federação multi-switch é um
   desdobramento natural.
7. **O RandomForest de `admission.py` é treinado com dados sintéticos.** Os vetores de
   fingerprint são heurísticas criadas manualmente. Uma implantação real exigiria um
   dataset de captura rotulado. A decisão do ML é sempre verificada contra
   `device_registry.db`; a admissão autônoma para dispositivos não cadastrados só é
   ativada com confiança ≥ 80% para classes bypass conhecidas.
8. **O caminho `mac_bypass` não tem proteção criptográfica.** Dispositivos de
   infraestrutura admitidos apenas por MAC são suscetíveis a spoofing. A verificação de
   inconsistência do `admission.py` (classe ML ≠ classe do registry com confiança
   ≥ 85%) é uma mitigação parcial, não uma contramedida completa.

---

## Referências para leitura antes de submeter qualquer coisa

- Hauser et al., **P4sec** (IEEE Access 2023) — 802.1X / MACsec / IPsec em P4
- Hauser et al., **P4-MACsec** (IEEE Access 2020)
- Kang et al., **Poise** (USENIX Security 2020) — BYOD sensível ao contexto em P4
- Fink et al., **P4Ward** (IEEE LCN 2025) — controle de acesso baseado em MUD em P4
- Zheng et al., **Planter** / **IIsy** / **pForest** — árvores ML compiladas para P4
- Mazloum et al., 2022 — survey sobre aplicações de segurança em P4 (Computer Networks)
