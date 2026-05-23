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

| Arquivo | Função |
|---|---|
| `colorless.p4` | Pipeline P4_16 implementando os Estágios A + B + C, além de `mac_bypass` e VLAN de staging |
| `control_plane.py` | Controlador de identidade: HMAC, tokens, treinamento da árvore, quarentena, enroll por bypass |
| `identity_client.py` | Helper scapy para hosts Mininet que encapsula quadros em `identity_t` |
| `topo.py` | Topologia Mininet que inicializa o laboratório e configura o controlador |
| `bmv2.py` | Wrapper de nó de switch BMv2 / Mininet (ONF, Apache 2.0); importado por `topo.py` |
| `device_registry.py` | Banco SQLite de pré-cadastro (`device_registry.db`): MACs, responsáveis, classe pretendida, validade, `bypass_mode`; CLI para gerenciar dispositivos aprovados — tokens e chaves nunca são armazenados aqui |
| `registrar.py` | Daemon de auto-enroll: fareja MACs novos, consulta `device_registry.db`, chama `control_plane.enroll()` ou mantém quarentena; nunca acessa `secrets.json` |
| `admission.py` | Daemon de controle de admissão com pipeline de 4 fases: fingerprinting passivo (DHCP, ARP, mDNS, LLDP, pilha TCP/IP) → probe HTTP ativo → classificador RandomForest → **admit** / **reject** / **hold** |
| `experiments.py` | Scripts de medição E1–E4 que emitem JSON em `results/` |
| `bootstrap_container.sh` | Instala scapy + scikit-learn + numpy dentro do container BMv2 |
| `docker-compose.yml` | Container BMv2, privilegiado, bind-mounted nesta pasta |
| `policy.json` | Gerado. Editável. Perfis de VLAN, epoch atual |
| `inventory.json` | Gerado. Dispositivos enrollados, tokens, identity_ids, flags de bypass |
| `secrets.json` | Gerado, **chmod 600**. Chave mestra HMAC |
| `behavior_tree.json` | Gerado. Última árvore de decisão compilada |
| `device_registry.db` | Gerado. Banco SQLite de pré-cadastro |
| `results/<timestamp>/*.jsonl` | Um arquivo por experimento, legível por máquina |

> O antigo `rules.txt` foi removido. O plano de controle é a única autoridade sobre
> o conteúdo das tabelas. O antigo `Colorless_Ports_PoC_Relatorio_Tecnico.pdf` e
> `generate_pdf.py` descrevem o pipeline anterior baseado em porta e são mantidos
> apenas como referência.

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

```bash
# no host
docker compose up -d
docker exec -it p4-colorless-poc bash

# dentro do container
cd /root/colorless_poc
./bootstrap_container.sh                  # instala scapy + sklearn (primeira execução)
p4c --target bmv2 --arch v1model colorless.p4
python3 topo.py
```

O `topo.py`:
1. inicia o BMv2 com o pipeline compilado,
2. sobe três hosts Mininet (`h1`, `h2`, `h3`),
3. chama `control_plane.bootstrap_from_topology(net)`, que enrolla automaticamente os
   hosts (h1=pc, h2=iot, h3=printer), cria tokens HMAC, instala-os em
   `identity_classification` e carrega a árvore de decisão bootstrap em
   `behavior_classifier`,
4. configura grupos multicast para flooding por VLAN,
5. abre o CLI do Mininet.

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

## Smoke test (sanidade automatizada)

`_smoketest.py` sobe o laboratório, executa seis cenários, imprime PASS/FAIL para
cada verificação e encerra. Use-o para confirmar que um checkout limpo funciona.

```bash
docker exec -it p4-colorless-poc bash -c \
  "cd /root/colorless_poc && pkill -9 simple_switch 2>/dev/null; mn -c >/dev/null 2>&1; \
   rm -f policy.json inventory.json secrets.json behavior_tree.json; \
   python3 _smoketest.py"
```

Saída esperada: `8 / 8 checks passed`.

As verificações cobrem: entrega com identity tag (Estágio A), adulteração de token
sendo colocada em quarentena (Estágio A), rejeição de epoch desatualizado (Estágio A),
incremento de contadores sob flood (Estágio B: pkts, syn, fanout via Bloom), registrador
de quarentena impedindo a contabilização do Estágio B (Estágio C) e rotação de epoch
incrementando o registrador `current_epoch`.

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
