# Cenário 2 — 802.1X/PEAP com VLAN dinâmica

Este cenário modela a arquitetura NAC usada por switches Cisco, Juniper e
Aruba: supplicant, authenticator, RADIUS e atribuição dinâmica de VLAN. O P4
em `p4/dot1x.p4` mantém **default deny** e deixa passar pré-autenticação apenas
para EAPOL (`EtherType 0x888e`). Após `Access-Accept`, uma entrada
`(porta, MAC) → VLAN` é instalada em `session_policy`.

`authenticator.py` é uma máquina de estados semântica EAP/PEAP/MSCHAPv2,
com atributos RADIUS corretos e `CoA` para VLAN 999. Não é uma implementação
interoperável de TLS/PEAP/MSCHAPv2, FreeRADIUS ou hostapd. A base `users.db` é
SQLite e guarda PBKDF2-SHA256 com salt, nunca senha em claro.

![Arquitetura 802.1X/PEAP](figuras/arquitetura.png)

## Executar isoladamente

```bash
cd cenario2_dot1x_peap
docker compose up -d
docker compose exec dot1x-lab bash bootstrap.sh
docker compose exec dot1x-lab python3 experiments.py --quick
# N=30:
docker compose exec dot1x-lab python3 experiments.py --runs 30
docker compose down
```

O bootstrap cria `users.db` com credenciais estritamente didáticas. Para
inspecionar um fluxo individual:

```bash
docker compose exec dot1x-lab python3 supplicant.py \
  --user alice --password alice-demo-2026 --mac 02:00:00:00:00:01 --port 1
```

## Estados e eventos

```text
UNAUTHORIZED → IDENTITY → PEAP_TLS → MSCHAP_CHALLENGE → AUTHORIZED
AUTHORIZED → QUARANTINED (CoA) | DISCONNECTED (mudança de porta)
```

| Evento | Comportamento |
|---|---|
| E-A | Autentica, recebe `Tunnel-Private-Group-ID` e VLAN dinâmica. |
| E-B | Revoga a sessão na porta antiga e faz reautenticação completa. |
| E-C | Um detector dispara CoA autenticado; a sessão passa para VLAN 999. |
| E-D | MAC spoofado sem credencial válida recebe Access-Reject. |

PEAP-MSCHAPv2 aqui demonstra que **spoofar somente o MAC não basta**. Não se
deve interpretar isso como proteção contra roubo de credenciais.

## Testes

```bash
python3 -m unittest discover -s tests -v
```

Os testes cobrem default-deny sem credencial, Access-Accept/VLAN, revogação da
porta anterior, CoA válido e CoA com autenticador inválido.
