# Cenário 2 — C2: NAC, 802.1X e VLAN dinâmica

O cenário mantém a máquina semântica de PEAP/RADIUS e o P4 `default deny`.
Para comparação, `common/matrix.py` registra quatro variantes no mesmo bloco:
PEAP, EAP-TLS full, EAP-TLS resumed e MAB.

![Arquitetura 802.1X/PEAP](figuras/arquitetura.png)

## Coleta demonstrável

Na raiz:

```bash
python3 run_matrix.py --scenario C2 --phase pilot --blocks 20 --seed 20260829
```

Compatibilidade dentro deste diretório:

```bash
python3 experiments.py --quick --report
python3 experiments.py --runs 20
```

Os comandos geram o mesmo schema SDD 1.2 em `../results/raw/`. A pilha
`authenticator.py` continua útil para inspecionar estados e CoA, mas não deve
ser confundida com uma implementação interoperável de FreeRADIUS/hostapd/TLS.
Com `--report`, a coleta também gera PNG, PDF e CSV resumidos em
`../results/figures/relatorios/`.

## Células C2

| Experimento | Variante | Evidência |
| --- | --- | --- |
| E2 | PEAP | Access-Accept, atributos VLAN e segmento correto |
| E3 | EAP-TLS full | custo de autenticação completa |
| E4 | EAP-TLS resumed | baseline de reconexão |
| E5 | MAB | timeout documentado e VLAN dinâmica |
| E9 | MAB com MAC clonado | `false_acceptance=true`, pois MAB não prova posse criptográfica |

O runner registra mensagens de autenticação, bytes de controle, requisições
RADIUS, atributos `Tunnel-Type`, `Tunnel-Medium-Type` e
`Tunnel-Private-Group-ID`, além de sucesso, bloqueio e motivo de falha.

## Testes e demonstração sem container

```bash
python3 -m unittest discover -s tests -v
python3 supplicant.py --user alice --password alice-demo-2026 \
  --mac 02:00:00:00:00:01 --port 1
```

Docker/BMv2 é opcional para a coleta de referência. Os tempos do runner são
eventos lógicos auditáveis e não uma medição de TLS físico.
