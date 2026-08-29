# Cenário 1 — C1: VLAN tradicional por porta

Este laboratório mantém a referência P4 de VLAN estática. A coleta
comparável oficial fica centralizada em `common/matrix.py`, para que C1 use os
mesmos blocos dos baselines C2 e C3.

![Arquitetura VLAN estática](figuras/arquitetura.png)

## Coleta demonstrável

Na raiz do repositório:

```bash
python3 run_matrix.py --scenario C1 --phase pilot --blocks 20 --seed 20260829
```

Ou, preservando o comando histórico:

```bash
python3 experiments.py --quick --report
python3 experiments.py --runs 20
```

O wrapper histórico agora grava o schema SDD 1.2 em `../results/raw/` e não
produz um formato estatístico separado. Com `--report`, ele também gera um
PNG de alta resolução, PDF vetorial e CSV compacto em
`../results/figures/relatorios/`.

## Células C1

| Experimento | Demonstração | Métrica principal |
| --- | --- | --- |
| E1 | `pc-01` sai da porta 1 (VLAN 10) e entra na porta 2 (VLAN 20) | `segment_correct=false`, bloqueio e `operator_recovery_ms` |
| E1b | `pc-01` sai da porta 1 e entra na porta 4, ambas VLAN 10 | `T_segment_ok_ms` e corretude |

O resultado explicita a diferença entre ser encaminhado por uma porta e estar
no segmento correto. C1 não autentica identidade; a recuperação de E1 exige
operação/configuração humana.

## Caminho P4 opcional

`p4/static_vlan.p4` e `p4/static_vlan.json` continuam disponíveis para
inspeção/BMv2. `topo.py --json`, `admin_cli.py show` e os testes unitários
verificam a política local. O tempo gerado pelo runner comum é uma referência
discreta, não um benchmark de hardware.

```bash
python3 -m unittest discover -s tests -v
```
