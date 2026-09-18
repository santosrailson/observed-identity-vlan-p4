# C3-agentless

Implementação P4 de segmentação VLAN zero-touch baseada em sinais observados
pela rede. O endpoint envia Ethernet e DHCP normais; não carrega agente,
credencial, `device_id`, `Kd` ou `fingerprint_tag`.

```text
sinais observados → controladora/SQLite → P4Runtime → lease (porta, MAC) → VLAN
```

## Componentes

| Caminho | Responsabilidade |
| --- | --- |
| `p4/c3_agentless.p4` | enforcement access/trunk 802.1Q, FDB por VLAN e `default drop` |
| `scripts/agentless_p4runtime_controller.py` | classificação no servidor e programação P4Runtime |
| `scripts/agentless_inventory.py` | enrollment, status e inventário SQLite privado |
| `../controller_web/` | painel responsivo para inventário, leases, eventos e plano P4 da controladora |
| `scripts/agentless_identity_demo.py` | demonstra E13–E17 sem BMv2 |
| `scripts/agentless_packet_probe.py` | sonda Ethernet real do access/trunk |
| `experiments.py` | matriz estatística e geração de artefatos |
| `management_comparison.json` | contrato do workflow comparativo C3 × C2 (Juniper Colorless 802.1X/RADIUS) |
| `../run_management_experiments.py` | gera G01–G04, CSVs e gráficos de gestão sem substituir esta topologia |

## Topologia de demonstração

```text
endpoint ── p1 access ─┐
recurso  ── p2 access ─┼── S1 P4 ── p3 trunk 802.1Q ── firewall/agregação
                       └── P4Runtime vindo da controladora
```

Portas access descartam quadros VLAN vindos do endpoint. O controlador define
a VLAN somente depois de classificar a observação; portas trunk exigem tag e
allow-list explícita. Não há VLAN nativa implícita.

A comparação de gestão preserva esse mesmo S1 P4, o enlace access e a troca
entre portas. C2 é o nome dado ao baseline Juniper Colorless com
802.1X/RADIUS: um modelo semântico, não uma segunda topologia nem uma execução
de Junos. Ele existe para comparar a reentrada do C3 com reautenticação, VLAN
dinâmica e Accounting do fluxo colorless. Em G01, ambos os fluxos já foram
preparados; a diferença de gestão é que C3 não exige supplicant nem credencial
no endpoint após a aprovação inicial do perfil observado.

## Comandos

```bash
# A partir da raiz do repositório
python3 run_management_experiments.py --quick --phase pilot
python3 run_experiments.py --quick --phase pilot
python3 run_tests.py

# Compilação local, quando p4c estiver instalado
python3 c3_agentless/scripts/compile_bmv2.py

# Teste real BMv2 + P4Runtime + Ethernet
bash c3_agentless/scripts/run_real_agentless_bmv2.sh

# Painel local da controladora, com perfis didáticos
python3 -m controller_web --demo
```

Leia o [README da raiz](../README.md) para a comparação de gestão, estatísticas,
limites de clonagem e fluxo de cadastro.
