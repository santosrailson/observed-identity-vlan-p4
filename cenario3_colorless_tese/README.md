# Cenário 3 — Portas Colorless definidas por identidade (tese)

Este laboratório é uma cópia adaptada do núcleo da tese: token HMAC de 64 bits
com epoch (Estágio A), Random Forest temporal com 13 features destilado em
árvore P4 (Estágio B) e quarentena autônoma por limiar no plano de dados
(Estágio C/D2). Os artefatos copiados ficam em `p4/`, `control_plane.py`,
`identity_client.py`, `admission.py`, `device_registry.py`, `registrar.py` e
`ml/`.

O experimento comparativo usa deliberadamente **um switch BMv2 e quatro
portas**, pois ele prova A/B/C/D2 sem herdar a falha conhecida do anel D1/VXLAN
da PoC original: o caminho de túnel remove o identity shim antes de entregar
ao switch remoto. `ctrl_node.py` e os `config_s*.json` permanecem copiados
como referência de pesquisa, não como evidência de entrega VXLAN.

![Arquitetura Colorless](figuras/arquitetura.png)

## Executar isoladamente

```bash
cd cenario3_colorless_tese
docker compose up -d
docker compose exec colorless-lab bash bootstrap.sh
docker compose exec colorless-lab python3 experiments.py --quick
# N=30:
docker compose exec colorless-lab python3 experiments.py --runs 30
docker compose down
```

O JSON `p4/colorless_d1d2.generated.json` foi compilado da cópia adaptada do
P4. Verifique a topologia de experimento com:

```bash
docker compose exec colorless-lab python3 topo.py --json
docker compose exec colorless-lab python3 topo.py --verify-pipeline
```

## Eventos e interpretação

| Evento | Comportamento |
|---|---|
| E-A | Perfil temporal passa pelo RF, token HMAC/epoch é emitido e a VLAN é atribuída sem operação humana. |
| E-B | A mesma identidade muda de porta, mantendo token/VLAN sem reconfigurar portas. |
| E-C | Após o limiar D2, o P4 escreve `quarantine_state` e força VLAN 999 sem controlador. |
| E-D | Token ausente/inválido é isolado da rede produtiva em VLAN 999. |

O D2 copiado usa `WINDOW_DURATION_US = 60_000_000`. Por isso E-A inclui
`observation_window_ms=60000`; em E-C, `latency_ms` mede somente a aplicação
após o limiar, enquanto `end_to_end_reaction_ms` soma a janela de detecção.
Não esconda essa distinção ao interpretar os gráficos.

Também há uma limitação de segurança da PoC: a tabela P4 valida `(token, epoch)`
e não o MAC de origem; um token capturado pode ser replayado no mesmo epoch.
E-D mede apenas token inválido, e `blocked` significa ausência de acesso às
VLANs produtivas — não necessariamente ausência de entrega física a um sink
de quarentena.

## Testes

```bash
python3 -m unittest discover -s tests -v
```

Eles verificam HMAC/epoch, isolamento por token inválido, mobilidade sem
reconfiguração, limiar D2 e admissão de um perfil RF compatível.
