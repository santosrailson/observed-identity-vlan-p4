# Cenário 3 — C3: Segmentação de VLANs por Identidade Criptográfica em Plano de Dados P4

O núcleo comparável foi dividido explicitamente em duas versões:

- `C3-v0`: token HMAC/epoch reutilizável, mantido como ablação e demonstração
  da vulnerabilidade de replay;
- `C3-v1`: challenge-response HMAC com `Kd` por dispositivo, nonce do cliente
  e servidor, `session_id` não sequencial, TTL, revogação por link-down e
  enforcement na chave `(ingress_port, device_id, session_id)`.

Em C3-v1, `epoch` não entra no HMAC: ele é exclusivo da ablação C3-v0. A
proteção contra replay de v1 vem do challenge com nonces, do `session_id`, do
consumo do desafio e do vínculo da sessão à porta.

![Arquitetura prática da segmentação de VLANs por identidade criptográfica em plano de dados P4](figuras/arquitetura.png)

## Coleta demonstrável

Na raiz:

```bash
python3 run_matrix.py --scenario C3 --phase pilot --blocks 20 --seed 20260829
```

Compatibilidade dentro deste diretório:

```bash
python3 experiments.py --quick --report
python3 experiments.py --runs 20
```

O resultado é gravado em `../results/raw/` no schema SDD 1.2. O arquivo
[`p4/colorless_v1.p4`](p4/colorless_v1.p4) registra o contrato de enforcement:
o controlador verifica a prova e o switch aplica a entrada P4Runtime; a `Kd`
nunca vai para o data plane. Com `--report`, a mesma execução também gera PNG,
PDF e CSV em `../results/figures/relatorios/`.

## Células C3

| Experimento | Fluxo | Resultado esperado |
| --- | --- | --- |
| E6 | secure reattach | novo desafio, sessão instalada e segmento correto |
| E7 | fast path após sessão | lookup rápido sem nova prova por pacote |
| E8 | token C3-v0 | ablação de desempenho |
| E10 | replay do token v0 | aceitação registrada como falsa aceitação |
| E11 | replay do challenge v1 | bloqueio por desafio consumido |
| E12 | reattach sob carga/miss-flood | sessão válida e rate limit observável |

Os nonces e provas são armazenados apenas como hash no JSONL. O modo comum é
determinístico para permitir reprodução; `SecureIdentityEngine` usa CSPRNG
quando instanciado sem fábrica de nonce.

## Backend real p4c/simple_switch_grpc

O profile `real` transforma o contrato em uma demonstração executável:

```bash
bash scripts/run_real_bmv2.sh
```

Ele compila `colorless_v1.p4` com `p4c`, inicia `simple_switch_grpc --no-p4`,
carrega o pipeline e instala `C3Ingress.session_policy` usando
`p4runtime-shell`. Em seguida, duas veths exercitam o dataplane sem Scapy:
uma sessão válida é encaminhada; uma sessão desconhecida e a mesma sessão em
outra porta são descartadas. Os resultados auditáveis são gravados em
`../results/real_bmv2/`.

![Pipeline real p4c, BMv2 e P4Runtime](figuras/backend_real_p4runtime.png)

Validação end-to-end registrada em 2026-08-29: 30/30 sessões válidas foram
encaminhadas, 30 entradas foram lidas de volta pelo controlador, e houve zero
falsas aceitações para sessão desconhecida ou porta incorreta. Na mesma
execução, o p50/p95 do forwarding foi 0,959/1,581 ms e o p50/p95 de uma
inserção P4Runtime foi 0,280/0,645 ms. São números de um smoke funcional
BMv2, não benchmark de ASIC.

Para verificar todos os fontes P4 no compilador:

```bash
docker compose --profile real -f docker-compose.yml run --rm p4c-v1 \
  python3 scripts/compile_bmv2.py --all
```

Essa verificação foi executada com sucesso e compilou C1, C2, C3-v0 e C3-v1
no container `p4lang/p4c:1.2.5.15`. O smoke end-to-end usa somente C3-v1;
`--all` é a checagem de portabilidade dos demais fontes.

Em uma instalação nativa, o cliente pode ser instalado com
`python3 -m pip install -r requirements-p4runtime.txt`; o switch ainda deve
ser compilado com suporte a PI/P4Runtime.

Esse backend é uma validação funcional real, com relógio monotônico do host.
O wrapper sobe em modo desacoplado, espera a saída da sonda e remove os
containers automaticamente. O smoke padrão usa uma Kd efêmera explicitamente
marcada no resultado (`kd_source=ephemeral_lab_only`); o fluxo provisionado
usa `--secret-file` no controlador.
Ele não substitui automaticamente a matriz estatística: `stats.py` mantém
`measurement_mode` separado para não comparar latência de BMv2 com a referência
discreta ou inferir desempenho de hardware.

## Provisionamento de `Kd`

```bash
python3 scripts/provision.py --device-id dev-pc-01 \
  --mac 02:00:00:00:00:01 --class user --vlan 10 \
  --controller-file secrets.json \
  --endpoint-file /tmp/dev-pc-01-secret.json
```

O script usa 256 bits de CSPRNG, grava controlador e endpoint com modo 600 e
recusa rotação acidental. `secrets.json` está no `.gitignore`; o canal de
provisionamento é uma pré-condição confiável do laboratório.

## Artefatos legados e testes

`colorless.p4`, `control_plane.py`, `admission.py`, `ml/` e os manifests
históricos permanecem para reprodução da tese/D2. Eles estão fora do núcleo
C3-v1 comparável; não se deve usar o token v0 como mecanismo de segurança.

```bash
python3 -m unittest discover -s tests -v
python3 topo.py --json
python3 topo.py --verify-pipeline
```
