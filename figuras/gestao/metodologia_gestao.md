# Metodologia — comparação de gestão

## Escopo comparável

Os dois fluxos usam o mesmo enlace access, VLAN de destino e mudança da porta access 1 para a porta access 2; a porta 3 permanece trunk 802.1Q. A topologia P4 do C3 não é substituída. C2 é o nome deste baseline semântico de *Dynamic VLAN Assignment for Colorless Ports* documentado pela Juniper: 802.1X bloqueia a porta antes da autenticação e o RADIUS retorna atributos de túnel/VLAN dinâmica. Não há Junos, switch Juniper, servidor RADIUS ou ASIC sendo executado nesta coleta.

## Casos

- **G01 — reentrada:** ativo legítimo troca de porta. Mede a reautorização e os artefatos administrativos gerados.
- **G02 — clone simultâneo:** a mesma identidade aparece em duas portas ativas. C3 coloca as duas em fail-closed; o baseline usa uma política RADIUS/NAC `deny_new` explicitamente configurada para recusar a nova sessão.
- **G03 — clone sequencial sem credencial:** depois de `link-down`, o atacante reproduz os sinais L2 observáveis. C3 demonstra a falsa aceitação residual; 802.1X/RADIUS rejeita o caso por falta de credencial válida. O teste não cobre credencial roubada, certificado comprometido ou chave privada copiada.
- **G04 — revogação:** uma decisão de administração elimina uma autorização ativa. C3 remove a lease P4; o baseline revoga o principal e envia Disconnect/CoA, registrando Accounting-Stop.

## Métricas de gestão

- **Ações humanas durante o evento:** decisões interativas exigidas para que o caso termine. Em G01, o cadastro/aprovação inicial do perfil C3 e o provisionamento prévio do supplicant/credencial C2 ficam fora da janela de reentrada.
- **Pré-requisitos no endpoint:** elementos de ciclo de vida necessários no cliente para o fluxo (supplicant e credencial no baseline; zero no C3).
- **Mensagens de controle:** mensagens semânticas de EAP/RADIUS/P4Runtime no workflow, não pacotes observados no fio.
- **Operações de política no switch:** intenção de instalar/remover a regra ou VLAN dinâmica.
- **Auditoria persistente:** eventos que o fluxo preserva para investigação e conformidade.

## Estatística e limites de inferência

Cada bloco randomiza a ordem de G01--G04 e das variantes. Os tempos somam etapas parametrizadas do arquivo `c3_agentless/management_comparison.json` e aplicam jitter determinístico de ±3% definido pela seed. São reportados média, desvio-padrão, P5, P25, P50, P75, P90, P95, P99, IQR e IC bootstrap percentil de 95% para descrição da distribuição do modelo.

Não é aplicado Mann--Whitney, teste t, p-valor ou afirmação de superioridade de fabricante: as amostras não são observações independentes de dispositivos Juniper reais. Para um benchmark de produção, substitua as etapas parametrizadas por timestamps coletados em uma bancada com switch, RADIUS, certificados, carga, versão de Junos e condições de rede declaradas.
