# Tabela de resultados — Segmentação de VLANs por identidade observada em P4

Os tempos são resultados do modelo de referência com relógio monotônico virtual; não representam benchmark de ASIC ou hardware de produção.

| Experimento | Métrica | n | Média ± DP (ms) | Mediana (ms) | P95 (ms) | Resultado |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| E13 | T_segment_ok_ms | 30 | 4.716 ± 0.060 | 4.709 | 4.805 | 100.0% sucesso |
| E14 | T_fast_path_ms | 30 | 0.382 ± 0.014 | 0.381 | 0.402 | 100.0% sucesso |
| E15 | security_decision_ms | 30 | 1.042 ± 0.035 | 1.039 | 1.101 | 100.0% bloqueado |
| E16 | security_decision_ms | 30 | 1.045 ± 0.036 | 1.040 | 1.094 | 100.0% bloqueado |
| E17 | security_decision_ms | 30 | 1.054 ± 0.037 | 1.068 | 1.101 | 100.0% falsa aceitação residual |
