# Fórmulas estatísticas — Segmentação de VLANs por identidade observada em P4

Para uma amostra temporal \(x_1, \ldots, x_n\):

- Média: \(\bar{x}=\frac{1}{n}\sum_{i=1}^{n}x_i\).
- Desvio-padrão amostral: \(s=\sqrt{\frac{1}{n-1}\sum_{i=1}^{n}(x_i-\bar{x})^2}\).
- Percentil \(P_p\): interpolação linear sobre os valores ordenados; são reportados P5, P25, P50, P75, P90, P95 e P99.
- Intervalo interquartil: \(IQR=P_{75}-P_{25}\).
- ECDF: \(F_n(x)=\frac{1}{n}\sum_{i=1}^{n}\mathbb{1}(x_i\leq x)\).
- Taxa de bloqueio: \(R_b=\frac{N_{bloqueado}}{N}\); taxa de falsa aceitação: \(R_{FA}=\frac{N_{falsa\ aceitação}}{N}\).

O IC de 95% da média usa bootstrap percentil com 4.000 reamostragens determinísticas. E13 e E14 são métricas operacionais distintas; E15--E17 são decisões de contenção/risco e não são submetidos a teste de hipótese pareado com E13/E14.
