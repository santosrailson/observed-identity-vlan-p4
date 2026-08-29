# Runtime do profile real. O sufixo latest-24 evita depender do ambiente
# mínimo da imagem legada e fornece uma base atual para veth/AF_PACKET.
FROM p4lang/behavioral-model:latest-24

USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 python3-minimal ca-certificates bash \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace/cenario3_colorless_tese
