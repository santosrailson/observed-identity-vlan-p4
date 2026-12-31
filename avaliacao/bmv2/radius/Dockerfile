# Imagem dos testes: sondas em Python e os programas do cenário 802.1X/RADIUS.
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        freeradius freeradius-utils hostapd wpasupplicant openssl iproute2 python3 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /workspace
