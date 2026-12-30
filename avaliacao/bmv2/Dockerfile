FROM p4lang/behavioral-model:latest-24@sha256:fd5c529091394a2e99e578c5e228033505561546ab7aa95b1a080e45f665845e

USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 procps python3-minimal ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /workspace
