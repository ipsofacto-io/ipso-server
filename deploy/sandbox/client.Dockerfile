# Throwaway client with the released ipso binary, for trying login and registry commands against the sandbox.
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
ARG TARGETARCH
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl passwd tar \
 && rm -rf /var/lib/apt/lists/*
COPY install-ipso.sh /tmp/install-ipso.sh
RUN bash /tmp/install-ipso.sh && rm /tmp/install-ipso.sh \
 && useradd --create-home --uid 1000 --shell /bin/bash sandbox \
 && mkdir -p /work && chown sandbox:sandbox /work
WORKDIR /work
USER sandbox
CMD ["sleep", "infinity"]
