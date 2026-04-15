# Shield — pure-Python stdlib reverse proxy WAF
#
# Build:
#   docker build -f shield/deploy/Dockerfile -t nsicorp/shield:latest .
#
# Run:
#   docker run -d --name shield \
#     -p 9091:9091 \
#     -e SHIELD_UPSTREAM=http://host.docker.internal:8000 \
#     -v $(pwd)/data/shield_state:/app/data/shield_state \
#     nsicorp/shield:latest
#
# Multi-arch: amd64, arm64, riscv64 — Shield has zero native deps,
# runs on anything python:3.11-slim supports (Linux x86/ARM, macOS
# via Docker Desktop, Windows via WSL2, ARM-Cortex SBCs).

FROM python:3.11-slim AS runtime

LABEL org.opencontainers.image.title="Shield" \
      org.opencontainers.image.description="NSI Shield — commercial defensive reverse-proxy WAF" \
      org.opencontainers.image.vendor="National Security Intelligence" \
      org.opencontainers.image.source="https://nsicorp.org"

# Non-root user for the service
RUN groupadd -r shield && useradd -r -g shield -d /app -s /sbin/nologin shield

WORKDIR /app

# Source code — engine is needed by shield.py for the shared family
# registry; data/ is mounted from the host for persistence of the
# learned-rules state.
COPY shield/shield.py           /app/shield/shield.py
COPY shield/exploit_engine.py   /app/shield/exploit_engine.py
COPY shield/battle.py           /app/shield/battle.py
COPY shield/purge_corpus.py     /app/shield/purge_corpus.py
COPY shield/__init__.py         /app/shield/__init__.py
COPY engine                     /app/engine

RUN mkdir -p /app/data/shield_state /app/data/ares_red_corpus \
    && chown -R shield:shield /app

USER shield

EXPOSE 9091

ENV SHIELD_UPSTREAM=http://127.0.0.1:9090 \
    PYTHONUNBUFFERED=1

HEALTHCHECK --interval=30s --timeout=5s --retries=3 --start-period=5s \
    CMD python3 -c "import urllib.request,sys; \
        sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:9091/shield/health',timeout=3).status==200 else 1)"

ENTRYPOINT ["python3", "shield/shield.py", "--listen", "0.0.0.0:9091"]
CMD []
