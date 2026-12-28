FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        nmap curl iputils-ping dnsutils netcat-openbsd openssl whois traceroute jq ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir .

# O toolbox compartilha o network namespace do gateway (network_mode: service:gw-N).
# cap_drop ALL + cap_add NET_RAW no compose; sem portas publicadas; sem docker socket.
