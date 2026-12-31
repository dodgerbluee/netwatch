# syntax=docker/dockerfile:1.7

FROM --platform=$BUILDPLATFORM node:24-bookworm-slim AS frontend
WORKDIR /build/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend ./
RUN npm run build

# ----- builder -----------------------------------------------------------
FROM python:3.12-slim-bookworm AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build

# Build deps for any wheels that need compiling (cffi etc.)
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
ARG VERSION=0.0.0-dev
RUN sed -i "s/^__version__ = .*/__version__ = \"$VERSION\"/" src/netwatch/__init__.py
COPY --from=frontend /build/src/netwatch/web/static/frontend ./src/netwatch/web/static/frontend

RUN pip install --upgrade pip build \
    && pip wheel --wheel-dir /wheels .

# ----- runtime -----------------------------------------------------------
FROM python:3.12-slim-bookworm AS runtime

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    NETWATCH_DATA_DIR=/data

RUN apt-get update \
    && apt-get install -y --no-install-recommends tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 netwatch \
    && useradd --uid 10001 --gid netwatch --no-create-home --home-dir /data --shell /usr/sbin/nologin netwatch \
    && mkdir -p /data /app \
    && chown netwatch:netwatch /data

WORKDIR /app

COPY --from=builder /wheels /wheels
RUN pip install --no-index --find-links=/wheels netwatch \
    && rm -rf /wheels

COPY LICENSE NOTICE /usr/share/doc/netwatch/
COPY docker-entrypoint.sh /usr/local/bin/

EXPOSE 8099

# Healthcheck hits the readiness endpoint that doesn't require UniFi/MQTT
# to be reachable, so the container is "healthy" once the HTTP server is up.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; \
        urllib.request.urlopen('http://127.0.0.1:' + os.environ.get('NETWATCH_HTTP_PORT', '8099') + '/healthz', timeout=3)"

# Starts as root only to take over data from earlier versions, then runs as netwatch.
ENTRYPOINT ["docker-entrypoint.sh"]

# The released number, passed by the build. It is shown in the account menu.
ARG VERSION=dev
ENV NETWATCH_VERSION=$VERSION
LABEL org.opencontainers.image.title="netwatch" \
      org.opencontainers.image.description="WiFi device watcher for UniFi + Home Assistant" \
      org.opencontainers.image.source="https://github.com/dodgerbluee/netwatch" \
      org.opencontainers.image.licenses="PolyForm-Noncommercial-1.0.0" \
      org.opencontainers.image.version="$VERSION"
