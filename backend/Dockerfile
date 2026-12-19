# syntax=docker/dockerfile:1.7
# Build context: repository root.
# AutoAudit.AI backend image: API server, Celery worker and CLI share this image.
FROM python:3.12-slim-bookworm AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

ARG GITLEAKS_VERSION=8.21.2
ARG SEMGREP_VERSION=1.101.0

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

# Gitleaks (secret scanner) - static binary from the official release, checksum verified.
RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in amd64) ga=x64 ;; arm64) ga=arm64 ;; *) echo "unsupported arch $arch"; exit 1 ;; esac; \
    base="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}"; \
    file="gitleaks_${GITLEAKS_VERSION}_linux_${ga}.tar.gz"; \
    curl -fsSLo /tmp/gl.tgz "$base/$file"; \
    curl -fsSLo /tmp/gl.sums "$base/gitleaks_${GITLEAKS_VERSION}_checksums.txt"; \
    (cd /tmp && grep " $file\$" gl.sums | sed "s#$file#gl.tgz#" | sha256sum -c -); \
    tar -xzf /tmp/gl.tgz -C /usr/local/bin gitleaks; \
    rm -f /tmp/gl.tgz /tmp/gl.sums; \
    gitleaks version

WORKDIR /app
COPY backend/requirements.txt backend/requirements-dev.txt backend/requirements.lock ./
# Semgrep lives in an isolated virtualenv: it pins many transitive packages.
RUN python -m venv /opt/semgrep && /opt/semgrep/bin/pip install "setuptools<75" "semgrep==${SEMGREP_VERSION}" \
    && ln -s /opt/semgrep/bin/semgrep /usr/local/bin/semgrep \
    && ln -s /opt/semgrep/bin/pysemgrep /usr/local/bin/pysemgrep \
    && semgrep --version
RUN pip install -r requirements-dev.txt -c requirements.lock && bandit --version

# Unprivileged runtime user; repository workspaces live in a dedicated volume.
RUN useradd --create-home --uid 10001 autoaudit \
    && mkdir -p /data/workspaces /data/uploads \
    && chown -R autoaudit:autoaudit /data

COPY --chown=autoaudit:autoaudit backend/ /app
COPY --chown=autoaudit:autoaudit compliance_controls /app/compliance_controls
# Bundled sample (DUMMY credentials only) used by app.scripts.seed_demo
COPY --chown=autoaudit:autoaudit sample_repositories/vulnerable-clinic-app /app/demo/vulnerable-clinic-app

USER autoaudit
ENV SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0 \
    AUTOAUDIT_CONTROLS_DIR=/app/compliance_controls

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
  CMD curl -fsS http://localhost:8000/api/health || exit 1
# The api is reachable only from nginx on the compose network, so it trusts X-Forwarded-For from any peer
# (nginx sets it to the real client IP). The demo seed runs in the background so it never blocks or kills startup.
CMD ["sh", "-c", "alembic upgrade head && python -m app.scripts.seed_controls && { if [ \"$DEMO_MODE\" = true ]; then (python -m app.scripts.seed_demo || echo 'demo seed failed; see the error above') & fi; } && exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips '*'"]
