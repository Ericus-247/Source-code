# Pinned Python 3.11 slim base image for isolated SecureCode AI Scanner Service
FROM python:3.11.11-slim-bookworm

ARG GITLEAKS_VERSION=8.30.1

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0 \
    HOME=/home/scanner

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      tar \
    && rm -rf /var/lib/apt/lists/*

# Install pinned Gitleaks release binary
RUN curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" -o /tmp/gitleaks.tar.gz \
    && tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks \
    && chmod 0755 /usr/local/bin/gitleaks \
    && rm -f /tmp/gitleaks.tar.gz \
    && gitleaks version

# Create non-root scanner user
RUN groupadd --system --gid 10001 scanner \
    && useradd --system --uid 10001 --gid scanner --home-dir /home/scanner --create-home scanner

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt \
    && semgrep --version

# Pre-bundle trusted pinned Semgrep rulesets into the image so scans run offline with no network egress
COPY configuration /app/configuration
COPY app /app/app
COPY scanners /app/scanners

RUN mkdir -p /tmp/securecode-workspaces \
    && chown -R scanner:scanner /app /home/scanner /tmp/securecode-workspaces

USER scanner

EXPOSE 8001

HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8001/api/v1/health')"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8001", "--workers", "1"]
