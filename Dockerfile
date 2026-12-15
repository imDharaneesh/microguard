# API + worker image
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates curl docker.io \
 && rm -rf /var/lib/apt/lists/*

# Gitleaks (secret scanner) and OPA CLI
ARG GITLEAKS_VERSION=8.21.2
RUN curl -sSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
    | tar -xz -C /usr/local/bin gitleaks || echo "gitleaks download failed; built-in secret scan will be used"

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . .
RUN pip install --no-deps -e .

RUN useradd -m -u 10001 microguard && mkdir -p /data && chown microguard /data
ENV MG_DATA_DIR=/data
EXPOSE 8000
CMD ["microguard", "serve", "--host", "0.0.0.0", "--port", "8000"]
