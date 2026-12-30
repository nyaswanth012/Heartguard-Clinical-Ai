# Multi-stage hardened container for HeartGuard v2 (FastAPI)
FROM python:3.11-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential libpq-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends libpq5 curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system hg && useradd --system --gid hg --home-dir /app --shell /usr/sbin/nologin hg

WORKDIR /app
COPY --from=builder /install /usr/local
COPY --chown=hg:hg backend ./backend
COPY --chown=hg:hg frontend ./frontend
COPY --chown=hg:hg data ./data
COPY --chown=hg:hg models ./models
COPY --chown=hg:hg app.py ./app.py

RUN mkdir -p /app/database && chown -R hg:hg /app/database

USER hg
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD sh -c 'curl -fsS "http://127.0.0.1:${PORT:-8000}/health" || exit 1'

CMD ["sh", "-c", "exec uvicorn backend.main:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips='*'"]
