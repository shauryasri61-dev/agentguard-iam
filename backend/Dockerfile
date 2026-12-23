# ==============================================================================
# AgentGuard IAM — Hardened Multi-Stage Dockerfile (Python 3.12)
# Security choices:
#   1. Slim base image = smaller attack surface.
#   2. Non-root user (`appuser`) = if attacker exploits code, they aren't root!
#   3. Built-in healthcheck = orchestrators detect unhealthy containers fast.
# ==============================================================================

FROM python:3.12-slim AS builder

WORKDIR /build
COPY pyproject.toml ./
COPY app ./app

RUN pip install --no-cache-dir --prefix=/install .

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Create dedicated non-root system user and group.
RUN groupadd --system appgroup && useradd --system --gid appgroup appuser

WORKDIR /app
COPY --from=builder /install /usr/local
COPY app ./app

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
