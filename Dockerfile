# CPU-only, offline-ready Zero Trust MCP Security Broker container (port 8200)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SENTINEL_BROKER_HOST=0.0.0.0 \
    SENTINEL_BROKER_PORT=8200 \
    POLICY_PATH=/app/policies/acme_policy.yaml \
    AUDIT_LOG_PATH=/app/data/audit.jsonl \
    AUDIT_PRIVATE_KEY_PATH=/app/data/audit_ed25519.pem \
    AUDIT_PUBLIC_KEY_PATH=/app/data/audit_ed25519.pub.pem \
    REQUEST_TIMEOUT_SECONDS=25

WORKDIR /app

RUN useradd -m -u 10001 brokeruser && \
    mkdir -p /app/data /app/policies && \
    chown -R brokeruser:brokeruser /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY policies/ /app/policies/
COPY src/ /app/src/

RUN chown -R brokeruser:brokeruser /app
USER brokeruser

EXPOSE 8200

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8200/health', timeout=2)"

CMD ["uvicorn", "src.broker.server:app", "--host", "0.0.0.0", "--port", "8200"]
