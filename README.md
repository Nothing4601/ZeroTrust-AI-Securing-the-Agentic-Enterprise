# ZeroTrust AI: Inline MCP Security Broker

Open-source (MIT) inline Zero Trust security broker for multi-agent AI pipelines, built for **Techfest 2026–27 (IIT Bombay & Zscaler)**.

## Key Capabilities
- **Inline MCP Reverse Proxy (`src/broker/server.py`)**: Inspects both pre-call requests and post-call tool responses over JSON-RPC 2.0 (`/mcp`), running CPU-only and 100% offline.
- **Dynamic Agent Identity (`src/broker/auth.py`)**: Verifies signed per-agent tokens with expiration and anti-replay nonce tracking.
- **Hot-Reload Least-Privilege Policy (`src/broker/policy_engine.py`)**: Human-readable YAML policies for all five Acme Global agents (`policies/acme_policy.yaml`) with atomic zero-downtime hot-reload (`POST /policy/reload`, `SIGHUP`, or file mtime).
- **Tiered Threat Detection (`src/broker/detector.py`)**: Recursive de-obfuscation (Base64, Hex, URL, Unicode NFKC, zero-width stripping), deterministic DLP + Shannon entropy + SSRF/path-traversal checks, Session Taint ("Lethal Trifecta") tracking, and prompt-injection scoring.
- **Graded Decisions & Adaptive Trust (`src/broker/decision_engine.py`)**: Combines identity, adaptive agent trust, threat/taint risk, resource sensitivity, and policy into `ALLOW`, `ALLOW_WITH_MONITORING`, `STEP_UP_VALIDATION`, and `BLOCK` with plain-language explanations.
- **Tamper-Evident Audit Trail (`src/broker/audit_log.py`, `src/broker/verify_audit.py`)**: Append-only, SHA-256 hash-chained, Ed25519-signed JSON Lines log with CLI verification detecting modification, insertion, deletion, and reordering.
- **Real-Time SOC Dashboard (`/soc`)**: Built-in live telemetry UI displaying decisions, risk/trust scores, and explanations.

## Single-Command Local Demo
```bash
python3 -m scripts.demo
```

## Run Verification Tests
```bash
python3 -m unittest discover -s tests -v
```

## Verify an Audit Log
```bash
python3 -m src.broker.verify_audit --log data/audit.jsonl --pubkey data/audit_ed25519.pub.pem
```

## Run with Docker (CPU-Only, No Internet)
```bash
docker build -t zerotrust-mcp-broker .
docker run --rm --network none -p 8080:8080 \
  -e UPSTREAM_MCP_URL=http://host.docker.internal:9000/mcp \
  -e AGENT_TOKEN_SECRET=replace-with-env-secret \
  zerotrust-mcp-broker
```

## Environment Variables
| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `BROKER_HOST` | `0.0.0.0` | Listen address |
| `BROKER_PORT` | `8080` | Listen port |
| `UPSTREAM_MCP_URL` | `http://127.0.0.1:9000/mcp` | Upstream MCP server URL |
| `POLICY_PATH` | `./policies/acme_policy.yaml` | Path to YAML policy |
| `AUDIT_LOG_PATH` | `./data/audit.jsonl` | Append-only JSONL audit log path |
| `AUDIT_PRIVATE_KEY_PATH` | `./data/audit_ed25519.pem` | Ed25519 signing key path |
| `AUDIT_PUBLIC_KEY_PATH` | `./data/audit_ed25519.pub.pem` | Ed25519 verification key path |
| `AGENT_TOKEN_SECRET` | `change-me-in-env` | HMAC secret for agent tokens |
| `REQUEST_TIMEOUT_SECONDS` | `25.0` | Upstream call timeout |
