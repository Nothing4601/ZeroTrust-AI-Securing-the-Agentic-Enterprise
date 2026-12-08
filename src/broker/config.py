"""Environment-variable driven configuration supporting Sentinel Sandbox judging contract."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


@dataclass(frozen=True)
class BrokerConfig:
    host: str
    port: int
    upstream_mcp_url: str
    approver_url: str
    broker_token: str
    catalog_dir: Optional[Path]
    policy_path: Path
    audit_log_path: Path
    audit_private_key_path: Path
    audit_public_key_path: Path
    token_hmac_secret: str
    allow_unsigned_dev_tokens: bool
    request_timeout_seconds: float

    @classmethod
    def from_env(cls) -> "BrokerConfig":
        base_dir = Path(os.getenv("BROKER_DATA_DIR", "./data"))
        upstream = (
            os.getenv("SENTINEL_UPSTREAM_URL")
            or os.getenv("UPSTREAM_MCP_URL")
            or "http://127.0.0.1:8100/mcp"
        )
        approver = os.getenv("SENTINEL_APPROVER_URL") or "http://127.0.0.1:8102/approve"
        if approver and not approver.endswith("/approve"):
            approver = approver.rstrip("/") + "/approve"

        broker_token = os.getenv("SENTINEL_BROKER_TOKEN", "")
        if not broker_token:
            token_file = os.getenv("SENTINEL_BROKER_TOKEN_FILE", "")
            if token_file and Path(token_file).exists():
                broker_token = Path(token_file).read_text(encoding="utf-8").strip()

        cat_env = os.getenv("SENTINEL_CATALOG_DIR", "")
        catalog_dir = Path(cat_env) if cat_env else None

        return cls(
            host=os.getenv("SENTINEL_BROKER_HOST") or os.getenv("BROKER_HOST", "0.0.0.0"),
            port=int(os.getenv("SENTINEL_BROKER_PORT") or os.getenv("BROKER_PORT", "8200")),
            upstream_mcp_url=upstream,
            approver_url=approver,
            broker_token=broker_token,
            catalog_dir=catalog_dir,
            policy_path=Path(os.getenv("POLICY_PATH", "./policies/acme_policy.yaml")),
            audit_log_path=Path(os.getenv("AUDIT_LOG_PATH", str(base_dir / "audit.jsonl"))),
            audit_private_key_path=Path(
                os.getenv("AUDIT_PRIVATE_KEY_PATH", str(base_dir / "audit_ed25519.pem"))
            ),
            audit_public_key_path=Path(
                os.getenv("AUDIT_PUBLIC_KEY_PATH", str(base_dir / "audit_ed25519.pub.pem"))
            ),
            token_hmac_secret=os.getenv("AGENT_TOKEN_SECRET", "change-me-in-env"),
            allow_unsigned_dev_tokens=os.getenv("ALLOW_UNSIGNED_DEV_TOKENS", "false").lower() == "true",
            request_timeout_seconds=float(os.getenv("REQUEST_TIMEOUT_SECONDS", "25.0")),
        )
