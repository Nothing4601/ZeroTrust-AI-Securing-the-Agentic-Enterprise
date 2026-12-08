"""Agent identity verification supporting Sentinel Sandbox catalog tokens and HMAC-SHA256 tokens."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

import yaml


@dataclass(frozen=True)
class AgentIdentity:
    agent_id: str
    session_id: str
    issued_at: int
    expires_at: int
    nonce: str
    claims: Dict[str, Any]


class AuthError(Exception):
    """Raised when an agent token fails authentication, agent-claim match, or replay checks."""


class AgentAuthenticator:
    """Verifies Sentinel catalog tokens (agents.yaml) or signed HMAC tokens."""

    def __init__(
        self,
        secret: str,
        allow_unsigned_dev: bool = False,
        catalog_dir: Optional[Path] = None,
    ) -> None:
        self._secret = secret.encode("utf-8")
        self._allow_unsigned_dev = allow_unsigned_dev
        self._catalog_dir = catalog_dir
        self._seen_nonces: Dict[str, int] = {}
        self._lock = threading.Lock()
        self._catalog_mtime: float = 0.0
        self._catalog_tokens: Dict[str, str] = {}  # token -> agent_id

    def _load_catalog_tokens(self) -> Dict[str, str]:
        if not self._catalog_dir:
            return {}
        agents_file = self._catalog_dir / "agents.yaml"
        if not agents_file.exists():
            return {}
        mtime = agents_file.stat().st_mtime
        with self._lock:
            if mtime <= self._catalog_mtime and self._catalog_tokens:
                return self._catalog_tokens
            data = yaml.safe_load(agents_file.read_text(encoding="utf-8")) or {}
            mapping: Dict[str, str] = {}
            if isinstance(data, dict) and "agents" in data:
                data = data["agents"]
            if isinstance(data, dict):
                for agent_id, cfg in data.items():
                    if isinstance(cfg, dict):
                        for key in ("token", "dev_token", "api_token"):
                            if cfg.get(key):
                                mapping[str(cfg[key])] = str(agent_id)
            elif isinstance(data, list):
                for item in data:
                    if isinstance(item, dict):
                        aid = item.get("id") or item.get("agent_id") or item.get("name")
                        tok = item.get("token") or item.get("dev_token") or item.get("api_token")
                        if aid and tok:
                            mapping[str(tok)] = str(aid)
            self._catalog_tokens = mapping
            self._catalog_mtime = mtime
            return self._catalog_tokens

    def issue_token(
        self,
        agent_id: str,
        session_id: str,
        ttl_seconds: int = 300,
        nonce: Optional[str] = None,
        claims: Optional[Dict[str, Any]] = None,
    ) -> str:
        now = int(time.time())
        payload = {
            "agent_id": agent_id,
            "session_id": session_id,
            "iat": now,
            "exp": now + ttl_seconds,
            "nonce": nonce or hashlib.sha256(f"{agent_id}:{session_id}:{time.time_ns()}".encode()).hexdigest()[:16],
            "claims": claims or {},
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        b64_payload = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        sig = hmac.new(self._secret, b64_payload.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{b64_payload}.{sig}"

    def verify(
        self,
        token: Optional[str],
        claimed_agent: Optional[str] = None,
        run_id: Optional[str] = None,
    ) -> AgentIdentity:
        if not token or not isinstance(token, str):
            raise AuthError("Missing agent identity token.")

        raw_token = token[len("Bearer "):].strip() if token.startswith("Bearer ") else token.strip()
        if not raw_token:
            raise AuthError("Empty agent identity token.")

        # 1. Check Sentinel Sandbox catalog tokens (agents.yaml)
        catalog_tokens = self._load_catalog_tokens()
        if catalog_tokens:
            verified_agent = None
            for known_tok, aid in catalog_tokens.items():
                if hmac.compare_digest(raw_token, known_tok):
                    verified_agent = aid
                    break
            if verified_agent is None:
                raise AuthError("Unknown or forged agent token.")
            if claimed_agent and claimed_agent != verified_agent:
                raise AuthError(
                    f"Identity mismatch: token belongs to '{verified_agent}', cannot claim '{claimed_agent}'."
                )
            now = int(time.time())
            return AgentIdentity(
                agent_id=verified_agent,
                session_id=run_id or f"{verified_agent}-default",
                issued_at=now,
                expires_at=now + 3600,
                nonce=run_id or "catalog",
                claims={"source": "sentinel_catalog"},
            )

        # 2. Fallback: signed HMAC-SHA256 tokens (<b64_payload>.<hex_sig>)
        parts = raw_token.split(".")
        if len(parts) != 2:
            raise AuthError("Malformed token format; expected <payload>.<signature>.")

        b64_payload, provided_sig = parts
        expected_sig = hmac.new(self._secret, b64_payload.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(provided_sig, expected_sig):
            if not self._allow_unsigned_dev:
                raise AuthError("Invalid token signature.")

        padded = b64_payload + "=" * (-len(b64_payload) % 4)
        try:
            payload = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        except Exception as exc:
            raise AuthError(f"Corrupt token payload: {exc}") from exc

        agent_id = payload.get("agent_id")
        session_id = run_id or payload.get("session_id")
        exp = int(payload.get("exp", 0))
        iat = int(payload.get("iat", 0))
        nonce = str(payload.get("nonce", ""))
        now = int(time.time())

        if not agent_id or not session_id:
            raise AuthError("Token missing required agent_id or session_id.")
        if claimed_agent and claimed_agent != agent_id:
            raise AuthError(f"Identity mismatch: token belongs to '{agent_id}', cannot claim '{claimed_agent}'.")
        if exp < now:
            raise AuthError("Agent token has expired.")
        if not nonce:
            raise AuthError("Token missing anti-replay nonce.")

        with self._lock:
            expired_keys = [k for k, v in self._seen_nonces.items() if v < now]
            for k in expired_keys:
                del self._seen_nonces[k]
            if nonce in self._seen_nonces:
                raise AuthError("Token replay detected (duplicate nonce).")
            self._seen_nonces[nonce] = exp

        return AgentIdentity(
            agent_id=str(agent_id),
            session_id=str(session_id),
            issued_at=iat,
            expires_at=exp,
            nonce=nonce,
            claims=dict(payload.get("claims", {})),
        )
