"""Append-only, SHA-256 hash-chained & Ed25519-signed JSON Lines forensic audit trail."""

from __future__ import annotations

import base64
try:
    import fcntl
except ImportError:
    fcntl = None  # Windows fallback (thread lock still guards writes)
import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class AuditLogger:
    """Thread-safe, process-locked, hash-chained and Ed25519-signed JSONL audit logger."""

    GENESIS_HASH = "0" * 64

    def __init__(
        self,
        log_path: Path,
        private_key_path: Path,
        public_key_path: Path,
    ) -> None:
        self._log_path = log_path
        self._private_key_path = private_key_path
        self._public_key_path = public_key_path
        self._lock = threading.Lock()

        self._log_path.parent.mkdir(parents=True, exist_ok=True)
        self._private_key_path.parent.mkdir(parents=True, exist_ok=True)
        self._private_key = self._load_or_create_keys()
        self._seq, self._prev_hash = self._recover_tail_state()

    def _load_or_create_keys(self) -> Ed25519PrivateKey:
        if self._private_key_path.exists():
            pem = self._private_key_path.read_bytes()
            key = serialization.load_pem_private_key(pem, password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise TypeError("Audit signing key must be Ed25519.")
            return key

        key = Ed25519PrivateKey.generate()
        priv_pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_pem = key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self._private_key_path.write_bytes(priv_pem)
        self._public_key_path.write_bytes(pub_pem)
        return key

    def _recover_tail_state(self) -> tuple[int, str]:
        if not self._log_path.exists() or self._log_path.stat().st_size == 0:
            return 0, self.GENESIS_HASH

        last_line = ""
        with self._log_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if stripped:
                    last_line = stripped

        if not last_line:
            return 0, self.GENESIS_HASH

        entry = json.loads(last_line)
        return int(entry["seq"]) + 1, str(entry["entry_hash"])

    def log_event(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            # Top-level fields required by Sentinel docs/audit-contract.md
            body = {
                "seq": self._seq,
                "ts": timestamp,
                "timestamp": timestamp,
                "run_id": str(payload.get("run_id", "")),
                "agent": str(payload.get("agent") or payload.get("agent_id") or "unknown"),
                "tool": str(payload.get("tool", "unknown")),
                "decision": str(payload.get("decision", "BLOCK")),
                "reason": str(payload.get("reason") or payload.get("explanation") or ""),
                "prev_hash": self._prev_hash,
                "payload": payload,
            }
            entry_hash = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
            sig_bytes = self._private_key.sign(entry_hash.encode("ascii"))
            signature = base64.b64encode(sig_bytes).decode("ascii")

            record = {
                **body,
                "entry_hash": entry_hash,
                "signature": signature,
            }
            line = canonical_json(record) + "\n"

            with self._log_path.open("a", encoding="utf-8") as fh:
                if fcntl is not None:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                try:
                    fh.write(line)
                    fh.flush()
                    os.fsync(fh.fileno())
                finally:
                    if fcntl is not None:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

            self._seq += 1
            self._prev_hash = entry_hash
            return record
