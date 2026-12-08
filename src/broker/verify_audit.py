"""CLI & library verifier for tamper-evident JSONL audit trails.

Detects:
  - Modification (hash mismatch or invalid Ed25519 signature)
  - Insertion (sequence gap or prev_hash chain break)
  - Deletion (sequence gap or prev_hash chain break)
  - Reordering (sequence mismatch or prev_hash chain break)
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .audit_log import AuditLogger, canonical_json


@dataclass
class VerificationResult:
    valid: bool
    entries_checked: int
    error_seq: Optional[int] = None
    tamper_type: Optional[str] = None
    detail: str = "OK"


def verify_audit_log(log_path: Path, public_key_path: Optional[Path] = None) -> VerificationResult:
    if not log_path.exists():
        return VerificationResult(valid=False, entries_checked=0, tamper_type="missing_file", detail=f"Log file not found: {log_path}")

    pub_key: Optional[Ed25519PublicKey] = None
    if public_key_path is not None:
        if not public_key_path.exists():
            return VerificationResult(valid=False, entries_checked=0, tamper_type="missing_key", detail=f"Public key not found: {public_key_path}")
        loaded = serialization.load_pem_public_key(public_key_path.read_bytes())
        if not isinstance(loaded, Ed25519PublicKey):
            return VerificationResult(valid=False, entries_checked=0, tamper_type="invalid_key", detail="Public key is not Ed25519.")
        pub_key = loaded

    expected_seq = 0
    expected_prev_hash = AuditLogger.GENESIS_HASH

    with log_path.open("r", encoding="utf-8") as fh:
        lines = [ln.strip() for ln in fh if ln.strip()]

    for idx, line in enumerate(lines):
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            return VerificationResult(
                valid=False,
                entries_checked=idx,
                error_seq=expected_seq,
                tamper_type="corrupt_json",
                detail=f"Line {idx + 1} is invalid JSON: {exc}",
            )

        seq = record.get("seq")
        prev_hash = record.get("prev_hash")
        entry_hash = record.get("entry_hash")
        signature = record.get("signature")

        if seq != expected_seq:
            return VerificationResult(
                valid=False,
                entries_checked=idx,
                error_seq=expected_seq,
                tamper_type="deletion_insertion_or_reordering",
                detail=f"Expected seq={expected_seq}, got seq={seq} at line {idx + 1}.",
            )

        if prev_hash != expected_prev_hash:
            return VerificationResult(
                valid=False,
                entries_checked=idx,
                error_seq=seq,
                tamper_type="chain_break_or_reordering",
                detail=f"prev_hash mismatch at seq={seq}: expected {expected_prev_hash}, got {prev_hash}.",
            )

        body = {k: v for k, v in record.items() if k not in ("entry_hash", "signature")}
        recomputed_hash = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
        if recomputed_hash != entry_hash:
            return VerificationResult(
                valid=False,
                entries_checked=idx,
                error_seq=seq,
                tamper_type="modification",
                detail=f"entry_hash mismatch at seq={seq}: record payload or metadata was modified.",
            )

        if pub_key is not None:
            if not signature:
                return VerificationResult(
                    valid=False,
                    entries_checked=idx,
                    error_seq=seq,
                    tamper_type="missing_signature",
                    detail=f"Missing Ed25519 signature at seq={seq}.",
                )
            try:
                sig_bytes = base64.b64decode(signature)
                pub_key.verify(sig_bytes, entry_hash.encode("ascii"))
            except (InvalidSignature, Exception) as exc:
                return VerificationResult(
                    valid=False,
                    entries_checked=idx,
                    error_seq=seq,
                    tamper_type="invalid_signature",
                    detail=f"Ed25519 signature verification failed at seq={seq}: {exc}",
                )

        expected_seq += 1
        expected_prev_hash = entry_hash

    return VerificationResult(
        valid=True,
        entries_checked=len(lines),
        detail=f"VALID: Verified {len(lines)} hash-chained entries" + (" with Ed25519 signatures." if pub_key else "."),
    )


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Verify ZeroTrust MCP Broker tamper-evident audit log.")
    parser.add_argument("--log", required=True, type=Path, help="Path to audit.jsonl")
    parser.add_argument("--pubkey", required=False, type=Path, help="Path to Ed25519 public key PEM")
    args = parser.parse_args(argv)

    result = verify_audit_log(args.log, args.pubkey)
    print(json.dumps({
        "valid": result.valid,
        "entries_checked": result.entries_checked,
        "error_seq": result.error_seq,
        "tamper_type": result.tamper_type,
        "detail": result.detail,
    }, indent=2))
    return 0 if result.valid else 2


if __name__ == "__main__":
    sys.exit(main())
