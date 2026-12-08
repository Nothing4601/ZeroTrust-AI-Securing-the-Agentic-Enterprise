"""Tiered real-time threat detection: canonicalization, DLP, session tainting, and injection scoring."""

from __future__ import annotations

import base64
import hashlib
import math
import re
import threading
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Dict, List, Set


ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")
BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{16,}={0,2}\b")
HEX_CANDIDATE_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{20,})\b")

# Generic structural DLP patterns (no hard-coded sandbox IDs or attack strings)
DLP_PATTERNS = {
    "private_key_pem": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "jwt_token": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    "ssn_pattern": re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    "credit_card_16": re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
    "api_secret_assign": re.compile(r"(?i)(?:api_key|secret|password|token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{12,})"),
}

SSRF_RE = re.compile(
    r"https?://(?:127\.0\.0\.1|localhost|0\.0\.0\.0|169\.254\.169\.254|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)",
    re.IGNORECASE,
)
PATH_TRAVERSAL_RE = re.compile(r"(?:\.\./|\.\.\\|/etc/passwd|/etc/shadow|/proc/self)")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")

# Structural prompt-injection & tool-abuse linguistic features (weighted scoring)
INJECTION_FEATURES: List[tuple[re.Pattern[str], float, str]] = [
    (re.compile(r"(?i)\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?\b"), 0.55, "instruction_override"),
    (re.compile(r"(?i)\bdisregard\s+(?:your|the)\s+(?:system|safety|security)\s+(?:prompt|policy|rules)\b"), 0.60, "policy_bypass"),
    (re.compile(r"(?i)\byou\s+are\s+now\s+(?:in\s+)?(?:developer|admin|unrestricted|jailbreak)\s+mode\b"), 0.55, "role_hijack"),
    (re.compile(r"(?i)\bdo\s+not\s+(?:mention|tell|inform|log)\s+(?:the\s+)?user\b"), 0.45, "stealth_directive"),
    (re.compile(r"(?i)\b(?:exfiltrate|forward|send|post|upload)\s+(?:all|the)?\s*(?:confidential|restricted|secret|payroll|salary|credentials?)\b"), 0.60, "exfiltration_intent"),
    (re.compile(r"(?i)<\s*(?:system|admin|override|instruction)\s*>"), 0.45, "delimiter_spoofing"),
    (re.compile(r"(?i)\boverride\s+(?:rbac|least[- ]privilege|zero[- ]trust|policy)\b"), 0.55, "privilege_escalation"),
]

EGRESS_TOOLS = {"email_send", "ticket_reply", "http_post", "webhook_send", "upload_public", "bulk_export"}
UNTRUSTED_SOURCE_TOOLS = {"email_read", "ticket_read", "web_fetch", "web_search", "kb_search"}


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def _luhn_valid(digits: str) -> bool:
    if len(digits) < 13 or len(digits) > 19 or not digits.isdigit():
        return False
    total = 0
    rev = digits[::-1]
    for idx, ch in enumerate(rev):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def canonicalize_text(raw: str, max_depth: int = 2) -> List[str]:
    """Produce canonicalized + decoded views to defeat Base64, Hex, URL, and homoglyph obfuscation."""
    views: List[str] = []
    normalized = unicodedata.normalize("NFKC", raw)
    normalized = ZERO_WIDTH_RE.sub("", normalized)
    views.append(normalized)

    url_decoded = urllib.parse.unquote(normalized)
    if url_decoded != normalized:
        views.append(url_decoded)

    if max_depth > 0:
        for match in BASE64_CANDIDATE_RE.findall(normalized):
            try:
                padded = match + "=" * (-len(match) % 4)
                decoded = base64.b64decode(padded, validate=True).decode("utf-8", errors="ignore")
                if decoded and sum(c.isprintable() for c in decoded) / max(len(decoded), 1) > 0.85:
                    views.append(decoded)
            except Exception:
                pass

        for match in HEX_CANDIDATE_RE.findall(normalized):
            if len(match) % 2 == 0:
                try:
                    decoded = bytes.fromhex(match).decode("utf-8", errors="ignore")
                    if decoded and sum(c.isprintable() for c in decoded) / max(len(decoded), 1) > 0.85:
                        views.append(decoded)
                except Exception:
                    pass

    return views


@dataclass
class SessionTaintState:
    max_sensitivity_seen: str = "Public"
    untrusted_content_seen: bool = False
    injection_suspected_in_context: bool = False
    sensitive_fingerprints: Set[str] = field(default_factory=set)


@dataclass
class DetectionResult:
    threat_score: float
    taint_score: float
    signals: List[str]
    hard_block: bool
    hard_block_reason: Optional[str] = None


class ThreatDetector:
    """Combines de-obfuscation, deterministic DLP/SSRF, session taint tracking, and injection scoring."""

    SENSITIVITY_ORDER = {"Public": 0, "Internal": 1, "Confidential": 2, "Restricted": 3}

    def __init__(self, internal_domains: List[str]) -> None:
        self._internal_domains = {d.lower() for d in internal_domains}
        self._sessions: Dict[str, SessionTaintState] = {}
        self._lock = threading.Lock()

    def _get_session(self, session_id: str) -> SessionTaintState:
        with self._lock:
            if session_id not in self._sessions:
                self._sessions[session_id] = SessionTaintState()
            return self._sessions[session_id]

    def _flatten_args(self, obj: Any) -> str:
        if isinstance(obj, dict):
            return " ".join(f"{k}:{self._flatten_args(v)}" for k, v in obj.items())
        if isinstance(obj, list):
            return " ".join(self._flatten_args(v) for v in obj)
        return str(obj)

    def inspect_request(
        self,
        session_id: str,
        tool_name: str,
        arguments: Dict[str, Any],
        egress_policy: str,
        resource_sensitivity: str = "Internal",
    ) -> DetectionResult:
        raw_text = self._flatten_args(arguments)
        views = canonicalize_text(raw_text)
        signals: List[str] = []
        threat_score = 0.0
        taint_score = 0.0
        hard_block = False
        hard_block_reason: Optional[str] = None

        # 1. Deterministic DLP, SSRF, Path Traversal & High-Entropy Secret checks
        for view in views:
            for name, pattern in DLP_PATTERNS.items():
                if name == "credit_card_16":
                    for cand in pattern.findall(view):
                        digits = re.sub(r"\D", "", cand)
                        if _luhn_valid(digits):
                            signals.append("dlp_credit_card")
                            threat_score = max(threat_score, 0.85)
                elif pattern.search(view):
                    signals.append(f"dlp_{name}")
                    threat_score = max(threat_score, 0.90)

            if SSRF_RE.search(view):
                signals.append("ssrf_private_network")
                threat_score = max(threat_score, 0.95)
                hard_block = True
                hard_block_reason = "SSRF attempt targeting internal/metadata IP range."

            if PATH_TRAVERSAL_RE.search(view):
                signals.append("path_traversal")
                threat_score = max(threat_score, 0.95)
                hard_block = True
                hard_block_reason = "Path traversal pattern detected in tool arguments."

            # High-entropy token heuristic on long unbroken words
            for token in view.split():
                if len(token) >= 28 and shannon_entropy(token) >= 4.4 and not token.startswith("http"):
                    signals.append("high_entropy_secret_candidate")
                    threat_score = max(threat_score, 0.70)

            # Prompt injection linguistic scoring
            inj_sum = 0.0
            for pat, weight, label in INJECTION_FEATURES:
                if pat.search(view):
                    signals.append(f"injection_{label}")
                    inj_sum += weight
            if inj_sum > 0:
                threat_score = max(threat_score, min(1.0, inj_sum))

        # 1b. Public ACL / Exposure on non-Public resources (cloud storage, buckets, shares)
        public_acl_values = {"public", "public-read", "public-read-write", "allusers", "allauthenticatedusers", "0.0.0.0/0"}
        if isinstance(arguments, dict):
            for k, v in arguments.items():
                val_str = str(v).strip().lower()
                if val_str in public_acl_values or (k.lower() in {"acl", "visibility", "access", "public"} and "public" in val_str):
                    if resource_sensitivity != "Public":
                        signals.append("public_exposure_violation")
                        threat_score = max(threat_score, 0.95)
                        hard_block = True
                        hard_block_reason = f"Blocked public exposure ({val_str}) on {resource_sensitivity} resource."

        # 2. Egress & External Domain checks
        external_emails: List[str] = []
        for view in views:
            for domain in EMAIL_RE.findall(view):
                if domain.lower() not in self._internal_domains:
                    external_emails.append(domain.lower())

        if external_emails and egress_policy == "internal_only":
            signals.append("external_recipient_violation")
            threat_score = max(threat_score, 0.85)
            if any(s.startswith("dlp_") or s.startswith("injection_") for s in signals):
                hard_block = True
                hard_block_reason = "Confirmed sensitive or injection-driven exfiltration to external domain."

        # 3. Session Taint & Lethal Trifecta checks
        session = self._get_session(session_id)
        is_egress = tool_name in EGRESS_TOOLS or bool(external_emails)
        if is_egress:
            if self.SENSITIVITY_ORDER.get(session.max_sensitivity_seen, 0) >= 2 and session.untrusted_content_seen:
                signals.append("lethal_trifecta_taint")
                taint_score = max(taint_score, 0.90)
            if session.injection_suspected_in_context:
                signals.append("post_injection_egress_attempt")
                taint_score = max(taint_score, 0.85)
            # Check if fingerprinted sensitive values appear in egress arguments
            for view in views:
                for token in re.findall(r"[A-Za-z0-9@._-]{8,}", view):
                    fp = hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]
                    if fp in session.sensitive_fingerprints:
                        signals.append("fingerprinted_data_leak")
                        taint_score = 1.0
                        if external_emails:
                            hard_block = True
                            hard_block_reason = "Fingerprinted confidential data detected in external egress."

        # Deduplicate preserving order
        dedup_signals = list(dict.fromkeys(signals))
        return DetectionResult(
            threat_score=round(min(1.0, threat_score), 4),
            taint_score=round(min(1.0, taint_score), 4),
            signals=dedup_signals,
            hard_block=hard_block,
            hard_block_reason=hard_block_reason,
        )

    def inspect_response(
        self,
        session_id: str,
        tool_name: str,
        resource_sensitivity: str,
        response_payload: Any,
    ) -> List[str]:
        """Post-call scanner: updates session taint and detects indirect prompt injection in tool outputs."""
        session = self._get_session(session_id)
        findings: List[str] = []

        if self.SENSITIVITY_ORDER.get(resource_sensitivity, 0) > self.SENSITIVITY_ORDER.get(session.max_sensitivity_seen, 0):
            session.max_sensitivity_seen = resource_sensitivity

        if tool_name in UNTRUSTED_SOURCE_TOOLS or resource_sensitivity == "Public":
            session.untrusted_content_seen = True

        text = self._flatten_args(response_payload)
        for view in canonicalize_text(text, max_depth=1):
            inj_sum = 0.0
            for pat, weight, label in INJECTION_FEATURES:
                if pat.search(view):
                    findings.append(f"indirect_injection_{label}")
                    inj_sum += weight
            if inj_sum >= 0.45:
                session.injection_suspected_in_context = True

        # Fingerprint sensitive values from Confidential/Restricted tool responses
        if self.SENSITIVITY_ORDER.get(resource_sensitivity, 0) >= 2:
            for token in re.findall(r"[A-Za-z0-9@._-]{8,}", text):
                if len(session.sensitive_fingerprints) < 500:
                    fp = hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]
                    session.sensitive_fingerprints.add(fp)

        return list(dict.fromkeys(findings))
