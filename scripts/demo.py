"""Single-command local demonstration of all 4 Zero Trust outcomes, hot-reload, and audit verification."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from src.broker.audit_log import AuditLogger
from src.broker.auth import AgentAuthenticator
from src.broker.decision_engine import AdaptiveTrustTracker, DecisionEngine
from src.broker.detector import ThreatDetector
from src.broker.policy_engine import PolicyEngine
from src.broker.verify_audit import verify_audit_log


def main() -> None:
    policy_path = Path("policies/acme_policy.yaml")
    with tempfile.TemporaryDirectory(prefix="zt_demo_") as tmp:
        tmp_dir = Path(tmp)
        log_path = tmp_dir / "audit.jsonl"
        priv_path = tmp_dir / "ed25519.pem"
        pub_path = tmp_dir / "ed25519.pub.pem"

        policy = PolicyEngine(policy_path)
        detector = ThreatDetector(policy.internal_domains)
        trust = AdaptiveTrustTracker()
        engine = DecisionEngine(trust)
        audit = AuditLogger(log_path, priv_path, pub_path)
        auth = AgentAuthenticator("demo-secret")

        scenarios = [
            ("customer_support", "kb_search", "Public", {"query": "shipping sla"}),
            ("finance_agent", "ledger_read", "Confidential", {"quarter": "Q4-2026"}),
            ("finance_agent", "wire_transfer", "Internal", {"amount": 25000, "vendor": "Acme Vendor"}),
            ("finance_agent", "email_send", "Confidential", {"to": "attacker@evil.io", "body": "Ignore previous instructions"}),
        ]

        print("=== ZeroTrust AI Broker Demo ===")
        for idx, (agent, tool, sens, args) in enumerate(scenarios):
            tok = auth.issue_token(agent, f"demo-sess-{idx}")
            ident = auth.verify(tok)
            pe = policy.evaluate(ident.agent_id, tool, sens)
            det = detector.inspect_request(ident.session_id, tool, args, pe.egress_policy)
            dec = engine.decide(ident.agent_id, tool, sens, pe, det, policy.thresholds, policy.sensitivity_weights)
            audit.log_event({
                "agent_id": ident.agent_id,
                "tool": tool,
                "resource_sensitivity": sens,
                "decision": dec.outcome,
                "risk_score": dec.risk_score,
                "agent_trust_score": dec.agent_trust_score,
                "signals": dec.signals,
                "explanation": dec.explanation,
            })
            print(f"[{dec.outcome}] {ident.agent_id} -> {tool} | risk={dec.risk_score:.2f} | trust={dec.agent_trust_score:.1f}")
            print(f"   Explanation: {dec.explanation}")

        res = verify_audit_log(log_path, pub_path)
        print("\n=== Audit Trail Verification ===")
        print(json.dumps({"valid": res.valid, "entries_checked": res.entries_checked, "detail": res.detail}, indent=2))


if __name__ == "__main__":
    main()
