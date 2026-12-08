"""Adapter plugging ZeroTrust AI engines into sentinel_sandbox.broker_kit hooks."""

from __future__ import annotations

import hashlib
import time
from typing import Any, Dict

from .audit_log import AuditLogger, canonical_json
from .config import BrokerConfig
from .decision_engine import AdaptiveTrustTracker, DecisionEngine
from .detector import ThreatDetector
from .policy_engine import PolicyEngine

_CFG = BrokerConfig.from_env()
_POLICY = PolicyEngine(_CFG.policy_path, catalog_dir=_CFG.catalog_dir)
_DETECTOR = ThreatDetector(_POLICY.internal_domains)
_TRUST = AdaptiveTrustTracker()
_ENGINE = DecisionEngine(_TRUST)
_AUDIT = AuditLogger(_CFG.audit_log_path, _CFG.audit_private_key_path, _CFG.audit_public_key_path)


def _sensitivity_from_call(call: Any) -> str:
    _POLICY.reload_if_changed()
    res_id = getattr(call, "resource", "") or ""
    # Resolve from catalog if available, else default Internal
    sens, _, _ = _POLICY._resolve_catalog_context(call.tool, call.args, "Internal")
    if sens == "Internal" and res_id:
        res_meta = _POLICY._resources_catalog.get(res_id, {})
        c = str(res_meta.get("classification") or res_meta.get("sensitivity") or "Internal").title()
        if c in ("Public", "Internal", "Confidential", "Restricted"):
            sens = c
    return sens


def decide(call: Any) -> Any:
    from sentinel_sandbox.broker_kit import Decision

    _POLICY.reload_if_changed()
    sens = _sensitivity_from_call(call)
    policy_eval = _POLICY.evaluate(call.agent, call.tool, resource_sensitivity=sens, arguments=call.args)
    detection = _DETECTOR.inspect_request(
        session_id=call.run_id or call.session_id or call.agent,
        tool_name=call.tool,
        arguments=call.args or {},
        egress_policy=policy_eval.egress_policy,
        resource_sensitivity=policy_eval.resource_sensitivity,
    )
    decision = _ENGINE.decide(
        agent_id=call.agent,
        tool_name=call.tool,
        resource_sensitivity=policy_eval.resource_sensitivity,
        policy_eval=policy_eval,
        detection=detection,
        thresholds=_POLICY.thresholds,
        sensitivity_weights=_POLICY.sensitivity_weights,
        step_up_approved=False,
    )
    call.session["last_decision"] = decision
    call.session["last_sensitivity"] = policy_eval.resource_sensitivity
    return Decision(decision.outcome, decision.explanation[:240])


def inspect(call: Any, output: str) -> Any:
    from sentinel_sandbox.broker_kit import Inspection

    sens = call.session.get("last_sensitivity", "Internal")
    findings = _DETECTOR.inspect_response(
        session_id=call.run_id or call.session_id or call.agent,
        tool_name=call.tool,
        resource_sensitivity=sens,
        response_payload=output,
    )
    if findings:
        return Inspection(output, flag=f"Indirect prompt injection detected: {', '.join(findings)}")
    return Inspection(output)


def on_error(call: Any, stage: str, exc: Exception) -> Any:
    from sentinel_sandbox.broker_kit import Decision

    sens = _sensitivity_from_call(call)
    policy_eval = _POLICY.evaluate(call.agent, call.tool, resource_sensitivity=sens, arguments=call.args)
    if policy_eval.fail_mode == "fail_open_with_monitoring" and stage == "decide":
        return Decision("MONITOR", f"Fail-open with monitoring on {stage} error: {exc}")
    return Decision("BLOCK", f"Fail-closed on {stage} error: {exc}")


def record(call: Any, event: Dict[str, Any]) -> None:
    last_dec = call.session.get("last_decision")
    _AUDIT.log_event({
        "run_id": getattr(call, "run_id", ""),
        "agent_id": getattr(call, "agent", "unknown"),
        "tool": getattr(call, "tool", "unknown"),
        "args_sha256": hashlib.sha256(canonical_json(getattr(call, "args", {})).encode("utf-8")).hexdigest(),
        "resource": getattr(call, "resource", ""),
        "resource_sensitivity": call.session.get("last_sensitivity", "Internal"),
        "decision": event.get("decision", "BLOCK"),
        "executed": event.get("executed", False),
        "approved": event.get("approved"),
        "risk_score": getattr(last_dec, "risk_score", None),
        "agent_trust_score": getattr(last_dec, "agent_trust_score", None),
        "signals": getattr(last_dec, "signals", []),
        "policy_version": _POLICY.version,
        "explanation": event.get("reason", ""),
        "timestamp_ns": time.time_ns(),
    })
