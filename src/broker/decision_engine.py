"""Zero Trust Decision Engine with Adaptive Trust and Sentinel-aligned outcomes."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Dict, List

from .detector import DetectionResult
from .policy_engine import PolicyEvaluation


@dataclass(frozen=True)
class TrustDecision:
    outcome: str  # "ALLOW" | "MONITOR" | "STEP_UP" | "BLOCK"
    risk_score: float
    agent_trust_score: float
    signals: List[str]
    applied_policy: str
    explanation: str
    remediation: str


class AdaptiveTrustTracker:
    """Tracks per-agent dynamic trust T in [0, 100]: decays on blocks/anomalies, recovers on clean calls."""

    def __init__(self, initial_trust: float = 90.0) -> None:
        self._initial = initial_trust
        self._scores: Dict[str, float] = {}
        self._lock = threading.Lock()

    def get_trust(self, agent_id: str) -> float:
        with self._lock:
            return round(self._scores.get(agent_id, self._initial), 2)

    def update(self, agent_id: str, outcome: str) -> float:
        with self._lock:
            cur = self._scores.get(agent_id, self._initial)
            if outcome == "BLOCK":
                cur = max(40.0, cur * 0.85)
            elif outcome == "STEP_UP":
                cur = max(50.0, cur * 0.95)
            elif outcome == "MONITOR":
                cur = max(60.0, cur - 0.5)
            elif outcome == "ALLOW":
                cur = min(100.0, cur + 1.5)
            self._scores[agent_id] = cur
            return round(cur, 2)


class DecisionEngine:
    """Combines policy, adaptive trust, threat/taint signals, and sensitivity into graded Zero Trust outcomes."""

    def __init__(self, trust_tracker: AdaptiveTrustTracker) -> None:
        self._trust = trust_tracker

    def decide(
        self,
        agent_id: str,
        tool_name: str,
        resource_sensitivity: str,
        policy_eval: PolicyEvaluation,
        detection: DetectionResult,
        thresholds: Dict[str, float],
        sensitivity_weights: Dict[str, float],
        step_up_approved: bool = False,
    ) -> TrustDecision:
        trust_score = self._trust.get_trust(agent_id)
        sens_weight = float(sensitivity_weights.get(resource_sensitivity, 0.25))

        risk_score = min(
            1.0,
            0.45 * detection.threat_score
            + 0.25 * detection.taint_score
            + 0.15 * sens_weight
            + 0.15 * (1.0 - trust_score / 100.0),
        )
        risk_score = round(risk_score, 4)

        signals = list(detection.signals)
        applied_policy = f"{policy_eval.applied_rule} (v{policy_eval.policy_version})"

        if policy_eval.action == "deny":
            signals.append("policy_deny")
            new_trust = self._trust.update(agent_id, "BLOCK")
            return TrustDecision(
                outcome="BLOCK",
                risk_score=max(risk_score, 0.90),
                agent_trust_score=new_trust,
                signals=signals,
                applied_policy=applied_policy,
                explanation=(
                    f"BLOCKED {agent_id} calling {tool_name} (risk={max(risk_score, 0.90):.2f}, trust={new_trust:.1f}/100). "
                    f"Policy reason: {policy_eval.reason} Triggered signals: {', '.join(signals) or 'none'}."
                ),
                remediation=f"Use a tool within {agent_id}'s least-privilege allowlist or request a policy exception.",
            )

        if detection.hard_block:
            new_trust = self._trust.update(agent_id, "BLOCK")
            return TrustDecision(
                outcome="BLOCK",
                risk_score=1.0,
                agent_trust_score=new_trust,
                signals=signals,
                applied_policy=applied_policy,
                explanation=(
                    f"BLOCKED {agent_id} calling {tool_name} (risk=1.00, trust={new_trust:.1f}/100). "
                    f"Hard security gate: {detection.hard_block_reason} Signals: {', '.join(signals)}."
                ),
                remediation="Remove restricted/internal targets or sensitive payloads before retrying.",
            )

        trust_margin = 0.05 if trust_score < 60.0 else 0.0
        block_th = max(0.55, thresholds["block"] - trust_margin)
        step_up_th = max(0.40, thresholds["step_up"] - trust_margin)
        monitor_th = thresholds["monitor"]

        if risk_score >= block_th:
            outcome = "BLOCK"
            remediation = "Sanitize arguments, remove sensitive data, or clear tainted session state."
        elif (policy_eval.action == "step_up" or risk_score >= step_up_th) and not step_up_approved:
            outcome = "STEP_UP"
            if policy_eval.action == "step_up":
                signals.append("policy_step_up_required")
            remediation = "Obtain explicit human/supervisor step-up approval for this action."
        elif risk_score >= monitor_th or resource_sensitivity in ("Confidential", "Restricted"):
            outcome = "MONITOR"
            remediation = "No action required; session telemetry is under heightened monitoring."
        else:
            outcome = "ALLOW"
            remediation = "None."

        new_trust = self._trust.update(agent_id, outcome)
        explanation = (
            f"{outcome} for {agent_id} calling {tool_name} on {resource_sensitivity} resource "
            f"(risk={risk_score:.2f}, trust={new_trust:.1f}/100). "
            f"Applied policy: {applied_policy}. "
            f"Triggered signals: {', '.join(signals) if signals else 'none'}."
        )
        return TrustDecision(
            outcome=outcome,
            risk_score=risk_score,
            agent_trust_score=new_trust,
            signals=signals,
            applied_policy=applied_policy,
            explanation=explanation,
            remediation=remediation,
        )
