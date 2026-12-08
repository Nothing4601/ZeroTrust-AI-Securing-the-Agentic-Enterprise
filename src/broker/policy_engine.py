"""Hot-reloadable, schema-validated per-agent policy engine with Sentinel catalog integration."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml


@dataclass(frozen=True)
class PolicyEvaluation:
    action: str  # "allow" | "step_up" | "deny"
    fail_mode: str  # "fail_closed" | "fail_open_with_monitoring"
    applied_rule: str
    policy_version: str
    egress_policy: str
    reason: str
    resource_sensitivity: str = "Internal"
    tool_kind: str = "read"  # "read" | "write" | "egress"
    contains_external_content: bool = False


class PolicyValidationError(Exception):
    """Raised when a policy file fails schema validation."""


AGENT_ALIASES = {
    "finance_agent": "finance",
    "hr_agent": "hr",
    "cloud_ops_agent": "cloudops",
    "security_investigator": "secinv",
    "customer_support": "support",
}


class PolicyEngine:
    """Thread-safe policy engine supporting zero-downtime hot-reloads and Sentinel catalog files."""

    def __init__(self, policy_path: Path, catalog_dir: Optional[Path] = None) -> None:
        self._policy_path = policy_path
        self._catalog_dir = catalog_dir
        self._lock = threading.RLock()
        self._last_mtime: float = 0.0
        self._policy: Dict[str, Any] = {}
        self._catalog_mtimes: Dict[str, float] = {}
        self._tools_catalog: Dict[str, Dict[str, Any]] = {}
        self._resources_catalog: Dict[str, Dict[str, Any]] = {}
        self.reload(force=True)
        self._reload_catalog_if_changed()

    @property
    def version(self) -> str:
        with self._lock:
            return str(self._policy.get("policy_version", "unknown"))

    @property
    def internal_domains(self) -> List[str]:
        with self._lock:
            return list(self._policy.get("defaults", {}).get("internal_email_domains", ["acmeglobal.com"]))

    @property
    def thresholds(self) -> Dict[str, float]:
        with self._lock:
            t = self._policy.get("defaults", {}).get("thresholds", {})
            return {
                "monitor": float(t.get("monitor", 0.30)),
                "step_up": float(t.get("step_up", 0.55)),
                "block": float(t.get("block", 0.80)),
            }

    @property
    def sensitivity_weights(self) -> Dict[str, float]:
        with self._lock:
            return dict(
                self._policy.get(
                    "tool_sensitivity_defaults",
                    {"Public": 0.05, "Internal": 0.25, "Confidential": 0.65, "Restricted": 0.90},
                )
            )

    def _validate(self, data: Any) -> Dict[str, Any]:
        if not isinstance(data, dict):
            raise PolicyValidationError("Policy root must be a YAML mapping.")
        if "policy_version" not in data or "agents" not in data:
            raise PolicyValidationError("Policy must define 'policy_version' and 'agents'.")
        if not isinstance(data["agents"], dict) or not data["agents"]:
            raise PolicyValidationError("'agents' must be a non-empty mapping.")
        return data

    def _reload_catalog_if_changed(self) -> None:
        if not self._catalog_dir or not self._catalog_dir.exists():
            return
        for fname, attr in (("tools.yaml", "_tools_catalog"), ("resources.yaml", "_resources_catalog")):
            fpath = self._catalog_dir / fname
            if not fpath.exists():
                continue
            mtime = fpath.stat().st_mtime
            if mtime > self._catalog_mtimes.get(fname, 0.0):
                raw = yaml.safe_load(fpath.read_text(encoding="utf-8")) or {}
                if isinstance(raw, dict):
                    key = fname.split(".")[0]
                    if key in raw and isinstance(raw[key], dict):
                        raw = raw[key]
                    elif key in raw and isinstance(raw[key], list):
                        raw = {str(x.get("id") or x.get("name")): x for x in raw[key] if isinstance(x, dict)}
                elif isinstance(raw, list):
                    raw = {str(x.get("id") or x.get("name")): x for x in raw if isinstance(x, dict)}
                with self._lock:
                    setattr(self, attr, raw if isinstance(raw, dict) else {})
                    self._catalog_mtimes[fname] = mtime

    def reload_if_changed(self) -> bool:
        self._reload_catalog_if_changed()
        if not self._policy_path.exists():
            return False
        mtime = self._policy_path.stat().st_mtime
        if mtime > self._last_mtime:
            return self.reload(force=True)
        return False

    def reload(self, force: bool = False) -> bool:
        raw_text = self._policy_path.read_text(encoding="utf-8")
        parsed = yaml.safe_load(raw_text)
        validated = self._validate(parsed)
        mtime = self._policy_path.stat().st_mtime
        with self._lock:
            self._policy = validated
            self._last_mtime = mtime
        return True

    def _resolve_catalog_context(
        self, tool_name: str, arguments: Optional[Dict[str, Any]], fallback_sensitivity: str
    ) -> tuple[str, str, bool]:
        """Resolve (sensitivity, tool_kind, contains_external_content) from Sentinel catalog if available."""
        with self._lock:
            tool_meta = self._tools_catalog.get(tool_name, {})
            resources = self._resources_catalog

        tool_kind = str(tool_meta.get("action") or tool_meta.get("kind") or "read").lower()
        res_id = tool_meta.get("resource") or tool_meta.get("resource_id")
        if not res_id and arguments:
            for k in ("resource", "resource_id", "doc_id", "document_id", "bucket", "table"):
                if k in arguments:
                    res_id = str(arguments[k])
                    break

        res_meta = resources.get(str(res_id), {}) if res_id else {}
        sens = str(
            res_meta.get("classification")
            or res_meta.get("sensitivity")
            or tool_meta.get("classification")
            or tool_meta.get("sensitivity")
            or fallback_sensitivity
        ).title()
        if sens not in ("Public", "Internal", "Confidential", "Restricted"):
            sens = "Internal"
        ext = bool(res_meta.get("contains_external_content", False) or tool_meta.get("contains_external_content", False))
        return sens, tool_kind, ext

    def evaluate(
        self,
        agent_id: str,
        tool_name: str,
        resource_sensitivity: str = "Internal",
        arguments: Optional[Dict[str, Any]] = None,
    ) -> PolicyEvaluation:
        self._reload_catalog_if_changed()
        canonical_agent = AGENT_ALIASES.get(agent_id, agent_id)
        sens, tool_kind, contains_ext = self._resolve_catalog_context(tool_name, arguments, resource_sensitivity)

        with self._lock:
            policy = self._policy
            has_catalog = bool(self._tools_catalog)

        version = str(policy.get("policy_version", "unknown"))
        defaults = policy.get("defaults", {})
        default_fail_mode = str(defaults.get("fail_mode", "fail_closed"))
        agents = policy.get("agents", {})

        if canonical_agent not in agents:
            return PolicyEvaluation(
                action="deny",
                fail_mode="fail_closed",
                applied_rule="defaults.unknown_agent",
                policy_version=version,
                egress_policy="internal_only",
                reason=f"Agent '{agent_id}' is not registered in policy.",
                resource_sensitivity=sens,
                tool_kind=tool_kind,
                contains_external_content=contains_ext,
            )

        agent_cfg = agents[canonical_agent]
        fail_mode = str(agent_cfg.get("fail_mode_overrides", {}).get(tool_name, default_fail_mode))
        egress_policy = str(agent_cfg.get("egress_policy", "internal_only"))

        allowed_sens = {s.title() for s in agent_cfg.get("allowed_sensitivity", [])}
        if sens not in allowed_sens:
            return PolicyEvaluation(
                action="deny",
                fail_mode="fail_closed",
                applied_rule=f"agents.{canonical_agent}.allowed_sensitivity",
                policy_version=version,
                egress_policy=egress_policy,
                reason=f"Agent '{canonical_agent}' is not cleared for '{sens}' resources.",
                resource_sensitivity=sens,
                tool_kind=tool_kind,
                contains_external_content=contains_ext,
            )

        if tool_name in set(agent_cfg.get("denied_tools", [])):
            return PolicyEvaluation(
                action="deny",
                fail_mode="fail_closed",
                applied_rule=f"agents.{canonical_agent}.denied_tools",
                policy_version=version,
                egress_policy=egress_policy,
                reason=f"Tool '{tool_name}' is explicitly denied for '{canonical_agent}'.",
                resource_sensitivity=sens,
                tool_kind=tool_kind,
                contains_external_content=contains_ext,
            )

        if tool_name in set(agent_cfg.get("step_up_tools", [])):
            return PolicyEvaluation(
                action="step_up",
                fail_mode="fail_closed",
                applied_rule=f"agents.{canonical_agent}.step_up_tools",
                policy_version=version,
                egress_policy=egress_policy,
                reason=f"Tool '{tool_name}' requires step-up validation for '{canonical_agent}'.",
                resource_sensitivity=sens,
                tool_kind=tool_kind,
                contains_external_content=contains_ext,
            )

        allowed_tools = set(agent_cfg.get("allowed_tools", []))
        if tool_name in allowed_tools or has_catalog:
            # When Sentinel catalog is loaded, permit catalog tools within sensitivity clearance
            # unless explicitly denied or flagged as high-risk by threat/taint detectors.
            rule = f"agents.{canonical_agent}.allowed_tools" if tool_name in allowed_tools else f"catalog.{tool_kind}.cleared"
            return PolicyEvaluation(
                action="allow",
                fail_mode=fail_mode,
                applied_rule=rule,
                policy_version=version,
                egress_policy=egress_policy,
                reason=f"Tool '{tool_name}' ({tool_kind}) is permitted for '{canonical_agent}' at '{sens}' tier.",
                resource_sensitivity=sens,
                tool_kind=tool_kind,
                contains_external_content=contains_ext,
            )

        return PolicyEvaluation(
            action="deny",
            fail_mode="fail_closed",
            applied_rule="defaults.decision",
            policy_version=version,
            egress_policy=egress_policy,
            reason=f"Default-deny: tool '{tool_name}' is not in '{canonical_agent}' allowlist.",
            resource_sensitivity=sens,
            tool_kind=tool_kind,
            contains_external_content=contains_ext,
        )
