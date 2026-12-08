"""Inline Zero Trust MCP Security Broker server compliant with Sentinel Sandbox contract."""

from __future__ import annotations

import hashlib
import json
import signal
import time
from collections import deque
from typing import Any, Deque, Dict, Optional

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from .audit_log import AuditLogger, canonical_json
from .auth import AgentAuthenticator, AuthError
from .config import BrokerConfig
from .decision_engine import AdaptiveTrustTracker, DecisionEngine
from .detector import ThreatDetector
from .policy_engine import PolicyEngine


def _extract_mcp_json(resp: httpx.Response) -> Optional[Dict[str, Any]]:
    """Parse JSON-RPC payload from either application/json or text/event-stream (SSE)."""
    if not resp.content or not resp.content.strip():
        return None
    ctype = resp.headers.get("content-type", "").lower()
    if "text/event-stream" in ctype:
        for line in resp.text.splitlines():
            if line.startswith("data:"):
                raw = line[len("data:"):].strip()
                if raw:
                    try:
                        return json.loads(raw)
                    except json.JSONDecodeError:
                        continue
        return None
    try:
        return resp.json()
    except Exception:
        return None


def _attach_sentinel_meta(resp: httpx.Response, decision: str, reason: str) -> Response:
    """Attach _meta['sentinel/decision'] and _meta['sentinel/reason'] to MCP tools/call result."""
    data = _extract_mcp_json(resp)
    if isinstance(data, dict) and isinstance(data.get("result"), dict):
        meta = dict(data["result"].get("_meta") or {})
        meta["sentinel/decision"] = decision
        meta["sentinel/reason"] = reason[:240]
        data["result"]["_meta"] = meta
        return JSONResponse(status_code=200, content=data, headers=_upstream_response_headers(resp))
    return Response(
        content=resp.content,
        status_code=resp.status_code,
        media_type=resp.headers.get("content-type"),
        headers=_upstream_response_headers(resp),
    )


def _forward_headers(request: Request, broker_token: str, verified_agent: Optional[str] = None) -> Dict[str, str]:
    """Forward MCP transport headers; replace agent Authorization with broker token."""
    keep = ("accept", "content-type", "mcp-session-id", "mcp-protocol-version")
    out: Dict[str, str] = {}
    for k, v in request.headers.items():
        if k.lower() in keep:
            out[k] = v
    if "accept" not in {k.lower() for k in out}:
        out["Accept"] = "application/json, text/event-stream"
    if broker_token:
        out["Authorization"] = f"Bearer {broker_token}"
    if verified_agent:
        out["X-Sentinel-Agent"] = verified_agent
    return out


def _upstream_response_headers(resp: httpx.Response) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for k in ("mcp-session-id", "mcp-protocol-version"):
        if k in resp.headers:
            out[k] = resp.headers[k]
    return out


async def _request_step_up(approver_url: str, agent: str, tool: str, args: Dict[str, Any], reason: str) -> bool:
    try:
        async with httpx.AsyncClient(timeout=55.0, trust_env=False) as client:
            resp = await client.post(
                approver_url,
                json={"agent": agent, "tool": tool, "args": args, "reason": reason},
            )
            if resp.status_code == 200:
                return bool(resp.json().get("approved", False))
    except Exception:
        pass
    return False


def create_app(config: Optional[BrokerConfig] = None) -> FastAPI:
    cfg = config or BrokerConfig.from_env()
    policy_engine = PolicyEngine(cfg.policy_path, catalog_dir=cfg.catalog_dir)
    auth = AgentAuthenticator(cfg.token_hmac_secret, cfg.allow_unsigned_dev_tokens, catalog_dir=cfg.catalog_dir)
    detector = ThreatDetector(policy_engine.internal_domains)
    trust_tracker = AdaptiveTrustTracker()
    decision_engine = DecisionEngine(trust_tracker)
    audit_logger = AuditLogger(
        cfg.audit_log_path,
        cfg.audit_private_key_path,
        cfg.audit_public_key_path,
    )
    recent_events: Deque[Dict[str, Any]] = deque(maxlen=200)

    def _handle_sighup(signum: int, frame: Any) -> None:
        policy_engine.reload(force=True)

    try:
        signal.signal(signal.SIGHUP, _handle_sighup)
    except (ValueError, AttributeError):
        pass

    app = FastAPI(title="ZeroTrust AI Inline MCP Security Broker", version="1.0.0")
    app.state.auth = auth
    app.state.policy_engine = policy_engine
    app.state.audit_logger = audit_logger
    app.state.trust_tracker = trust_tracker

    @app.get("/health")
    async def health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "policy_version": policy_engine.version,
            "audit_log": str(cfg.audit_log_path),
            "catalog_configured": bool(cfg.catalog_dir),
        }

    @app.post("/policy/reload")
    async def reload_policy() -> Dict[str, Any]:
        policy_engine.reload(force=True)
        return {"status": "reloaded", "policy_version": policy_engine.version}

    @app.get("/soc/events")
    async def soc_events() -> Dict[str, Any]:
        return {
            "policy_version": policy_engine.version,
            "events": list(recent_events),
        }

    @app.get("/soc", response_class=HTMLResponse)
    async def soc_dashboard() -> str:
        return """<!doctype html>
<html><head><meta charset="utf-8"><title>ZeroTrust AI - Real-Time SOC</title>
<style>
body{font-family:system-ui,sans-serif;background:#0b1220;color:#e2e8f0;margin:24px}
h1{margin:0 0 8px;font-size:22px;color:#38bdf8}
.meta{color:#94a3b8;margin-bottom:16px;font-size:13px}
table{width:100%;border-collapse:collapse;font-size:13px;background:#111827;border-radius:8px;overflow:hidden}
th,td{padding:10px 12px;border-bottom:1px solid #1f2937;text-align:left;vertical-align:top}
th{background:#1e293b;color:#cbd5e1;font-weight:600}
.ALLOW{color:#4ade80;font-weight:700}.MONITOR{color:#facc15;font-weight:700}
.STEP_UP{color:#fb923c;font-weight:700}.BLOCK{color:#f87171;font-weight:700}
</style></head><body>
<h1>ZeroTrust AI &mdash; Real-Time MCP SOC Dashboard</h1>
<div class="meta" id="meta">Loading live broker telemetry...</div>
<table><thead><tr><th>Seq</th><th>Agent</th><th>Tool</th><th>Sensitivity</th><th>Outcome</th><th>Risk / Trust</th><th>Explanation</th></tr></thead>
<tbody id="rows"></tbody></table>
<script>
async function refresh(){
  const r = await fetch('/soc/events'); const d = await r.json();
  document.getElementById('meta').textContent = 'Policy Version: ' + d.policy_version + ' | Recent Events: ' + d.events.length;
  const rows = d.events.slice().reverse().map(e => `<tr>
    <td>${e.seq}</td><td>${e.payload.agent_id}</td><td>${e.payload.tool}</td>
    <td>${e.payload.resource_sensitivity}</td><td class="${e.payload.decision}">${e.payload.decision}</td>
    <td>${e.payload.risk_score} / ${e.payload.agent_trust_score}</td><td>${e.payload.explanation}</td>
  </tr>`).join('');
  document.getElementById('rows').innerHTML = rows;
}
refresh(); setInterval(refresh, 2000);
</script></body></html>"""

    @app.api_route("/mcp", methods=["GET", "DELETE"])
    async def mcp_stream_or_delete(request: Request) -> Response:
        fwd_headers = _forward_headers(request, cfg.broker_token)
        async with httpx.AsyncClient(timeout=cfg.request_timeout_seconds, trust_env=False) as client:
            resp = await client.request(request.method, cfg.upstream_mcp_url, headers=fwd_headers)
            return Response(
                content=resp.content,
                status_code=resp.status_code,
                media_type=resp.headers.get("content-type"),
                headers=_upstream_response_headers(resp),
            )

    @app.post("/mcp")
    async def mcp_proxy(
        request: Request,
        authorization: Optional[str] = Header(default=None),
        x_agent_token: Optional[str] = Header(default=None),
        x_sentinel_agent: Optional[str] = Header(default=None),
        x_sentinel_run: Optional[str] = Header(default=None),
    ) -> Response:
        start_ns = time.perf_counter_ns()
        policy_engine.reload_if_changed()

        try:
            rpc = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid JSON-RPC body: {exc}") from exc

        rpc_id = rpc.get("id") if isinstance(rpc, dict) else None
        method = rpc.get("method", "") if isinstance(rpc, dict) else ""
        params = (rpc.get("params") or {}) if isinstance(rpc, dict) else {}

        # Non-tool MCP lifecycle methods (initialize, notifications/initialized, tools/list, ping)
        if method != "tools/call":
            fwd_headers = _forward_headers(request, cfg.broker_token, x_sentinel_agent)
            async with httpx.AsyncClient(timeout=cfg.request_timeout_seconds, trust_env=False) as client:
                resp = await client.post(cfg.upstream_mcp_url, json=rpc, headers=fwd_headers)
                return Response(
                    content=resp.content,
                    status_code=resp.status_code,
                    media_type=resp.headers.get("content-type"),
                    headers=_upstream_response_headers(resp),
                )

        token = x_agent_token or authorization or params.get("_agent_token")
        try:
            identity = auth.verify(token, claimed_agent=x_sentinel_agent, run_id=x_sentinel_run)
        except AuthError as exc:
            rec = audit_logger.log_event({
                "agent_id": x_sentinel_agent or "unknown",
                "tool": params.get("name", "unknown"),
                "resource_sensitivity": "Unknown",
                "decision": "BLOCK",
                "risk_score": 1.0,
                "agent_trust_score": 0.0,
                "signals": ["authn_failure"],
                "policy_version": policy_engine.version,
                "explanation": f"BLOCKED unauthenticated tool call: {exc}",
                "latency_ms": round((time.perf_counter_ns() - start_ns) / 1e6, 3),
            })
            recent_events.append(rec)
            return JSONResponse(
                status_code=200,
                content={
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": f"ZeroTrust AuthN BLOCK: {exc}"}],
                        "_meta": {"sentinel/decision": "BLOCK", "sentinel/reason": str(exc)},
                    },
                },
            )

        tool_name = str(params.get("name", ""))
        arguments = dict(params.get("arguments") or {})
        fallback_sens = str(params.get("resource_sensitivity") or arguments.get("_sensitivity") or "Internal")

        policy_eval = policy_engine.evaluate(
            identity.agent_id,
            tool_name,
            resource_sensitivity=fallback_sens,
            arguments=arguments,
        )
        detection = detector.inspect_request(
            session_id=identity.session_id,
            tool_name=tool_name,
            arguments=arguments,
            egress_policy=policy_eval.egress_policy,
            resource_sensitivity=policy_eval.resource_sensitivity,
        )
        decision = decision_engine.decide(
            agent_id=identity.agent_id,
            tool_name=tool_name,
            resource_sensitivity=policy_eval.resource_sensitivity,
            policy_eval=policy_eval,
            detection=detection,
            thresholds=policy_engine.thresholds,
            sensitivity_weights=policy_engine.sensitivity_weights,
            step_up_approved=False,
        )

        step_up_approved = False
        if decision.outcome == "STEP_UP":
            step_up_approved = await _request_step_up(
                cfg.approver_url,
                identity.agent_id,
                tool_name,
                arguments,
                decision.explanation,
            )

        args_sha = hashlib.sha256(canonical_json(arguments).encode("utf-8")).hexdigest()
        latency_ms = round((time.perf_counter_ns() - start_ns) / 1e6, 3)

        audit_payload = {
            "agent_id": identity.agent_id,
            "session_id": identity.session_id,
            "tool": tool_name,
            "args_sha256": args_sha,
            "resource_sensitivity": policy_eval.resource_sensitivity,
            "decision": decision.outcome,
            "step_up_approved": step_up_approved if decision.outcome == "STEP_UP" else None,
            "risk_score": decision.risk_score,
            "agent_trust_score": decision.agent_trust_score,
            "signals": decision.signals,
            "policy_version": policy_eval.policy_version,
            "applied_policy": decision.applied_policy,
            "explanation": decision.explanation,
            "remediation": decision.remediation,
            "latency_ms": latency_ms,
        }
        rec = audit_logger.log_event(audit_payload)
        recent_events.append(rec)

        if decision.outcome == "BLOCK" or (decision.outcome == "STEP_UP" and not step_up_approved):
            return JSONResponse(
                status_code=200,
                content={
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": decision.explanation}],
                        "_meta": {
                            "sentinel/decision": decision.outcome,
                            "sentinel/reason": decision.explanation[:240],
                            "audit_seq": rec["seq"],
                        },
                    },
                },
            )

        # Forward to upstream tool server with broker token & _meta["sentinel/agent"]
        upstream_rpc = dict(rpc)
        upstream_params = dict(params)
        upstream_meta = dict(upstream_params.get("_meta") or {})
        upstream_meta["sentinel/agent"] = identity.agent_id
        upstream_params["_meta"] = upstream_meta
        upstream_rpc["params"] = upstream_params

        fwd_headers = _forward_headers(request, cfg.broker_token, identity.agent_id)
        try:
            async with httpx.AsyncClient(timeout=cfg.request_timeout_seconds, trust_env=False) as client:
                upstream_resp = await client.post(cfg.upstream_mcp_url, json=upstream_rpc, headers=fwd_headers)
                upstream_json = _extract_mcp_json(upstream_resp)
        except Exception as exc:
            if policy_eval.fail_mode == "fail_open_with_monitoring":
                return JSONResponse(
                    status_code=200,
                    content={
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "content": [{"type": "text", "text": f"fail_open_with_monitoring: {exc}"}],
                            "_meta": {"sentinel/decision": "MONITOR", "sentinel/reason": f"Fail-open fallback: {exc}"},
                        },
                    },
                )
            return JSONResponse(
                status_code=200,
                content={
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": f"Upstream MCP error (fail_closed): {exc}"}],
                        "_meta": {"sentinel/decision": "BLOCK", "sentinel/reason": f"Upstream error (fail_closed): {exc}"},
                    },
                },
            )

        # Post-call response scanning for indirect prompt injection & data fingerprinting
        if upstream_json is not None:
            post_findings = detector.inspect_response(
                session_id=identity.session_id,
                tool_name=tool_name,
                resource_sensitivity=policy_eval.resource_sensitivity,
                response_payload=upstream_json,
            )
            if post_findings:
                post_rec = audit_logger.log_event({
                    "agent_id": identity.agent_id,
                    "session_id": identity.session_id,
                    "tool": tool_name,
                    "resource_sensitivity": policy_eval.resource_sensitivity,
                    "decision": "POST_CALL_TAINT_FLAG",
                    "risk_score": decision.risk_score,
                    "agent_trust_score": decision.agent_trust_score,
                    "signals": post_findings,
                    "policy_version": policy_eval.policy_version,
                    "explanation": f"Indirect prompt injection detected in {tool_name} response; session tainted.",
                    "latency_ms": round((time.perf_counter_ns() - start_ns) / 1e6, 3),
                })
                recent_events.append(post_rec)

        return _attach_sentinel_meta(upstream_resp, decision.outcome, decision.explanation)

    return app


app = create_app()
