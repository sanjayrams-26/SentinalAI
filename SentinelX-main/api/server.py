"""
api/server.py  — SentinelX v2 Enhanced API

New additions over v1:
  - /api/health             system health check
  - /api/metrics            Prometheus-compatible text metrics
  - /api/findings/{id}      single finding detail with AI enrichment
  - /api/incidents/{id}     single incident detail
  - /api/correlation/alerts SIEM-style multi-stage attack chains
  - /api/search             full-text search across findings
  - /api/timeline           time-series events
  - /api/telemetry          latest system telemetry snapshot
  - /api/telemetry/history  last N telemetry snapshots
  - /api/user/profile       current user behavioral summary
  - /ws                     WebSocket: agent events + system_telemetry every 2s
"""
import asyncio
import json
import time
from collections import defaultdict
from datetime import datetime

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from core.message_bus import bus, AgentMessage
from core.orchestrator import run_all_agents, get_agents
from core.database import init_db, save_finding, get_findings, get_db_stats, get_correlation_alerts
from core import correlation, telemetry as telemetry_mod
from core.groq_ai import (
    analyze_threat,
    generate_executive_report,
    explain_incident,
    get_compliance_advice,
)

app = FastAPI(
    title="SentinelX AI",
    version="2.0.0",
    description="Autonomous Cyber Defense Platform — 12 AI Agents, Real-time User Analysis",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173", "*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

_ws_clients: list[WebSocket] = []
_start_time = time.time()


# ─── Startup ────────────────────────────────────────────────────────────────

@app.on_event("startup")
async def startup():
    await init_db()

    # Register telemetry broadcast callback
    async def _push_telemetry(snapshot: dict):
        data = json.dumps(snapshot)
        dead = []
        for ws in _ws_clients:
            try:
                await ws.send_text(data)
            except Exception:
                dead.append(ws)
        for ws in dead:
            if ws in _ws_clients:
                _ws_clients.remove(ws)

    telemetry_mod.register_callback(_push_telemetry)

    # Register correlation alert callback
    async def _push_correlation_alert(alert: dict):
        data = json.dumps({"type": "correlation_alert", **alert})
        for ws in _ws_clients:
            try:
                await ws.send_text(data)
            except Exception:
                pass

    correlation.register_alert_callback(_push_correlation_alert)

    # Start all background tasks
    asyncio.create_task(run_all_agents())
    asyncio.create_task(_broadcast_loop())
    asyncio.create_task(telemetry_mod.telemetry_loop(interval=2.0))
    asyncio.create_task(_ws_heartbeat())


@app.on_event("shutdown")
async def shutdown():
    from core.database import close_db
    await close_db()


# ─── Internal helpers ────────────────────────────────────────────────────────

async def _broadcast_loop():
    """Read from the message bus, persist to DB, and push to all WebSocket clients."""
    q = bus.subscribe("__dashboard__")
    while True:
        msg: AgentMessage = await q.get()
        msg_dict = msg.model_dump()

        # persist
        asyncio.create_task(save_finding(msg_dict))

        data = json.dumps({"type": "agent_event", **msg_dict})
        dead = []
        for ws in _ws_clients:
            try:
                await ws.send_text(data)
            except Exception:
                dead.append(ws)
        for ws in dead:
            if ws in _ws_clients:
                _ws_clients.remove(ws)


async def _ws_heartbeat():
    """Send periodic ping to keep connections alive."""
    while True:
        await asyncio.sleep(30)
        ping = json.dumps({"type": "ping", "timestamp": datetime.utcnow().isoformat()})
        dead = []
        for ws in _ws_clients:
            try:
                await ws.send_text(ping)
            except Exception:
                dead.append(ws)
        for ws in dead:
            if ws in _ws_clients:
                _ws_clients.remove(ws)


def _get_all_findings(limit: int = 200) -> list[dict]:
    findings = []
    for a in get_agents():
        findings.extend(a.findings)
    findings.sort(key=lambda x: x["timestamp"], reverse=True)
    return findings[:limit]


def _build_stats() -> dict:
    findings = _get_all_findings(500)
    stats: dict = defaultdict(int)
    event_counts: dict = defaultdict(int)
    agent_counts: dict = defaultdict(int)
    for f in findings:
        stats["total"] += 1
        stats[f["severity"]] += 1
        event_counts[f["event_type"]] += 1
        agent_counts[f["source_agent"]] += 1
    top_events = sorted(event_counts, key=lambda k: event_counts[k], reverse=True)[:5]
    risk_score = min(100, int(
        stats["critical"] * 25 + stats["high"] * 10 +
        stats["medium"] * 3 + stats["low"] * 1
    ))
    return {
        "total": stats["total"],
        "critical": stats["critical"],
        "high": stats["high"],
        "medium": stats["medium"],
        "low": stats["low"],
        "risk_score": risk_score,
        "top_events": top_events,
        "agent_counts": dict(agent_counts),
        "agents": len(get_agents()),
    }


# ─── WebSocket ────────────────────────────────────────────────────────────────

@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await ws.accept()
    _ws_clients.append(ws)

    # Send history + latest telemetry on connect
    all_findings = _get_all_findings(limit=100)
    await ws.send_text(json.dumps({"type": "history", "data": all_findings}))

    latest = telemetry_mod.get_history()
    if latest:
        await ws.send_text(json.dumps(latest[-1]))

    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        if ws in _ws_clients:
            _ws_clients.remove(ws)


# ─── Health & Metrics ────────────────────────────────────────────────────────

@app.get("/api/health")
async def health():
    agents = get_agents()
    db_stats = await get_db_stats()
    uptime = int(time.time() - _start_time)
    return {
        "status": "healthy",
        "version": "2.0.0",
        "uptime_seconds": uptime,
        "agents": {
            "total": len(agents),
            "running": sum(1 for a in agents if a.running),
        },
        "websocket_clients": len(_ws_clients),
        "database": db_stats,
        "telemetry": {
            "history_length": len(telemetry_mod.get_history()),
        },
        "correlation": {
            "alerts": len(correlation.get_alerts()),
        },
        "timestamp": datetime.utcnow().isoformat(),
    }


@app.get("/api/metrics", response_class=PlainTextResponse)
async def prometheus_metrics():
    stats = _build_stats()
    agents = get_agents()
    uptime = int(time.time() - _start_time)
    lines = [
        "# HELP sentinelx_uptime_seconds Uptime of the SentinelX backend",
        "# TYPE sentinelx_uptime_seconds gauge",
        f"sentinelx_uptime_seconds {uptime}",
        "",
        "# HELP sentinelx_findings_total Total number of findings",
        "# TYPE sentinelx_findings_total counter",
        f'sentinelx_findings_total{{severity="critical"}} {stats["critical"]}',
        f'sentinelx_findings_total{{severity="high"}} {stats["high"]}',
        f'sentinelx_findings_total{{severity="medium"}} {stats["medium"]}',
        f'sentinelx_findings_total{{severity="low"}} {stats["low"]}',
        "",
        "# HELP sentinelx_risk_score Current system risk score (0-100)",
        "# TYPE sentinelx_risk_score gauge",
        f"sentinelx_risk_score {stats['risk_score']}",
        "",
        "# HELP sentinelx_agents_running Number of running agents",
        "# TYPE sentinelx_agents_running gauge",
        f"sentinelx_agents_running {sum(1 for a in agents if a.running)}",
        "",
        "# HELP sentinelx_ws_clients Active WebSocket connections",
        "# TYPE sentinelx_ws_clients gauge",
        f"sentinelx_ws_clients {len(_ws_clients)}",
        "",
        "# HELP sentinelx_correlation_alerts Correlated attack chain alerts",
        "# TYPE sentinelx_correlation_alerts counter",
        f"sentinelx_correlation_alerts {len(correlation.get_alerts())}",
    ]
    return "\n".join(lines)


# ─── Agents ──────────────────────────────────────────────────────────────────

@app.get("/api/agents")
async def agents_status():
    return [
        {
            "name": a.name,
            "running": a.running,
            "findings_count": len(a.findings),
            "last_event": a.findings[-1].get("event_type") if a.findings else None,
        }
        for a in get_agents()
    ]


@app.get("/api/agents/{agent_name}")
async def agent_detail(agent_name: str):
    agent = next((a for a in get_agents() if a.name == agent_name), None)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    findings = sorted(agent.findings, key=lambda x: x["timestamp"], reverse=True)
    sev_counts: dict = defaultdict(int)
    for f in findings:
        sev_counts[f["severity"]] += 1
    return {
        "name": agent.name,
        "running": agent.running,
        "findings_count": len(findings),
        "severity_breakdown": dict(sev_counts),
        "recent_findings": findings[:20],
    }


@app.get("/api/agents/{agent_name}/history")
async def agent_history(agent_name: str, limit: int = 50):
    agent = next((a for a in get_agents() if a.name == agent_name), None)
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")
    return sorted(agent.findings, key=lambda x: x["timestamp"], reverse=True)[:limit]


# ─── Findings / Threats ──────────────────────────────────────────────────────

@app.get("/api/findings")
async def all_findings(
    severity: str | None = None,
    agent: str | None = None,
    limit: int = 100,
):
    findings = _get_all_findings(500)
    if severity:
        findings = [f for f in findings if f["severity"] == severity]
    if agent:
        findings = [f for f in findings if f["source_agent"] == agent]
    return findings[:limit]


@app.get("/api/findings/{finding_id}")
async def finding_detail(finding_id: str):
    """Single finding with optional AI enrichment."""
    all_f = _get_all_findings(1000)
    finding = next((f for f in all_f if f["id"] == finding_id), None)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding


@app.get("/api/threats")
async def threats(severity: str | None = None, limit: int = 100):
    findings = _get_all_findings(500)
    threat_agents = {
        "ThreatDetectionAgent", "MalwareAnalysisAgent",
        "NetworkMonitoringAgent", "PhishingInvestigationAgent",
        "InsiderThreatAgent", "VulnerabilityScannerAgent",
        "UserBehaviorAgent", "ThreatHuntingAgent",
    }
    findings = [f for f in findings if f["source_agent"] in threat_agents]
    if severity:
        findings = [f for f in findings if f["severity"] == severity]
    return findings[:limit]


@app.get("/api/threats/stats")
async def threat_stats():
    findings = _get_all_findings(500)
    by_severity: dict = defaultdict(int)
    by_agent: dict = defaultdict(int)
    by_type: dict = defaultdict(int)
    for f in findings:
        by_severity[f["severity"]] += 1
        by_agent[f["source_agent"]] += 1
        by_type[f["event_type"]] += 1
    return {
        "by_severity": dict(by_severity),
        "by_agent": dict(by_agent),
        "by_type": dict(sorted(by_type.items(), key=lambda x: x[1], reverse=True)[:10]),
        "total": len(findings),
    }


# ─── Search ───────────────────────────────────────────────────────────────────

@app.get("/api/search")
async def search_findings(
    q: str = Query(..., min_length=2, description="Search term"),
    limit: int = 50,
):
    """Full-text search across event types, agent names, and payload details."""
    if not q:
        return []
    q_lower = q.lower()
    findings = _get_all_findings(1000)
    results = [
        f for f in findings
        if q_lower in f.get("event_type", "").lower()
        or q_lower in f.get("source_agent", "").lower()
        or q_lower in json.dumps(f.get("payload", {})).lower()
    ]
    return results[:limit]


# ─── Timeline ─────────────────────────────────────────────────────────────────

@app.get("/api/timeline")
async def timeline(limit: int = 200):
    """Events sorted by timestamp for timeline views."""
    findings = _get_all_findings(1000)
    return findings[:limit]


# ─── Incidents ───────────────────────────────────────────────────────────────

@app.get("/api/incidents")
async def incidents():
    findings = _get_all_findings(500)
    high_critical = [f for f in findings if f["severity"] in ("critical", "high")]
    result = []
    for i, f in enumerate(high_critical[:50]):
        result.append({
            "id": f"INC-{str(i + 1).zfill(4)}",
            "severity": f["severity"],
            "event_type": f["event_type"],
            "source_agent": f["source_agent"],
            "detail": f["payload"].get("detail", ""),
            "timestamp": f["timestamp"],
            "stage": _get_stage(f["event_type"]),
            "message_id": f["id"],
        })
    return result


@app.get("/api/incidents/{incident_id}")
async def incident_detail(incident_id: str):
    """Single incident with correlated events from the same time window."""
    all_f = _get_all_findings(500)
    high_critical = [f for f in all_f if f["severity"] in ("critical", "high")]
    # parse INC-XXXX
    try:
        idx = int(incident_id.replace("INC-", "")) - 1
        if idx < 0 or idx >= len(high_critical):
            raise HTTPException(status_code=404, detail="Incident not found")
        f = high_critical[idx]
    except (ValueError, IndexError):
        raise HTTPException(status_code=404, detail="Incident not found")

    # find correlated events ±5 min
    from datetime import timedelta
    try:
        incident_dt = datetime.fromisoformat(f["timestamp"])
        window_start = (incident_dt - timedelta(minutes=5)).isoformat()
        window_end = (incident_dt + timedelta(minutes=5)).isoformat()
        related = [
            x for x in all_f
            if window_start <= x["timestamp"] <= window_end and x["id"] != f["id"]
        ][:10]
    except Exception:
        related = []

    return {
        "id": incident_id,
        "severity": f["severity"],
        "event_type": f["event_type"],
        "source_agent": f["source_agent"],
        "detail": f["payload"].get("detail", ""),
        "timestamp": f["timestamp"],
        "stage": _get_stage(f["event_type"]),
        "payload": f["payload"],
        "related_events": related,
    }


def _get_stage(event_type: str) -> str:
    if "response" in event_type or "action" in event_type:
        return "response"
    if "forensic" in event_type or "analysis" in event_type:
        return "analysis"
    if "compliance" in event_type or "resolved" in event_type:
        return "resolved"
    return "detection"


# ─── Correlation ─────────────────────────────────────────────────────────────

@app.get("/api/correlation/alerts")
async def correlation_alerts(limit: int = 50):
    """SIEM-style correlated multi-stage attack chain alerts."""
    return correlation.get_alerts(limit)


# ─── Network ─────────────────────────────────────────────────────────────────

@app.get("/api/network/events")
async def network_events():
    agent = next((a for a in get_agents() if a.name == "NetworkMonitoringAgent"), None)
    if not agent:
        return []
    return sorted(agent.findings, key=lambda x: x["timestamp"], reverse=True)[:50]


@app.get("/api/network/stats")
async def network_stats():
    import psutil as _psutil
    agent = next((a for a in get_agents() if a.name == "NetworkMonitoringAgent"), None)
    findings = agent.findings if agent else []
    by_type: dict = defaultdict(int)
    by_severity: dict = defaultdict(int)
    for f in findings:
        by_type[f["event_type"]] += 1
        by_severity[f["severity"]] += 1

    # Real per-interface stats from psutil
    try:
        iface_stats = _psutil.net_io_counters(pernic=True)
        iface_addrs = _psutil.net_if_addrs()
        iface_status = _psutil.net_if_stats()
        interfaces = []
        for iface, counters in iface_stats.items():
            if iface == "lo":
                continue
            addrs = iface_addrs.get(iface, [])
            ipv4 = next((a.address for a in addrs if a.family.name == "AF_INET"), "")
            is_up = iface_status[iface].isup if iface in iface_status else False
            interfaces.append({
                "interface": iface,
                "ip": ipv4,
                "is_up": is_up,
                "bytes_sent_mb": round(counters.bytes_sent / 1e6, 2),
                "bytes_recv_mb": round(counters.bytes_recv / 1e6, 2),
                "packets_sent": counters.packets_sent,
                "packets_recv": counters.packets_recv,
                "errors_in": counters.errin,
                "errors_out": counters.errout,
                "drops_in": counters.dropin,
                "drops_out": counters.dropout,
            })
    except Exception:
        interfaces = []

    # Real active connections breakdown
    try:
        conns = _psutil.net_connections(kind="inet")
        established = sum(1 for c in conns if c.status == "ESTABLISHED")
        listening = sum(1 for c in conns if c.status == "LISTEN")
        time_wait = sum(1 for c in conns if c.status == "TIME_WAIT")
    except Exception:
        established = listening = time_wait = 0

    return {
        "total_events": len(findings),
        "by_type": dict(by_type),
        "by_severity": dict(by_severity),
        "interfaces": interfaces,
        "connections": {
            "established": established,
            "listening": listening,
            "time_wait": time_wait,
        },
    }


# ─── Telemetry (Real-Time System Metrics) ────────────────────────────────────

@app.get("/api/telemetry")
async def get_telemetry():
    """Latest real-time system telemetry snapshot."""
    history = telemetry_mod.get_history()
    if not history:
        # collect one on-demand
        return await telemetry_mod.collect_snapshot()
    return history[-1]


@app.get("/api/telemetry/history")
async def telemetry_history(n: int = 60):
    """Last N telemetry snapshots (up to 120)."""
    history = telemetry_mod.get_history()
    return history[-min(n, 120):]


# ─── User Profile ─────────────────────────────────────────────────────────────

@app.get("/api/user/profile")
async def user_profile():
    """Current user behavioral analysis summary from UserBehaviorAgent."""
    agent = next((a for a in get_agents() if a.name == "UserBehaviorAgent"), None)
    if not agent:
        return {"error": "UserBehaviorAgent not running"}

    findings = sorted(agent.findings, key=lambda x: x["timestamp"], reverse=True)
    by_type: dict = defaultdict(int)
    by_severity: dict = defaultdict(int)
    for f in findings:
        by_type[f["event_type"]] += 1
        by_severity[f["severity"]] += 1

    # latest snapshot
    snapshots = [f for f in findings if f["event_type"] == "user_activity_snapshot"]
    latest_snapshot = snapshots[0]["payload"] if snapshots else {}

    # anomaly events
    anomalies = [
        f for f in findings
        if f["severity"] in ("high", "critical")
    ]

    return {
        "agent": "UserBehaviorAgent",
        "total_events": len(findings),
        "by_type": dict(by_type),
        "by_severity": dict(by_severity),
        "latest_snapshot": latest_snapshot,
        "recent_anomalies": anomalies[:10],
        "baseline_established": any(f["event_type"] == "user_baseline_established" for f in findings),
    }


@app.get("/api/user/timeline")
async def user_timeline(limit: int = 50):
    """Chronological user activity events from UserBehaviorAgent."""
    agent = next((a for a in get_agents() if a.name == "UserBehaviorAgent"), None)
    if not agent:
        return []
    findings = sorted(agent.findings, key=lambda x: x["timestamp"], reverse=True)
    return findings[:limit]


# ─── Compliance ──────────────────────────────────────────────────────────────

@app.get("/api/compliance/scores")
async def compliance_scores():
    agent = next((a for a in get_agents() if a.name == "ComplianceAuditAgent"), None)
    findings = agent.findings if agent else []
    framework_scores: dict = defaultdict(list)
    framework_issues: dict = defaultdict(list)
    for f in findings:
        fw = f["payload"].get("framework")
        score = f["payload"].get("score")
        issues = f["payload"].get("issues", [])
        if fw and score is not None:
            framework_scores[fw].append(score)
            framework_issues[fw].extend(issues)
    frameworks = ["ISO 27001", "GDPR", "NIST CSF", "SOC 2", "PCI-DSS", "HIPAA"]
    result = []
    for fw in frameworks:
        scores = framework_scores.get(fw, [])
        if scores:
            avg = round(sum(scores) / len(scores))
            issues = list(dict.fromkeys(framework_issues.get(fw, [])))[:3]  # dedupe
            result.append({
                "framework": fw,
                "score": avg,
                "checks": len(scores),
                "status": "compliant" if avg >= 85 else "review" if avg >= 70 else "non_compliant",
                "issues": issues,
                "data_source": "real",
            })
        else:
            # No data yet from agent — return 0 score with pending status
            result.append({
                "framework": fw,
                "score": 0,
                "checks": 0,
                "status": "pending",
                "issues": ["Compliance audit cycle not yet complete"],
                "data_source": "pending",
            })
    return result


@app.get("/api/compliance/violations")
async def compliance_violations():
    findings = _get_all_findings(500)
    return [f for f in findings if f["event_type"] == "compliance_violation_logged"]


# ─── Reports / Stats ─────────────────────────────────────────────────────────

@app.get("/api/stats")
async def stats():
    return _build_stats()


@app.get("/api/reports/latest")
async def latest_report():
    findings = _get_all_findings(500)
    exec_reports = [f for f in findings if f["event_type"] == "executive_report"]
    s = _build_stats()
    if exec_reports:
        latest = exec_reports[0]
        return {
            "risk_score": latest["payload"].get("risk_score", s["risk_score"]),
            "risk_level": latest["payload"].get("risk_level", "MEDIUM"),
            "recommendation": latest["payload"].get("recommendation", ""),
            "total_events": s["total"],
            "by_severity": {k: s[k] for k in ("critical", "high", "medium", "low")},
            "system_health": latest["payload"].get("system_health", {}),
            "timestamp": latest["timestamp"],
        }
    risk_score = s["risk_score"]
    risk_level = ("CRITICAL" if risk_score > 75 else "HIGH" if risk_score > 50
                  else "MEDIUM" if risk_score > 25 else "LOW")
    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "recommendation": "Awaiting executive report agent cycle...",
        "total_events": s["total"],
        "by_severity": {k: s[k] for k in ("critical", "high", "medium", "low")},
        "system_health": {},
        "timestamp": None,
    }


# ─── Groq AI Endpoints ───────────────────────────────────────────────────────

class ThreatAnalysisRequest(BaseModel):
    event_type: str
    detail: str
    severity: str
    source_agent: str


@app.post("/api/ai/analyze-threat")
async def ai_analyze_threat(req: ThreatAnalysisRequest):
    analysis = await analyze_threat(req.event_type, req.detail, req.severity, req.source_agent)
    return {"analysis": analysis}


@app.get("/api/ai/executive-briefing")
async def ai_executive_briefing():
    s = _build_stats()
    briefing = await generate_executive_report(s)
    return {"briefing": briefing, "stats": s}


class IncidentExplainRequest(BaseModel):
    incident_id: str
    event_ids: list[str]


@app.post("/api/ai/explain-incident")
async def ai_explain_incident(req: IncidentExplainRequest):
    all_f = _get_all_findings(500)
    events = [f for f in all_f if f["id"] in req.event_ids]
    if not events:
        events = all_f[:5]
    narrative = await explain_incident(req.incident_id, events)
    return {"narrative": narrative}


class ComplianceAdviceRequest(BaseModel):
    framework: str
    score: int
    violations: int


@app.post("/api/ai/compliance-advice")
async def ai_compliance_advice(req: ComplianceAdviceRequest):
    advice = await get_compliance_advice(req.framework, req.score, req.violations)
    return {"advice": advice}


@app.post("/api/ai/analyze-user-behavior")
async def ai_analyze_user_behavior():
    """Generate AI analysis of the current user's behavior patterns."""
    agent = next((a for a in get_agents() if a.name == "UserBehaviorAgent"), None)
    if not agent:
        return {"analysis": "UserBehaviorAgent not running"}

    anomalies = [
        f for f in agent.findings
        if f["severity"] in ("high", "critical")
    ][:10]

    if not anomalies:
        return {"analysis": "No significant user behavior anomalies detected at this time."}

    events_text = "\n".join([
        f"- [{e['severity'].upper()}] {e['event_type'].replace('_', ' ')}: "
        f"{e['payload'].get('detail', '')[:120]}"
        for e in anomalies[:5]
    ])

    prompt = f"""You are a senior cybersecurity analyst specializing in insider threats and user behavior analytics at SentinelX SOC.
Analyze these recent user behavior anomalies and provide a risk assessment.

Anomalous Events Detected:
{events_text}

Provide:
1. Overall risk assessment (Low/Medium/High/Critical)
2. Most concerning behavior pattern
3. Whether this looks like insider threat, account compromise, or legitimate activity
4. Specific recommended action

Be direct and technical. 4-5 sentences."""

    try:
        from core.groq_ai import ask
        analysis = await ask(prompt)
    except Exception as e:
        analysis = f"AI analysis unavailable: {str(e)}"

    return {"analysis": analysis, "anomaly_count": len(anomalies)}
