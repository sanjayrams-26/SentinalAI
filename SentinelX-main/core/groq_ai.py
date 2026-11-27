"""
core/groq_ai.py
──────────────────────────────────────────────────────────────────
Groq LLM integration for SentinelX AI-powered analysis.

All AI features in SentinelX use Groq's llama-3.3-70b-versatile model
via the official groq-python SDK.  Calls are made asynchronously using
asyncio's thread executor so they don't block the event loop.

To use AI features, set GROQ_API_KEY in your .env file:
  GROQ_API_KEY=gsk_...

Get a free key at: https://console.groq.com

Available functions:
  analyze_threat()          — Analyse a single security event
  generate_executive_report() — Board-level security briefing
  explain_incident()        — Forensic narrative for an incident
  get_compliance_advice()   — Framework-specific remediation advice
  ask()                     — General-purpose prompt (public utility)
──────────────────────────────────────────────────────────────────
"""

import asyncio
import os

from groq import Groq
from dotenv import load_dotenv

from core.logger import get_logger

load_dotenv()

log = get_logger(__name__)

# The Groq model to use — llama-3.3-70b-versatile offers the best balance
# of speed, quality, and cost for real-time SOC analysis.
_MODEL = "llama-3.3-70b-versatile"

# Initialise the Groq client with the API key from environment
_api_key = os.getenv("GROQ_API_KEY", "")
if not _api_key:
    log.warning(
        "GROQ_API_KEY is not set — AI analysis features will be unavailable. "
        "Get a free key at https://console.groq.com and add it to your .env file."
    )

_client = Groq(api_key=_api_key)


# ── Internal helper ───────────────────────────────────────────────────────────

async def _ask(prompt: str, max_tokens: int = 512) -> str:
    """
    Send a prompt to the Groq LLM and return the response text.

    Runs in a thread executor so the async event loop is never blocked
    while waiting for the API response.

    Args:
        prompt     — The full prompt text to send to the model
        max_tokens — Maximum response length in tokens (default 512 ≈ 400 words)

    Returns:
        The model's response as a plain string.

    Raises:
        Any exception from the Groq API (network errors, rate limits, etc.)
        Callers should wrap this in try/except and return a fallback string.
    """
    loop = asyncio.get_event_loop()
    response = await loop.run_in_executor(
        None,
        lambda: _client.chat.completions.create(
            model=_MODEL,
            messages=[{"role": "user", "content": prompt}],
            temperature=0.7,       # slightly creative but still factual
            max_tokens=max_tokens,
        ),
    )
    return response.choices[0].message.content.strip()


# ── Public utility ────────────────────────────────────────────────────────────

async def ask(prompt: str, max_tokens: int = 512) -> str:
    """
    General-purpose Groq prompt for use anywhere in the codebase.

    Args:
        prompt     — Your question or instruction
        max_tokens — Maximum response length

    Returns:
        Model response text, or an error message string if unavailable.
    """
    return await _ask(prompt, max_tokens)


# ── Specialised analysis functions ────────────────────────────────────────────

async def analyze_threat(event_type: str, detail: str, severity: str, agent: str) -> str:
    """
    Get a professional AI analysis of a single security event.

    The response covers what the threat means, its potential impact,
    and the recommended immediate action — in 3–4 flowing sentences.

    Args:
        event_type — The event slug (e.g. "suspicious_port_connection")
        detail     — Human-readable description of what was detected
        severity   — "low", "medium", "high", or "critical"
        agent      — Name of the agent that detected it

    Returns:
        A professional 3–4 sentence threat analysis, or a fallback message.
    """
    prompt = f"""You are a senior cybersecurity analyst inside an AI-powered SOC platform called SentinelX.
Analyse this security event and provide a concise professional assessment in 3-4 sentences.

Event Type:  {event_type}
Detected By: {agent}
Severity:    {severity.upper()}
Detail:      {detail}

Address:
1. What this threat means in plain terms
2. The potential business impact if left unaddressed
3. The single most important immediate action to take

Write in flowing professional prose — no bullet points, no headers."""

    try:
        return await _ask(prompt)
    except Exception as exc:
        log.warning("Threat analysis AI call failed: %s", exc)
        return f"AI analysis temporarily unavailable — please review this {severity} event manually: {detail[:100]}"


async def generate_executive_report(stats: dict) -> str:
    """
    Generate a board-level executive security briefing from live SOC statistics.

    Args:
        stats — Dictionary from _build_stats() with counts by severity, risk score, etc.

    Returns:
        A 4–5 sentence executive briefing suitable for non-technical leadership.
    """
    prompt = f"""You are the Chief Information Security Officer (CISO) AI assistant for SentinelX.
Generate a concise executive security briefing based on the following live SOC data.

Current Security Statistics:
  • Total Events Detected:  {stats.get('total', 0)}
  • Critical Threats:       {stats.get('critical', 0)}
  • High Severity Events:   {stats.get('high', 0)}
  • Medium Severity Events: {stats.get('medium', 0)}
  • Low Severity Events:    {stats.get('low', 0)}
  • Active AI Agents:       {stats.get('agents', 12)}/12
  • Overall Risk Score:     {stats.get('risk_score', 0)}/100
  • Most Common Threats:    {', '.join(stats.get('top_events', ['N/A']))}

Write a 4-5 sentence executive briefing for a board-level audience.
Cover: current threat posture, the most pressing risks, and one strategic recommendation.
Tone: confident, professional, non-technical. No jargon."""

    try:
        return await _ask(prompt)
    except Exception as exc:
        log.warning("Executive report AI call failed: %s", exc)
        return "Executive AI briefing is temporarily unavailable. Please review the risk score and agent findings directly."


async def explain_incident(incident_id: str, events: list[dict]) -> str:
    """
    Reconstruct an incident narrative from related security events.

    Helps the incident response team understand the attack timeline
    without having to read through raw event data.

    Args:
        incident_id — The incident reference (e.g. "INC-0042")
        events      — List of related AgentMessage dicts

    Returns:
        A 3–4 sentence forensic narrative of the incident.
    """
    # Format events as a readable bullet list for the prompt
    event_lines = "\n".join([
        f"  - [{e.get('severity', '').upper()}] "
        f"{e.get('event_type', '').replace('_', ' ')} "
        f"(by {e.get('source_agent', 'unknown')}): "
        f"{e.get('payload', {}).get('detail', 'no detail')[:100]}"
        for e in events[:5]
    ])

    prompt = f"""You are a digital forensics AI analyst at SentinelX SOC.
Reconstruct and explain this security incident for the response team.

Incident ID: {incident_id}
Related Events:
{event_lines}

Write a 3-4 sentence incident narrative covering:
1. How this attack likely began
2. What the attacker attempted to achieve
3. Current containment status and the most important next step

Be precise and technical. Write in flowing prose, not bullet points."""

    try:
        return await _ask(prompt)
    except Exception as exc:
        log.warning("Incident explanation AI call failed for %s: %s", incident_id, exc)
        return f"AI forensic analysis for {incident_id} is temporarily unavailable. Review the related events above."


async def get_compliance_advice(framework: str, score: int, violations: int) -> str:
    """
    Get framework-specific compliance remediation advice.

    Args:
        framework  — Compliance framework name (e.g. "ISO 27001", "GDPR")
        score      — Current compliance score as a percentage (0–100)
        violations — Number of recent compliance violations

    Returns:
        A 2–3 sentence status assessment and remediation recommendation.
    """
    status = "non-compliant" if score < 70 else "partially compliant" if score < 85 else "compliant"

    prompt = f"""You are a compliance AI advisor for SentinelX.
Provide a brief compliance assessment and the single most important remediation action.

Framework:         {framework}
Compliance Score:  {score}% ({status})
Recent Violations: {violations}

Write 2-3 sentences: assess the current compliance posture, then name the single
most impactful remediation step specific to {framework} requirements.
Be direct and actionable."""

    try:
        return await _ask(prompt)
    except Exception as exc:
        log.warning("Compliance advice AI call failed for %s: %s", framework, exc)
        return f"{framework} AI advice temporarily unavailable. Current score: {score}% — review violations log for details."
