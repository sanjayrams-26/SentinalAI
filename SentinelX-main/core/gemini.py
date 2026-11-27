import os
import asyncio
from google import genai
from dotenv import load_dotenv

load_dotenv()

_client = genai.Client(api_key=os.getenv("GEMINI_API_KEY", ""))


async def _ask(prompt: str, retries: int = 3) -> str:
    loop = asyncio.get_event_loop()
    for attempt in range(retries):
        try:
            response = await loop.run_in_executor(
                None,
                lambda: _client.models.generate_content(
                    model="gemini-2.0-flash", contents=prompt
                ),
            )
            return response.text.strip()
        except Exception as e:
            err = str(e)
            if "429" in err or "RESOURCE_EXHAUSTED" in err:
                if attempt < retries - 1:
                    await asyncio.sleep(2 ** attempt)  # 1s, 2s, 4s backoff
                    continue
                raise RuntimeError(
                    "Gemini quota exceeded. Free tier limit reached — "
                    "wait a minute or generate a new API key at https://aistudio.google.com/app/apikeys"
                )
            raise
    raise RuntimeError("Max retries exceeded")


async def analyze_threat(event_type: str, detail: str, severity: str, agent: str) -> str:
    prompt = f"""You are a senior cybersecurity analyst inside an AI-powered SOC platform called SentinelX.
Analyze this security event and provide a concise professional analysis in 3-4 sentences.

Event Type: {event_type}
Detected By: {agent}
Severity: {severity.upper()}
Detail: {detail}

Provide:
1. What this threat means
2. Potential impact
3. Immediate recommended action

Be direct, technical, and professional. No bullet points, just flowing text."""
    try:
        return await _ask(prompt)
    except Exception as e:
        return f"Gemini analysis unavailable: {str(e)}"


async def generate_executive_report(stats: dict) -> str:
    prompt = f"""You are the Chief Information Security Officer (CISO) AI assistant for SentinelX.
Generate a concise executive security briefing based on the following live SOC data.

Security Statistics:
- Total Events Detected: {stats.get('total', 0)}
- Critical Threats: {stats.get('critical', 0)}
- High Severity: {stats.get('high', 0)}
- Medium Severity: {stats.get('medium', 0)}
- Low Severity: {stats.get('low', 0)}
- Active AI Agents: {stats.get('agents', 10)}/10
- Risk Score: {stats.get('risk_score', 0)}/100
- Top Threat Types: {', '.join(stats.get('top_events', ['N/A']))}

Write a 4-5 sentence executive briefing suitable for a board-level audience.
Include: current threat posture, key risks, and one strategic recommendation.
Tone: professional, confident, non-technical."""
    try:
        return await _ask(prompt)
    except Exception as e:
        return f"AI briefing unavailable: {str(e)}"


async def explain_incident(incident_id: str, events: list[dict]) -> str:
    events_text = "\n".join([
        f"- [{e.get('severity','').upper()}] {e.get('event_type','').replace('_',' ')} "
        f"by {e.get('source_agent','')}: {e.get('payload', {}).get('detail', '')}"
        for e in events[:5]
    ])
    prompt = f"""You are a digital forensics AI analyst at SentinelX SOC.
Reconstruct and explain this security incident timeline for the incident response team.

Incident ID: {incident_id}
Related Events:
{events_text}

Provide a 3-4 sentence incident narrative covering:
1. How the attack likely started
2. What the attacker attempted
3. Current status and containment recommendation

Be precise and technical."""
    try:
        return await _ask(prompt)
    except Exception as e:
        return f"AI analysis unavailable: {str(e)}"


async def get_compliance_advice(framework: str, score: int, violations: int) -> str:
    prompt = f"""You are a compliance AI advisor for SentinelX.
Provide a brief compliance status assessment and remediation advice.

Framework: {framework}
Current Compliance Score: {score}%
Recent Violations: {violations}

Write 2-3 sentences: current status assessment and the single most important remediation action.
Be specific to the {framework} framework requirements."""
    try:
        return await _ask(prompt)
    except Exception as e:
        return f"AI advice unavailable: {str(e)}"
