"""
core/orchestrator.py
──────────────────────────────────────────────────────────────────
Starts and coordinates all 12 SentinelX AI agents.

Agent roster:
  #1  ThreatDetectionAgent     — Suspicious ports, CPU spikes, bad processes
  #2  MalwareAnalysisAgent     — File hash scanning via VirusTotal
  #3  NetworkMonitoringAgent   — Per-interface traffic, connection floods
  #4  PhishingInvestigationAgent — Browser history, AbuseIPDB IP reputation
  #5  InsiderThreatAgent       — USB devices, after-hours activity, account changes
  #6  VulnerabilityScannerAgent— SSH config, firewall, kernel, open services
  #7  IncidentResponseAgent    — Reacts to high/critical events automatically
  #8  DigitalForensicsAgent    — System snapshots, log collection on incidents
  #9  ComplianceAuditAgent     — ISO 27001, GDPR, NIST, PCI-DSS real checks
  #10 ExecutiveReportAgent     — Risk score and system health summary
  #11 UserBehaviorAgent        — Active user session monitoring and analysis
  #12 ThreatHuntingAgent       — Proactive hunt: SUID binaries, rootkit signs

Additionally runs:
  • Correlation engine — detects multi-step attack chains across agent findings
  • Correlation feeder — routes every bus message into the correlation engine
──────────────────────────────────────────────────────────────────
"""

import asyncio

from core.logger import get_logger
from core.message_bus import bus
from core.correlation import run_correlation_loop, ingest

# ── Agent imports ─────────────────────────────────────────────────────────────
from agents.threat_detection      import ThreatDetectionAgent
from agents.malware_analysis      import MalwareAnalysisAgent
from agents.network_monitoring    import NetworkMonitoringAgent
from agents.phishing_investigation import PhishingInvestigationAgent
from agents.insider_threat        import InsiderThreatAgent
from agents.vulnerability_scanner import VulnerabilityScannerAgent
from agents.incident_response     import IncidentResponseAgent
from agents.digital_forensics     import DigitalForensicsAgent
from agents.compliance_audit      import ComplianceAuditAgent
from agents.executive_report      import ExecutiveReportAgent
from agents.user_behavior         import UserBehaviorAgent
from agents.threat_hunting        import ThreatHuntingAgent

log = get_logger(__name__)

# Module-level list of running agent instances
_agents: list = []


def get_agents() -> list:
    """Return the list of all active agent instances."""
    return _agents


def init_agents() -> list:
    """
    Instantiate all 12 agents and attach them to the shared message bus.

    This is called once at server startup.  Each agent gets its own
    subscription queue on the bus so they can receive broadcasts from others.

    Returns:
        The populated list of agent instances.
    """
    global _agents

    log.info("Initialising all 12 SentinelX agents...")

    _agents = [
        ThreatDetectionAgent(bus),         # 1 — Real-time threat detection
        MalwareAnalysisAgent(bus),          # 2 — File malware scanning
        NetworkMonitoringAgent(bus),        # 3 — Network traffic analysis
        PhishingInvestigationAgent(bus),    # 4 — Phishing & IP reputation
        InsiderThreatAgent(bus),            # 5 — Insider threat monitoring
        VulnerabilityScannerAgent(bus),     # 6 — System vulnerability checks
        IncidentResponseAgent(bus),         # 7 — Automated incident response
        DigitalForensicsAgent(bus),         # 8 — Forensic data collection
        ComplianceAuditAgent(bus),          # 9 — Compliance framework audits
        ExecutiveReportAgent(bus),          # 10 — Risk score & executive report
        UserBehaviorAgent(bus),             # 11 — Active user analysis (NEW)
        ThreatHuntingAgent(bus),            # 12 — Proactive threat hunting (NEW)
    ]

    log.info("All %d agents initialised successfully", len(_agents))
    return _agents


def _make_correlation_feeder():
    """
    Create a coroutine that copies every message off the bus into the
    correlation engine.

    The correlation engine needs to see all events to detect multi-step
    attack chains (e.g. port scan → brute force → exfiltration).
    We subscribe with the special name "__correlator__" so it receives
    a copy of every broadcast.
    """
    correlation_queue = bus.subscribe("__correlator__")

    async def _feed_loop():
        log.info("Correlation feeder started — routing all bus messages to SIEM engine")
        while True:
            try:
                message = await asyncio.wait_for(correlation_queue.get(), timeout=1.0)
                ingest(message)
            except asyncio.TimeoutError:
                # No messages this second — completely normal, keep waiting
                continue
            except Exception as exc:
                log.error("Correlation feeder error: %s", exc)

    return _feed_loop


async def run_all_agents() -> None:
    """
    Start all agents and the correlation engine, running them concurrently.

    This coroutine runs indefinitely.  Each agent's run() method contains
    its own infinite loop, so this function only returns if the process exits.
    """
    agents = init_agents()
    feed = _make_correlation_feeder()

    log.info("Launching all agents + correlation engine concurrently...")

    await asyncio.gather(
        *[agent.run() for agent in agents],  # All 12 agents in parallel
        run_correlation_loop(),               # SIEM correlation engine
        feed(),                               # Message router → correlation
    )
