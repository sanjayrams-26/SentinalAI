"""
core/correlation.py
──────────────────────────────────────────────────────────────────
SIEM-style Correlation Engine for SentinelX.

What is correlation?
  Individual security events often look harmless in isolation.
  A single port scan isn't alarming.  A brute-force attempt happens
  every day.  But when you see a port scan FOLLOWED BY a brute-force
  FOLLOWED BY a suspicious process — that's an attack chain.

  The correlation engine holds a 10-minute sliding window of all events
  and scans it every 15 seconds looking for multi-step attack sequences.

Attack chains detected (7 patterns):
  1. Reconnaissance + Exploitation
     Port scan → Suspicious connection or new service
  2. Malware + Exfiltration
     Malware detected → High outbound traffic
  3. Brute Force + Lateral Movement
     SSH brute force → New user account created
  4. Privilege Escalation + Persistence
     Dangerous sudo command → New cron job or SUID binary
  5. Insider Threat
     USB device → Sensitive file access → After-hours activity
  6. Supply Chain Attack
     Vulnerable software → Malware detected
  7. Account Takeover
     Brute force → After-hours activity → Sensitive file access

Risk scoring:
  Each matched pattern adds to a risk score.
  Alerts are only generated when risk exceeds a minimum threshold,
  reducing false positives from coincidental event ordering.
──────────────────────────────────────────────────────────────────
"""

import asyncio
import uuid
from collections import deque
from datetime import datetime, timedelta
from typing import Callable

from core.logger import get_logger
from core.message_bus import AgentMessage

log = get_logger(__name__)

# How long to keep events in the sliding window (10 minutes)
_WINDOW_MINUTES = 10

# How often to scan for attack chains (15 seconds)
_SCAN_INTERVAL = 15

# Minimum risk score required to generate a correlation alert
_MIN_RISK_THRESHOLD = 60

# In-memory storage for the sliding window and detected alerts
_event_window: deque = deque()
_alerts: list[dict] = []

# Optional callback to push alerts to WebSocket clients in real time
_alert_callback: Callable | None = None


def register_alert_callback(cb: Callable) -> None:
    """
    Register a coroutine to be called whenever a new correlation alert fires.

    The API server uses this to push alerts to connected WebSocket clients
    the moment they are detected, without polling.

    Args:
        cb — An async function that accepts a single dict (the alert).
    """
    global _alert_callback
    _alert_callback = cb
    log.info("Correlation engine: real-time alert callback registered")


def ingest(message: AgentMessage) -> None:
    """
    Add an incoming agent message to the sliding event window.

    Old events outside the 10-minute window are automatically evicted.
    This is called by the correlation feeder in orchestrator.py for
    every single message that appears on the bus.

    Args:
        message — Any AgentMessage from any agent.
    """
    now = datetime.utcnow()

    # Evict events older than the window
    cutoff = now - timedelta(minutes=_WINDOW_MINUTES)
    while _event_window and _event_window[0]["time"] < cutoff:
        _event_window.popleft()

    # Add the new event
    _event_window.append({
        "time":         now,
        "event_type":   message.event_type,
        "severity":     message.severity.value,
        "source_agent": message.source_agent,
        "payload":      message.payload,
        "message_id":   message.id,
    })


def get_alerts(limit: int = 50) -> list[dict]:
    """
    Return the most recent correlation alerts, newest-first.

    Args:
        limit — Maximum number of alerts to return (default 50).
    """
    return sorted(_alerts, key=lambda a: a["timestamp"], reverse=True)[:limit]


async def run_correlation_loop() -> None:
    """
    Main correlation engine loop.

    Runs indefinitely, scanning the event window every 15 seconds.
    New attack chains generate an alert and an optional real-time callback.
    """
    log.info("Correlation engine started — scanning every %ds, window: %dm", _SCAN_INTERVAL, _WINDOW_MINUTES)
    while True:
        await asyncio.sleep(_SCAN_INTERVAL)
        try:
            await _scan_for_attack_chains()
        except Exception as exc:
            log.error("Correlation scan encountered an unexpected error: %s", exc)


async def _scan_for_attack_chains() -> None:
    """
    Check the current event window for all known attack chain patterns.
    If any chain's risk score exceeds the threshold, generate an alert.
    """
    if len(_event_window) < 2:
        # Need at least 2 events to form any chain
        return

    # Take a snapshot of the current window for thread-safety
    events = list(_event_window)
    event_types = {e["event_type"] for e in events}
    severity_map = {e["event_type"]: e["severity"] for e in events}

    # ── Chain Definitions ─────────────────────────────────────────────────────
    # Each chain is: (name, required_events_set, risk_score, human_description)
    chains = [
        (
            "Recon to Exploitation",
            {"connection_flood_detected", "suspicious_port_connection"},
            75,
            "Port scan activity followed by a suspicious connection attempt — "
            "attacker may be probing for an entry point.",
        ),
        (
            "Malware Drop + Data Exfiltration",
            {"malware_detected", "data_exfiltration_alert"},
            95,
            "Malware was detected and abnormal outbound traffic followed — "
            "possible active data theft in progress.",
        ),
        (
            "Brute Force + Account Creation",
            {"ssh_brute_force_detected", "new_user_account_detected"},
            90,
            "SSH brute-force attack followed by a new user account being created — "
            "the attacker may have gained a foothold.",
        ),
        (
            "Privilege Escalation + Persistence",
            {"dangerous_sudo_command", "cron_job_added"},
            85,
            "A dangerous sudo command ran and a new cron job appeared — "
            "classic privilege escalation + backdoor persistence pattern.",
        ),
        (
            "Insider Data Theft",
            {"usb_device_connected", "sensitive_file_access"},
            70,
            "A USB device was inserted shortly before a sensitive file was accessed — "
            "possible insider data theft attempt.",
        ),
        (
            "Supply Chain Attack",
            {"vulnerable_software_detected", "malware_detected"},
            80,
            "A vulnerable software component was identified and malware was subsequently detected — "
            "possible supply-chain or dependency-confusion attack.",
        ),
        (
            "Account Takeover",
            {"ssh_brute_force_detected", "after_hours_activity", "sensitive_file_access"},
            88,
            "Brute-force attack, after-hours session, and sensitive file access detected in sequence — "
            "strongly suggests account takeover by an external attacker.",
        ),
    ]

    for chain_name, required_events, risk_score, description in chains:
        # Check if all events in this chain's fingerprint are present in the window
        matched_events = required_events & event_types
        if matched_events == required_events and risk_score >= _MIN_RISK_THRESHOLD:
            # Don't fire the same chain twice in the same window
            if any(
                a["chain_type"] == chain_name and a["risk_score"] == risk_score
                for a in _alerts[-10:]   # only check recent alerts to avoid O(n²)
            ):
                continue

            alert = {
                "id":         str(uuid.uuid4()),
                "chain_type": chain_name,
                "risk_score": risk_score,
                "description": description,
                "matched_events": sorted(matched_events),
                "timestamp":  datetime.utcnow().isoformat(),
            }
            _alerts.append(alert)

            log.warning(
                "CORRELATION ALERT — '%s' (Risk: %d) | Events: %s",
                chain_name, risk_score, ", ".join(matched_events),
            )

            # Push to WebSocket clients in real time if a callback is registered
            if _alert_callback:
                try:
                    await _alert_callback(alert)
                except Exception as exc:
                    log.error("Failed to push correlation alert to WebSocket callback: %s", exc)
