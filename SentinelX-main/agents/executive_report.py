"""
agents/executive_report.py
──────────────────────────────────────────────────────────────────
Agent #10 — ExecutiveReportAgent

Listens to all agent messages, aggregates statistics, and publishes
a complete executive risk report every 30 seconds.

The report includes:
  • A risk score from 0–100, calculated from finding severity counts
  • A risk level label: LOW / MEDIUM / HIGH / CRITICAL
  • A human-readable recommendation tailored to the current risk posture
  • Real system health metrics: CPU, RAM, disk usage
  • Top threat types seen across all agents
  • A breakdown of events by severity

Risk score formula:
  score = critical×25 + high×10 + medium×3 + low×1  (capped at 100)
──────────────────────────────────────────────────────────────────
"""

import asyncio
from collections import defaultdict

import psutil

from core.base_agent import BaseAgent
from core.logger import get_logger
from core.message_bus import MessageBus, AgentMessage, Severity

log = get_logger(__name__)


class ExecutiveReportAgent(BaseAgent):
    """
    Aggregates all agent findings and publishes an executive risk report
    every 30 seconds.

    This agent has two jobs:
      1. on_message() — counts every finding by severity and type
      2. _scan_loop() — every 30s, calculates risk and publishes a summary
    """

    def __init__(self, bus: MessageBus) -> None:
        super().__init__("ExecutiveReportAgent", bus)
        # Severity counters updated by on_message()
        self._severity_counts: dict = defaultdict(int)
        # Event type counters for calculating top threats
        self._event_type_counts: dict = defaultdict(int)
        # Sorted list of the 5 most common event types
        self._top_threat_types: list = []

    # ── Aggregation (reactive) ────────────────────────────────────────────────

    async def on_message(self, message: AgentMessage) -> None:
        """
        Count every message from any other agent.
        Called automatically for every broadcast on the message bus.
        """
        self._severity_counts[message.severity.value] += 1
        self._severity_counts["total"] += 1
        self._event_type_counts[message.event_type] += 1

        # Keep top 5 most common threat types up to date
        self._top_threat_types = sorted(
            self._event_type_counts,
            key=lambda k: self._event_type_counts[k],
            reverse=True,
        )[:5]

    # ── Reporting (periodic) ──────────────────────────────────────────────────

    async def _scan_loop(self) -> None:
        """Publish an executive report every 30 seconds."""
        log.info("ExecutiveReportAgent starting — reports every 30 seconds")
        while self.running:
            await asyncio.sleep(30)
            await self._publish_executive_report()

    async def _publish_executive_report(self) -> None:
        """
        Calculate the current risk score, gather system health metrics,
        and publish a structured executive report.

        Only publishes if at least one event has been seen — avoids
        publishing empty reports at startup.
        """
        total_events = self._severity_counts.get("total", 0)
        if total_events == 0:
            log.debug("No events yet — skipping executive report this cycle")
            return

        # ── Collect real system health ────────────────────────────────────────
        try:
            cpu_percent    = psutil.cpu_percent(interval=0.5)
            memory_percent = psutil.virtual_memory().percent
            disk_percent   = psutil.disk_usage("/").percent
        except Exception as exc:
            log.warning("Could not read system health metrics: %s", exc)
            cpu_percent = memory_percent = disk_percent = 0

        # ── Calculate risk score ──────────────────────────────────────────────
        # Weight formula: critical events are 25x worse than low events.
        # Capped at 100 so the gauge never overflows.
        risk_score = min(100, int(
            self._severity_counts.get("critical", 0) * 25
            + self._severity_counts.get("high",     0) * 10
            + self._severity_counts.get("medium",   0) * 3
            + self._severity_counts.get("low",      0) * 1
        ))

        # ── Determine risk level ──────────────────────────────────────────────
        if risk_score > 75:
            risk_level = "CRITICAL"
        elif risk_score > 50:
            risk_level = "HIGH"
        elif risk_score > 25:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        # ── Generate recommendation ───────────────────────────────────────────
        recommendation = self._get_recommendation(risk_score, cpu_percent, memory_percent)

        log.info(
            "Executive Report — Risk: %s (%d/100) | Events: %d | CPU: %.1f%% | RAM: %.1f%%",
            risk_level, risk_score, total_events, cpu_percent, memory_percent,
        )

        await self.emit(
            "executive_report",
            {
                "detail": (
                    f"Executive Report — Risk Score: {risk_score}/100 ({risk_level}) | "
                    f"Total Events: {total_events} | "
                    f"CPU: {cpu_percent}% | RAM: {memory_percent}% | Disk: {disk_percent}%"
                ),
                "risk_score":    risk_score,
                "risk_level":    risk_level,
                "total_events":  total_events,
                "by_severity":   dict(self._severity_counts),
                "top_threats":   self._top_threat_types,
                "system_health": {
                    "cpu_percent":    cpu_percent,
                    "memory_percent": memory_percent,
                    "disk_percent":   disk_percent,
                },
                "recommendation": recommendation,
            },
            Severity.LOW,
        )

    def _get_recommendation(self, risk_score: int, cpu: float, memory: float) -> str:
        """
        Return a human-readable recommendation based on the current system state.

        Prioritises the most severe condition — critical risk beats high CPU, etc.
        """
        if risk_score > 75:
            return (
                "CRITICAL: Immediate executive escalation required. "
                "Activate the incident response team, isolate affected systems, "
                "and consider taking critical services offline until the threat is contained."
            )
        if risk_score > 50:
            return (
                "HIGH: Elevated threat posture detected. "
                "Increase SOC monitoring frequency, review all high-severity alerts within the hour, "
                "and verify that incident response procedures are ready to activate."
            )
        if cpu > 85:
            return (
                f"System is under heavy CPU load ({cpu}%). "
                "Investigate running processes for cryptomining or denial-of-service activity. "
                "Use 'top' or 'htop' to identify the consuming process."
            )
        if memory > 90:
            return (
                f"Critical memory usage ({memory}%). "
                "A possible memory leak or memory-consuming malware is present. "
                "Investigate high-memory processes immediately."
            )
        if risk_score > 25:
            return (
                "MEDIUM: Moderate risk detected. "
                "Review flagged alerts, apply any pending system patches, "
                "and verify firewall rules are correctly configured."
            )
        return (
            "LOW: Security posture is stable. "
            "Continue routine monitoring and ensure all 12 agents are reporting normally. "
            "Schedule regular compliance reviews to maintain this posture."
        )
