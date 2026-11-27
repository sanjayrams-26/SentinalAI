"""
core/base_agent.py
──────────────────────────────────────────────────────────────────
Abstract base class that every SentinelX AI agent inherits from.

Each agent:
  • Gets its own named queue on the message bus (for receiving messages)
  • Runs two concurrent loops:
      _scan_loop()   — proactively scans the system on a schedule
      _listen_loop() — reacts to messages published by other agents
  • Calls emit() to publish its own findings back onto the bus

Concrete agents only need to implement _scan_loop().
They may optionally override on_message() to react to other agents.
──────────────────────────────────────────────────────────────────
"""

import asyncio
from abc import ABC, abstractmethod

from core.logger import get_logger
from core.message_bus import AgentMessage, MessageBus, Severity

log = get_logger(__name__)


class BaseAgent(ABC):
    """
    Foundation class for all SentinelX security agents.

    Attributes:
        name     — Human-readable agent name (e.g. "ThreatDetectionAgent")
        bus      — Shared async message bus for inter-agent communication
        queue    — This agent's personal inbox on the message bus
        running  — Whether the agent's loops are currently active
        findings — Ordered list of all events this agent has emitted
    """

    def __init__(self, name: str, bus: MessageBus) -> None:
        self.name = name
        self.bus = bus
        self.queue = bus.subscribe(name)
        self.running = False
        self.findings: list[dict] = []

        log.info("Agent '%s' initialised and subscribed to message bus", name)

    # ── Publishing ────────────────────────────────────────────────────────────

    async def emit(
        self,
        event_type: str,
        payload: dict,
        severity: Severity = Severity.LOW,
        target: str | None = None,
    ) -> None:
        """
        Publish a security finding onto the message bus.

        Args:
            event_type — Short slug describing the event (e.g. "brute_force_detected")
            payload    — Dictionary with event details; always include a human-readable "detail" key
            severity   — How serious this finding is (LOW / MEDIUM / HIGH / CRITICAL)
            target     — Agent name to send to directly; None means broadcast to all
        """
        message = AgentMessage(
            source_agent=self.name,
            target_agent=target,
            event_type=event_type,
            payload=payload,
            severity=severity,
        )

        await self.bus.publish(message)
        self.findings.append(message.model_dump())

        # Log at appropriate level so operators see important findings immediately
        log_fn = {
            Severity.LOW: log.debug,
            Severity.MEDIUM: log.info,
            Severity.HIGH: log.warning,
            Severity.CRITICAL: log.error,
        }.get(severity, log.info)

        log_fn(
            "[%s] %s — %s",
            severity.value.upper(),
            event_type,
            payload.get("detail", "")[:120],
        )

    # ── Lifecycle ─────────────────────────────────────────────────────────────

    async def run(self) -> None:
        """
        Start the agent.  Runs the scan loop and the listen loop concurrently.
        This coroutine runs forever until the process exits.
        """
        self.running = True
        log.info("Agent '%s' is now running", self.name)
        await asyncio.gather(self._scan_loop(), self._listen_loop())

    async def _listen_loop(self) -> None:
        """
        Continuously wait for messages from other agents and call on_message().
        Ignores messages that originated from this agent itself (no echo).
        Times out every second to stay responsive to shutdown signals.
        """
        while self.running:
            try:
                message: AgentMessage = await asyncio.wait_for(
                    self.queue.get(), timeout=1.0
                )
                # Don't react to our own broadcasts
                if message.source_agent != self.name:
                    await self.on_message(message)
            except asyncio.TimeoutError:
                # This is expected — just means no messages arrived this second
                continue
            except Exception as exc:
                log.error(
                    "Agent '%s' listen loop encountered an unexpected error: %s",
                    self.name, exc,
                )

    # ── Abstract & overrideable ───────────────────────────────────────────────

    @abstractmethod
    async def _scan_loop(self) -> None:
        """
        Implement this in each concrete agent.
        Run periodic system scans and call self.emit() with findings.

        Typical pattern:
            async def _scan_loop(self):
                while self.running:
                    await asyncio.sleep(10)
                    await self._do_some_check()
        """
        ...

    async def on_message(self, message: AgentMessage) -> None:
        """
        Called whenever another agent publishes a message.
        Override this to make your agent reactive (e.g. IncidentResponseAgent).
        The default implementation does nothing.
        """
