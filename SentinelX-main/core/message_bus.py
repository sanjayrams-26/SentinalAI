"""
core/message_bus.py
──────────────────────────────────────────────────────────────────
Async publish-subscribe message bus used by all 12 SentinelX agents.

How it works:
  • Each agent calls bus.subscribe(name) on startup to get its own queue.
  • When an agent calls bus.publish(message):
      - If message.target_agent is set  → delivered only to that agent's queue
      - If message.target_agent is None → broadcast to ALL subscribed queues
  • The dashboard WebSocket listener subscribes as "__dashboard__" to receive
    a copy of every broadcast.

AgentMessage is the single data contract shared by all agents.
──────────────────────────────────────────────────────────────────
"""

import asyncio
import uuid
from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel


class Severity(str, Enum):
    """
    How serious a security finding is.

    LOW      — Informational; normal operational data (e.g. network stats)
    MEDIUM   — Worth investigating; unusual but not immediately dangerous
    HIGH     — Significant threat that needs attention soon
    CRITICAL — Requires immediate response; active attack or system compromise
    """
    LOW      = "low"
    MEDIUM   = "medium"
    HIGH     = "high"
    CRITICAL = "critical"


class AgentMessage(BaseModel):
    """
    The standard data structure passed between all agents on the message bus.

    Every security finding, alert, and status update is wrapped in this model
    before being published, so the frontend and other agents always receive
    a consistent, predictable structure.

    Fields:
        id           — Unique identifier (UUID4, auto-generated)
        source_agent — Name of the agent that created this message
        target_agent — Name of the intended recipient, or None for broadcast
        event_type   — Short slug describing what happened (e.g. "malware_detected")
        payload      — The actual finding data; always include a "detail" string
                       so humans can read the event without extra context
        severity     — How serious this event is (see Severity enum above)
        timestamp    — UTC ISO-8601 timestamp, auto-set at creation time
    """

    id:           str      = ""
    source_agent: str
    target_agent: str | None = None   # None = send to everyone
    event_type:   str
    payload:      dict[str, Any]
    severity:     Severity = Severity.LOW
    timestamp:    str      = ""

    def model_post_init(self, __context: Any) -> None:
        """Auto-populate id and timestamp if the caller didn't set them."""
        if not self.id:
            self.id = str(uuid.uuid4())
        if not self.timestamp:
            self.timestamp = datetime.utcnow().isoformat()


class MessageBus:
    """
    In-memory async publish-subscribe broker.

    Agents register at startup via subscribe() and receive messages via
    the returned asyncio.Queue.  publish() routes messages either to a
    single target queue or to every registered queue (broadcast).

    This is intentionally simple — no persistence, no acknowledgement,
    no dead-letter queue.  Agents are designed to be stateless enough that
    a missed message is acceptable (the next scan cycle will re-detect it).
    """

    def __init__(self) -> None:
        # Maps agent name → list of its queues (usually just one per agent)
        self._queues_by_name: dict[str, list[asyncio.Queue]] = {}
        # Flat list of all queues — used for broadcasting
        self._all_queues: list[asyncio.Queue] = []

    def subscribe(self, agent_name: str) -> asyncio.Queue:
        """
        Register a new subscriber and return its personal inbox queue.

        Args:
            agent_name — Unique name for this subscriber (e.g. "ThreatDetectionAgent")

        Returns:
            An asyncio.Queue that will receive messages intended for this subscriber.
        """
        queue: asyncio.Queue = asyncio.Queue()
        self._queues_by_name.setdefault(agent_name, []).append(queue)
        self._all_queues.append(queue)
        return queue

    async def publish(self, message: AgentMessage) -> None:
        """
        Deliver a message to the appropriate queue(s).

        If message.target_agent is set, only that agent's queue receives it.
        If message.target_agent is None, every subscriber receives a copy.
        """
        if message.target_agent:
            # Targeted delivery — only the named agent receives this
            recipient_queues = self._queues_by_name.get(message.target_agent, [])
            for queue in recipient_queues:
                await queue.put(message)
        else:
            # Broadcast — every subscriber receives a copy (dashboard, all agents)
            for queue in self._all_queues:
                await queue.put(message)


# ── Singleton ─────────────────────────────────────────────────────────────────
# A single shared bus instance is imported by all agents and the API server.
# This is intentional — one bus connects the entire system.
bus = MessageBus()
