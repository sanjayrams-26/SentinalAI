"""
agents/incident_response.py
──────────────────────────────────────────────────────────────────
Agent #7 — IncidentResponseAgent  (Reactive)

This agent does NOT run a periodic scan.  Instead, it listens on the
message bus and automatically responds when other agents report HIGH
or CRITICAL severity events.

Response actions (Linux-aware):
  • suspicious_process_detected  → attempt to terminate the process
  • suspicious_port_connection   → log firewall block recommendation
  • data_exfiltration_alert      → escalation alert with network details
  • malware_detected             → quarantine recommendation
  • usb_device_connected         → DLP policy notification
  • (all others)                 → log for manual review

Each response is itself emitted as an "incident_response_action" event
so the dashboard and ForensicsAgent can see what was done.

Note: The firewall-blocking action for Linux would require iptables with
root privileges, so we log the recommended command rather than auto-execute
to avoid unexpected system changes on production systems.
──────────────────────────────────────────────────────────────────
"""

import asyncio

import psutil

from core.base_agent import BaseAgent
from core.logger import get_logger
from core.message_bus import MessageBus, AgentMessage, Severity

log = get_logger(__name__)


class IncidentResponseAgent(BaseAgent):
    """
    Reactive agent that automatically responds to high/critical security events.

    Subscribes to all message bus broadcasts and triggers a response action
    for every HIGH or CRITICAL event it hasn't already handled.
    """

    def __init__(self, bus: MessageBus) -> None:
        super().__init__("IncidentResponseAgent", bus)
        # Track which message IDs we've already responded to — prevents
        # responding twice if the same event is re-broadcast
        self._handled_event_ids: set[str] = set()

    async def _scan_loop(self) -> None:
        """
        This agent is purely reactive — it has no periodic scan.
        It just waits indefinitely and relies entirely on on_message().
        """
        await asyncio.sleep(999_999)

    async def on_message(self, message: AgentMessage) -> None:
        """
        Called for every message from any other agent on the bus.

        Only acts on HIGH and CRITICAL severity events that haven't
        been handled before.
        """
        # Ignore LOW and MEDIUM events — these are informational
        if message.severity not in (Severity.CRITICAL, Severity.HIGH):
            return

        # Skip events we've already responded to
        if message.id in self._handled_event_ids:
            return
        self._handled_event_ids.add(message.id)

        log.warning(
            "Incident triggered by [%s] %s from %s",
            message.severity.value.upper(),
            message.event_type,
            message.source_agent,
        )

        event   = message.event_type
        payload = message.payload

        # Route to the appropriate response handler based on event type
        if event == "suspicious_process_detected":
            await self._respond_to_malicious_process(
                pid=payload.get("pid"),
                process_name=payload.get("process", "unknown"),
            )
        elif event == "suspicious_port_connection":
            await self._respond_to_suspicious_connection(
                ip=payload.get("ip"),
                port=payload.get("port"),
            )
        elif event == "data_exfiltration_alert":
            await self._respond_to_data_exfiltration(
                sent_mb=payload.get("sent_mb", 0),
            )
        elif event == "malware_detected":
            await self._respond_to_malware(
                filename=payload.get("file", "unknown"),
                file_hash=payload.get("hash", ""),
            )
        elif event == "usb_device_connected":
            await self._respond_to_usb_insertion(
                drive=payload.get("drive", "unknown"),
            )
        else:
            # Catch-all: log any other high/critical event for manual review
            await self.emit(
                "incident_logged",
                {
                    "detail": (
                        f"Incident logged for '{event.replace('_', ' ')}' — "
                        f"no automated response is configured for this event type. "
                        f"Manual review is required."
                    ),
                    "triggered_by": event,
                    "severity":     message.severity.value,
                    "source_agent": message.source_agent,
                },
                Severity.MEDIUM,
            )

    # ── Response handlers ─────────────────────────────────────────────────────

    async def _respond_to_malicious_process(self, pid: int | None, process_name: str) -> None:
        """
        Attempt to terminate a process identified as malicious.

        Only terminates processes whose name matches the known attack-tool list.
        This safety check prevents accidentally killing legitimate processes
        that happened to match a generic name pattern.
        """
        action_description = f"Flagged malicious process '{process_name}' (PID {pid}) for manual termination"

        try:
            if pid:
                loop = asyncio.get_event_loop()
                process = await loop.run_in_executor(
                    None, lambda: psutil.Process(int(pid))
                )
                name_lower = process.name().lower()

                # Safety check: only auto-kill known attack tools, not generic names
                known_attack_tools = {"mimikatz", "meterpreter", "netcat", "nc.exe"}
                if any(tool in name_lower for tool in known_attack_tools):
                    await loop.run_in_executor(None, process.kill)
                    action_description = (
                        f"TERMINATED malicious process '{process_name}' (PID {pid}) — "
                        f"threat neutralised by automated incident response."
                    )
                    log.warning("Killed malicious process: %s (PID %s)", process_name, pid)
                else:
                    action_description = (
                        f"Process '{process_name}' (PID {pid}) was flagged but not auto-terminated — "
                        f"name doesn't match the confirmed attack-tool list. Manual review required."
                    )

        except psutil.NoSuchProcess:
            action_description = (
                f"Process '{process_name}' (PID {pid}) had already exited before termination could occur."
            )
        except psutil.AccessDenied:
            action_description = (
                f"Could not terminate '{process_name}' (PID {pid}) — insufficient permissions. "
                f"Run SentinelX with elevated privileges or terminate manually."
            )
        except Exception as exc:
            log.error("Failed to handle malicious process response: %s", exc)
            action_description = f"Error during process response for '{process_name}': {exc}"

        await self.emit(
            "incident_response_action",
            {"detail": action_description, "action": "process_terminate", "target": process_name},
            Severity.MEDIUM,
        )

    async def _respond_to_suspicious_connection(self, ip: str | None, port: int | None) -> None:
        """
        Log a firewall block recommendation for a suspicious outbound connection.

        We don't auto-execute firewall rules because iptables requires root on Linux
        and could disrupt legitimate traffic.  Instead, we emit the exact command
        the operator should run.
        """
        if ip:
            block_command = f"sudo iptables -A OUTPUT -d {ip} -j DROP"
            action_description = (
                f"Suspicious connection to {ip}:{port} detected. "
                f"To block this IP, run: {block_command}"
            )
        else:
            action_description = f"Suspicious connection on port {port} detected — investigate immediately."

        log.warning("Suspicious connection to %s:%s — recommending firewall block", ip, port)

        await self.emit(
            "incident_response_action",
            {"detail": action_description, "action": "firewall_recommendation", "target_ip": ip},
            Severity.MEDIUM,
        )

    async def _respond_to_data_exfiltration(self, sent_mb: float) -> None:
        """
        Escalate a data exfiltration alert.

        When abnormal outbound traffic is detected, we alert the operator
        with actionable investigation steps.
        """
        action_description = (
            f"DATA EXFILTRATION ALERT: {sent_mb} MB of outbound traffic in 8 seconds — "
            f"this is well above normal. Immediately check: "
            f"(1) which process is sending data (use 'nethogs' or 'ss -tp'), "
            f"(2) which external IP is the destination, "
            f"(3) whether to block outbound traffic at the firewall."
        )
        log.error("Data exfiltration alert: %.1f MB outbound", sent_mb)
        await self.emit(
            "incident_response_action",
            {"detail": action_description, "action": "exfiltration_escalation", "sent_mb": sent_mb},
            Severity.HIGH,
        )

    async def _respond_to_malware(self, filename: str, file_hash: str) -> None:
        """
        Issue a quarantine recommendation for a detected malware file.
        """
        action_description = (
            f"MALWARE QUARANTINE REQUIRED: '{filename}' (SHA-256: {file_hash[:16]}...) "
            f"was flagged by VirusTotal. "
            f"Isolate this file immediately and do not execute it. "
            f"If it is currently running, terminate the process and remove the file."
        )
        log.error("Malware detected: %s — quarantine required", filename)
        await self.emit(
            "incident_response_action",
            {"detail": action_description, "action": "quarantine_required", "file": filename},
            Severity.HIGH,
        )

    async def _respond_to_usb_insertion(self, drive: str) -> None:
        """
        Log a DLP (Data Loss Prevention) notification for USB device insertion.
        """
        action_description = (
            f"USB storage device connected: '{drive}' — "
            f"this has been logged per DLP policy. "
            f"Verify this device is authorised. "
            f"If unexpected, check for data copied to/from the device."
        )
        log.info("USB device connected: %s", drive)
        await self.emit(
            "incident_response_action",
            {"detail": action_description, "action": "usb_logged", "drive": drive},
            Severity.MEDIUM,
        )
