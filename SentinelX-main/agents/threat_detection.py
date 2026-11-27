"""
agents/threat_detection.py
──────────────────────────────────────────────────────────────────
Agent #1 — ThreatDetectionAgent

Monitors the system in real time for active threats:
  • Suspicious network connections on known C2/backdoor ports
  • Connection spikes (possible port scan or DDoS)
  • CPU usage spikes (possible cryptominer or denial-of-service attack)
  • Suspicious processes matching known attack-tool names

Scan interval: every 5 seconds
──────────────────────────────────────────────────────────────────
"""

import asyncio
import socket
import datetime

import psutil

from core.base_agent import BaseAgent
from core.logger import get_logger
from core.message_bus import MessageBus, Severity

log = get_logger(__name__)

# Ports commonly associated with command-and-control (C2) frameworks,
# reverse shells, and backdoors.  A connection to any of these is an
# immediate red flag, regardless of which process opened it.
C2_PORTS = {4444, 1337, 31337, 8888, 9999, 6666, 6667, 5555, 2222}

# Process names associated with known attack tools.
# Finding any of these running is treated as a critical security event.
ATTACK_TOOL_NAMES = {
    "mimikatz", "meterpreter", "netcat", "nc.exe",
    "nmap", "psexec", "wce.exe", "fgdump",
}


class ThreatDetectionAgent(BaseAgent):
    """
    Real-time threat detection via system call monitoring.

    Uses psutil to inspect live network connections, CPU usage, and running
    processes without requiring any special permissions on most Linux systems.
    """

    def __init__(self, bus: MessageBus) -> None:
        super().__init__("ThreatDetectionAgent", bus)
        # Track connections we've already alerted on to avoid duplicate events
        self._previously_seen_connections: set = set()

    # ── Main scan loop ────────────────────────────────────────────────────────

    async def _scan_loop(self) -> None:
        """Run all threat checks every 5 seconds."""
        log.info("ThreatDetectionAgent starting — scanning every 5 seconds")
        while self.running:
            await asyncio.sleep(5)
            await self._check_suspicious_connections()
            await self._check_cpu_spike()
            await self._check_suspicious_processes()

    # ── Individual checks ─────────────────────────────────────────────────────

    async def _check_suspicious_connections(self) -> None:
        """
        Scan all current network connections for connections to known C2 ports.
        Also alert if more than 20 new connections appear within a single scan cycle,
        which may indicate a port scan, worm spreading, or DDoS bot activity.
        """
        try:
            loop = asyncio.get_event_loop()
            connections = await loop.run_in_executor(None, psutil.net_connections)

            current_connections: set = set()

            for conn in connections:
                if conn.status == "ESTABLISHED" and conn.raddr:
                    remote_ip   = conn.raddr.ip
                    remote_port = conn.raddr.port
                    current_connections.add((remote_ip, remote_port))

                    # Alert immediately on connections to known C2 ports
                    if remote_port in C2_PORTS:
                        await self.emit(
                            "suspicious_port_connection",
                            {
                                "detail": (
                                    f"Active connection to {remote_ip}:{remote_port} — "
                                    f"this is a well-known backdoor/C2 port. "
                                    f"Process ID: {conn.pid}"
                                ),
                                "ip":   remote_ip,
                                "port": remote_port,
                                "pid":  conn.pid,
                            },
                            Severity.CRITICAL,
                        )

            # Check for connection spike since last scan
            new_connections = current_connections - self._previously_seen_connections
            if len(new_connections) > 20:
                await self.emit(
                    "connection_spike",
                    {
                        "detail": (
                            f"{len(new_connections)} new network connections appeared in 5 seconds — "
                            f"this may indicate a port scan, worm propagation, or DDoS bot activity."
                        ),
                        "new_connection_count": len(new_connections),
                    },
                    Severity.HIGH,
                )

            self._previously_seen_connections = current_connections

        except psutil.AccessDenied as exc:
            log.debug("net_connections requires elevated permissions: %s", exc)
        except Exception as exc:
            log.error("Unexpected error during connection check: %s", exc)

    async def _check_cpu_spike(self) -> None:
        """
        Alert if CPU usage exceeds 90%.

        Sustained high CPU from an unknown process can indicate:
          • Cryptomining malware running in the background
          • A denial-of-service attack exhausting resources
          • A runaway process triggered by malware
        """
        try:
            loop = asyncio.get_event_loop()
            # interval=1 means psutil measures CPU over 1 second — more accurate
            cpu_percent = await loop.run_in_executor(
                None, lambda: psutil.cpu_percent(interval=1)
            )
            memory_percent = await loop.run_in_executor(
                None, lambda: psutil.virtual_memory().percent
            )

            if cpu_percent > 90:
                await self.emit(
                    "cpu_spike_detected",
                    {
                        "detail": (
                            f"CPU usage is critically high at {cpu_percent}% — "
                            f"possible cryptominer, denial-of-service attack, or malware. "
                            f"RAM usage: {memory_percent}%."
                        ),
                        "cpu_percent":    cpu_percent,
                        "memory_percent": memory_percent,
                    },
                    Severity.HIGH,
                )

        except Exception as exc:
            log.error("CPU spike check failed: %s", exc)

    async def _check_suspicious_processes(self) -> None:
        """
        Scan all running processes for known attack tool names.

        This detects tools like Mimikatz (credential harvesting),
        Meterpreter (Metasploit payload), Netcat (reverse shell),
        and other common attacker utilities.
        """
        try:
            loop = asyncio.get_event_loop()
            processes = await loop.run_in_executor(
                None,
                lambda: list(psutil.process_iter(["pid", "name", "exe", "cmdline"])),
            )

            for process in processes:
                try:
                    process_name = (process.info.get("name") or "").lower()

                    if any(tool in process_name for tool in ATTACK_TOOL_NAMES):
                        await self.emit(
                            "suspicious_process_detected",
                            {
                                "detail": (
                                    f"Attack tool detected running on this system: "
                                    f"'{process.info['name']}' (PID {process.info['pid']}) — "
                                    f"this process should be terminated immediately."
                                ),
                                "process": process.info["name"],
                                "pid":     process.info["pid"],
                            },
                            Severity.CRITICAL,
                        )
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    # Process exited or we don't have permission — both are normal
                    continue

        except Exception as exc:
            log.error("Process scan failed: %s", exc)
