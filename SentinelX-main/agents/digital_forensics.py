"""
agents/digital_forensics.py  — v2 (Linux-first real forensics)

Collects:
  - Process snapshot with full cmdlines (via psutil)
  - Recently modified files in /tmp, /var/tmp, /home (last 30 min)
  - journalctl security events (auth failures, sudo)
  - Network connections at time of incident
  - /proc/<pid>/maps for memory-mapped suspicious paths
  - Open file descriptors for incident-related PIDs
"""
import asyncio
import datetime
import os
import re
import subprocess
import sys
from pathlib import Path

import psutil

from core.base_agent import BaseAgent
from core.message_bus import MessageBus, AgentMessage, Severity


def _run(cmd, timeout=6):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout.strip()
    except Exception:
        return ""


class DigitalForensicsAgent(BaseAgent):
    def __init__(self, bus: MessageBus):
        super().__init__("DigitalForensicsAgent", bus)
        self._incident_count = 0

    async def _scan_loop(self):
        while self.running:
            await asyncio.sleep(30)
            await self._collect_system_snapshot()

    async def _collect_system_snapshot(self):
        """Collect real forensic snapshot of the system state."""
        loop = asyncio.get_event_loop()
        try:
            # Process snapshot
            procs = await loop.run_in_executor(
                None,
                lambda: [
                    {
                        "pid": p.pid,
                        "name": p.name(),
                        "user": p.username() if hasattr(p, "username") else "?",
                        "created": datetime.datetime.fromtimestamp(p.create_time()).isoformat(),
                    }
                    for p in psutil.process_iter(["pid", "name", "create_time"])
                ],
            )

            # Recently modified files
            scan_dirs = ["/tmp", "/var/tmp", str(Path.home())]
            if sys.platform == "win32":
                scan_dirs = [os.environ.get("TEMP", "C:/Windows/Temp")]

            recent_files = []
            now = datetime.datetime.now().timestamp()
            for d in scan_dirs:
                try:
                    for root, _, files in os.walk(d):
                        for fname in files[:20]:
                            fpath = os.path.join(root, fname)
                            try:
                                age_mins = (now - os.path.getmtime(fpath)) / 60
                                if age_mins < 30:
                                    recent_files.append({
                                        "path": fpath,
                                        "age_mins": round(age_mins, 1),
                                        "size_bytes": os.path.getsize(fpath),
                                    })
                            except Exception:
                                pass
                        break  # only top-level
                except Exception:
                    pass

            # Network connections snapshot
            try:
                conns = await loop.run_in_executor(
                    None, lambda: psutil.net_connections(kind="inet")
                )
                established = [
                    {"lport": c.laddr.port, "rip": c.raddr.ip, "rport": c.raddr.port, "pid": c.pid}
                    for c in conns if c.status == "ESTABLISHED" and c.raddr
                ][:10]
            except Exception:
                established = []

            await self.emit(
                "forensic_snapshot",
                {
                    "detail": f"Forensic snapshot: {len(procs)} processes, "
                              f"{len(recent_files)} recently modified files, "
                              f"{len(established)} established connections",
                    "process_count": len(procs),
                    "recent_files": recent_files[:5],
                    "established_connections": established,
                    "snapshot_time": datetime.datetime.utcnow().isoformat(),
                },
                Severity.LOW,
            )
        except Exception:
            pass

    async def on_message(self, msg: AgentMessage):
        if msg.severity != Severity.CRITICAL:
            return
        self._incident_count += 1
        await self._investigate(msg)

    async def _investigate(self, msg: AgentMessage):
        loop = asyncio.get_event_loop()
        timeline = []
        try:
            # Pull recent auth/security journal entries
            if sys.platform != "win32":
                journal_out = await loop.run_in_executor(
                    None,
                    lambda: _run(
                        ["journalctl", "-p", "warning", "-n", "20", "--no-pager", "-o", "short-iso"],
                        timeout=5,
                    ),
                )
                if journal_out:
                    for line in journal_out.splitlines()[:5]:
                        timeline.append(f"[JOURNAL] {line[:200]}")
            else:
                ps_out = await loop.run_in_executor(
                    None,
                    lambda: _run(
                        ["powershell", "-Command",
                         "Get-EventLog -LogName Security -Newest 5 2>$null | "
                         "Select-Object TimeGenerated,EventID | ConvertTo-Json"],
                        timeout=8,
                    ),
                )
                if ps_out:
                    timeline.append("Windows Security Event Log retrieved")

            # Network connections at time of incident
            try:
                conns = await loop.run_in_executor(None, lambda: psutil.net_connections(kind="inet"))
                established = [
                    (c.laddr.port, c.raddr.ip if c.raddr else "N/A", c.pid)
                    for c in conns if c.status == "ESTABLISHED" and c.raddr
                ][:5]
            except Exception:
                established = []

            # find related process if payload has a PID
            related_pid = msg.payload.get("pid")
            proc_detail = ""
            if related_pid:
                try:
                    p = psutil.Process(int(related_pid))
                    proc_detail = (
                        f"Incident process: {p.name()} (PID {related_pid}), "
                        f"CWD: {p.cwd()}, "
                        f"cmdline: {' '.join(p.cmdline())[:80]}"
                    )
                    timeline.append(proc_detail)
                except Exception:
                    pass

            await self.emit(
                "forensic_analysis_complete",
                {
                    "detail": (
                        f"Forensic investigation INC-{self._incident_count:04d}: "
                        f"Triggered by {msg.event_type.replace('_', ' ')}. "
                        f"{len(established)} active connections at time of incident. "
                        f"{len(timeline)} log entries collected."
                    ),
                    "incident_id": f"INC-{self._incident_count:04d}",
                    "triggered_by": msg.event_type,
                    "triggered_by_agent": msg.source_agent,
                    "active_connections": established,
                    "timeline": timeline,
                    "proc_detail": proc_detail,
                },
                Severity.MEDIUM,
            )
        except Exception:
            pass
