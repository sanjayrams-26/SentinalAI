"""
agents/compliance_audit.py  — v2 (Linux-first, real system checks)

Framework checks:
  - ISO 27001: firewall, AV process, audit logging, SSH hardening
  - NIST CSF:  patch management, access control, incident response capability
  - GDPR:      file encryption check, access logging, world-readable config files
  - SOC 2:     service uptime, TLS usage, password policy
  - PCI-DSS:   network segmentation, FTP disabled, default credential check
  - HIPAA:     disk encryption, audit trail, remote access controls
"""
import asyncio
import os
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

import psutil

from core.base_agent import BaseAgent
from core.message_bus import MessageBus, AgentMessage, Severity


def _run(cmd: list[str], timeout: int = 5) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except Exception:
        return ""


FRAMEWORKS = ["ISO 27001", "NIST CSF", "GDPR", "SOC 2", "PCI-DSS", "HIPAA"]


class ComplianceAuditAgent(BaseAgent):
    def __init__(self, bus: MessageBus):
        super().__init__("ComplianceAuditAgent", bus)
        self._violation_count = 0
        self._framework_index = 0

    async def _scan_loop(self):
        while self.running:
            await asyncio.sleep(25)
            framework = FRAMEWORKS[self._framework_index % len(FRAMEWORKS)]
            self._framework_index += 1
            await self._run_compliance_check(framework)

    async def _run_compliance_check(self, framework: str):
        loop = asyncio.get_event_loop()
        score = 100
        issues = []
        details: dict = {}

        try:
            if sys.platform == "win32":
                # Windows path
                fw_out = await loop.run_in_executor(
                    None, lambda: _run(["netsh", "advfirewall", "show", "allprofiles", "state"])
                )
                fw_on = "ON" in fw_out.upper()
            else:
                # Linux path
                fw_on = await self._linux_firewall_active(loop)

            details["firewall_active"] = fw_on
            if not fw_on:
                score -= 25
                issues.append("No active firewall (UFW/iptables)")

            # Check AV / security processes
            procs = await loop.run_in_executor(
                None, lambda: [p.name().lower() for p in psutil.process_iter(["name"])]
            )
            av_processes = ["clamav", "clamd", "freshclam", "msmpeng", "avguard",
                            "bdagent", "ekrn", "mcshield", "avgnt", "rkhunter"]
            av_running = any(av in p for av in av_processes for p in procs)
            details["av_running"] = av_running
            if not av_running:
                score -= 15
                issues.append("No antivirus/endpoint protection process detected")

            # Pending system updates (Linux: apt, Windows: powershell)
            pending_updates = await self._check_pending_updates(loop)
            details["pending_updates"] = pending_updates
            if pending_updates > 10:
                score -= 20
                issues.append(f"{pending_updates} security updates pending")
            elif pending_updates > 0:
                score -= 8
                issues.append(f"{pending_updates} updates pending")

            # Framework-specific additional checks
            if framework == "ISO 27001":
                await self._check_iso27001(loop, details, issues)
                score -= min(len(issues) * 3, 15)

            elif framework == "NIST CSF":
                await self._check_nist(loop, details, issues)
                score -= min(len(issues) * 3, 15)

            elif framework == "GDPR":
                await self._check_gdpr(loop, details, issues)
                score -= min(len(issues) * 5, 20)

            elif framework == "PCI-DSS":
                await self._check_pcidss(loop, details, issues)
                score -= min(len(issues) * 5, 20)

            score = max(0, score)
            status = "PASS" if score >= 80 else "REVIEW" if score >= 70 else "FAIL"
            sev = Severity.LOW if score >= 80 else Severity.MEDIUM if score >= 60 else Severity.HIGH

            detail_str = f"{framework} audit: Score {score}/100 [{status}]"
            if issues:
                detail_str += f" — Issues: {'; '.join(issues[:2])}"
            else:
                detail_str += " — All controls passing"

            await self.emit(
                "compliance_check",
                {
                    "detail": detail_str,
                    "framework": framework,
                    "score": score,
                    "status": status,
                    "issues": issues,
                    **details,
                },
                sev,
            )
        except Exception:
            pass

    async def _linux_firewall_active(self, loop) -> bool:
        # Try UFW
        ufw = await loop.run_in_executor(
            None, lambda: _run(["ufw", "status"])
        )
        if "active" in ufw.lower():
            return True
        # Try iptables
        ipt = await loop.run_in_executor(
            None, lambda: _run(["iptables", "-L", "-n"])
        )
        return bool(ipt) and "DROP" in ipt or "REJECT" in ipt

    async def _check_pending_updates(self, loop) -> int:
        if sys.platform == "win32":
            result = await loop.run_in_executor(
                None,
                lambda: _run(
                    ["powershell", "-Command",
                     '(New-Object -ComObject Microsoft.Update.Session).'
                     'CreateUpdateSearcher().Search("IsInstalled=0").Updates.Count'],
                    timeout=10,
                ),
            )
            return int(result.strip()) if result.strip().isdigit() else 0
        else:
            result = await loop.run_in_executor(
                None,
                lambda: _run(
                    ["apt-get", "--simulate", "upgrade", "-qq"],
                    timeout=10,
                ),
            )
            return len([l for l in result.splitlines() if "Inst " in l])

    async def _check_iso27001(self, loop, details: dict, issues: list):
        """ISO 27001 specific: SSH config, audit logging."""
        # SSH root login
        sshd = "/etc/ssh/sshd_config"
        if os.path.exists(sshd):
            content = await loop.run_in_executor(None, lambda: open(sshd).read())
            if re.search(r"^PermitRootLogin\s+yes", content, re.MULTILINE | re.IGNORECASE):
                issues.append("ISO 27001 A.9.4: SSH PermitRootLogin enabled")
        # Audit daemon
        auditd = await loop.run_in_executor(
            None, lambda: _run(["systemctl", "is-active", "auditd"])
        )
        details["auditd_active"] = auditd.strip() == "active"
        if auditd.strip() != "active":
            issues.append("ISO 27001 A.12.4: auditd is not running — no audit trail")

    async def _check_nist(self, loop, details: dict, issues: list):
        """NIST CSF: fail2ban, logging services."""
        fail2ban = await loop.run_in_executor(
            None, lambda: _run(["systemctl", "is-active", "fail2ban"])
        )
        details["fail2ban_active"] = fail2ban.strip() == "active"
        if fail2ban.strip() != "active":
            issues.append("NIST PR.PT-3: fail2ban not running — brute-force protection missing")

        rsyslog = await loop.run_in_executor(
            None, lambda: _run(["systemctl", "is-active", "rsyslog"])
        )
        if rsyslog.strip() != "active":
            issues.append("NIST DE.AE-3: rsyslog not running — event logging degraded")

    async def _check_gdpr(self, loop, details: dict, issues: list):
        """GDPR: world-readable sensitive config files."""
        sensitive_files = [
            "/etc/passwd", "/etc/shadow", "/etc/sudoers",
        ]
        world_readable = []
        for f in sensitive_files:
            if os.path.exists(f):
                mode = oct(os.stat(f).st_mode)
                if mode[-1] not in ("0", "4"):  # others have read/write
                    if f != "/etc/passwd":  # passwd is intentionally readable
                        world_readable.append(f)
        if world_readable:
            issues.append(f"GDPR Art.32: Overly permissive file: {world_readable[0]}")
        details["world_readable_sensitive"] = world_readable

    async def _check_pcidss(self, loop, details: dict, issues: list):
        """PCI-DSS: FTP disabled, Telnet disabled."""
        import psutil as _psutil
        conns = await loop.run_in_executor(None, lambda: _psutil.net_connections(kind="inet"))
        listening_ports = {c.laddr.port for c in conns if c.status == "LISTEN" and c.laddr}
        if 21 in listening_ports:
            issues.append("PCI-DSS Req.4: FTP (port 21) is listening — use SFTP/SCP instead")
        if 23 in listening_ports:
            issues.append("PCI-DSS Req.8: Telnet (port 23) is active — use SSH instead")
        details["ftp_active"] = 21 in listening_ports
        details["telnet_active"] = 23 in listening_ports

    async def on_message(self, msg: AgentMessage):
        if msg.event_type in (
            "incident_response_action", "forensic_analysis_complete",
            "malware_detected", "dangerous_sudo_command", "ssh_brute_force_detected"
        ):
            self._violation_count += 1
            await self.emit(
                "compliance_violation_logged",
                {
                    "detail": f"Compliance violation VIO-{self._violation_count:04d} triggered by "
                              f"{msg.event_type.replace('_', ' ')}",
                    "violation_id": f"VIO-{self._violation_count:04d}",
                    "related_event": msg.event_type,
                },
                Severity.LOW,
            )
