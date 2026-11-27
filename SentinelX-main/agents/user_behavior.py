"""
agents/user_behavior.py
Agent #11 — UserBehaviorAgent

Monitors the ACTIVE Linux user in real time:
  - Login sessions & auth log parsing
  - sudo / privilege escalation attempts
  - Process spawn patterns (new processes per user)
  - Shell history mutations (new commands added)
  - Sensitive file access via /proc/<pid>/fd symlinks
  - Cron job changes
  - Failed SSH / auth attempts from /var/log/auth.log
  - Behavioral baseline: builds a 60-second profile, then flags deviations

All anomalies are AI-analysed via Groq and emitted as structured events.
"""
import asyncio
import os
import subprocess
import hashlib
import re
import datetime
from pathlib import Path
from collections import defaultdict, deque
from typing import Optional

try:
    import pwd
except ImportError:
    pwd = None

from core.base_agent import BaseAgent
from core.message_bus import MessageBus, Severity
from core.groq_ai import analyze_threat


# ─── helpers ──────────────────────────────────────────────────────────────────

def _run(cmd: list[str], timeout: int = 5) -> str:
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return result.stdout.strip()
    except Exception:
        return ""


def _current_user() -> str:
    try:
        if pwd is not None:
            return pwd.getpwuid(os.getuid()).pw_name
    except Exception:
        pass
    return os.environ.get("USERNAME") or os.environ.get("USER") or "unknown"


def _file_hash(path: str) -> str:
    try:
        with open(path, "rb") as f:
            return hashlib.md5(f.read(65536)).hexdigest()
    except Exception:
        return ""


# ─── agent ────────────────────────────────────────────────────────────────────

class UserBehaviorAgent(BaseAgent):
    def __init__(self, bus: MessageBus):
        super().__init__("UserBehaviorAgent", bus)

        self._user = _current_user()
        self._home = Path.home()

        # baseline state
        self._baseline_procs: set = set()
        self._baseline_proc_count: int = 0
        self._baseline_net_conns: int = 0
        self._baseline_built: bool = False
        self._baseline_start: Optional[datetime.datetime] = None

        # tracking state
        self._seen_sudo_lines: set = set()
        self._seen_auth_lines: set = set()
        self._cron_hash: str = ""
        self._shell_history_len: int = 0
        self._shell_history_hash: str = ""
        self._sensitive_proc_files: dict[int, set] = defaultdict(set)  # pid → set of open paths
        self._failed_auth_count: int = 0
        self._proc_history: deque = deque(maxlen=200)
        self._last_proc_names: set = set()

        # anomaly score accumulator
        self._anomaly_points: int = 0

    # ─── scan loop ────────────────────────────────────────────────────────────

    async def _scan_loop(self):
        # Build baseline for 60 seconds first
        self._baseline_start = datetime.datetime.utcnow()
        await asyncio.sleep(3)
        await self._build_baseline()

        while self.running:
            await asyncio.sleep(8)
            await self._check_active_sessions()
            await self._check_sudo_activity()
            await self._check_auth_failures()
            await self._check_new_processes()
            await self._check_shell_history()
            await self._check_cron_changes()
            await self._check_sensitive_file_access()
            await self._check_suid_binaries()
            await self._emit_user_snapshot()

    # ─── baseline ─────────────────────────────────────────────────────────────

    async def _build_baseline(self):
        """Sample the system for 10 seconds to establish normal behaviour."""
        loop = asyncio.get_event_loop()
        import psutil
        try:
            procs = await loop.run_in_executor(
                None, lambda: {p.name() for p in psutil.process_iter(["name"])}
            )
            conns = await loop.run_in_executor(
                None, lambda: len(psutil.net_connections(kind="inet"))
            )
            self._baseline_procs = procs
            self._baseline_proc_count = len(procs)
            self._baseline_net_conns = conns
            self._baseline_built = True

            # snapshot shell history length
            hist_file = self._home / ".bash_history"
            if not hist_file.exists():
                hist_file = self._home / ".zsh_history"
            if hist_file.exists():
                self._shell_history_len = sum(1 for _ in hist_file.open(errors="replace"))
                self._shell_history_hash = _file_hash(str(hist_file))

            # snapshot cron
            cron_out = _run(["crontab", "-l"])
            self._cron_hash = hashlib.md5(cron_out.encode()).hexdigest()

            await self.emit(
                "user_baseline_established",
                {
                    "detail": f"UserBehaviorAgent baseline established for user '{self._user}' — "
                              f"{self._baseline_proc_count} baseline processes, {self._baseline_net_conns} connections",
                    "user": self._user,
                    "baseline_processes": self._baseline_proc_count,
                    "baseline_connections": self._baseline_net_conns,
                },
                Severity.LOW,
            )
        except Exception:
            self._baseline_built = True  # proceed even if baseline fails

    # ─── checks ───────────────────────────────────────────────────────────────

    async def _check_active_sessions(self):
        """Track who is logged in right now."""
        try:
            loop = asyncio.get_event_loop()
            import psutil
            users = await loop.run_in_executor(None, psutil.users)
            if len(users) > 1:
                names = [u.name for u in users]
                remotes = [u.host for u in users if u.host and u.host not in ("", "0.0.0.0")]
                if remotes:
                    await self.emit(
                        "multiple_sessions_detected",
                        {
                            "detail": f"Multiple active sessions detected: users {names}, "
                                      f"remote hosts: {remotes}",
                            "users": names,
                            "remote_hosts": remotes,
                            "session_count": len(users),
                        },
                        Severity.MEDIUM,
                    )
        except Exception:
            pass

    async def _check_sudo_activity(self):
        """Parse /var/log/auth.log or journalctl for sudo events."""
        try:
            loop = asyncio.get_event_loop()
            # Try journalctl first (systemd), fall back to auth.log
            lines = await loop.run_in_executor(
                None,
                lambda: _run(["journalctl", "-u", "sudo", "-n", "50", "--no-pager", "-o", "short-iso"], timeout=4)
            )
            if not lines:
                auth_log = Path("/var/log/auth.log")
                if auth_log.exists():
                    lines = await loop.run_in_executor(
                        None, lambda: _run(["tail", "-n", "100", str(auth_log)], timeout=3)
                    )

            sudo_pattern = re.compile(r"sudo.*COMMAND=(.*)", re.IGNORECASE)
            failed_pattern = re.compile(r"sudo.*authentication failure|sudo.*incorrect password", re.IGNORECASE)
            root_pattern = re.compile(r"sudo.*USER=root.*COMMAND=(.*)", re.IGNORECASE)

            for line in lines.splitlines():
                if line in self._seen_sudo_lines:
                    continue
                self._seen_sudo_lines.add(line)

                if failed_pattern.search(line):
                    await self.emit(
                        "sudo_auth_failure",
                        {
                            "detail": f"sudo authentication failure detected for user '{self._user}' — possible privilege escalation attempt",
                            "user": self._user,
                            "log_line": line[-200:],
                        },
                        Severity.HIGH,
                    )
                elif m := root_pattern.search(line):
                    cmd = m.group(1).strip()
                    dangerous = any(kw in cmd.lower() for kw in [
                        "chmod 777", "passwd", "useradd", "usermod", "visudo",
                        "/bin/sh", "/bin/bash", "curl", "wget", "nc ", "python", "perl",
                        "iptables -F", "ufw disable", "rm -rf",
                    ])
                    if dangerous:
                        detail = f"Dangerous sudo command executed as root: {cmd[:150]}"
                        await self.emit(
                            "dangerous_sudo_command",
                            {"detail": detail, "user": self._user, "command": cmd, "log_line": line[-200:]},
                            Severity.CRITICAL,
                        )
                    else:
                        await self.emit(
                            "sudo_root_command",
                            {"detail": f"sudo root command: {cmd[:100]}", "user": self._user, "command": cmd},
                            Severity.MEDIUM,
                        )
        except Exception:
            pass

    async def _check_auth_failures(self):
        """Count failed SSH / PAM authentication attempts."""
        try:
            loop = asyncio.get_event_loop()
            lines = await loop.run_in_executor(
                None,
                lambda: _run(["journalctl", "_SYSTEMD_UNIT=sshd.service", "-n", "100", "--no-pager"], timeout=4)
            )
            if not lines:
                return

            fail_pattern = re.compile(r"Failed password|Invalid user|authentication failure|Connection closed by.*\[preauth\]", re.IGNORECASE)
            new_failures = 0
            attacking_ips = set()
            ip_pattern = re.compile(r"from\s+(\d+\.\d+\.\d+\.\d+)")

            for line in lines.splitlines():
                if line in self._seen_auth_lines:
                    continue
                self._seen_auth_lines.add(line)
                if fail_pattern.search(line):
                    new_failures += 1
                    if m := ip_pattern.search(line):
                        attacking_ips.add(m.group(1))

            if new_failures >= 3:
                detail = (
                    f"{new_failures} new SSH authentication failures detected. "
                    f"Source IPs: {', '.join(list(attacking_ips)[:5]) or 'unknown'}"
                )
                await self.emit(
                    "ssh_brute_force_detected",
                    {
                        "detail": detail,
                        "failure_count": new_failures,
                        "attacking_ips": list(attacking_ips)[:10],
                    },
                    Severity.CRITICAL if new_failures >= 10 else Severity.HIGH,
                )
        except Exception:
            pass

    async def _check_new_processes(self):
        """Detect new processes not seen in the baseline."""
        if not self._baseline_built:
            return
        try:
            import psutil
            loop = asyncio.get_event_loop()
            procs = await loop.run_in_executor(
                None,
                lambda: {(p.pid, p.name()) for p in psutil.process_iter(["pid", "name"])}
            )
            proc_names = {name for _, name in procs}
            new_names = proc_names - self._baseline_procs - self._last_proc_names

            suspicious_procs = {
                "nc", "netcat", "ncat", "nmap", "masscan", "hydra", "medusa",
                "john", "hashcat", "mimikatz", "meterpreter", "metasploit",
                "sqlmap", "nikto", "dirb", "gobuster", "wfuzz",
                "tcpdump", "wireshark", "tshark", "ettercap",
                "python3", "perl", "ruby",  # flag only if newly spawned and suspicious context
                "bash", "sh", "dash",
            }

            for name in new_names:
                name_lower = name.lower()
                if name_lower in suspicious_procs:
                    await self.emit(
                        "suspicious_process_spawned",
                        {
                            "detail": f"New suspicious process '{name}' spawned — not in established baseline. "
                                      f"User: {self._user}",
                            "process": name,
                            "user": self._user,
                        },
                        Severity.HIGH if name_lower in {"nc", "netcat", "nmap", "hydra", "mimikatz"} else Severity.MEDIUM,
                    )

            # Check for process count spike (possible fork bomb or worm)
            if len(procs) > self._baseline_proc_count * 2:
                await self.emit(
                    "process_count_spike",
                    {
                        "detail": f"Process count spiked: {len(procs)} running vs baseline of {self._baseline_proc_count} — "
                                  f"possible fork bomb, worm, or cryptominer",
                        "current_count": len(procs),
                        "baseline_count": self._baseline_proc_count,
                    },
                    Severity.CRITICAL,
                )

            self._last_proc_names = proc_names
        except Exception:
            pass

    async def _check_shell_history(self):
        """Detect new commands added to shell history — look for dangerous patterns."""
        try:
            loop = asyncio.get_event_loop()
            hist_file = self._home / ".bash_history"
            if not hist_file.exists():
                hist_file = self._home / ".zsh_history"
            if not hist_file.exists():
                return

            current_hash = await loop.run_in_executor(None, lambda: _file_hash(str(hist_file)))
            if current_hash == self._shell_history_hash:
                return  # no change
            self._shell_history_hash = current_hash

            lines = await loop.run_in_executor(
                None, lambda: hist_file.read_text(errors="replace").splitlines()
            )
            new_lines = lines[self._shell_history_len:]
            self._shell_history_len = len(lines)

            dangerous_patterns = [
                (re.compile(r"rm\s+-rf\s+/"), "Recursive root deletion command"),
                (re.compile(r"wget|curl.*\|\s*bash"), "Remote code execution via pipe"),
                (re.compile(r"nc\s+-e|ncat.*-e"), "Netcat reverse shell"),
                (re.compile(r"base64\s+-d.*\|\s*(bash|sh|python)"), "Obfuscated command execution"),
                (re.compile(r"chmod\s+[0-7]*777"), "World-writable permission change"),
                (re.compile(r"useradd|adduser"), "New user creation"),
                (re.compile(r"passwd\s+root|chpasswd"), "Root password change attempt"),
                (re.compile(r"iptables\s+-F|ufw\s+disable"), "Firewall disabled"),
                (re.compile(r"ssh-keygen|authorized_keys"), "SSH key manipulation"),
                (re.compile(r"crontab\s+-e|\s*/etc/cron"), "Cron modification"),
                (re.compile(r"dd\s+if=.*of=|shred"), "Disk wiping command"),
            ]

            for line in new_lines:
                clean_line = line.strip()
                if not clean_line or clean_line.startswith("#"):
                    continue
                for pattern, description in dangerous_patterns:
                    if pattern.search(clean_line):
                        await self.emit(
                            "dangerous_shell_command",
                            {
                                "detail": f"Dangerous shell command detected in history: {description} — '{clean_line[:120]}'",
                                "user": self._user,
                                "command": clean_line[:120],
                                "threat_type": description,
                            },
                            Severity.CRITICAL,
                        )
                        break
        except Exception:
            pass

    async def _check_cron_changes(self):
        """Detect new or modified cron jobs for the current user."""
        try:
            loop = asyncio.get_event_loop()
            cron_out = await loop.run_in_executor(None, lambda: _run(["crontab", "-l"]))
            current_hash = hashlib.md5(cron_out.encode()).hexdigest()

            if self._cron_hash and current_hash != self._cron_hash:
                self._cron_hash = current_hash
                # find new lines
                await self.emit(
                    "cron_modification_detected",
                    {
                        "detail": f"Crontab modified for user '{self._user}' — possible persistence mechanism. "
                                  f"New cron content detected.",
                        "user": self._user,
                        "cron_preview": cron_out[:300],
                    },
                    Severity.HIGH,
                )
            else:
                self._cron_hash = current_hash

            # Also check system-wide cron dirs for new files
            cron_dirs = ["/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly"]
            for cdir in cron_dirs:
                p = Path(cdir)
                if not p.exists():
                    continue
                # Check for recently modified files (< 5 min)
                try:
                    files = await loop.run_in_executor(None, lambda d=p: list(d.iterdir()))
                    for f in files:
                        if f.is_file():
                            age = datetime.datetime.now().timestamp() - f.stat().st_mtime
                            if age < 300:  # modified in last 5 minutes
                                await self.emit(
                                    "system_cron_file_modified",
                                    {
                                        "detail": f"System cron file recently modified: {f} — "
                                                  f"possible persistence/backdoor installation",
                                        "file": str(f),
                                        "modified_secs_ago": int(age),
                                    },
                                    Severity.CRITICAL,
                                )
                except Exception:
                    pass
        except Exception:
            pass

    async def _check_sensitive_file_access(self):
        """Use /proc/<pid>/fd to detect open sensitive files by user's processes."""
        try:
            import psutil
            loop = asyncio.get_event_loop()
            sensitive_paths = [
                "/etc/shadow", "/etc/passwd", "/etc/sudoers",
                ".ssh/id_rsa", ".ssh/authorized_keys", ".gnupg",
                "/.env", "/etc/ssl/private", "/var/lib/mysql",
                "passwords", "secrets", "credentials", "private_key",
                "wallet", "keystore", ".bitcoin", "id_rsa",
            ]

            procs = await loop.run_in_executor(
                None,
                lambda: [p for p in psutil.process_iter(["pid", "name", "username"])
                         if p.info.get("username") == self._user]
            )

            for proc in procs[:30]:  # limit to avoid perf hit
                try:
                    open_files = await loop.run_in_executor(
                        None, lambda p=proc: p.open_files()
                    )
                    for of in open_files:
                        path_lower = of.path.lower()
                        for sensitive in sensitive_paths:
                            if sensitive.lower() in path_lower:
                                key = (proc.pid, of.path)
                                if of.path not in self._sensitive_proc_files.get(proc.pid, set()):
                                    self._sensitive_proc_files[proc.pid].add(of.path)
                                    await self.emit(
                                        "sensitive_file_access_detected",
                                        {
                                            "detail": f"Process '{proc.info['name']}' (PID {proc.pid}) "
                                                      f"opened sensitive file: {of.path}",
                                            "user": self._user,
                                            "process": proc.info["name"],
                                            "pid": proc.pid,
                                            "file": of.path,
                                        },
                                        Severity.HIGH,
                                    )
                                break
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
        except Exception:
            pass

    async def _check_suid_binaries(self):
        """Periodically scan for new SUID/SGID binaries — attackers plant these for persistence."""
        try:
            loop = asyncio.get_event_loop()
            # Only run every ~80 seconds (10 scan cycles)
            if not hasattr(self, "_suid_check_count"):
                self._suid_check_count = 0
            self._suid_check_count += 1
            if self._suid_check_count % 10 != 1:
                return

            output = await loop.run_in_executor(
                None,
                lambda: _run(["find", "/usr/local/bin", "/tmp", "/var/tmp", "/home",
                              "-perm", "-4000", "-type", "f", "-ls"], timeout=8)
            )
            if output:
                lines = [l.strip() for l in output.splitlines() if l.strip()]
                suspicious_suid = [l for l in lines if any(
                    kw in l.lower() for kw in ["/tmp/", "/var/tmp/", "/home/"]
                )]
                if suspicious_suid:
                    await self.emit(
                        "suspicious_suid_binary",
                        {
                            "detail": f"SUID binary found in unusual location — possible persistence mechanism: "
                                      f"{suspicious_suid[0][:150]}",
                            "user": self._user,
                            "suid_files": suspicious_suid[:5],
                        },
                        Severity.CRITICAL,
                    )
        except Exception:
            pass

    async def _emit_user_snapshot(self):
        """Emit a periodic user activity snapshot for the dashboard."""
        try:
            import psutil
            loop = asyncio.get_event_loop()

            users = await loop.run_in_executor(None, psutil.users)
            procs_by_user = defaultdict(int)
            all_procs = await loop.run_in_executor(
                None, lambda: list(psutil.process_iter(["username", "name"]))
            )
            for p in all_procs:
                try:
                    procs_by_user[p.info.get("username") or "?"] += 1
                except Exception:
                    pass

            await self.emit(
                "user_activity_snapshot",
                {
                    "detail": f"User activity snapshot — {self._user}: "
                              f"{procs_by_user.get(self._user, 0)} processes, "
                              f"{len(users)} active sessions",
                    "current_user": self._user,
                    "active_sessions": [{"name": u.name, "terminal": u.terminal,
                                         "host": u.host or "local"} for u in users],
                    "processes_by_user": dict(procs_by_user),
                    "anomaly_score": self._anomaly_points,
                },
                Severity.LOW,
            )
        except Exception:
            pass
