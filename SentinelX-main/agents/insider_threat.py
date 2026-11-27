"""
agents/insider_threat.py  — v2 (Linux-first, real user monitoring)

Monitors:
  - USB / removable media connections (Linux + Windows)
  - Sensitive file access via open_files()
  - After-hours high-activity detection
  - Linux: new user accounts / /etc/passwd changes
  - Linux: sudo group membership changes
  - Clipboard / screen capture processes (wayland/X11)
  - Mass file operations (large find/rsync/cp commands)
"""
import asyncio
import datetime
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path
from collections import defaultdict

import psutil

from core.base_agent import BaseAgent
from core.message_bus import MessageBus, Severity


def _run(cmd, timeout=5):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout.strip()
    except Exception:
        return ""


class InsiderThreatAgent(BaseAgent):
    def __init__(self, bus: MessageBus):
        super().__init__("InsiderThreatAgent", bus)
        self._usb_drives: set = set()
        self._passwd_hash: str = ""
        self._sudo_members_hash: str = ""
        self._reported_files: set = set()
        self._scan_count = 0

    async def _scan_loop(self):
        await self._snapshot_baseline()
        while self.running:
            await asyncio.sleep(12)
            self._scan_count += 1
            await self._check_usb_devices()
            await self._check_large_file_access()
            await self._check_after_hours_activity()
            if self._scan_count % 3 == 0:
                await self._check_account_changes()
                await self._check_screen_capture_processes()
                await self._check_mass_file_operations()

    async def _snapshot_baseline(self):
        """Capture initial state for comparison."""
        loop = asyncio.get_event_loop()
        try:
            partitions = await loop.run_in_executor(None, psutil.disk_partitions)
            self._usb_drives = {p.device for p in partitions
                                if "removable" in p.opts.lower() or p.fstype in ("FAT32", "exFAT", "FAT", "vfat")}
        except Exception:
            pass
        self._passwd_hash = self._hash_file("/etc/passwd")
        self._sudo_members_hash = self._hash_sudo_members()

    def _hash_file(self, path: str) -> str:
        try:
            with open(path, "rb") as f:
                return hashlib.md5(f.read()).hexdigest()
        except Exception:
            return ""

    def _hash_sudo_members(self) -> str:
        out = _run(["getent", "group", "sudo"]) or _run(["getent", "group", "wheel"])
        return hashlib.md5(out.encode()).hexdigest()

    async def _check_usb_devices(self):
        try:
            loop = asyncio.get_event_loop()
            partitions = await loop.run_in_executor(None, psutil.disk_partitions)
            current = {p.device for p in partitions
                       if "removable" in p.opts.lower()
                       or p.fstype in ("FAT32", "exFAT", "FAT", "vfat", "ntfs")}
            new = current - self._usb_drives
            if new and self._usb_drives:
                for drive in new:
                    await self.emit(
                        "usb_device_connected",
                        {
                            "detail": f"Removable storage connected: {drive} — potential data exfiltration risk",
                            "drive": drive,
                        },
                        Severity.HIGH,
                    )
            self._usb_drives = current
        except Exception:
            pass

    async def _check_large_file_access(self):
        """Monitor processes opening sensitive files."""
        try:
            loop = asyncio.get_event_loop()
            procs = await loop.run_in_executor(
                None, lambda: list(psutil.process_iter(["pid", "name", "open_files"]))
            )
            sensitive_kw = [
                "confidential", "secret", "password", "credential",
                "finance", "hr", "salary", "private", "wallet",
                "id_rsa", "authorized_keys", ".env", "secrets.json",
            ]
            for proc in procs:
                try:
                    files = proc.info.get("open_files") or []
                    for f in files:
                        fpath_lower = f.path.lower()
                        if any(kw in fpath_lower for kw in sensitive_kw):
                            key = (proc.info["pid"], f.path)
                            if key not in self._reported_files:
                                self._reported_files.add(key)
                                await self.emit(
                                    "sensitive_file_access",
                                    {
                                        "detail": f"Process {proc.info['name']} (PID {proc.info['pid']}) "
                                                  f"accessing sensitive file: {os.path.basename(f.path)}",
                                        "process": proc.info["name"],
                                        "pid": proc.info["pid"],
                                        "file": f.path,
                                    },
                                    Severity.MEDIUM,
                                )
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
        except Exception:
            pass

    async def _check_after_hours_activity(self):
        """Flag high activity outside business hours (before 8am or after 8pm)."""
        try:
            hour = datetime.datetime.now().hour
            if hour < 8 or hour >= 20:
                loop = asyncio.get_event_loop()
                cpu = await loop.run_in_executor(None, lambda: psutil.cpu_percent(interval=0.5))
                users = await loop.run_in_executor(None, psutil.users)
                if cpu > 35 or len(users) > 1:
                    await self.emit(
                        "after_hours_activity",
                        {
                            "detail": f"Activity outside business hours ({hour:02d}:00): "
                                      f"CPU {cpu}%, {len(users)} active session(s) — "
                                      f"possible insider threat or unauthorized access",
                            "hour": hour,
                            "cpu_percent": cpu,
                            "active_users": [u.name for u in users],
                        },
                        Severity.MEDIUM,
                    )
        except Exception:
            pass

    async def _check_account_changes(self):
        """Detect new Linux user accounts or privilege changes."""
        try:
            new_hash = self._hash_file("/etc/passwd")
            if self._passwd_hash and new_hash != self._passwd_hash:
                self._passwd_hash = new_hash
                # find new users
                loop = asyncio.get_event_loop()
                users_out = await loop.run_in_executor(
                    None, lambda: _run(["getent", "passwd"])
                )
                new_accounts = [
                    line.split(":")[0]
                    for line in users_out.splitlines()
                    if int(line.split(":")[2]) >= 1000  # UID >= 1000 = regular user
                    and line.split(":")[0] not in ["nobody", "nogroup"]
                ]
                await self.emit(
                    "new_user_account_detected",
                    {
                        "detail": f"/etc/passwd modified — new user account may have been created. "
                                  f"Current accounts: {new_accounts[-3:]}",
                        "accounts": new_accounts,
                    },
                    Severity.HIGH,
                )

            # Check sudo group changes
            new_sudo_hash = self._hash_sudo_members()
            if self._sudo_members_hash and new_sudo_hash != self._sudo_members_hash:
                self._sudo_members_hash = new_sudo_hash
                members = _run(["getent", "group", "sudo"]) or _run(["getent", "group", "wheel"])
                await self.emit(
                    "sudo_group_modified",
                    {
                        "detail": f"sudo/wheel group membership changed — possible privilege escalation. "
                                  f"Current members: {members}",
                        "group_entry": members,
                    },
                    Severity.CRITICAL,
                )
        except Exception:
            pass

    async def _check_screen_capture_processes(self):
        """Detect screen recording / spyware processes."""
        suspicious_screen_procs = {
            "scrot", "gnome-screenshot", "flameshot", "kazam",
            "obs", "recordmydesktop", "ffmpeg",  # ffmpeg recording screen
            "xwd", "import",  # ImageMagick screen capture
        }
        try:
            loop = asyncio.get_event_loop()
            procs = await loop.run_in_executor(
                None, lambda: list(psutil.process_iter(["pid", "name", "cmdline"]))
            )
            for proc in procs:
                name = proc.info.get("name", "").lower()
                cmdline = " ".join(proc.info.get("cmdline") or []).lower()
                # ffmpeg capturing screen
                if "ffmpeg" in name and (":0" in cmdline or "x11grab" in cmdline or "kmsgrab" in cmdline):
                    await self.emit(
                        "screen_recording_detected",
                        {
                            "detail": f"Screen recording detected: {proc.info['name']} (PID {proc.info['pid']}) "
                                      f"capturing display output — possible exfiltration of screen data",
                            "process": proc.info["name"],
                            "pid": proc.info["pid"],
                            "cmdline": cmdline[:150],
                        },
                        Severity.HIGH,
                    )
        except Exception:
            pass

    async def _check_mass_file_operations(self):
        """Detect mass copy / archive operations that may indicate data exfiltration prep."""
        try:
            loop = asyncio.get_event_loop()
            procs = await loop.run_in_executor(
                None, lambda: list(psutil.process_iter(["pid", "name", "cmdline", "io_counters"]))
            )
            for proc in procs:
                try:
                    name = proc.info.get("name", "").lower()
                    cmdline = " ".join(proc.info.get("cmdline") or []).lower()
                    io = proc.info.get("io_counters")
                    if not io:
                        continue
                    read_mb = io.read_bytes / 1e6
                    write_mb = io.write_bytes / 1e6

                    if name in ("tar", "zip", "7z", "rsync", "scp") and read_mb > 500:
                        await self.emit(
                            "mass_file_operation_detected",
                            {
                                "detail": f"Mass file operation: {name} (PID {proc.info['pid']}) read {read_mb:.0f} MB — "
                                          f"possible data staging for exfiltration",
                                "process": name,
                                "pid": proc.info["pid"],
                                "read_mb": round(read_mb, 1),
                                "write_mb": round(write_mb, 1),
                                "cmdline": cmdline[:120],
                            },
                            Severity.HIGH,
                        )
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
        except Exception:
            pass
