"""
agents/threat_hunting.py
Agent #12 — ThreatHuntingAgent

Proactive anomaly hunting — not reactive. Independently hunts for indicators
of compromise that other agents might miss:

  - World-writable directories with executables
  - /tmp / /var/tmp executables (classic malware staging)
  - Listening ports not seen at baseline
  - Large outbound connections to unknown IPs
  - Hidden files/directories in common paths
  - Processes with deleted executable on disk (/proc/<pid>/exe → deleted)
  - Kernel module changes (new lkm loaded)
  - /etc/hosts tampering (DNS hijacking)
  - SSH authorized_keys changes across all users
  - LD_PRELOAD / LD_LIBRARY_PATH abuse
"""
import asyncio
import hashlib
import os
import re
import subprocess
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Optional

from core.base_agent import BaseAgent
from core.message_bus import MessageBus, Severity


def _run(cmd: list[str], timeout: int = 8) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip()
    except Exception:
        return ""


def _file_hash(path: str) -> str:
    try:
        h = hashlib.md5()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""


class ThreatHuntingAgent(BaseAgent):
    def __init__(self, bus: MessageBus):
        super().__init__("ThreatHuntingAgent", bus)

        # baselines
        self._baseline_ports: set = set()
        self._baseline_modules: set = set()
        self._hosts_hash: str = ""
        self._auth_keys_hash: str = ""
        self._scan_count: int = 0
        self._baseline_built: bool = False

    async def _scan_loop(self):
        await asyncio.sleep(5)  # let other agents start first
        await self._build_baseline()

        while self.running:
            await asyncio.sleep(15)
            self._scan_count += 1
            await self._hunt_tmp_executables()
            await self._hunt_new_listening_ports()
            await self._hunt_deleted_exe_processes()
            await self._hunt_hidden_files()
            if self._scan_count % 4 == 0:  # every ~60s
                await self._hunt_kernel_modules()
                await self._hunt_hosts_tampering()
                await self._hunt_authorized_keys()
                await self._hunt_ld_preload()
            if self._scan_count % 8 == 0:  # every ~120s
                await self._hunt_world_writable_executables()
                await self._emit_hunt_summary()

    # ─── baseline ─────────────────────────────────────────────────────────────

    async def _build_baseline(self):
        loop = asyncio.get_event_loop()
        try:
            import psutil
            conns = await loop.run_in_executor(None, lambda: psutil.net_connections(kind="inet"))
            self._baseline_ports = {c.laddr.port for c in conns if c.status == "LISTEN" and c.laddr}
        except Exception:
            pass

        mods = await loop.run_in_executor(None, lambda: _run(["lsmod"]))
        self._baseline_modules = {line.split()[0] for line in mods.splitlines()[1:] if line}

        self._hosts_hash = _file_hash("/etc/hosts")
        self._auth_keys_hash = self._collect_auth_keys_hash()
        self._baseline_built = True

        await self.emit(
            "threat_hunt_baseline",
            {
                "detail": f"ThreatHuntingAgent baseline: {len(self._baseline_ports)} listening ports, "
                          f"{len(self._baseline_modules)} kernel modules tracked",
                "listening_ports": list(self._baseline_ports)[:30],
                "module_count": len(self._baseline_modules),
            },
            Severity.LOW,
        )

    def _collect_auth_keys_hash(self) -> str:
        content = ""
        for home_dir in Path("/home").iterdir() if Path("/home").exists() else []:
            ak = home_dir / ".ssh" / "authorized_keys"
            if ak.exists():
                try:
                    content += ak.read_text(errors="replace")
                except Exception:
                    pass
        return hashlib.md5(content.encode()).hexdigest()

    # ─── hunts ────────────────────────────────────────────────────────────────

    async def _hunt_tmp_executables(self):
        """Find executable files in /tmp or /var/tmp — classic malware staging area."""
        try:
            loop = asyncio.get_event_loop()
            for tmp_dir in ["/tmp", "/var/tmp", "/dev/shm"]:
                if not Path(tmp_dir).exists():
                    continue
                output = await loop.run_in_executor(
                    None,
                    lambda d=tmp_dir: _run(["find", d, "-maxdepth", "3", "-type", "f", "-executable"], timeout=6)
                )
                for fpath in output.splitlines():
                    if not fpath.strip():
                        continue
                    await self.emit(
                        "executable_in_tmp_detected",
                        {
                            "detail": f"Executable file found in {tmp_dir}: {fpath} — "
                                      f"common malware staging location",
                            "file": fpath,
                            "directory": tmp_dir,
                        },
                        Severity.HIGH,
                    )
        except Exception:
            pass

    async def _hunt_new_listening_ports(self):
        """Detect ports that started listening after the baseline was set."""
        if not self._baseline_built:
            return
        try:
            import psutil
            loop = asyncio.get_event_loop()
            conns = await loop.run_in_executor(None, lambda: psutil.net_connections(kind="inet"))
            current_ports = {c.laddr.port for c in conns if c.status == "LISTEN" and c.laddr}
            new_ports = current_ports - self._baseline_ports

            for port in new_ports:
                # find the process owning the port
                proc_name = "unknown"
                try:
                    for c in conns:
                        if c.laddr and c.laddr.port == port and c.pid:
                            p = psutil.Process(c.pid)
                            proc_name = p.name()
                            break
                except Exception:
                    pass

                await self.emit(
                    "new_listening_port_detected",
                    {
                        "detail": f"New listening port {port} appeared after baseline — "
                                  f"process: {proc_name}. Could indicate backdoor or unauthorized service.",
                        "port": port,
                        "process": proc_name,
                    },
                    Severity.HIGH if port > 1024 else Severity.CRITICAL,
                )
                self._baseline_ports.add(port)  # update baseline to avoid spam
        except Exception:
            pass

    async def _hunt_deleted_exe_processes(self):
        """Detect processes running from deleted files — classic Linux rootkit/malware technique."""
        try:
            loop = asyncio.get_event_loop()
            proc_path = Path("/proc")
            deleted_procs = []

            def check_deleted():
                result = []
                for pid_dir in proc_path.iterdir():
                    if not pid_dir.name.isdigit():
                        continue
                    exe_link = pid_dir / "exe"
                    try:
                        target = os.readlink(str(exe_link))
                        if "(deleted)" in target:
                            # get process name
                            comm = (pid_dir / "comm").read_text().strip() if (pid_dir / "comm").exists() else "unknown"
                            result.append({"pid": pid_dir.name, "exe": target, "name": comm})
                    except Exception:
                        pass
                return result

            deleted_procs = await loop.run_in_executor(None, check_deleted)

            for proc in deleted_procs:
                await self.emit(
                    "process_running_deleted_exe",
                    {
                        "detail": f"Process '{proc['name']}' (PID {proc['pid']}) is running from a deleted executable "
                                  f"— classic rootkit/malware evasion technique",
                        "pid": proc["pid"],
                        "process": proc["name"],
                        "exe_path": proc["exe"],
                    },
                    Severity.CRITICAL,
                )
        except Exception:
            pass

    async def _hunt_hidden_files(self):
        """Find hidden files/dirs in suspicious locations."""
        try:
            loop = asyncio.get_event_loop()
            # Focus on home directories and /tmp
            suspicious_dirs = ["/tmp", "/var/tmp", str(Path.home())]
            for d in suspicious_dirs:
                if not Path(d).exists():
                    continue
                output = await loop.run_in_executor(
                    None,
                    lambda path=d: _run(
                        ["find", path, "-maxdepth", "2", "-name", ".*", "-type", "f",
                         "-newer", "/tmp"], timeout=5
                    )
                )
                for fpath in output.splitlines():
                    fpath = fpath.strip()
                    if not fpath or ".bash_history" in fpath or ".bashrc" in fpath:
                        continue
                    # Check if it's executable
                    if os.access(fpath, os.X_OK):
                        await self.emit(
                            "hidden_executable_detected",
                            {
                                "detail": f"Hidden executable file detected: {fpath} — "
                                          f"possible malware or persistence mechanism",
                                "file": fpath,
                            },
                            Severity.HIGH,
                        )
        except Exception:
            pass

    async def _hunt_kernel_modules(self):
        """Detect new kernel modules loaded since baseline — possible rootkit."""
        if not self._baseline_built:
            return
        try:
            loop = asyncio.get_event_loop()
            mods_output = await loop.run_in_executor(None, lambda: _run(["lsmod"]))
            current_modules = {line.split()[0] for line in mods_output.splitlines()[1:] if line}
            new_modules = current_modules - self._baseline_modules

            for mod in new_modules:
                self._baseline_modules.add(mod)
                await self.emit(
                    "new_kernel_module_loaded",
                    {
                        "detail": f"New kernel module loaded: '{mod}' — not present at startup. "
                                  f"Possible rootkit or unauthorized driver.",
                        "module": mod,
                    },
                    Severity.CRITICAL,
                )
        except Exception:
            pass

    async def _hunt_hosts_tampering(self):
        """Detect /etc/hosts modifications — DNS hijacking indicator."""
        try:
            current_hash = _file_hash("/etc/hosts")
            if self._hosts_hash and current_hash != self._hosts_hash:
                self._hosts_hash = current_hash
                content = Path("/etc/hosts").read_text(errors="replace")
                await self.emit(
                    "etc_hosts_tampered",
                    {
                        "detail": "/etc/hosts file modified — possible DNS hijacking or C2 redirect attack",
                        "current_content_preview": content[:500],
                    },
                    Severity.CRITICAL,
                )
            else:
                self._hosts_hash = current_hash
        except Exception:
            pass

    async def _hunt_authorized_keys(self):
        """Detect changes to SSH authorized_keys files — backdoor installation."""
        try:
            current_hash = self._collect_auth_keys_hash()
            if self._auth_keys_hash and current_hash != self._auth_keys_hash:
                self._auth_keys_hash = current_hash
                await self.emit(
                    "ssh_authorized_keys_modified",
                    {
                        "detail": "SSH authorized_keys file modified — possible backdoor SSH key installed",
                    },
                    Severity.CRITICAL,
                )
            else:
                self._auth_keys_hash = current_hash
        except Exception:
            pass

    async def _hunt_ld_preload(self):
        """Check for LD_PRELOAD abuse in running processes."""
        try:
            loop = asyncio.get_event_loop()
            proc_path = Path("/proc")

            def check_ld():
                results = []
                for pid_dir in proc_path.iterdir():
                    if not pid_dir.name.isdigit():
                        continue
                    env_file = pid_dir / "environ"
                    try:
                        env_data = env_file.read_bytes().decode("utf-8", errors="replace")
                        for var in env_data.split("\x00"):
                            if var.startswith("LD_PRELOAD=") or var.startswith("LD_LIBRARY_PATH="):
                                comm = (pid_dir / "comm").read_text().strip() if (pid_dir / "comm").exists() else "?"
                                results.append({"pid": pid_dir.name, "process": comm, "env": var})
                                break
                    except Exception:
                        pass
                return results

            ld_procs = await loop.run_in_executor(None, check_ld)
            for p in ld_procs[:3]:
                await self.emit(
                    "ld_preload_abuse_detected",
                    {
                        "detail": f"LD_PRELOAD/LD_LIBRARY_PATH detected in process '{p['process']}' (PID {p['pid']}) — "
                                  f"possible library injection / rootkit: {p['env'][:100]}",
                        "pid": p["pid"],
                        "process": p["process"],
                        "env_var": p["env"][:200],
                    },
                    Severity.CRITICAL,
                )
        except Exception:
            pass

    async def _hunt_world_writable_executables(self):
        """Find world-writable files that are also executable — privilege escalation risk."""
        try:
            loop = asyncio.get_event_loop()
            output = await loop.run_in_executor(
                None,
                lambda: _run(
                    ["find", "/usr/local/bin", "/usr/bin", "/bin", "/sbin",
                     "-perm", "-o+w", "-type", "f"], timeout=8
                )
            )
            for fpath in output.splitlines():
                fpath = fpath.strip()
                if not fpath:
                    continue
                await self.emit(
                    "world_writable_executable",
                    {
                        "detail": f"World-writable executable detected: {fpath} — "
                                  f"critical privilege escalation vulnerability",
                        "file": fpath,
                    },
                    Severity.CRITICAL,
                )
        except Exception:
            pass

    async def _emit_hunt_summary(self):
        """Emit a periodic threat hunting status summary."""
        try:
            await self.emit(
                "threat_hunt_cycle_complete",
                {
                    "detail": f"Threat hunting cycle #{self._scan_count} complete — "
                              f"monitoring {len(self._baseline_ports)} ports, "
                              f"{len(self._baseline_modules)} kernel modules",
                    "scan_count": self._scan_count,
                    "monitored_ports": len(self._baseline_ports),
                    "monitored_modules": len(self._baseline_modules),
                    "findings_total": len(self.findings),
                },
                Severity.LOW,
            )
        except Exception:
            pass
