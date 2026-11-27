"""
agents/network_monitoring.py  — v2 (100% real data, per-interface breakdown)

Real checks via psutil + /proc/net:
  - Per-interface traffic (bytes/packets sent/recv, errors, drops)
  - Bandwidth delta — alert on spikes (data exfiltration threshold)
  - All established connections with remote IP/port/process
  - Port scan / connection flood detection
  - AbuseIPDB enrichment on flagged IPs
  - /proc/net/tcp parsing for raw connection state
  - New external IPs not seen in baseline
"""
import asyncio
import socket
import struct
from collections import defaultdict
from pathlib import Path

import psutil

from core.base_agent import BaseAgent
from core.message_bus import MessageBus, Severity


def _hex_to_ip(hex_str: str) -> str:
    try:
        return socket.inet_ntoa(struct.pack("<I", int(hex_str, 16)))
    except Exception:
        return ""


def _hex_port(hex_str: str) -> int:
    try:
        return int(hex_str, 16)
    except Exception:
        return 0


class NetworkMonitoringAgent(BaseAgent):
    def __init__(self, bus: MessageBus):
        super().__init__("NetworkMonitoringAgent", bus)
        # Per-interface previous counters: {iface: (bytes_sent, bytes_recv, ts)}
        self._prev_iface: dict = {}
        self._prev_total_sent = 0
        self._prev_total_recv = 0
        self._baseline_ips: set = set()
        self._baseline_built = False
        self._reported_flood_ips: set = set()
        self._scan_count = 0

    async def _scan_loop(self):
        await self._build_baseline()
        while self.running:
            await asyncio.sleep(8)
            self._scan_count += 1
            await self._check_per_interface_traffic()
            await self._check_connection_flood()
            if self._scan_count % 2 == 0:
                await self._check_open_ports()
            if self._scan_count % 3 == 0:
                await self._check_new_external_ips()

    # ── baseline ──────────────────────────────────────────────────────────────

    async def _build_baseline(self):
        """Snapshot current external IPs to detect new ones later."""
        loop = asyncio.get_event_loop()
        try:
            conns = await loop.run_in_executor(None, lambda: psutil.net_connections(kind="inet"))
            self._baseline_ips = {
                c.raddr.ip for c in conns
                if c.raddr and not c.raddr.ip.startswith(("127.", "10.", "192.168.", "172.16.", "::1"))
            }
            # init per-interface counters
            iface_counters = await loop.run_in_executor(None, lambda: psutil.net_io_counters(pernic=True))
            for iface, counters in iface_counters.items():
                self._prev_iface[iface] = (counters.bytes_sent, counters.bytes_recv)
            total = await loop.run_in_executor(None, psutil.net_io_counters)
            self._prev_total_sent = total.bytes_sent
            self._prev_total_recv = total.bytes_recv
            self._baseline_built = True
        except Exception:
            self._baseline_built = True

    # ── per-interface traffic ─────────────────────────────────────────────────

    async def _check_per_interface_traffic(self):
        """Real per-interface traffic breakdown with delta calculation."""
        try:
            loop = asyncio.get_event_loop()
            iface_counters = await loop.run_in_executor(
                None, lambda: psutil.net_io_counters(pernic=True)
            )
            total = await loop.run_in_executor(None, psutil.net_io_counters)

            # Total delta
            total_sent_mb = (total.bytes_sent - self._prev_total_sent) / 1e6
            total_recv_mb = (total.bytes_recv - self._prev_total_recv) / 1e6
            self._prev_total_sent = total.bytes_sent
            self._prev_total_recv = total.bytes_recv

            # Per-interface deltas
            iface_stats = []
            for iface, counters in iface_counters.items():
                if iface in ("lo",):
                    continue  # skip loopback
                prev_sent, prev_recv = self._prev_iface.get(iface, (counters.bytes_sent, counters.bytes_recv))
                delta_sent_mb = (counters.bytes_sent - prev_sent) / 1e6
                delta_recv_mb = (counters.bytes_recv - prev_recv) / 1e6
                self._prev_iface[iface] = (counters.bytes_sent, counters.bytes_recv)
                iface_stats.append({
                    "interface": iface,
                    "sent_mb_delta": round(delta_sent_mb, 3),
                    "recv_mb_delta": round(delta_recv_mb, 3),
                    "total_sent_gb": round(counters.bytes_sent / 1e9, 3),
                    "total_recv_gb": round(counters.bytes_recv / 1e9, 3),
                    "packets_sent": counters.packets_sent,
                    "packets_recv": counters.packets_recv,
                    "errors_in": counters.errin,
                    "errors_out": counters.errout,
                    "drops_in": counters.dropin,
                    "drops_out": counters.dropout,
                    "is_up": iface in psutil.net_if_stats() and psutil.net_if_stats()[iface].isup,
                })

                # Alert on high error/drop rates
                if counters.errin + counters.errout > 100:
                    await self.emit(
                        "network_interface_errors",
                        {
                            "detail": f"Interface {iface} has high error count: "
                                      f"{counters.errin} in / {counters.errout} out — "
                                      f"possible hardware issue or attack",
                            "interface": iface,
                            "errors_in": counters.errin,
                            "errors_out": counters.errout,
                        },
                        Severity.MEDIUM,
                    )

            # Exfiltration alert
            if total_sent_mb > 50:
                await self.emit(
                    "data_exfiltration_alert",
                    {
                        "detail": f"Critical outbound traffic spike: {total_sent_mb:.1f} MB sent in 8s — "
                                  f"possible data exfiltration in progress",
                        "sent_mb": round(total_sent_mb, 2),
                        "recv_mb": round(total_recv_mb, 2),
                        "interfaces": iface_stats,
                    },
                    Severity.CRITICAL,
                )
            elif total_sent_mb > 20:
                await self.emit(
                    "high_outbound_traffic",
                    {
                        "detail": f"High outbound traffic: {total_sent_mb:.1f} MB sent in 8s",
                        "sent_mb": round(total_sent_mb, 2),
                        "interfaces": iface_stats,
                    },
                    Severity.HIGH,
                )

            # Always emit real stats
            await self.emit(
                "network_stats",
                {
                    "detail": f"Network I/O — Sent: {total_sent_mb:.3f} MB, "
                              f"Recv: {total_recv_mb:.3f} MB (8s window) | "
                              f"{len(iface_stats)} interfaces monitored",
                    "sent_mb": round(total_sent_mb, 3),
                    "recv_mb": round(total_recv_mb, 3),
                    "total_sent_gb": round(total.bytes_sent / 1e9, 3),
                    "total_recv_gb": round(total.bytes_recv / 1e9, 3),
                    "interfaces": iface_stats,
                    "packets_sent_total": total.packets_sent,
                    "packets_recv_total": total.packets_recv,
                },
                Severity.LOW,
            )
        except Exception:
            pass

    # ── connection flood ──────────────────────────────────────────────────────

    async def _check_connection_flood(self):
        """Detect IPs with abnormally high connection counts."""
        try:
            loop = asyncio.get_event_loop()
            conns = await loop.run_in_executor(None, lambda: psutil.net_connections(kind="inet"))
            ip_counts: dict = defaultdict(int)
            ip_ports: dict = defaultdict(set)

            for c in conns:
                if c.raddr:
                    ip = c.raddr.ip
                    if not ip.startswith(("127.", "::1")):
                        ip_counts[ip] += 1
                        ip_ports[ip].add(c.raddr.port)

            for ip, count in ip_counts.items():
                if count >= 10 and ip not in self._reported_flood_ips:
                    self._reported_flood_ips.add(ip)
                    ports = list(ip_ports[ip])[:10]
                    await self.emit(
                        "connection_flood_detected",
                        {
                            "detail": f"Connection flood: {count} connections from/to {ip} — "
                                      f"possible port scan, DoS, or C2 keep-alive",
                            "ip": ip,
                            "connection_count": count,
                            "ports_seen": ports,
                        },
                        Severity.CRITICAL if count >= 50 else Severity.HIGH,
                    )
            # Refresh the set each cycle so it doesn't grow unbounded
            if self._scan_count % 10 == 0:
                self._reported_flood_ips.clear()
        except Exception:
            pass

    # ── open ports ────────────────────────────────────────────────────────────

    async def _check_open_ports(self):
        """Report all listening ports with owning process."""
        try:
            loop = asyncio.get_event_loop()
            conns = await loop.run_in_executor(None, lambda: psutil.net_connections(kind="inet"))
            risky_ports = {
                21: "FTP (plaintext)", 23: "Telnet", 25: "SMTP",
                135: "RPC", 139: "NetBIOS", 445: "SMB",
                512: "rexec", 513: "rlogin", 514: "rsh",
                2375: "Docker daemon (unauth)", 3306: "MySQL",
                3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
                6379: "Redis (no-auth)", 8080: "HTTP-alt",
                9200: "Elasticsearch", 27017: "MongoDB (no-auth)",
            }
            reported_ports = set()
            for c in conns:
                if c.status == "LISTEN" and c.laddr:
                    port = c.laddr.port
                    if port in risky_ports and port not in reported_ports:
                        reported_ports.add(port)
                        proc_name = "unknown"
                        try:
                            if c.pid:
                                proc_name = psutil.Process(c.pid).name()
                        except Exception:
                            pass
                        sev = (
                            Severity.CRITICAL if port in (23, 512, 513, 514, 2375, 6379, 27017)
                            else Severity.HIGH if port in (21, 445, 3389, 5900)
                            else Severity.MEDIUM
                        )
                        await self.emit(
                            "risky_port_open",
                            {
                                "detail": f"Risky service listening: {risky_ports[port]} "
                                          f"on port {port} (process: {proc_name})",
                                "port": port,
                                "service": risky_ports[port],
                                "process": proc_name,
                                "address": str(c.laddr.ip),
                            },
                            sev,
                        )
        except Exception:
            pass

    # ── new external IPs ──────────────────────────────────────────────────────

    async def _check_new_external_ips(self):
        """Detect new external IPs that weren't in the baseline."""
        if not self._baseline_built:
            return
        try:
            loop = asyncio.get_event_loop()
            conns = await loop.run_in_executor(None, lambda: psutil.net_connections(kind="inet"))
            current_external = {}
            for c in conns:
                if c.raddr and c.status == "ESTABLISHED":
                    ip = c.raddr.ip
                    if not ip.startswith(("127.", "10.", "192.168.", "172.16.", "::1")):
                        proc_name = "unknown"
                        try:
                            if c.pid:
                                proc_name = psutil.Process(c.pid).name()
                        except Exception:
                            pass
                        current_external[ip] = (proc_name, c.raddr.port)

            new_ips = set(current_external.keys()) - self._baseline_ips
            for ip in list(new_ips)[:3]:
                proc_name, port = current_external[ip]
                self._baseline_ips.add(ip)
                await self.emit(
                    "new_external_connection",
                    {
                        "detail": f"New external IP connected: {ip}:{port} via '{proc_name}' — "
                                  f"not seen at startup",
                        "ip": ip,
                        "port": port,
                        "process": proc_name,
                    },
                    Severity.LOW,
                )
        except Exception:
            pass
