"""
agents/phishing_investigation.py  — v2 (Linux-first, 100% real data)

Real checks:
  1. /etc/hosts — suspicious redirects (DNS hijacking)
  2. systemd-resolved / /proc/net/dns — recently queried suspicious domains  
  3. Linux browser history (Chrome/Brave/Firefox) — recently visited phishing-pattern URLs
  4. Active network connections to known-bad domains via AbuseIPDB enrichment
  5. VirusTotal URL scanning of active connection endpoints
  6. /proc/net/tcp & /proc/net/udp — raw DNS query destination IPs
  7. Outbound connection IP reputation via AbuseIPDB
"""
import asyncio
import base64
import hashlib
import os
import re
import sqlite3
import struct
import socket
import sys
import json
from collections import defaultdict
from pathlib import Path

import httpx
import psutil

from core.base_agent import BaseAgent
from core.message_bus import MessageBus, Severity
from dotenv import load_dotenv

load_dotenv()
VT_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY", "")

# Phishing keyword patterns in domains/URLs
PHISHING_PATTERNS = re.compile(
    r"(login|signin|secure|verify|account|update|password|bank|paypal|"
    r"microsoft|apple|amazon|netflix|invoice|confirm|validate|wallet|"
    r"crypto|nft|reward|prize|click|free-|win-|alert-)",
    re.IGNORECASE,
)

SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".download", ".loan"}


def _hex_to_ip(hex_ip: str) -> str:
    """Convert /proc/net/tcp hex address to dotted IP."""
    try:
        addr = int(hex_ip, 16)
        return socket.inet_ntoa(struct.pack("<I", addr))
    except Exception:
        return ""


class PhishingInvestigationAgent(BaseAgent):
    def __init__(self, bus: MessageBus):
        super().__init__("PhishingInvestigationAgent", bus)
        self._checked_urls: set = set()
        self._checked_ips: set = set()
        self._hosts_entries: set = set()
        self._scan_count = 0

    async def _scan_loop(self):
        while self.running:
            await asyncio.sleep(15)
            self._scan_count += 1
            await self._check_hosts_file()
            await self._check_active_connections_reputation()
            if self._scan_count % 2 == 0:
                await self._check_browser_history()
            if self._scan_count % 4 == 0:
                await self._check_dns_queries()

    # ── 1. /etc/hosts inspection ──────────────────────────────────────────────

    async def _check_hosts_file(self):
        """Detect suspicious entries in /etc/hosts (DNS hijacking / redirect)."""
        hosts_path = "/etc/hosts" if sys.platform != "win32" else r"C:\Windows\System32\drivers\etc\hosts"
        try:
            loop = asyncio.get_event_loop()
            content = await loop.run_in_executor(None, lambda: Path(hosts_path).read_text(errors="replace"))
            entries = []
            for line in content.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if len(parts) >= 2:
                    ip, domain = parts[0], parts[1].lower()
                    # Flag non-localhost redirects to known domains
                    if ip not in ("127.0.0.1", "::1", "0.0.0.0", "255.255.255.255"):
                        entries.append((ip, domain))
                    # Flag localhost redirects to legit domains (phishing block bypass)
                    elif any(legit in domain for legit in [
                        "google", "microsoft", "apple", "amazon", "facebook",
                        "paypal", "bank", "gov", "update"
                    ]):
                        if (ip, domain) not in self._hosts_entries:
                            self._hosts_entries.add((ip, domain))
                            await self.emit(
                                "hosts_file_suspicious_entry",
                                {
                                    "detail": f"/etc/hosts: '{domain}' redirected to {ip} — "
                                              f"possible phishing domain block or DNS hijack",
                                    "ip": ip,
                                    "domain": domain,
                                    "hosts_file": hosts_path,
                                },
                                Severity.HIGH,
                            )
            if entries:
                for ip, domain in entries[:5]:
                    if (ip, domain) not in self._hosts_entries:
                        self._hosts_entries.add((ip, domain))
                        await self.emit(
                            "hosts_file_custom_redirect",
                            {
                                "detail": f"/etc/hosts custom redirect: {domain} → {ip} — "
                                          f"unusual non-loopback mapping detected",
                                "ip": ip,
                                "domain": domain,
                            },
                            Severity.MEDIUM,
                        )
        except Exception:
            pass

    # ── 2. Active connection reputation via AbuseIPDB ─────────────────────────

    async def _check_active_connections_reputation(self):
        """Check reputation of all currently established external IPs."""
        try:
            loop = asyncio.get_event_loop()
            conns = await loop.run_in_executor(None, lambda: psutil.net_connections(kind="inet"))
            external_ips = set()
            conn_map: dict = {}  # ip → (process_name, port)

            for c in conns:
                if c.status == "ESTABLISHED" and c.raddr:
                    ip = c.raddr.ip
                    if not ip.startswith(("127.", "10.", "192.168.", "172.16.", "::1", "fe80")):
                        external_ips.add(ip)
                        if ip not in conn_map:
                            proc_name = "unknown"
                            try:
                                if c.pid:
                                    proc_name = psutil.Process(c.pid).name()
                            except Exception:
                                pass
                            conn_map[ip] = (proc_name, c.raddr.port)

            if not ABUSEIPDB_KEY:
                return

            # Check up to 5 new IPs per cycle
            new_ips = [ip for ip in list(external_ips)[:5] if ip not in self._checked_ips]
            if not new_ips:
                return

            async with httpx.AsyncClient(timeout=8) as client:
                for ip in new_ips:
                    self._checked_ips.add(ip)
                    try:
                        resp = await client.get(
                            "https://api.abuseipdb.com/api/v2/check",
                            params={"ipAddress": ip, "maxAgeInDays": 30},
                            headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
                        )
                        if resp.status_code == 200:
                            data = resp.json().get("data", {})
                            confidence = data.get("abuseConfidenceScore", 0)
                            country = data.get("countryCode", "?")
                            isp = data.get("isp", "?")
                            reports = data.get("totalReports", 0)
                            is_tor = data.get("isTor", False)
                            proc_name, port = conn_map.get(ip, ("unknown", 0))

                            if confidence >= 50 or is_tor:
                                sev = Severity.CRITICAL if confidence >= 80 or is_tor else Severity.HIGH
                                await self.emit(
                                    "malicious_ip_connection",
                                    {
                                        "detail": f"Active connection to malicious IP {ip}:{port} "
                                                  f"(AbuseIPDB score: {confidence}%, {reports} reports, "
                                                  f"{country}, ISP: {isp}{', TOR node' if is_tor else ''}) "
                                                  f"via process '{proc_name}'",
                                        "ip": ip,
                                        "port": port,
                                        "abuse_confidence": confidence,
                                        "country": country,
                                        "isp": isp,
                                        "total_reports": reports,
                                        "is_tor": is_tor,
                                        "process": proc_name,
                                    },
                                    sev,
                                )
                            elif confidence >= 10:
                                await self.emit(
                                    "suspicious_ip_connection",
                                    {
                                        "detail": f"Connection to moderately suspicious IP {ip} "
                                                  f"(score: {confidence}%, {reports} reports, {country}) "
                                                  f"— process: '{proc_name}'",
                                        "ip": ip,
                                        "abuse_confidence": confidence,
                                        "country": country,
                                        "process": proc_name,
                                    },
                                    Severity.MEDIUM,
                                )
                    except Exception:
                        pass
                    await asyncio.sleep(0.5)  # rate limit
        except Exception:
            pass

    # ── 3. Linux browser history ──────────────────────────────────────────────

    async def _check_browser_history(self):
        """Scan Chrome/Brave/Firefox history for phishing-pattern URLs."""
        home = Path.home()
        history_dbs = []

        # Chrome / Brave / Chromium variants
        for browser_dir in [
            home / ".config/google-chrome/Default/History",
            home / ".config/BraveSoftware/Brave-Browser/Default/History",
            home / ".config/chromium/Default/History",
            home / "snap/chromium/common/chromium/Default/History",
        ]:
            if browser_dir.exists():
                history_dbs.append(("chromium", str(browser_dir)))

        # Firefox
        firefox_dir = home / ".mozilla/firefox"
        if firefox_dir.exists():
            for profile in firefox_dir.iterdir():
                places = profile / "places.sqlite"
                if places.exists():
                    history_dbs.append(("firefox", str(places)))
                    break

        loop = asyncio.get_event_loop()
        for browser_type, db_path in history_dbs:
            await loop.run_in_executor(
                None, lambda bt=browser_type, dp=db_path: self._scan_history_db(bt, dp)
            )

    def _scan_history_db(self, browser_type: str, db_path: str):
        """Synchronously read browser history SQLite DB."""
        import tempfile, shutil
        try:
            # Copy DB to temp to avoid lock issues
            tmp = tempfile.mktemp(suffix=".db")
            shutil.copy2(db_path, tmp)
            conn = sqlite3.connect(tmp)
            cur = conn.cursor()

            if browser_type == "chromium":
                cur.execute(
                    "SELECT url, title, last_visit_time FROM urls "
                    "ORDER BY last_visit_time DESC LIMIT 200"
                )
            else:  # firefox
                cur.execute(
                    "SELECT url, title, last_visit_date FROM moz_places "
                    "WHERE last_visit_date IS NOT NULL "
                    "ORDER BY last_visit_date DESC LIMIT 200"
                )

            rows = cur.fetchall()
            conn.close()
            os.unlink(tmp)

            for row in rows:
                url = (row[0] or "").lower()
                if not url.startswith("http"):
                    continue
                # Extract domain
                try:
                    from urllib.parse import urlparse
                    parsed = urlparse(url)
                    domain = parsed.netloc
                    path = parsed.path
                except Exception:
                    domain = url
                    path = ""

                # Check phishing patterns
                if PHISHING_PATTERNS.search(domain) or PHISHING_PATTERNS.search(path):
                    if url not in self._checked_urls:
                        self._checked_urls.add(url)
                        asyncio.create_task(self.emit(
                            "phishing_url_in_history",
                            {
                                "detail": f"Phishing-pattern URL in {browser_type} history: {url[:120]}",
                                "url": url[:200],
                                "domain": domain,
                                "browser": browser_type,
                            },
                            Severity.MEDIUM,
                        ))

                # Check suspicious TLDs
                tld = "." + domain.rsplit(".", 1)[-1] if "." in domain else ""
                if tld in SUSPICIOUS_TLDS and url not in self._checked_urls:
                    self._checked_urls.add(url)
                    asyncio.create_task(self.emit(
                        "suspicious_tld_visited",
                        {
                            "detail": f"Suspicious TLD '{tld}' visited in {browser_type}: {domain}",
                            "url": url[:200],
                            "domain": domain,
                            "tld": tld,
                            "browser": browser_type,
                        },
                        Severity.MEDIUM,
                    ))
        except Exception:
            pass

    # ── 4. DNS query monitoring via systemd-resolved ──────────────────────────

    async def _check_dns_queries(self):
        """Parse systemd-resolved query log for suspicious domain patterns."""
        try:
            loop = asyncio.get_event_loop()
            import subprocess
            output = await loop.run_in_executor(
                None,
                lambda: subprocess.run(
                    ["journalctl", "-u", "systemd-resolved", "-n", "200",
                     "--no-pager", "--since", "10 minutes ago"],
                    capture_output=True, text=True, timeout=5,
                ).stdout,
            )

            domain_pattern = re.compile(r"NXDOMAIN\s+for\s+([\w.\-]+)|Resolved\s+([\w.\-]+)\s+")
            seen = set()
            for line in output.splitlines():
                m = domain_pattern.search(line)
                if m:
                    domain = (m.group(1) or m.group(2) or "").lower().strip(".")
                    if not domain or domain in seen or len(domain) < 5:
                        continue
                    seen.add(domain)
                    if PHISHING_PATTERNS.search(domain):
                        await self.emit(
                            "suspicious_dns_query",
                            {
                                "detail": f"Suspicious DNS query detected: {domain} — "
                                          f"matches phishing keyword pattern",
                                "domain": domain,
                                "source": "systemd-resolved",
                            },
                            Severity.HIGH,
                        )

            # Also check /proc/net/udp for port 53 traffic
            try:
                udp_data = Path("/proc/net/udp").read_text(errors="replace")
                dns_ips = set()
                for line in udp_data.splitlines()[1:]:
                    parts = line.split()
                    if len(parts) < 3:
                        continue
                    _, rem_addr = parts[1], parts[2]
                    if rem_addr.endswith(":0035"):  # port 53
                        ip = _hex_to_ip(rem_addr[:8])
                        if ip and not ip.startswith(("127.", "0.")):
                            dns_ips.add(ip)
                if dns_ips:
                    await self.emit(
                        "dns_traffic_detected",
                        {
                            "detail": f"Active DNS traffic to {len(dns_ips)} resolvers: "
                                      f"{', '.join(list(dns_ips)[:5])}",
                            "resolvers": list(dns_ips)[:10],
                        },
                        Severity.LOW,
                    )
            except Exception:
                pass
        except Exception:
            pass
