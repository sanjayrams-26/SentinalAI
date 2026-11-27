"""
core/threat_intel.py
Async threat intelligence enrichment:
  - AbuseIPDB  → IP reputation + confidence score
  - VirusTotal → File hash detection count
LRU cache with 1-hour TTL to avoid API rate limits.
"""
import asyncio
import os
import time
import httpx
from dotenv import load_dotenv

load_dotenv()

ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
VT_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")

# Simple TTL cache: {key: (value, expire_ts)}
_cache: dict[str, tuple] = {}
TTL = 3600  # 1 hour


def _cached(key: str):
    if key in _cache:
        val, exp = _cache[key]
        if time.time() < exp:
            return val
    return None


def _store(key: str, value):
    _cache[key] = (value, time.time() + TTL)


async def lookup_ip(ip: str) -> dict:
    """Query AbuseIPDB for IP reputation. Returns confidence score, country, ISP."""
    if not ip or ip.startswith(("127.", "10.", "192.168.", "172.16.", "::1")):
        return {"ip": ip, "abuse_confidence": 0, "country": "Private", "isp": "Local"}

    cached = _cached(f"ip:{ip}")
    if cached:
        return cached

    if not ABUSEIPDB_KEY:
        return {"ip": ip, "abuse_confidence": 0, "country": "Unknown", "isp": "Unknown", "error": "No API key"}

    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": 90},
                headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
            )
            if resp.status_code == 200:
                data = resp.json().get("data", {})
                result = {
                    "ip": ip,
                    "abuse_confidence": data.get("abuseConfidenceScore", 0),
                    "country": data.get("countryCode", "Unknown"),
                    "isp": data.get("isp", "Unknown"),
                    "total_reports": data.get("totalReports", 0),
                    "is_tor": data.get("isTor", False),
                    "is_whitelisted": data.get("isWhitelisted", False),
                }
                _store(f"ip:{ip}", result)
                return result
    except Exception as e:
        return {"ip": ip, "abuse_confidence": 0, "error": str(e)[:80]}

    return {"ip": ip, "abuse_confidence": 0}


async def lookup_hash(file_hash: str) -> dict:
    """Query VirusTotal for file hash reputation."""
    if not file_hash:
        return {}

    cached = _cached(f"hash:{file_hash}")
    if cached:
        return cached

    if not VT_KEY:
        return {"hash": file_hash, "malicious": 0, "error": "No API key"}

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(
                f"https://www.virustotal.com/api/v3/files/{file_hash}",
                headers={"x-apikey": VT_KEY},
            )
            if resp.status_code == 200:
                stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
                result = {
                    "hash": file_hash,
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                    "undetected": stats.get("undetected", 0),
                }
                _store(f"hash:{file_hash}", result)
                return result
            elif resp.status_code == 404:
                result = {"hash": file_hash, "malicious": 0, "status": "not_found"}
                _store(f"hash:{file_hash}", result)
                return result
    except Exception as e:
        return {"hash": file_hash, "malicious": 0, "error": str(e)[:80]}

    return {"hash": file_hash, "malicious": 0}


async def enrich_event(event_type: str, payload: dict) -> dict:
    """Auto-enrich a payload with TI data based on known fields."""
    enrichment = {}
    if ip := payload.get("ip") or payload.get("source_ip"):
        enrichment["ip_intel"] = await lookup_ip(ip)
    if file_hash := payload.get("hash"):
        enrichment["file_intel"] = await lookup_hash(file_hash)
    return enrichment
