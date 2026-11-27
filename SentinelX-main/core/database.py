"""
core/database.py
──────────────────────────────────────────────────────────────────
Async SQLite persistence layer for SentinelX findings.

Why SQLite?
  We use aiosqlite (async wrapper around SQLite) because it is:
  • Zero-config — no server to run, the DB file is created automatically
  • Lightweight — appropriate for a single-machine SOC platform
  • Reliable    — WAL mode gives us safe concurrent reads + writes

Schema:
  findings           — Every security event emitted by any agent
  correlation_alerts — Multi-stage attack chains detected by the SIEM engine
  user_sessions      — Snapshot of active user sessions (for audit trail)

The database file is stored at: <project_root>/sentinelx.db
It is listed in .gitignore so it is never committed to version control.
──────────────────────────────────────────────────────────────────
"""

import asyncio
import json
from datetime import datetime
from pathlib import Path

import aiosqlite

from core.logger import get_logger

log = get_logger(__name__)

# Path to the SQLite database file (project root, excluded via .gitignore)
DB_PATH = Path(__file__).parent.parent / "sentinelx.db"

# Active database connection (set by init_db, cleared by close_db)
_db: aiosqlite.Connection | None = None

# Lock to serialise writes and prevent "database is locked" errors
_write_lock = asyncio.Lock()


# ── Startup / Shutdown ────────────────────────────────────────────────────────

async def init_db() -> None:
    """
    Open the SQLite database and create tables if they don't yet exist.

    Called once at server startup (before any agents start scanning).
    WAL journal mode is used so reads and writes don't block each other.
    """
    global _db

    log.info("Opening database at: %s", DB_PATH)
    _db = await aiosqlite.connect(str(DB_PATH))
    _db.row_factory = aiosqlite.Row   # return dict-like rows instead of tuples

    # WAL mode: readers don't block writers, writers don't block readers
    await _db.execute("PRAGMA journal_mode=WAL")
    # NORMAL sync: safe and much faster than FULL (default)
    await _db.execute("PRAGMA synchronous=NORMAL")

    await _db.executescript("""
        -- All security events from all agents
        CREATE TABLE IF NOT EXISTS findings (
            id           TEXT PRIMARY KEY,
            source_agent TEXT    NOT NULL,
            target_agent TEXT,
            event_type   TEXT    NOT NULL,
            payload      TEXT    NOT NULL,   -- JSON string
            severity     TEXT    NOT NULL,
            timestamp    TEXT    NOT NULL
        );

        -- Multi-stage attack chains detected by the correlation engine
        CREATE TABLE IF NOT EXISTS correlation_alerts (
            id         TEXT    PRIMARY KEY,
            chain_type TEXT    NOT NULL,
            events     TEXT    NOT NULL,     -- JSON array of event IDs
            risk_score INTEGER DEFAULT 0,
            timestamp  TEXT    NOT NULL
        );

        -- Active user session snapshots for audit trail
        CREATE TABLE IF NOT EXISTS user_sessions (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            username    TEXT NOT NULL,
            login_time  TEXT,
            tty         TEXT,
            remote_host TEXT,
            recorded_at TEXT NOT NULL
        );

        -- Indexes to keep queries fast even with thousands of findings
        CREATE INDEX IF NOT EXISTS idx_findings_severity  ON findings(severity);
        CREATE INDEX IF NOT EXISTS idx_findings_agent     ON findings(source_agent);
        CREATE INDEX IF NOT EXISTS idx_findings_timestamp ON findings(timestamp DESC);
        CREATE INDEX IF NOT EXISTS idx_findings_type      ON findings(event_type);
    """)

    await _db.commit()
    log.info("Database ready — tables and indexes verified")


async def close_db() -> None:
    """Gracefully close the database connection on server shutdown."""
    global _db
    if _db:
        await _db.close()
        _db = None
        log.info("Database connection closed cleanly")


# ── Writing ───────────────────────────────────────────────────────────────────

async def save_finding(message: dict) -> None:
    """
    Persist a single agent finding to the database.

    Uses INSERT OR IGNORE so duplicate message IDs are silently skipped
    (an agent might emit the same finding twice in rare race conditions).

    Args:
        message — A dict produced by AgentMessage.model_dump()
    """
    if _db is None:
        log.debug("Database not initialised yet — skipping save for '%s'", message.get("event_type"))
        return

    try:
        async with _write_lock:
            await _db.execute(
                """
                INSERT OR IGNORE INTO findings
                    (id, source_agent, target_agent, event_type, payload, severity, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    message["id"],
                    message["source_agent"],
                    message.get("target_agent"),
                    message["event_type"],
                    json.dumps(message.get("payload", {})),
                    message["severity"],
                    message["timestamp"],
                ),
            )
            await _db.commit()
    except Exception as exc:
        log.error("Failed to save finding '%s' to database: %s", message.get("id"), exc)


async def save_correlation_alert(alert: dict) -> None:
    """
    Persist a correlation alert (detected attack chain) to the database.

    Args:
        alert — Dictionary produced by the correlation engine
    """
    if _db is None:
        return

    try:
        async with _write_lock:
            await _db.execute(
                """
                INSERT OR IGNORE INTO correlation_alerts
                    (id, chain_type, events, risk_score, timestamp)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    alert["id"],
                    alert["chain_type"],
                    json.dumps(alert.get("events", [])),
                    alert.get("risk_score", 0),
                    alert.get("timestamp", datetime.utcnow().isoformat()),
                ),
            )
            await _db.commit()
    except Exception as exc:
        log.error("Failed to save correlation alert '%s': %s", alert.get("id"), exc)


# ── Reading ───────────────────────────────────────────────────────────────────

async def get_findings(
    limit: int = 100,
    severity: str | None = None,
    agent: str | None = None,
    event_type: str | None = None,
    search: str | None = None,
) -> list[dict]:
    """
    Retrieve findings from the database with optional filters.

    Args:
        limit      — Maximum number of results (default 100)
        severity   — Filter by severity level ("low", "medium", "high", "critical")
        agent      — Filter by source agent name
        event_type — Filter by exact event type slug
        search     — Full-text search across payload, event_type, and source_agent

    Returns:
        List of finding dicts, sorted newest-first, with payload already parsed.
    """
    if _db is None:
        log.warning("get_findings called before database was initialised")
        return []

    # Build a dynamic WHERE clause from whichever filters were provided
    clauses: list[str] = []
    params: list = []

    if severity:
        clauses.append("severity = ?")
        params.append(severity)
    if agent:
        clauses.append("source_agent = ?")
        params.append(agent)
    if event_type:
        clauses.append("event_type = ?")
        params.append(event_type)
    if search:
        clauses.append("(payload LIKE ? OR event_type LIKE ? OR source_agent LIKE ?)")
        pattern = f"%{search}%"
        params.extend([pattern, pattern, pattern])

    where_clause = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(limit)

    try:
        async with _db.execute(
            f"SELECT * FROM findings {where_clause} ORDER BY timestamp DESC LIMIT ?",
            params,
        ) as cursor:
            rows = await cursor.fetchall()
    except Exception as exc:
        log.error("Database query failed: %s", exc)
        return []

    # Convert rows to plain dicts and parse JSON payload strings
    results = []
    for row in rows:
        finding = dict(row)
        try:
            finding["payload"] = json.loads(finding["payload"])
        except (json.JSONDecodeError, KeyError):
            finding["payload"] = {}
        results.append(finding)

    return results


async def get_correlation_alerts(limit: int = 50) -> list[dict]:
    """
    Retrieve the most recent correlation alerts from the database.

    Returns:
        List of alert dicts, sorted newest-first, with events parsed.
    """
    if _db is None:
        return []

    try:
        async with _db.execute(
            "SELECT * FROM correlation_alerts ORDER BY timestamp DESC LIMIT ?",
            (limit,),
        ) as cursor:
            rows = await cursor.fetchall()
    except Exception as exc:
        log.error("Failed to retrieve correlation alerts: %s", exc)
        return []

    results = []
    for row in rows:
        alert = dict(row)
        try:
            alert["events"] = json.loads(alert["events"])
        except (json.JSONDecodeError, KeyError):
            alert["events"] = []
        results.append(alert)

    return results


async def get_db_stats() -> dict:
    """
    Return high-level statistics about the database for the health endpoint.

    Returns:
        Dict with total finding count, breakdown by severity, and DB file path.
    """
    if _db is None:
        return {"status": "not_connected"}

    try:
        async with _db.execute("SELECT COUNT(*) as total FROM findings") as cur:
            total_row = await cur.fetchone()
            total = total_row["total"] if total_row else 0

        async with _db.execute(
            "SELECT severity, COUNT(*) as count FROM findings GROUP BY severity"
        ) as cur:
            severity_rows = await cur.fetchall()

        by_severity = {row["severity"]: row["count"] for row in severity_rows}

        return {
            "status": "connected",
            "total_persisted": total,
            "by_severity": by_severity,
            "db_path": str(DB_PATH),
        }
    except Exception as exc:
        log.error("Failed to retrieve database stats: %s", exc)
        return {"status": "error", "error": str(exc)}
