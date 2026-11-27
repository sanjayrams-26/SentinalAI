"""
core/logger.py
──────────────────────────────────────────────────────────────────
Centralised logging configuration for SentinelX.

Every module should grab its logger like this:

    from core.logger import get_logger
    log = get_logger(__name__)

    log.info("Agent started")
    log.warning("Suspicious activity: %s", detail)
    log.error("Failed to connect: %s", error)

Log levels:
  DEBUG   — detailed internals, disabled in production
  INFO    — normal operational messages ("Agent scanned X")
  WARNING — something unusual but non-fatal ("High CPU detected")
  ERROR   — something failed but the agent continues
  CRITICAL— system-level failures that need immediate attention
──────────────────────────────────────────────────────────────────
"""

import logging
import os
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

# ── Configuration ─────────────────────────────────────────────────────────────
# Read log level from environment; default to INFO.
# Set LOG_LEVEL=DEBUG in your .env for verbose output during development.
_LEVEL_NAME = os.getenv("LOG_LEVEL", "INFO").upper()
_LEVEL = getattr(logging, _LEVEL_NAME, logging.INFO)

# Optionally write logs to a file (set LOG_FILE=sentinelx.log in .env)
_LOG_FILE = os.getenv("LOG_FILE", "")

# ── Format ────────────────────────────────────────────────────────────────────
# Human-readable format:  2026-07-29 08:52:10  INFO  ThreatDetectionAgent  Found suspicious port
_CONSOLE_FMT = "%(asctime)s  %(levelname)-8s  %(name)-28s  %(message)s"
_FILE_FMT    = "%(asctime)s  %(levelname)-8s  %(name)s  %(message)s"
_DATE_FMT    = "%Y-%m-%d %H:%M:%S"


def _build_handler(handler: logging.Handler, fmt: str) -> logging.Handler:
    """Attach a consistent formatter to a log handler."""
    handler.setFormatter(logging.Formatter(fmt, datefmt=_DATE_FMT))
    handler.setLevel(_LEVEL)
    return handler


def _configure_root_logger() -> None:
    """Set up the root logger once when this module is first imported."""
    root = logging.getLogger("sentinelx")
    if root.handlers:
        # Already configured — don't add duplicate handlers
        return

    root.setLevel(_LEVEL)

    # Always log to stderr so the terminal shows live output
    root.addHandler(_build_handler(logging.StreamHandler(sys.stderr), _CONSOLE_FMT))

    # Optionally also write to a rotating log file (max 5 MB, keep 3 backups)
    if _LOG_FILE:
        log_path = Path(_LOG_FILE)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(
            log_path, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
        )
        root.addHandler(_build_handler(file_handler, _FILE_FMT))
        root.info("Logging to file: %s", log_path.resolve())

    # Silence noisy third-party libraries unless we're in DEBUG
    if _LEVEL > logging.DEBUG:
        for noisy_lib in ("uvicorn.access", "httpx", "httpcore", "groq"):
            logging.getLogger(noisy_lib).setLevel(logging.WARNING)


_configure_root_logger()


def get_logger(name: str) -> logging.Logger:
    """
    Return a logger scoped to the given name, parented under 'sentinelx'.

    Usage:
        log = get_logger(__name__)   # e.g. "sentinelx.agents.user_behavior"
    """
    # Strip the project-root prefix if present, then nest under sentinelx
    short = name.replace("agents.", "").replace("core.", "").replace("api.", "")
    return logging.getLogger(f"sentinelx.{short}")
