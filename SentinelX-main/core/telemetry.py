"""
core/telemetry.py
Real-time system telemetry snapshot — collected every 2 seconds and broadcast
via WebSocket as a `system_telemetry` message type.
"""
import asyncio
import os
import platform
from datetime import datetime
from collections import deque

import psutil

# ring buffer of last 120 telemetry snapshots (4 minutes @ 2s)
_history: deque = deque(maxlen=120)
_callbacks: list = []


def register_callback(cb):
    """Register an async callable that receives each telemetry snapshot."""
    _callbacks.append(cb)


def get_history() -> list[dict]:
    return list(_history)


async def collect_snapshot() -> dict:
    """Collect a full real-time system snapshot."""
    loop = asyncio.get_event_loop()

    # ── CPU ─────────────────────────────────────────────────────────────────
    cpu_percent = await loop.run_in_executor(None, lambda: psutil.cpu_percent(interval=0.3))
    cpu_count = psutil.cpu_count()
    try:
        load_avg = list(os.getloadavg())  # 1, 5, 15 min
    except AttributeError:
        load_avg = [0.0, 0.0, 0.0]

    # ── Memory ───────────────────────────────────────────────────────────────
    mem = await loop.run_in_executor(None, psutil.virtual_memory)
    swap = await loop.run_in_executor(None, psutil.swap_memory)

    # ── Disk ─────────────────────────────────────────────────────────────────
    disk = await loop.run_in_executor(None, lambda: psutil.disk_usage("/"))
    try:
        disk_io = await loop.run_in_executor(None, psutil.disk_io_counters)
    except Exception:
        disk_io = None

    # ── Network ──────────────────────────────────────────────────────────────
    net = await loop.run_in_executor(None, psutil.net_io_counters)
    try:
        net_conns = await loop.run_in_executor(None, lambda: psutil.net_connections(kind="inet"))
        conn_count = len(net_conns)
        established = sum(1 for c in net_conns if c.status == "ESTABLISHED")
        listening = sum(1 for c in net_conns if c.status == "LISTEN")
    except Exception:
        conn_count = established = listening = 0

    # ── Processes ────────────────────────────────────────────────────────────
    try:
        procs = await loop.run_in_executor(
            None,
            lambda: list(psutil.process_iter(["pid", "name", "username", "cpu_percent", "memory_percent", "status"]))
        )
        proc_count = len(procs)
        top_procs = sorted(
            [{"pid": p.info["pid"], "name": p.info["name"], "user": p.info["username"],
              "cpu": round(p.info["cpu_percent"] or 0, 1), "mem": round(p.info["memory_percent"] or 0, 1)}
             for p in procs if p.info["name"]],
            key=lambda x: x["cpu"],
            reverse=True,
        )[:8]
    except Exception:
        proc_count = 0
        top_procs = []

    # ── Current User ─────────────────────────────────────────────────────────
    try:
        users = await loop.run_in_executor(None, psutil.users)
        active_users = [
            {"name": u.name, "terminal": u.terminal, "host": u.host or "local",
             "started": datetime.fromtimestamp(u.started).isoformat()}
            for u in users
        ]
    except Exception:
        active_users = []

    # ── Uptime ───────────────────────────────────────────────────────────────
    try:
        boot_time = psutil.boot_time()
        uptime_secs = int(datetime.now().timestamp() - boot_time)
    except Exception:
        uptime_secs = 0

    snapshot = {
        "type": "system_telemetry",
        "timestamp": datetime.utcnow().isoformat(),
        "cpu": {
            "percent": cpu_percent,
            "count": cpu_count,
            "load_avg_1m": round(load_avg[0], 2),
            "load_avg_5m": round(load_avg[1], 2),
            "load_avg_15m": round(load_avg[2], 2),
        },
        "memory": {
            "total_gb": round(mem.total / 1e9, 2),
            "used_gb": round(mem.used / 1e9, 2),
            "available_gb": round(mem.available / 1e9, 2),
            "percent": mem.percent,
            "swap_percent": swap.percent,
        },
        "disk": {
            "total_gb": round(disk.total / 1e9, 2),
            "used_gb": round(disk.used / 1e9, 2),
            "free_gb": round(disk.free / 1e9, 2),
            "percent": disk.percent,
            "read_mb": round(disk_io.read_bytes / 1e6, 2) if disk_io else 0,
            "write_mb": round(disk_io.write_bytes / 1e6, 2) if disk_io else 0,
        },
        "network": {
            "bytes_sent_mb": round(net.bytes_sent / 1e6, 2),
            "bytes_recv_mb": round(net.bytes_recv / 1e6, 2),
            "packets_sent": net.packets_sent,
            "packets_recv": net.packets_recv,
            "connections_total": conn_count,
            "connections_established": established,
            "connections_listening": listening,
            "errors_in": net.errin,
            "errors_out": net.errout,
        },
        "processes": {
            "count": proc_count,
            "top": top_procs,
        },
        "users": {
            "active": active_users,
            "count": len(active_users),
        },
        "system": {
            "platform": platform.system(),
            "hostname": platform.node(),
            "uptime_seconds": uptime_secs,
        },
    }
    _history.append(snapshot)
    return snapshot


async def telemetry_loop(interval: float = 2.0):
    """Continuously collect telemetry and push to registered callbacks."""
    while True:
        try:
            snapshot = await collect_snapshot()
            for cb in _callbacks:
                try:
                    await cb(snapshot)
                except Exception:
                    pass
        except Exception:
            pass
        await asyncio.sleep(interval)
