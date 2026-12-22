#!/usr/bin/env python3
"""Bridge Coolify Sentinel host/container metrics into DashDB's state volume.

DashDB already owns a read-only PostgreSQL role. Host CPU/memory and
per-container counters are not exposed by PostgreSQL, so this small root-only
bridge reads Coolify Sentinel's local metrics SQLite and writes a fresh JSON
snapshot into /opt/barden/dashdb/state (mounted in the DashDB container).
No Docker socket is exposed to the dashboard.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time

SENTINEL_DB = os.environ.get("SENTINEL_METRICS_DB", "/data/coolify/sentinel/metrics.sqlite")
OUTPUT = Path(os.environ.get("HOST_METRICS_OUT", "/opt/barden/dashdb/state/host-metrics.json"))
INTERVAL = float(os.environ.get("HOST_METRICS_INTERVAL", "5"))
MAX_AGE_MS = int(os.environ.get("HOST_METRICS_MAX_AGE_MS", "30000"))

SOURCES = {
    "vision": "vision-supabase-db",
    "clube": "clube-supabase-db",
    "estateia": "estateia-supabase-db",
    "n8n": "automacao-postgres",
}


def _age_ms(now_ms: float, stamp) -> int | None:
    if stamp is None:
        return None
    try:
        return int(now_ms - float(stamp))
    except (TypeError, ValueError):
        return None


def collect() -> dict:
    now_ms = time.time() * 1000
    conn = sqlite3.connect(f"file:{SENTINEL_DB}?mode=ro", uri=True, timeout=3)
    try:
        host = {}
        row = conn.execute(
            "SELECT time, percent FROM cpu_usage ORDER BY time DESC LIMIT 1"
        ).fetchone()
        if row and (_age_ms(now_ms, row[0]) or 0) <= MAX_AGE_MS:
            host["cpu_percent"] = round(float(row[1]), 2)
            host["updated_at"] = int(row[0])
        row = conn.execute(
            "SELECT time, used, total, used_percent FROM memory_usage ORDER BY time DESC LIMIT 1"
        ).fetchone()
        if row and (_age_ms(now_ms, row[0]) or 0) <= MAX_AGE_MS:
            host["memory_percent"] = round(float(row[3]), 2)
            host["memory_used_bytes"] = int(row[1])
            host["memory_total_bytes"] = int(row[2])
            host["updated_at"] = int(row[0])
        row = conn.execute(
            "SELECT time, load1, load5, load15 FROM load_average ORDER BY time DESC LIMIT 1"
        ).fetchone()
        if row and (_age_ms(now_ms, row[0]) or 0) <= MAX_AGE_MS:
            host["load1"] = float(row[1])
            host["load5"] = float(row[2])
            host["load15"] = float(row[3])

        containers = {}
        for source_id, prefix in SOURCES.items():
            cpu = conn.execute(
                "SELECT time, container_id, percent FROM container_cpu_usage "
                "WHERE container_id LIKE ? ORDER BY time DESC LIMIT 1",
                (prefix + "%",),
            ).fetchone()
            if not cpu:
                continue
            container_id = cpu[1]
            info = {
                "container": container_id,
                "cpu_percent": round(float(cpu[2]), 2),
                "cpu_updated_at": int(cpu[0]),
            }
            mem = conn.execute(
                "SELECT time, used, total, used_percent FROM container_memory_usage "
                "WHERE container_id = ? ORDER BY time DESC LIMIT 1",
                (container_id,),
            ).fetchone()
            if mem and (_age_ms(now_ms, mem[0]) or 0) <= MAX_AGE_MS:
                info.update(
                    memory_used_bytes=int(mem[1]),
                    memory_total_bytes=int(mem[2]),
                    memory_percent=round(float(mem[3]), 2),
                    memory_updated_at=int(mem[0]),
                )
            net = conn.execute(
                "SELECT time, rx_bytes_per_sec, tx_bytes_per_sec FROM container_network_usage "
                "WHERE container_id = ? ORDER BY time DESC LIMIT 1",
                (container_id,),
            ).fetchone()
            if net and (_age_ms(now_ms, net[0]) or 0) <= MAX_AGE_MS:
                info.update(rx_bytes_per_sec=float(net[1]), tx_bytes_per_sec=float(net[2]))
            containers[source_id] = info

        return {
            "generatedAt": int(now_ms),
            "maxAgeMs": MAX_AGE_MS,
            "host": host,
            "containers": containers,
        }
    finally:
        conn.close()


def write(payload: dict) -> None:
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    # The state directory is mounted read-write in the DashDB container (uid 10001).
    # Never write through a predictable path: a compromised container could leave a
    # symlink at host-metrics.json.tmp and make this root daemon overwrite/chmod any
    # root-owned file. mkstemp creates a fresh regular file with O_CREAT|O_EXCL;
    # os.replace then swaps the directory entry (never following a symlink).
    fd, tmp_name = tempfile.mkstemp(
        prefix=".host-metrics-", suffix=".json.tmp", dir=str(OUTPUT.parent)
    )
    try:
        # fchmod on the open descriptor, before close: a path-based chmod after
        # close would be a TOCTOU (the container could swap the temp name for a
        # symlink and make root chmod an arbitrary target).
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, separators=(",", ":"))
        os.replace(tmp_name, OUTPUT)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def main() -> None:
    while True:
        try:
            write(collect())
        except Exception as error:  # keep the bridge alive; DashDB marks telemetry unavailable
            write(
                {
                    "generatedAt": int(time.time() * 1000),
                    "maxAgeMs": MAX_AGE_MS,
                    "error": type(error).__name__,
                    "host": {},
                    "containers": {},
                }
            )
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
