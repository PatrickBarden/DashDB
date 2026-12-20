"""Fixed, read-only PostgreSQL monitor for the Barden projects.

Every source is an independent database with its own connection, history and
SSE stream.  Queries are fixed in this module; callers can never supply SQL,
table names or credentials.  Metrics without a faithful PostgreSQL equivalent
are reported as ``null``/``not-applicable`` instead of invented numbers.
"""

from __future__ import annotations

import re
import json
import os
from pathlib import Path
import time

from collector import History, UNITS, delta


GROUPS = [
    ("vision", "VISION"),
    ("clube", "CLUBE DE TIRO"),
    ("estateia", "ESTATEIA"),
    ("n8n", "N8N"),
    ("outros", "OUTROS"),
]

COUNTER_FIELDS = [
    "xact_commit",
    "xact_rollback",
    "blks_hit",
    "blks_read",
    "deadlocks",
    "conflicts",
    "io_reads",
    "io_writes",
]

RATE_WINDOW_SECONDS = 8
MONITOR_APP_NAME = "BardenDashDB"
HOST_METRICS_PATH = Path(
    os.environ.get("HOST_METRICS_PATH", "/var/lib/dashdb/host-metrics.json")
)
HOST_METRICS_MAX_AGE_MS = int(os.environ.get("HOST_METRICS_MAX_AGE_MS", "30000"))


SQL = {
    "database": """SELECT xact_commit, xact_rollback, blks_hit, blks_read,
        deadlocks, conflicts,
        (SELECT COALESCE(sum(reads), 0) FROM pg_stat_io) AS io_reads,
        (SELECT COALESCE(sum(writes), 0) FROM pg_stat_io) AS io_writes,
        current_setting('max_connections')::int AS max_connections,
        pg_is_in_recovery() AS in_recovery,
        extract(epoch FROM now() - pg_postmaster_start_time()) AS uptime_seconds
        FROM pg_stat_database WHERE datname = current_database()""",
    "activity": """SELECT pid, datname, usename, application_name, state,
        backend_type, client_addr::text AS client_addr
        FROM pg_stat_activity
        WHERE backend_type = 'client backend'""",
    "queries": """SELECT queryid::text AS sql_id,
        mean_exec_time AS avg_ms, calls AS executions, total_exec_time AS total_ms
        FROM extensions.pg_stat_statements
        WHERE queryid IS NOT NULL AND calls > 0
        ORDER BY total_exec_time DESC NULLS LAST
        LIMIT 100""",
    "summary": """SELECT COALESCE(sum(calls), 0) AS calls,
        COALESCE(sum(total_exec_time), 0) AS total_ms
        FROM extensions.pg_stat_statements
        WHERE queryid IS NOT NULL""",
}


def load_host_metrics():
    """Read the root-owned bridge snapshot written from Coolify Sentinel."""
    try:
        data = json.loads(HOST_METRICS_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    generated = data.get("generatedAt") or 0
    if not generated or time.time() * 1000 - generated > HOST_METRICS_MAX_AGE_MS:
        return {}
    return data if isinstance(data, dict) else {}


def metric(name, value, at, quality=None):
    if value is not None:
        try:
            value = float(value)
        except (TypeError, ValueError):
            value = None
    if value is not None and not (value == value and abs(value) != float("inf")):
        value = None
    return dict(
        id=name,
        value=value,
        unit=UNITS.get(name, "SQL/s"),
        collectedAt=at,
        source="postgres",
        quality=quality or ("good" if value is not None else "unavailable"),
    )


def empty_sample(at=None, source_info=None):
    at = at or int(time.time() * 1000)
    source_info = source_info or {}
    return dict(
        id=at,
        collectedAt=at,
        lastGoodAt=0,
        source="postgres",
        environment="production",
        scenario="unavailable",
        collector="unavailable",
        database="unknown",
        health="unknown",
        metrics={k: metric(k, None, at) for k in UNITS},
        applications=[],
        history=[],
        alerts=[],
        queries=[],
        sessionGroups=[],
        metadata=dict(sampleIntervalMs=2000, staleAfterMs=10000, **source_info),
    )


def unavailable_sample(previous, at=None, source_info=None):
    sample = empty_sample(at, source_info)
    if previous:
        sample["lastGoodAt"] = previous.get("lastGoodAt", 0)
        sample["history"] = previous.get("history", [])
        sample["metadata"] = {**sample["metadata"], **previous.get("metadata", {})}
        sample["metadata"].update(source_info or {})
    sample["alerts"] = [
        dict(
            id="collector-unavailable",
            time=sample["collectedAt"],
            severity="warning",
            message="Coleta sem confirmação. Verifique a conexão e o serviço.",
        )
    ]
    return sample


# Name expected by service/app.py (same role as collector.unavailable).
unavailable = unavailable_sample


def safe_group_id(label):
    value = re.sub(r"[^a-z0-9_-]+", "_", str(label or "").strip().lower()).strip("_")
    return (value or "outros")[:48]


class PostgresReader:
    """Reads only the fixed monitoring queries above from one PostgreSQL DB."""

    def __init__(self, config):
        self.config = config
        self.connection = None

    def close(self):
        if self.connection is not None:
            try:
                self.connection.close()
            except Exception:
                pass
        self.connection = None

    def query(self, name):
        if name not in SQL:
            raise ValueError("unknown_monitor_query")
        import psycopg
        from psycopg.rows import dict_row

        if self.connection is None or self.connection.closed:
            c = self.config
            self.connection = psycopg.connect(
                host=str(c["host"]),
                port=int(c.get("port", 5432)),
                dbname=str(c["database"]),
                user=str(c["username"]),
                password=str(c["password"]),
                connect_timeout=5,
                application_name=MONITOR_APP_NAME,
                options="-c statement_timeout=3000 -c lock_timeout=1000",
                row_factory=dict_row,
                autocommit=True,
            )
        with self.connection.cursor() as cursor:
            cursor.execute(SQL[name])
            rows = cursor.fetchall()
            if len(rows) > 10000:
                raise RuntimeError("monitor_row_limit")
            return rows


class PostgresCollector:
    """Turns PostgreSQL statistics into the existing DashboardSample contract."""

    def __init__(self, reader, history, source_info=None, rate_window_seconds=RATE_WINDOW_SECONDS):
        self.reader = reader
        self.history = history
        self.source_info = source_info or {}
        self.rate_window_seconds = rate_window_seconds
        self.counter_samples = []
        self.query_at = 0
        self.queries = []
        self.sample = empty_sample(source_info=self.source_info)
        self.alerts = {}
        self.last_error = None
        self.response_ms = None
        self.response_calls = 0
        self.response_quality = "unavailable"

    def alert(self, key, message, at, severity="warning"):
        if key not in self.alerts or (
            severity == "critical" and self.alerts[key].get("severity") != "critical"
        ):
            self.alerts[key] = dict(id=f"{key}-{at}", time=at, severity=severity, message=message)
        self.alerts = {k: v for k, v in self.alerts.items() if at - v["time"] < 86400000}

    def _connection_groups(self, sessions):
        """Group client sessions by application_name (fallback to database user)."""
        counts = {}
        active = {}
        for row in sessions:
            app = (row.get("application_name") or "").strip()
            user = (row.get("usename") or "").strip()
            label = app if app and app != MONITOR_APP_NAME else user or "outros"
            key = safe_group_id(label)
            counts[key] = counts.get(key, 0) + 1
            if row.get("state") == "active":
                active[key] = active.get(key, 0) + 1
        if not counts:
            return []
        top = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:6]
        other = sum(count for key, count in counts.items() if key not in {k for k, _ in top})
        groups = top + ([("outros", other)] if other else [])
        total = len(sessions)
        return [
            dict(
                id=key,
                name=(("OUTROS" if key == "outros" and key not in counts else key.upper())),
                count=count,
                sharePercent=round(100 * count / total, 1) if total else None,
                executing=active.get(key, 0) if key != "outros" else sum(
                    active.get(k, 0) for k in active if k not in {x for x, _ in top}
                ),
            )
            for key, count in groups
        ]

    def collect(self):
        started = time.monotonic()
        at = int(time.time() * 1000)
        try:
            database_rows = self.reader.query("database")
            if not database_rows:
                raise RuntimeError("database_stats_unavailable")
            database = database_rows[0]
            sessions = [
                row
                for row in self.reader.query("activity")
                if (row.get("application_name") or "") != MONITOR_APP_NAME
            ]
        except Exception as error:
            self.last_error = type(error).__name__
            self.reader.close()
            self.counter_samples = []
            self.sample = unavailable_sample(self.sample, at, self.source_info)
            self.sample["history"], _, _ = self.history.add(self.sample)
            return self.sample

        self.last_error = None
        latest = self.counter_samples[-1] if self.counter_samples else None
        if latest and (
            not 0 < started - latest[0] < 30
            or any(delta(database, latest[1], field) is None for field in COUNTER_FIELDS)
        ):
            self.counter_samples = []
        self.counter_samples.append((started, database))
        while (
            len(self.counter_samples) > 2
            and started - self.counter_samples[1][0] >= self.rate_window_seconds
        ):
            self.counter_samples.pop(0)
        baseline = self.counter_samples[0] if len(self.counter_samples) > 1 else None
        elapsed = started - baseline[0] if baseline else None
        valid = (
            baseline is not None
            and elapsed is not None
            and 0 < elapsed < 30
            and all(delta(database, baseline[1], field) is not None for field in COUNTER_FIELDS)
        )
        previous = baseline[1] if valid else {}
        d = {field: delta(database, previous, field) for field in COUNTER_FIELDS}
        transactions = (d["xact_commit"] + d["xact_rollback"]) if valid else None
        sql_rate = transactions / elapsed if valid and elapsed else None
        cache = None
        if valid:
            hits, reads = d["blks_hit"], d["blks_read"]
            if hits is not None and reads is not None and hits + reads > 0:
                cache = 100.0 * hits / (hits + reads)
        deadlocks = int(d["deadlocks"] or 0) if d["deadlocks"] is not None else 0
        conflicts = int(d["conflicts"] or 0) if d["conflicts"] is not None else 0

        groups = self._connection_groups(sessions)
        applications = [
            dict(
                id=group["id"],
                name=group["name"],
                connections=group["count"],
                sqlExecutionsPerSecond=metric(group["id"], None, at, "not-applicable"),
                sharePercent=group["sharePercent"],
            )
            for group in groups
        ]
        session_groups = [
            dict(id=group["id"], label=group["name"], executing=group["executing"])
            for group in groups
        ]

        if at - self.query_at >= 15000:
            try:
                rows = self.reader.query("queries")
                self.queries = [
                    dict(
                        id=str(row["sql_id"]),
                        statement="SQL " + re.sub(r"[^a-z0-9]", "", str(row["sql_id"]).lower())[-12:],
                        averageMs=round(float(row["avg_ms"]), 2) if row.get("avg_ms") is not None else None,
                        executions=(float(row["executions"]) if row.get("executions") is not None else None),
                        impact=("Alto" if (row.get("avg_ms") or 0) > 150 else "Médio" if (row.get("avg_ms") or 0) > 50 else "Baixo"),
                    )
                    for row in rows[:5]
                ]
            except Exception:
                self.queries = []
            try:
                summary = self.reader.query("summary")[0]
                calls = float(summary.get("calls") or 0)
                total_ms = float(summary.get("total_ms") or 0)
                self.response_calls = int(calls)
                self.response_ms = round(total_ms / calls, 2) if calls > 0 else None
                self.response_quality = "good" if self.response_ms is not None else "not-applicable"
            except Exception:
                self.response_calls = 0
                self.response_ms = None
                self.response_quality = "not-applicable"
            self.query_at = at

        connected = len(sessions)
        executing = sum(1 for row in sessions if row.get("state") == "active")
        users = len({row.get("usename") for row in sessions if row.get("usename")})
        iops = None
        if valid and elapsed and d.get("io_reads") is not None and d.get("io_writes") is not None:
            iops = round((d["io_reads"] + d["io_writes"]) / elapsed, 2)

        host_metrics = load_host_metrics()
        host = host_metrics.get("host") or {}
        container = (host_metrics.get("containers") or {}).get(
            self.source_info.get("sourceId"), {}
        )
        cpu = host.get("cpu_percent")
        memory = host.get("memory_percent")
        max_connections = int(database.get("max_connections") or 0)

        values = dict(
            cpu=cpu,
            memory=memory,
            connections=connected,
            executingSessions=executing,
            users=users,
            availability=None,
            response=self.response_ms,
            iops=iops,
            cache=cache,
            sql=sql_rate,
        )
        if deadlocks:
            self.alert("deadlocks", "Deadlock registrado no intervalo.", at)
        if conflicts:
            self.alert("conflicts", "Conflito de recuperação registrado no intervalo.", at)
        if cpu is not None:
            if cpu >= 95:
                self.alert("cpu", f"CPU do servidor em {cpu:.1f}% (limite crítico: 95%).", at, "critical")
            elif cpu >= 80:
                self.alert("cpu", f"CPU do servidor em {cpu:.1f}% (acima de 80%).", at)
        if memory is not None:
            if memory >= 95:
                self.alert("memory", f"Memória do servidor em {memory:.1f}% (limite crítico: 95%).", at, "critical")
            elif memory >= 90:
                self.alert("memory", f"Memória do servidor em {memory:.1f}% (acima de 90%).", at)
        if cache is not None:
            if cache < 80:
                self.alert("cache", f"Cache hit em {cache:.1f}% (abaixo de 80%).", at, "critical")
            elif cache < 90:
                self.alert("cache", f"Cache hit em {cache:.1f}% (abaixo de 90%).", at)
        if connected and max_connections:
            ratio = connected / max_connections
            if ratio >= 0.95:
                self.alert("connections", f"Conexões em {connected}/{max_connections} (>=95% do limite).", at, "critical")
            elif ratio >= 0.80:
                self.alert("connections", f"Conexões em {connected}/{max_connections} (>=80% do limite).", at)
        if self.response_ms is not None:
            if self.response_ms > 500:
                self.alert("response", f"Tempo médio SQL em {self.response_ms:.1f} ms (acima de 500 ms).", at, "critical")
            elif self.response_ms > 150:
                self.alert("response", f"Tempo médio SQL em {self.response_ms:.1f} ms (acima de 150 ms).", at)

        qualities = {
            "cpu": "good" if cpu is not None else "unavailable",
            "memory": "good" if memory is not None else "unavailable",
            "iops": "good" if iops is not None else "unavailable",
            "response": (
                "good"
                if self.response_ms is not None
                else ("not-applicable" if self.response_quality == "not-applicable" else "unavailable")
            ),
        }

        self.sample = dict(
            id=at,
            collectedAt=at,
            lastGoodAt=at,
            source="postgres",
            environment="production",
            scenario="normal",
            collector="available",
            database="online",
            health="attention" if self.alerts else "healthy",
            metrics={
                k: metric(
                    k,
                    v,
                    at,
                    qualities.get(k),
                )
                for k, v in values.items()
            },
            applications=applications,
            history=[],
            alerts=sorted(self.alerts.values(), key=lambda a: a["time"], reverse=True)[:8],
            queries=self.queries,
            sessionGroups=session_groups,
            metadata=dict(
                sampleIntervalMs=2000,
                staleAfterMs=10000,
                **self.source_info,
                attributionAvailable=True,
                collectorDurationMs=round((time.monotonic() - started) * 1000, 2),
                rateWindowMs=round(elapsed * 1000) if valid and elapsed else None,
                includesMonitor=False,
                maxConnections=max_connections,
                inRecovery=bool(database.get("in_recovery")),
                uptimeSeconds=round(float(database.get("uptime_seconds") or 0), 1),
                hostMetricsAgeMs=(
                    int(time.time() * 1000 - host_metrics["generatedAt"])
                    if host_metrics
                    else None
                ),
                containerName=container.get("container"),
                containerCpuPercent=container.get("cpu_percent"),
                containerMemoryUsedMb=(
                    round(container["memory_used_bytes"] / 1_048_576, 1)
                    if container.get("memory_used_bytes") is not None
                    else None
                ),
                responseCalls=self.response_calls,
                metricSemantics={
                    "sql": "transações concluídas/s (xact_commit + xact_rollback), não comandos SQL",
                    "cpu": "CPU do servidor (host) via Coolify Sentinel",
                    "memory": "Memória do servidor (host) via Coolify Sentinel",
                    "iops": "operações de I/O do PostgreSQL/s (pg_stat_io: reads + writes)",
                    "response": "tempo médio por execução SQL (pg_stat_statements: total_exec_time / calls); indisponível quando a extensão não existe",
                },
            ),
        )
        hist, availability, start = self.history.add(self.sample)
        self.sample["history"] = hist
        self.sample["metrics"]["availability"] = metric("availability", availability, at)
        self.sample["metadata"]["availabilitySince"] = start
        return self.sample
