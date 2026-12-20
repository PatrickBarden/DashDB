import os
import tempfile
import time
import unittest

from collector import History
from postgres_collector import (
    PostgresCollector,
    empty_sample,
    safe_group_id,
)


class FakePostgresReader:
    def __init__(self):
        self.database = {
            "xact_commit": 100,
            "xact_rollback": 2,
            "blks_hit": 900,
            "blks_read": 100,
            "deadlocks": 0,
            "conflicts": 0,
        }
        self.activity = [
            {"pid": 10, "usename": "authenticator", "application_name": "supabase", "state": "active"},
            {"pid": 11, "usename": "authenticator", "application_name": "supabase", "state": "idle"},
            {"pid": 12, "usename": "postgres", "application_name": "psql", "state": "idle"},
        ]
        self.close_calls = 0
        self.fail = False

    def close(self):
        self.close_calls += 1

    def query(self, name):
        if self.fail:
            raise ConnectionError("database down")
        if name == "database":
            return [dict(self.database)]
        if name == "activity":
            return list(self.activity)
        if name == "queries":
            raise RuntimeError("pg_stat_statements not installed")
        raise AssertionError("unexpected query " + name)


class PostgresCollectorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.history = History(os.path.join(self.temp.name, "history.sqlite"))
        self.reader = FakePostgresReader()
        self.collector = PostgresCollector(
            self.reader,
            self.history,
            {"sourceId": "vision", "host": "Contabo", "database": "postgres"},
            rate_window_seconds=0.05,
        )

    def tearDown(self):
        self.history.close()
        self.temp.cleanup()

    def test_first_sample_uses_null_for_unproven_rates(self):
        sample = self.collector.collect()
        self.assertEqual(sample["source"], "postgres")
        self.assertEqual(sample["collector"], "available")
        self.assertEqual(sample["database"], "online")
        self.assertEqual(sample["metrics"]["connections"]["value"], 3)
        self.assertEqual(sample["metrics"]["executingSessions"]["value"], 1)
        self.assertEqual(sample["metrics"]["users"]["value"], 2)
        self.assertIsNone(sample["metrics"]["sql"]["value"])
        self.assertIsNone(sample["metrics"]["cache"]["value"])
        self.assertEqual(sample["metrics"]["cpu"]["quality"], "not-applicable")
        self.assertEqual(sample["metrics"]["iops"]["quality"], "not-applicable")
        self.assertEqual(sample["metrics"]["availability"]["value"], 100.0)
        self.assertEqual({a["id"] for a in sample["applications"]}, {"supabase", "psql"})
        self.assertEqual(len(sample["sessionGroups"]), 2)
        self.assertEqual(sample["metadata"]["sourceId"], "vision")

    def test_deltas_produce_sql_rate_and_cache_and_deadlock_alert(self):
        self.collector.collect()
        time.sleep(0.08)
        self.reader.database = {
            "xact_commit": 120,
            "xact_rollback": 3,
            "blks_hit": 980,
            "blks_read": 120,
            "deadlocks": 1,
            "conflicts": 0,
        }
        sample = self.collector.collect()
        self.assertIsNotNone(sample["metrics"]["sql"]["value"])
        self.assertGreater(sample["metrics"]["sql"]["value"], 0)
        self.assertGreaterEqual(sample["metrics"]["cache"]["value"], 80)
        self.assertEqual(sample["health"], "attention")
        self.assertTrue(any(a["id"].startswith("deadlocks-") for a in sample["alerts"]))

    def test_connection_failure_keeps_history_and_marks_unavailable(self):
        self.collector.collect()
        self.reader.fail = True
        sample = self.collector.collect()
        self.assertEqual(sample["collector"], "unavailable")
        self.assertEqual(sample["database"], "unknown")
        self.assertGreater(self.reader.close_calls, 0)
        self.assertTrue(sample["history"])
        self.assertEqual(sample["alerts"][0]["id"], "collector-unavailable")

    def test_empty_sample_is_postgres(self):
        sample = empty_sample(source_info={"sourceId": "vision"})
        self.assertEqual(sample["source"], "postgres")
        self.assertEqual(sample["metrics"]["cpu"]["quality"], "unavailable")
        self.assertEqual(sample["metadata"]["sourceId"], "vision")

    def test_group_ids_are_safe(self):
        self.assertEqual(safe_group_id("PostgREST 12"), "postgrest_12")
        self.assertEqual(safe_group_id(""), "outros")


if __name__ == "__main__":
    unittest.main()
