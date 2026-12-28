"""Evidence routing for operational questions in saved Chat."""
import sys
from pathlib import Path
import unittest
from unittest.mock import AsyncMock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from chat_reports import Snapshot, answer


def sample():
    indexes = {"orders": "event", "payments": "event", "gauges": "metric"}
    bounds = {"earliest_time": "100", "latest_time": "86500"}
    record = {"app": "sales", "name": "Daily", "disabled": False, "inspected": True, "refs": [["index", "orders"]]}
    objects = [dict(record, kind="saved_searches"), dict(record, kind="views", refs=[["index", "orders"],
                                                                                 ["macros", "missing"]]),
               dict(record, kind="alerts", alert_flags=dict(condition=True, threshold=False,
                                                            tracked=False, scheduled=True))]
    sources = {v["kind"]: dict(status="ok", verified=1, identity_scope="a"*64) for v in objects}
    sources["alerts"]["policy"] = "saved-search-alerts-v1"
    return Snapshot("20260401_120000", "sample.json", {
        "overview": {}, "object_dependencies": {"objects": objects, "sources": sources, "limited": False},
        "discovery_metrics": {"freshness": dict(bounds, status="measured", stale_indexes=["orders"],
                                                  active_indexes=1, checked_indexes=2)},
        "discovered_inventory": {"index_types": indexes},
        "discovery_step_status": {"analytics:recent_index_activity": {"status": "ok", "truncated": False}},
        "finding_ledger": [{"data": {"analytics_id": "recent_index_activity",
                                     "data": dict(bounds, recent_event_counts={"payments": 7})}}],
    }, True)


class SavedReview(unittest.IsolatedAsyncioTestCase):
    async def test_analyst_questions_use_report_evidence(self):
        generate = AsyncMock()
        for question, expected in [
            ("Which indexes could we retire safely?", ["No index is cleared", "1 enabled saved", "orders"]),
            ("Which dashboards depend on inactive data?", ["1 dashboard", "Daily", "direct"]),
            ("Which enabled alerts are potentially ineffective?", ["1 enabled alert", "scheduler history"]),
            ("Which applications have the greatest operational risk?", ["cannot be ranked", "sales"]),
            ("What should an administrator investigate first, and why?", ["1 enabled saved", "dispatches"]),
            ("What conclusions cannot be supported by this report?", ["cannot prove", "1 of 1 views"]),
        ]:
            result = await answer(sample(), question, "", generate)
            for text in expected:
                self.assertIn(text, result["response"])
            self.assertNotIn("gauges", result["response"])
            self.assertFalse(result["tool_calls"])
            for i, chunk in enumerate(result["capability_usage"][0]["chunks"], 1):
                self.assertEqual(chunk["source"], "sample.json")
                self.assertIn(chunk["snippet"] + f" [{i}]", result["response"])
        generate.assert_not_awaited()

    async def test_alert_execution_and_dependencies_answered_separately(self):
        generate = AsyncMock()
        reply = await answer(sample(), "Did all alerts fire and what depends on index orders?", "", generate)
        self.assertIn("static matches", reply["response"])
        self.assertIn("sales/Daily", reply["response"])
        self.assertIn("trigger history", reply["response"])
        self.assertIn("cannot establish execution", reply["response"])
        generate.assert_not_awaited()

    async def test_missing_or_untrusted_evidence(self):
        s = sample()
        graph = s.blueprint["object_dependencies"]
        graph["objects"][1]["name"] = "[open](https://invalid.example)"
        reply = await answer(s, "Which dashboards rely on quiet indexes?", "", AsyncMock())
        self.assertNotIn("https", reply["response"])
        graph["sources"]["views"]["status"] = "limited"
        reply = await answer(s, "Which dashboards rely on quiet indexes?", "", AsyncMock())
        self.assertIn("unverified", reply["response"])
        s.blueprint["discovery_metrics"]["freshness"]["checked_indexes"] = 3
        reply = await answer(s, "Which indexes are safe to remove?", "", AsyncMock())
        self.assertIn("unverified", reply["response"])
        self.assertNotIn("Visible matches", reply["response"])
