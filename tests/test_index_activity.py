"""Index type, activity, and lookup-file scope must survive a saved report."""
from pathlib import Path
import sys
import unittest
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from discovery.companion_objects import inventory
from discovery.engine import DiscoveryEngine, RECENT_METRIC_ACTIVITY_QUERY, RECENT_INDEX_ACTIVITY_QUERY, StepOutcome
from discovery.v2_pipeline import DiscoveryV2Pipeline
from discovery_dependencies import TOOL
from workbench.environment import activity, inspect_report, relationships
from workbench.modules import quiet_assessment, quiet_consumers
from discovery.index_activity import event_counts
from chat_reports import _freshness_evidence
from environment_memory.record import empty_record, merge_observation, observation_from_blueprint


class InventoryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        fields = ["schema_version", "offset", "kind"]
        schema = {"required": fields, "properties": dict.fromkeys(fields, {"type": "string"})}
        self.engine = DiscoveryEngine("https://lab.test/mcp", "fixture", None, verify_ssl=True,
                                      available_tools=[TOOL, "splunk_get_user_info"], tool_schemas={TOOL: schema})

    async def read(self, kind, standard, expanded, principal="analyst"):
        page = {"schema_version": "1", "principal": principal, "kind": kind, "offset": 0,
                "total": len(expanded), "results": expanded}
        self.engine._cached_mcp_call = AsyncMock(return_value=page)
        outcome = StepOutcome(name=kind, status="ok", rows=standard)
        self.engine._step_status[kind] = {}
        return await inventory(self.engine, kind, outcome, "analyst")

    async def test_live_picker_needs_confirmed_enabled_event_indexes(self):
        self.engine._step_status["indexes"] = {}
        rows = [
            {"name": "disabled", "datatype": "event", "disabled": "1"},
            {"name": "metric", "datatype": "metric", "disabled": "0"},
            {"name": "unknown", "disabled": "0"},
            {"name": "missing_flag", "datatype": "event"},
            {"title": "_internal", "datatype": "event", "disabled": False},
        ]
        self.engine._refresh_available_tools = AsyncMock()
        self.engine._fetch_spec = AsyncMock(side_effect=[
            StepOutcome("indexes", "ok", rows), StepOutcome("users", "ok", [{"name": "analyst"}]),
            StepOutcome("indexes", "error"),
        ])
        with patch("discovery.companion_objects.collect", return_value={}) as collect:
            self.assertEqual(await self.engine.event_index_choices(), ["_internal"])
            collect.assert_awaited_once_with(self.engine, kinds=("indexes",), principal="analyst")
            with self.assertRaises(ValueError):
                await self.engine.event_index_choices()

    async def test_omitted_metric_added_and_untyped_preserved(self):
        metadata = [{"name": name, "datatype": kind, "disabled": False, "totalEventCount": count}
                    for name, kind, count in [("e", "event", 4), ("m", "metric", None), ("x", "unknown", None)]]
        standard = [{"title": "e", "disabled": "0", "currentDBSizeMB": 42}]
        rows = await self.read("indexes", standard, metadata)
        self.assertEqual([r["datatype"] for r in rows], ["event", "metric", "unknown"])
        self.assertEqual(rows[0]["currentDBSizeMB"], 42)
        self.assertNotIn("totalEventCount", rows[1])
        for expanded in (metadata[1:], [*metadata, metadata[0]], [dict(metadata[0], disabled=True)],
                         [dict(metadata[0], datatype="not_a_type")], [dict(metadata[0], extra="private")]):
            result = await self.read("indexes", standard, expanded)
            self.assertEqual([r["datatype"] for r in result], ["unknown"])
        other = await self.read("indexes", standard, metadata, "another")
        self.assertEqual(other[0]["datatype"], "unknown")

    async def test_lookup_files_are_never_matched_by_name_alone(self):
        standard = [{"name": "rates.csv", "app": "eai:appName"}]
        rows = [{"name": "rates.csv", "app": app, "key": f"{i:064x}"} for i, app in enumerate(["a", "b", "a"])]
        files = await self.read("lookup_files", standard, rows)
        self.assertEqual([x["app"] for x in files], ["a", "b", "a"])
        self.assertFalse(any("key" in x or "object_id" in x for x in files))
        objects = self.engine.dependency_inventory["lookups"]["objects"]
        self.assertEqual(len({o["object_id"] for o in objects}), 3)
        self.assertFalse(any("key" in o for o in objects))
        for bad in [[], [rows[0], rows[0]], [dict(rows[0], app="eai:appName")]]:
            files = await self.read("lookup_files", standard, bad)
            self.assertEqual(files[0]["app"], "(unassigned)")
        standard[0]["app"] = "other"
        self.assertEqual(await self.read("lookup_files", standard, rows), standard)
        self.assertEqual(self.engine._step_status["lookup_files"]["metadata"], "inconsistent")

    def test_newly_scoped_lookup_file_cannot_change_a_search_reference(self):
        view = {"name": "orders", "app": "shop", "kind": "views", "refs": [["lookups", "rates.csv"]],
                "disabled": False, "inspected": True}
        lookup = dict(view, name="rates.csv", kind="lookups", refs=[], inspected=False)
        before = relationships({"objects": [view], "limited": False})[0][0]
        after = relationships({"objects": [view, lookup], "limited": False})[0][0]
        self.assertEqual(before, after)
        self.assertIn("lookups · rates.csv", after["gaps"])

    def test_legacy_field_label_and_untyped_negative_do_not_survive_projection(self):
        graph = {"limited": False, "objects": [{"kind": "lookups", "name": "a.csv", "app": "eai:appName",
                                               "inspected": False, "refs": [], "disabled": None}]}
        bp = {"object_dependencies": graph, "finding_ledger": [{"kind": "index", "data": {"name": "m"}}],
              "discovery_step_status": {"analytics:recent_index_activity": {"status": "ok"}},
              "discovery_metrics": {"freshness": {"status": "measured", "stale_indexes": ["m"]}}}
        self.assertEqual(inspect_report(bp)["apps"], ["(unassigned)"])
        self.assertEqual(inspect_report(bp)["coverage"]["lookups"]["scoped"], 0)
        self.assertEqual(graph["objects"][0]["app"], "eai:appName")
        self.assertNotIn("m", activity(bp)["indexes"])
        self.assertIn("unverified", _freshness_evidence(bp)[1])


class ActivityTests(unittest.IsolatedAsyncioTestCase):
    async def test_adapt_search_plan_only_on_a_complete_metric_only_catalog(self):
        for limited, expected in [(False, 1), (True, 3)]:
            engine = DiscoveryEngine("https://lab.test/mcp", "fixture", None)
            engine._inventory = {"indexes": [{"name":"throughput", "datatype":"metric", "disabled":False}]}
            engine._step_status["indexes"] = {"status":"ok", "truncated":limited}
            requests = []

            async def fetch(name, tool, args, **kwargs):
                requests.append(args["query"])
                return StepOutcome(name, "ok", [], {"results":[]})

            with patch.object(engine, "_fetch", fetch):
                await engine._run_advanced_analytics()
            self.assertEqual(len(requests),expected)
            self.assertIn(RECENT_METRIC_ACTIVITY_QUERY, requests)
            self.assertEqual(engine._freshness["status"],"unknown" if limited else "not_applicable")
            await engine.aclose()

    def test_a_daily_trend_needs_seven_complete_unambiguous_buckets(self):
        rows = [{"_time": str(1700000000+i*86400), "count":"3"} for i in range(7)]
        test = DiscoveryEngine._complete_trend
        self.assertTrue(test(StepOutcome("trend","ok",rows[::-1])))
        for bad in (rows[:6],rows[1:]+[rows[1]],rows[:6]+[dict(rows[6],count="-1")]):
            self.assertFalse(test(StepOutcome("trend","ok",bad)))
        for key in ("warnings","partial","preview","truncated"):
            self.assertFalse(test(StepOutcome("trend","ok",rows,{key:True})))

    async def run_report(self, metric_response=None, event_response=None):
        e = DiscoveryEngine("https://lab.test/mcp", "fixture", None)
        rows = [{"name": n, "datatype": t, "totalEventCount": count, "disabled": n == "disabled"}
                for n, t, count in [("a", "event", 10), ("q", "event", 20), ("z", "event", 0),
                                    ("m", "metric", 100), ("p", "metric", 0), ("disabled", "metric", 0),
                                    ("missing", "event", None), ("x", "unknown", 100)]]
        e._inventory = {"indexes": rows}
        queries = {}

        async def fetch(name, tool, args, **kwargs):
            query = args["query"]
            queries[query] = (int(args["earliest_time"]), int(args["latest_time"])) if "recent" in name else None
            if query == RECENT_METRIC_ACTIVITY_QUERY:
                response = metric_response if metric_response is not None else {"results": [{"index": "m", "points": "8"}]}
            elif query == RECENT_INDEX_ACTIVITY_QUERY:
                response = event_response if event_response is not None else {"results": [{"index": "a", "count": "3"}]}
            else:
                response = {"results": []}
            e._step_status[name] = {"status": "ok", "truncated": False}
            return StepOutcome(name=name, status="ok", response=response, rows=response.get("results", []))

        e._fetch = fetch
        with patch("discovery.engine.time.time", return_value=1800000000):
            analytics = await e._run_advanced_analytics()
        self.assertEqual(queries[RECENT_INDEX_ACTIVITY_QUERY], (1799913000, 1799999400))
        self.assertEqual(queries[RECENT_INDEX_ACTIVITY_QUERY], queries[RECENT_METRIC_ACTIVITY_QUERY])
        self.assertEqual(await e._analyze_index_findings(rows[4]), [])
        return {"generated_at": "2026-12-19T12:00:00Z",
                "discovered_inventory": DiscoveryV2Pipeline._build_inventory([{"kind": "index", "data": r} for r in rows]),
                "discovery_step_status": e.get_step_status(), "discovery_metrics": e.get_discovery_metrics(),
                "finding_ledger": [{"kind": "analytics", "data": x} for x in analytics]}

    async def test_distinct_units_and_event_only_recommendations(self):
        bp = await self.run_report()
        result = activity(bp)
        self.assertEqual(result["totals"], dict(active=1, quiet=1, empty=1, metric_active=1, metric_no_points=1))
        self.assertEqual(event_counts(bp, 3, 1), {"a": 3, "q": 0, "z": 0})
        self.assertIn("1 of 2 enabled metric indexes", _freshness_evidence(bp)[1])
        for n, count in (("m", 8), ("p", 0)):
            row = result["indexes"][n]
            self.assertEqual(row["points"], count)
            self.assertNotIn("events", row)
            self.assertFalse(quiet_consumers({}, [row]))
            self.assertIsNone(quiet_assessment(row, [])["matches"])
        record = empty_record()
        merge_observation(record, observation_from_blueprint(bp, "example"), quiet_hours=24)
        self.assertEqual(record["entities"]["index"]["m"]["metric_points_24h"], 8)
        self.assertEqual(record["entities"]["index"]["m"]["status"], "active")
        self.assertNotIn(record["entities"]["index"]["p"]["status"], ("idle", "quiet"))

    async def test_invalid_or_incomplete_reply_does_not_establish_absence(self):
        for reply in ({}, {"results": [], "total_rows": 1}, {"results": [], "truncated": True},
                      {"results": [], "messages": ["partial"]}, {"results": [{"index": "m", "points": -1}]},
                      {"results": [{"index": "m", "points": 3}] * 2}):
            with self.subTest(reply=reply):
                bp = await self.run_report(metric_response=reply)
                self.assertEqual(activity(bp)["indexes"]["p"], {"state": "metric_unknown", "points": None})
                self.assertTrue(activity(bp)["measured"])
        bp = await self.run_report(event_response={"results": [], "truncated": True})
        self.assertEqual(activity(bp)["totals"], {"metric_active": 1, "metric_no_points": 1})
