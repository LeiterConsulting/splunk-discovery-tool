"""A gateway listing is not a portable definition of a Splunk alert."""
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import AsyncMock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from chat_comparison import answer as compare_reports
from chat_reports import answer, Snapshot
from discovery import alerts
from discovery.companion_objects import alert_inventory
from discovery.context_manager import DiscoveryContextManager
from discovery.engine import DiscoveryEngine, EnvironmentOverview, StepOutcome
from discovery_dependencies import TOOL
from workbench.comparison import compare_graphs
from workbench.environment import capture, inspect_report


def saved(n, **flags):
    return {"key": f"{n:064x}", "app": "ops", "name": f"report{n}",
            "state": "inspected", "refs": [["index", "events"]], "disabled": False,
            "alert_flags": {"tracked": False, "threshold": False, "condition": False, "scheduled": False, **flags}}


def engine():
    fields = ["schema_version", "offset", "kind"]
    schema = {"required": fields, "properties": dict.fromkeys(fields, {"type": "string"})}
    e = DiscoveryEngine("https://lab.test/mcp", "fixture", None, verify_ssl=True,
                        available_tools=[TOOL, "splunk_get_user_info"], tool_schemas={TOOL: schema})
    e.environment_overview = EnvironmentOverview(1, 1, authenticated_user="alex")
    e._step_status = {"knowledge_objects:saved_searches": {"status": "ok", "truncated": False},
                      "knowledge_objects:alerts": {"status": "ok"}}
    return e


def wire(rows, **kwargs):
    return dict({"schema_version": "1", "principal": "alex", "kind": "saved_search_details",
                 "offset": 0, "total": len(rows), "results": rows}, **kwargs)


def raw(rows):
    return [{"name": item["name"], "app": item["app"], "search": "index=events | stats count",
             "ko_type": "saved_searches", "disabled": int(item["disabled"])} for item in rows]


async def collect(rows, legacy, **updates):
    e = engine()
    e._inventory["saved_searches"] = raw(rows)
    e._step_status["knowledge_objects:saved_searches"]["rows"] = len(rows)
    e._cached_mcp_call = AsyncMock(return_value=wire(rows, **updates))
    standard = StepOutcome(name="knowledge_objects:alerts", status="ok", rows=legacy)
    candidates = await alert_inventory(e, standard)
    return e, candidates


def report(e, candidates):
    rows = [*e._inventory["saved_searches"], *(dict(row, ko_type="alerts") for row in candidates)]
    objects = [{"kind": "knowledge_object", "data": row} for row in rows]
    graph = capture(objects, dependencies=e.dependency_inventory, alerts_complete=True, saved_complete=True)
    e._update_knowledge_object_counts()
    return {"object_dependencies": graph, "overview": vars(e.environment_overview),
            "discovery_step_status": e.get_step_status()}


class AlertTests(unittest.IsolatedAsyncioTestCase):
    async def test_different_gateway_filters_produce_same_candidates_and_no_raw_data(self):
        rows = [saved(1, scheduled=True), saved(2, tracked=True), saved(3, condition=True, scheduled=True),
                dict(saved(4, threshold=True, scheduled=True), disabled=True)]
        snapshots = []
        for listing in (raw(rows[:1]), raw(rows[1:]), []):
            e, candidates = await collect(rows, listing)
            self.assertEqual([r["name"] for r in candidates], ["report2", "report3", "report4"])
            bp = report(e, candidates)
            counts = alerts.summary(bp["object_dependencies"])
            self.assertEqual(counts, {"total": 3, "enabled": 2, "disabled": 1, "scheduled": 2, "enabled_scheduled": 1})
            self.assertEqual(bp["overview"]["knowledge_object_counts"]["alerts"], 3)
            self.assertEqual(bp["overview"]["total_knowledge_objects"], 4)
            self.assertEqual(inspect_report(bp)["coverage"]["alerts"]["standard"], len(listing))
            for sensitive in ("index=events", "alex", rows[0]["key"]):
                self.assertNotIn(sensitive, json.dumps(bp["object_dependencies"]))
            self.assertNotIn("object_id", json.dumps(candidates))
            snapshots.append(bp["object_dependencies"])
        for graph in snapshots:
            diff = compare_graphs(snapshots[0], graph)
            self.assertEqual(diff["counts"], {"same": 7})
            self.assertEqual(diff["omitted"], [0, 0])

    async def test_empty_is_measured_only_after_verified_page(self):
        e, candidates = await collect([saved(1, scheduled=True)], [{"name": "ordinary"}])
        bp = report(e, candidates)
        self.assertEqual(inspect_report(bp)["coverage"]["alerts"]["candidates"]["total"], 0)
        for replacement in ({"principal": "blair"}, {"total": 2}, {"offset": 100}, {"kind": "saved_searches"}):
            e, candidates = await collect([saved(1)], [], **replacement)
            self.assertIsNone(candidates)
            self.assertEqual(e.dependency_inventory, {})
        for flags in ({"scheduled": True}, dict(saved(1)["alert_flags"], tracked="false"),
                      dict(saved(1)["alert_flags"], unknown=False)):
            e, candidates = await collect([dict(saved(1), alert_flags=flags)], [])
            self.assertIsNone(candidates)

    async def test_private_twins_preserve_parent_keys_and_disagreement_rejects_page(self):
        rows = [saved(1, tracked=True), dict(saved(2, threshold=True), name="report1")]
        e, candidates = await collect(rows, [])
        graph = report(e, candidates)["object_dependencies"]
        self.assertEqual(len({o["object_id"] for o in graph["objects"]}), 4)
        e = engine()
        e._inventory["saved_searches"] = [dict(raw(rows)[0], disabled=True)]
        e._cached_mcp_call = AsyncMock(return_value=wire(rows))
        self.assertIsNone(await alert_inventory(e, StepOutcome(name="knowledge_objects:alerts", status="ok")))
        self.assertEqual(e._step_status["knowledge_objects:alerts"]["metadata"], "inconsistent")
        self.assertEqual(e.dependency_inventory, {})

    async def test_alert_firings_require_separate_history_even_on_followup(self):
        e, candidates = await collect([saved(1, threshold=True)], [])
        later = Snapshot("20260102_000000", "new.json", report(e, candidates), False)
        generate = AsyncMock()
        for question, prior in [("Suggest how to check alert activity", ""),
                                ("Recommend a check for these alerts", ""),
                                ("Did those alerts all fire?", ""),
                                ("Did they trigger?", "Count the scheduled alerts")]:
            result = await answer(later, question, prior, generate)
            self.assertIn("1 alert candidate", result["response"])
            self.assertIn("last 24 hours", result["response"])
            self.assertIn("remains unknown", result["response"])
            self.assertEqual(result["capability_usage"][0]["chunks"][0]["source"], "new.json")
        generate.assert_not_awaited()

    async def test_legacy_comparison_excludes_aliases_and_chat_quotes_report(self):
        e, candidates = await collect([saved(1, threshold=True)], [])
        bp = report(e, candidates)
        graph = bp["object_dependencies"]
        old = copy.deepcopy(bp)
        del old["object_dependencies"]["sources"]["alerts"]["policy"]
        diff = compare_graphs(old["object_dependencies"], graph)
        self.assertTrue(diff["different_alert_basis"])
        self.assertEqual(diff["omitted"], [1, 1])
        self.assertEqual(diff["counts"], {"same": 1})
        changed = copy.deepcopy(graph)
        next(o for o in changed["objects"] if o["kind"] == "alerts")["alert_flags"]["scheduled"] = True
        self.assertEqual(compare_graphs(graph, changed)["items"][0]["fields"], ["alert_flags"])
        prior = Snapshot("20260101_000000", "old.json", old, False)
        later = Snapshot("20260102_000000", "new.json", bp, False)
        result = compare_reports(later, prior, "Compare alert coverage")
        self.assertIn("different alert selection", result["response"])
        self.assertIn("unverified", result["response"])
        self.assertEqual([c["source"] for c in result["capability_usage"][0]["chunks"]], ["old.json", "new.json"])
        generate = AsyncMock()
        result = await answer(later, "How many alerts are scheduled?", "", generate)
        self.assertIn("0 scheduled", result["response"])
        self.assertEqual(result["capability_usage"][0]["chunks"][0]["source"], "new.json")
        generate.assert_not_awaited()
        context = DiscoveryContextManager()
        context._discovery_data = dict(bp, finding_ledger=[{"data": {"name": "fraud", "ko_type": "saved_searches"}}])
        self.assertEqual([row["name"] for row in context._get_alert_context()], ["report1"])
