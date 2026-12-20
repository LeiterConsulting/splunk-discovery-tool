"""Acceptance checks that travel with the examples. Only the standard library is used."""

import json
import unittest

from ..fixture import load_example
from ..web_traffic import BUNDLE, investigate
from . import evidence, tools
from .catalog import recipe


class RecipeTests(unittest.TestCase):
    def test_01_catalog_and_call_shapes(self):
        example = recipe(1)
        self.assertEqual(example["names"], ["splunk_run_query", "splunk_get_knowledge_objects", tools.FAILURES])
        first, second = example["pages"]
        self.assertEqual(second["request"]["params"]["cursor"], first["response"]["result"]["nextCursor"])
        catalog = {}
        for page in example["pages"]:
            self.assertEqual(page["request"]["method"], "tools/list")
            self.assertEqual(page["request"]["id"], page["response"]["id"])
            for tool in page["response"]["result"]["tools"]:
                catalog[tool["name"]] = tool["inputSchema"]
        with self.assertRaisesRegex(ValueError, "mismatched"):
            tools.list_tools(lambda request: first["response"])
        with self.assertRaisesRegex(ValueError, "repeated cursor"):
            tools.list_tools(lambda request: {"jsonrpc": "2.0", "id": request["id"],
                                              "result": {"tools": [], "nextCursor": "repeat"}})
        for number in (2, 3, 9):
            pair = recipe(number)
            params = pair["request"]["params"]
            self.assertEqual(pair["request"]["id"], pair["response"]["id"])
            self.assertEqual(set(catalog[params["name"]]["required"]), set(params["arguments"]))

    def test_02_bounded_hour(self):
        result = recipe(2)["measurement"]
        self.assertEqual((result["requests"], result["failures"], result["failure_rate_pct"]), (120, 9, 7.5))
        data = load_example(BUNDLE).inputs
        data["request"]["params"]["arguments"]["row_limit"] = 3
        with self.assertRaisesRegex(ValueError, "capped"):
            investigate("web_demo", data["events"], data["request"], data["response"])

    def test_03_saved_search_inventory(self):
        objects = recipe(3)["objects"]
        self.assertEqual(objects, [{"app": "demo", "name": name, "enabled": True}
                                   for name in ("Error watch", "Request volume")])
        report = load_example(BUNDLE).inputs["report"]
        report["finding_ledger"] *= 2
        with self.assertRaisesRegex(ValueError, "Ambiguous"):
            tools.saved_searches(report)

    def test_04_definitions_do_not_prove_usage(self):
        self.assertEqual(recipe(4), {
            "index": "web_demo", "direct": ["Error watch", "Request volume"],
            "inferred": [{"name": "Web health", "via": "Error watch"}],
        })

    def test_05_unranked_is_not_quiet(self):
        cases = recipe(5)
        windows = [case["request"]["params"]["arguments"] for case in cases]
        self.assertEqual({(q["earliest_time"], q["latest_time"]) for q in windows},
                         {("1767261600", "1767265200")})
        ranked, all_visible, named = [c["response"]["result"]["structuredContent"]["results"] for c in cases]
        self.assertEqual(all_visible, ranked + [{"index": "jobs_demo", "count": 12}])
        self.assertIn("index=_internal", windows[-1]["query"])
        self.assertEqual(named, [{"event_count": 240}])

    def test_06_unpaired_is_not_deleted(self):
        self.assertEqual(recipe(6), {"changed_spl": [["demo", "Error watch"]],
                                     "only_before": [["demo", "Request volume"]], "only_after": []})
        before = load_example(BUNDLE).inputs["report"]
        after = load_example(BUNDLE).inputs["report"]
        after["finding_ledger"].reverse()
        self.assertEqual(evidence.compare(before, after)["changed_spl"], [])
        after["discovery_step_status"]["knowledge_objects:saved_searches"]["truncated"] = True
        with self.assertRaisesRegex(ValueError, "incomplete"):
            evidence.compare(before, after)

    def test_07_output_is_text(self):
        self.assertEqual(recipe(7).count('max="6"'), 3)
        html = evidence.failure_chart([{"service": "<em>test</em>", "failures": 0}])
        self.assertIn("&lt;em&gt;test&lt;/em&gt;", html)
        self.assertIn('max="1"', html)
        for value in (True, -1, "3"):
            with self.assertRaises(ValueError):
                evidence.failure_chart([{"failures": value}])

    def test_08_read_only_module(self):
        module = recipe(8)
        self.assertEqual(module["policies"]["mode"], "read_only")
        self.assertEqual([s["block"] for s in module["workflow"]], ["impact", "summarize"])
        self.assertEqual(module["workflow"][1]["inputs"]["objects"], "$steps.objects")

    def test_09_local_tool_rejects_unknown_and_ambiguous_input(self):
        pair = recipe(9)
        self.assertEqual(pair["response"]["result"]["structuredContent"]["results"][0]["failures"], 6)
        result = recipe(2)["measurement"]
        for args in ({"service": "unknown"}, {"service": "cart", "query": "ignored"}):
            with self.assertRaises(ValueError):
                tools.handle_failures(tools.call(tools.FAILURES, args, "q"), result)
        for rows in ([], result["rows"] * 2):
            with self.assertRaises(ValueError):
                tools.handle_failures(pair["request"], {"rows": rows})

    def test_10_review_before_writing(self):
        plan = recipe(10)
        self.assertTrue(plan["preview_only"])
        brief = plan["proposed_brief"]
        scope = json.loads(plan["inspection_request"]["params"]["arguments"]["scope_json"])
        self.assertEqual(scope, {key: brief[key] for key in ("source", "time_range")})
        self.assertEqual(plan["fallback_spl"], scope["source"]["query"])
        self.assertEqual(brief["pages"][0]["panels"],
                         ["Requests", "Failures", "Failures by service", "Failure rate (%)"])
        self.assertEqual(plan["simulated_profile"]["sample"]["rows"], 3)
        self.assertNotIn("constellation_create_dashboard", json.dumps(plan))

    def test_11_context_is_allowlisted(self):
        self.assertEqual(recipe(11), {"requests": 120, "failures": 9})
        data = {"requests": 4, "failures": 1, "extra": "private", "rows": [{"service": "private"}]}
        self.assertEqual(evidence.aggregate_context(data), {"requests": 4, "failures": 1})
        for value in (True, 5, -1, "1"):
            with self.assertRaises(ValueError):
                evidence.aggregate_context({**data, "failures": value})

    def test_12_portable_card(self):
        html = recipe(12)
        self.assertIn("9 failures in 120 requests", html)
        self.assertIn("2026-01-01T11:00:00Z (exclusive)", html)
        self.assertIn("web-traffic-1", html)
        self.assertIn(recipe(7), html)
        self.assertNotIn("<script", evidence.evidence_html(recipe(2)["measurement"], "<script>"))
