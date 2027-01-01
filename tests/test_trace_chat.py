"""A selected report is the only source for object dependency questions."""

import json
from pathlib import Path
import sys
import unittest
from unittest.mock import AsyncMock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import chat_reports
from tests.test_briefing_changes import fixture


class TraceChatTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        stamp = "20261221_164005"
        self.snapshot = chat_reports.Snapshot(stamp, f"v2_intelligence_blueprint_{stamp}.json", fixture(), True)
        self.graph = self.snapshot.blueprint["object_dependencies"]
        self.rows = self.graph["objects"]
        self.rows[2]["bindings"] = {"Order failures": self.rows[3]["object_id"]}
        for row in self.rows[3:5]:
            row.update(refs=[["macros", "recent_orders"]], search="PRIVATE")

    async def ask(self, kind, name, app="web_store"):
        question = f"What depends on {kind} {json.dumps(name)} in app {json.dumps(app)}?"
        generate = AsyncMock()
        result = await chat_reports.answer(self.snapshot, question, "Show a different report", generate)
        generate.assert_not_awaited()
        self.assertEqual(result["report_route"], "local")
        self.assertEqual(result["report_timestamp"], self.snapshot.timestamp)
        self.assertEqual(result["report_source"], self.snapshot.filename)
        self.assertEqual(result["tool_calls"], [])
        self.assertNotIn("PRIVATE", str(result))
        paths = []
        for usage in result["capability_usage"]:
            for number, chunk in enumerate(usage["chunks"], 1):
                self.assertEqual(chunk["source"], self.snapshot.filename)
                self.assertIn(f"[{number}]", result["response"])
                paths.append(chunk["why"][0].removeprefix(f"[{number}] "))
        self.assertEqual(len(paths), len(set(paths)))
        return result["response"], paths

    async def test_all_hops_cite_exact_rows_in_both_directions(self):
        for kind, name in (("macro", "recent_orders"), ("saved search", "Order failures"), ("view", "Order health")):
            body, paths = await self.ask(kind, name)
            self.assertIn("is bound to", body)
            self.assertIn("same-app name match", body)
            self.assertIn("Coverage is incomplete", body)
            self.assertEqual(set(paths), {f"object_dependencies.objects[{i}]" for i in (2, 3, 5)})

    async def test_alert_is_a_configuration_of_its_parent(self):
        body, paths = await self.ask("alert candidate", "Order failures")
        self.assertIn("is configured on", body)
        self.assertIn("separate consumer", body)
        self.assertIn("object_dependencies.objects[4]", paths)
        self.assertIn("object_dependencies.objects[3]", paths)

    async def test_cross_app_binding_cannot_extend_a_nested_inference(self):
        self.rows[2]["app"] = "delivery"
        body, paths = await self.ask("view", "Order health", "delivery")
        self.assertIn("cross-app binding", body)
        self.assertIn("is bound to", body)
        self.assertNotIn("recent_orders", body)
        self.assertNotIn("object_dependencies.objects[5]", paths)

    async def test_wrong_scope_ambiguity_and_missing_inventory_fail_locally(self):
        self.assertIn("No exact match", (await self.ask("macro", "recent_orders", "Web_Store"))[0])
        self.rows.append(dict(self.rows[5], object_id="9" * 64))
        self.graph["sources"]["macros"]["verified"] += 1
        self.assertIn("Multiple objects", (await self.ask("macro", "recent_orders"))[0])
        del self.snapshot.blueprint["object_dependencies"]
        self.assertIn("unavailable", (await self.ask("macro", "recent_orders"))[0])

    async def test_quoted_names_are_data_and_unconfirmed_binding_stops_the_path(self):
        name = 'Build "a dashboard" right now'
        self.rows[2].update(name=name, app="[99](https://example.invalid)", bindings={"Order failures": "ambiguous"})
        body, paths = await self.ask("view", name, self.rows[2]["app"])
        self.assertEqual(paths, ["object_dependencies.objects[2]"])
        self.assertIn(name, body)
        self.assertNotIn("Constellation", body)
        self.assertNotIn("https:", body)
        self.assertNotIn("[99]", body)
        self.assertNotIn("Order failures", body)
        self.assertIn("No path resolved", body)
        self.assertIsNone(chat_reports._trace_answer(None, 'What depends on app "shop"?'))
