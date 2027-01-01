"""Exercise app and server receipts through the same MCP boundary as a discovery."""
import json
import unittest
from unittest.mock import AsyncMock

from tests.test_discovery_pipeline import FakeSplunkMCP, make_engine, text_content
from discovery.briefing_changes import compare_environment
from discovery.engine import DiscoveryEngine


INFO = "splunk_get_info"
APPS = "splunk_get_knowledge_objects"
SERVER = {"version": "10.2.1", "build": "abcdef"}
APP = {"name": "sample", "version": "1.2", "visible": "1"}


def counted(rows):
    return {"results": rows, "total_rows": len(rows), "truncated": False}


class MetadataTests(unittest.IsolatedAsyncioTestCase):
    async def fetch(self, result, name="installed_apps", *, outer=None, schema=None):
        engine = DiscoveryEngine("https://example.test/mcp", "test", None,
                                 available_tools=[INFO, APPS], tool_schemas={APPS: schema})
        engine._rpc_request = AsyncMock(return_value={"result": result, **(outer or {})})
        await engine._fetch_spec(name)
        await engine._fetch_spec(name)
        self.assertEqual(engine._rpc_request.await_count, 1)
        return engine.get_step_status()[name]

    async def test_matching_text_and_structured_or_single_payload(self):
        for name, row in (("installed_apps", APP), ("platform_info", SERVER)):
            data = counted([row])
            for result in (text_content(data), {"structuredContent": data},
                           dict(text_content(data), structuredContent=data)):
                step = await self.fetch(result, name)
                self.assertIs(step["rows_confirmed"], True)
                self.assertEqual(step["confirmation"], "total_rows_and_truncated")
                self.assertEqual(step["total_rows"], 1)
        explicit = await self.fetch(text_content({"complete": True, "results": [APP]}))
        self.assertEqual(explicit["confirmation"], "complete")
        self.assertTrue((await self.fetch(text_content(counted([]))))["rows_confirmed"])

    async def test_reject_missing_counts_contradictions_and_malformed_identities(self):
        good = counted([APP])
        for data in [
            {"results": [APP]}, {"results": [APP], "total_rows": 1},
            {"results": [APP], "truncated": False}, {"results": [dict(APP, total_rows=1, truncated=False)]},
            dict(good, complete=False), dict(good, truncated=True), dict(good, truncated=0),
            dict(good, warnings=["partial"]), dict(good, total_rows=2), dict(good, total_rows=True),
            dict(good, total_rows="1"), dict(good, partial=True), dict(good, offset=10),
            counted([APP, None]), counted([{}]), counted([{"name": 12}]),
            counted([APP, {"name": "SAMPLE"}]), counted([dict(APP, title="different")]),
            counted([dict(APP, content={"title": "different"})]),
            counted([dict(APP, content={"title": "two"}), {"name": "two", "content": {"title": "sample"}}]),
        ]:
            with self.subTest(data=data):
                step = await self.fetch({"structuredContent": data})
                self.assertIs(step["rows_confirmed"], False)
                self.assertNotIn("confirmation", step)

    async def test_mixed_or_partial_layers_do_not_confirm_a_listing(self):
        data = counted([APP])
        valid = {"structuredContent": data}
        for override in (dict(partial=True), dict(messages=["incomplete"]), dict(complete=False)):
            self.assertFalse((await self.fetch(valid, outer=override))["rows_confirmed"])
            self.assertFalse((await self.fetch({**valid, **override}))["rows_confirmed"])
        for contents in (text_content(dict(data, total_rows=True)), text_content(counted([])),
                         {"content": [{"text": "unparsed"}]}, {"content": text_content(data)["content"] * 2}):
            self.assertFalse((await self.fetch({**valid, **contents}))["rows_confirmed"])

    async def test_platform_must_have_one_server_record(self):
        for rows in ([], [SERVER, SERVER], [{"version": "10.1"}], [{"build": "abc"}]):
            self.assertFalse((await self.fetch(text_content(counted(rows)), "platform_info"))["rows_confirmed"])

    async def test_adapted_selector_and_actual_bound(self):
        for props, ok in [
            ({"object_type": {}, "count": {"type": "integer", "maximum": 2}}, True),
            ({"type": {}, "limit": {"type": "integer", "maximum": 1}}, False),
            ({"type": {}}, False), ({"row_limit": {}}, False),
        ]:
            step = await self.fetch(text_content(counted([APP])), schema={"properties": props})
            self.assertIs(step["rows_confirmed"], ok)

    async def test_no_count_only_confirmation_for_search_or_other_inventories(self):
        for tool, args in [("splunk_run_query", {"query": "example"}), (APPS, {"type": "views"}),
                           ("splunk_get_indexes", {})]:
            engine = DiscoveryEngine("https://example.test/mcp", "test", None, available_tools=[tool])
            engine._rpc_request = AsyncMock(return_value={"result": text_content(counted([APP]))})
            await engine._fetch("example", tool, args)
            self.assertFalse(engine.get_step_status()["example"]["rows_confirmed"])

    async def test_serialize_and_compare_collector_receipts(self):
        class Gateway(FakeSplunkMCP):
            def tool_result(self, name, args):
                if name == INFO or (name == APPS and args.get("type") == "apps"):
                    row = dict(SERVER if name == INFO else APP, version=self.version)
                    data = counted([row])
                    return dict(text_content(data), structuredContent=data)
                return super().tool_result(name, args)

        async def report(version):
            engine = make_engine(Gateway(version=version))
            try:
                overview = await engine.get_quick_overview()
                return json.loads(json.dumps(dict(overview=vars(overview), environment_profile=engine.get_environment_profile(),
                                                  discovery_step_status=engine.get_step_status())))
            finally:
                await engine.aclose()

        a, b = await report("10.1.0"), await report("10.2.0")
        self.assertTrue(b["environment_profile"]["installed_apps"]["rows_confirmed"])
        for group in compare_environment(a, b)["groups"][:2]:
            self.assertEqual(group["counts"]["changed"], 1)
        for key in ("installed_apps", "platform_info"):
            a["discovery_step_status"][key]["total_rows"] = 2
        for group in compare_environment(a, b)["groups"][:2]:
            self.assertTrue(group["reason"])
            self.assertFalse(group["rows"])
        for key in ("installed_apps", "platform_info"):
            step = a["discovery_step_status"][key]
            step.update(total_rows=step["rows"], rows_confirmed=False)
        for group in compare_environment(a, b)["groups"][:2]:
            self.assertIn("unconfirmed", group["reason"])
            self.assertFalse(group["rows"])
