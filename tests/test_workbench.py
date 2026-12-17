import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import web_app
from workbench.environment import activity, capture, environment, inspect_report, references

NAME = "v2_intelligence_blueprint_20261217_125959.json"
URL = "/api/modules/workbench"


def ko(name, kind="saved_searches", app="orders", **fields):
    return {"kind": "knowledge_object", "data": {"name": name, "app": app, "ko_type": kind, **fields}}


def fixture():
    return {"generated_at": "2026-12-17T12:59:59",
            "discovery_step_status": {"analytics:recent_index_activity": {"status": "ok"},
                                      "knowledge_objects:saved_searches": {"status": "ok"}},
            "discovery_metrics": {"freshness": {"status": "measured", "stale_indexes": ["billing"]}},
            "object_dependencies": capture([ko("base", "macros", definition="index=billing"),
                                             ko("trend", "views", **{"eai:data": "<query>`base`</query>"}),
                                             ko("orders", search="index=orders sourcetype=log"),
                                             ko("other", app="outside", search="`base` index=$x$")]),
            "finding_ledger": [{"kind": "analytics", "data": {"analytics_id": "recent_index_activity",
                                                             "data": {"recent_event_counts": {"orders": 42}}}}]}


class EnvironmentTests(unittest.TestCase):
    def test_only_literal_evidence_and_scoped_traversal(self):
        self.assertEqual(list(references('NOT index=a index!=b | eval note="index=c"')), [])
        self.assertEqual(list(references('index="orders"')), [("index", "orders")])
        rows = inspect_report(fixture())["objects"]
        self.assertEqual(rows[1]["via"], {"billing": "base"})
        self.assertTrue(rows[3]["gaps"])
        self.assertFalse(rows[3]["via"])
        self.assertEqual(rows[2]["sources"], ["sourcetype=log"])

    def test_capture_before_ledger_sampling_and_truncation(self):
        rows = [ko(str(i), search="index=a") for i in range(201)]
        graph = capture(rows)
        self.assertEqual(len(graph["objects"]), 201)
        self.assertNotIn("index=a", json.dumps(graph))
        legacy = {"finding_ledger": rows[:200], "finding_ledger_summary": {"knowledge_object": {"truncated": True}}}
        self.assertIn("sample", inspect_report(legacy)["warnings"][0])

    def test_incomplete_activity_is_unknown(self):
        report = fixture()
        self.assertEqual(activity(report)["totals"], {"active": 1, "quiet": 1})
        report["discovery_step_status"]["analytics:recent_index_activity"]["truncated"] = True
        self.assertEqual(activity(report)["indexes"], {})

    def test_history_is_bounded_and_skips_corrupt_reports(self):
        with tempfile.TemporaryDirectory() as d:
            for i in range(14):
                Path(d, NAME.replace("125959", f"1200{i:02d}")).write_text(json.dumps(fixture()))
            Path(d, NAME).write_text("corrupt")
            data = environment(Path(d))
            self.assertEqual(len(data["history"]), 11)
            self.assertIn("120013", data["history"][0]["report"])
            self.assertIn("Skipped", data["warnings"][0])


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(temp.name)
        self.manager = web_app.ConfigManager()
        self.manager.save_mcp_config("one", "https://one.test/services/mcp", "fixture", True, activate=True)
        self.enterContext(patch.multiple(web_app, config_manager=self.manager, security_manager=web_app.SecurityManager("security.db")))
        self.client = TestClient(web_app.app)
        self.addCleanup(self.client.close)
        self.scope = web_app._mcp_workspace(self.manager.get())["scope_key"]
        self.headers = {"X-Discovery-Workspace": self.scope}
        self.path = web_app._discovery_scope_output_dir(self.scope) / NAME
        self.path.parent.mkdir(exist_ok=True, parents=True)
        self.path.write_text(json.dumps(fixture()))

    def test_require_workspace_and_never_read_global(self):
        self.assertEqual(self.client.get(URL).status_code, 409)
        self.assertEqual(self.client.get(URL, headers={"X-Discovery-Workspace": "other"}).status_code, 409)
        result = self.client.get(URL, headers=self.headers)
        self.assertIn("no-store", result.headers["cache-control"])
        self.assertEqual(len(result.json()["objects"]), 4)
        self.path.rename(Path("output") / NAME)
        self.assertFalse(self.client.get(URL, headers=self.headers).json()["history"])

    def test_private_history_and_concurrent_update(self):
        payload = {"index": "billing", "report": NAME, "note": "private evidence"}
        url = URL + "/cases"
        def post(body, suffix=""):
            return self.client.post(url + suffix, json=body, headers=self.headers)
        self.assertEqual(post(dict(payload, report="stale")).status_code, 409)
        item = post(payload).json()["cases"][0]
        self.assertEqual(item["timeline"][0]["activity"]["state"], "quiet")
        self.assertNotIn(b"private evidence", next(Path("output/workbench").glob("*.enc")).read_bytes())
        self.assertEqual(self.client.get(url, headers=self.headers).json()["cases"], [item])
        with patch.object(web_app, "owner_key", return_value="different"):
            self.assertFalse(self.client.get(url, headers=self.headers).json()["cases"])
        record = dict(payload, id=item["id"], revision=1)
        self.assertEqual(post(record).status_code, 200)
        self.assertEqual(post(record).status_code, 409)
        self.assertTrue(post({"revision": 2}, "/" + item["id"] + "/close").json()["cases"][0]["closed"])
        self.assertEqual(post(dict(record, revision=3)).status_code, 409)
        self.assertFalse(post({"revision": 3}, "/" + item["id"] + "/remove").json()["cases"])

    def test_suggestions_and_knowledge_provenance(self):
        suggestion = self.client.get(URL, headers=self.headers).json()["suggestions"][0]
        self.assertEqual(suggestion, {"index": "billing", "reason": "Quiet", "impact": 2})
        enabled = {"installed": True, "enabled": True}
        rows = [{"title": "billing guide", "library_status": "checked_in", "text": "secret body"},
                {"title": "billing guide II", "library_status": "checked_out"},
                {"title": "prebilling", "library_status": "checked_in"}]
        with patch.object(web_app.capability_manager, "get_capability_state", return_value=enabled), \
                patch.object(web_app, "_knowledge_library_kb_assets", return_value=rows) as lookup:
            result = self.client.get(URL + "/knowledge?topic=billing", headers=self.headers).json()
            lookup.assert_called_once_with(self.path.parent)
            self.assertEqual(len(result["hits"]), 1)
            self.assertEqual(result["hits"][0]["matched"], "title")
            self.assertNotIn("secret body", str(result))
