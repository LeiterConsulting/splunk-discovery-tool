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
    def test_inventory_success_does_not_imply_definition_coverage(self):
        report = fixture()
        report["object_dependencies"] = capture([ko("view", "views", app=""),
                                                 ko("base", "macros", app="", definition="index=a"),
                                                 ko("search", search="index=a")])
        result = inspect_report(report)
        self.assertEqual(result["coverage"]["views"], {"listed": 1, "scoped": 0, "inspected": 0})
        self.assertEqual(result["coverage"]["macros"]["inspected"], 1)
        self.assertEqual(result["coverage"]["saved_searches"]["scoped"], 1)
        self.assertIn("2 objects lack", str(result["warnings"]))
        self.assertIn("1 search or dashboard", str(result["warnings"]))
        self.assertFalse(inspect_report(fixture())["warnings"])
        quality = web_app.build_discovery_quality({}, [], report)
        self.assertEqual(quality["dependency_warnings"], result["warnings"])
        self.assertEqual(quality["status"], "complete")
        self.assertEqual(quality["definition_coverage"], "partial")
        self.assertEqual(quality["view_counts"], {"inspected":0, "listed":1})
        self.assertEqual(web_app.build_discovery_quality({}, [], {})["definition_coverage"], "unknown")
        knowledge = web_app._build_report_knowledge({"blueprint": report}, {})
        self.assertIn("2 objects lack", knowledge["prompt_context_compact"])
        report["discovery_step_status"]["knowledge_objects:saved_searches"]["truncated"] = True
        self.assertEqual(web_app.build_discovery_quality({}, [], report)["status"], "partial")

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

    def test_object_evidence_comparison_scopes_and_rechecks_reports(self):
        newer = self.path.with_name(NAME.replace("125959", "130000"))
        def save(path, pairs, scope="1"*64):
            graph = capture([ko("twin", "views", xml=f"<query>index={index}</query>") for _, index in pairs])
            for row, (key, _) in zip(graph["objects"], pairs):
                row["object_id"] = key*64
            graph["sources"] = {"views":{"status":"ok","verified":len(pairs),"identity_scope":scope,"listed":1}}
            path.write_text(json.dumps(dict(fixture(), object_dependencies=graph)))

        def pins():
            latest, earlier = self.client.get(URL, headers=self.headers).json()["history"]
            return {"earlier":earlier["snapshot"], "latest":latest["snapshot"]}

        def compare(selection):
            return self.client.post(URL+"/compare", headers=self.headers, json=selection)

        save(newer, [("b","finance"), ("a","billing")])
        self.assertEqual(compare(pins()).status_code, 409)  # legacy report
        save(self.path, [("a","billing"), ("b","finance")])
        self.assertEqual(compare(pins()).json()["counts"], {"same":2})
        stale = pins()
        save(newer, [("a","other"), ("c","billing")])
        self.assertEqual(compare(stale).status_code, 409)
        result = compare(pins())
        self.assertEqual(result.json()["counts"], {"changed":1,"earlier_only":1,"latest_only":1})
        self.assertNotIn("a"*64, result.text)
        self.assertIn("no-store", result.headers["cache-control"])
        self.assertEqual(compare(dict(pins(),index="billing")).json()["counts"], {"earlier_only":1,"latest_only":1})
        self.assertEqual(compare(dict(pins(),app="wrong")).json()["counts"], {})
        self.assertEqual(self.client.post(URL+"/compare", json=pins()).status_code, 409)
        self.assertEqual(compare(dict(pins(), earlier="../private")).status_code, 422)
        save(newer, [("a","billing")], "2"*64)
        self.assertEqual(compare(pins()).status_code, 409)
        save(newer, [("a","billing"), ("a","finance")])
        self.assertEqual(compare(pins()).status_code, 409)
        stale = pins()
        self.path.unlink()
        self.assertEqual(compare(stale).status_code, 409)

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
        self.assertEqual(suggestion, {"index": "billing", "reason": "Quiet", "impact": 2, "enabled_searches": 0})
        enabled = {"installed": True, "enabled": True}
        rows = [{"title": "billing guide", "library_status": "checked_in", "text": "secret body"},
                {"title": "billing guide II", "library_status": "checked_out"},
                {"title": "prebilling", "library_status": "checked_in"}]
        with patch.object(web_app.capability_manager, "get_capability_state", return_value=enabled), \
                patch.object(web_app, "_knowledge_library_kb_assets", return_value=rows) as lookup:
            result = self.client.post(URL + "/knowledge", json={"topic":"billing"}, headers=self.headers).json()
            lookup.assert_called_once_with(self.path.parent)
            self.assertEqual(len(result["hits"]), 1)
            self.assertEqual(result["hits"][0]["matched"], "title")
            self.assertNotIn("secret body", str(result))


class DashboardFitTests(unittest.TestCase):
    def test_request_flag_comparison_requires_confirmation_and_complete_fields(self):
        from capabilities.tools.dashboard_fit import assessment, binding_problem
        profile = self.profile()
        profile["fields"][1]["name"] = "is_error"
        profile["fields"].append({"name": "_time", "present": 10, "numeric": 10, "multivalue": 0})
        brief = assessment(profile)
        self.assertIn("Confirm", brief["message"])
        self.assertIn("Sum measure [is_error]", brief["pages"][0]["panels"][1])
        self.assertFalse(binding_problem(brief, profile))
        profile["fields"][1].update(present=9, numeric=9)
        self.assertNotIn("total failures", str(assessment(profile)))

    def profile(self):
        return {"sample": {"completion": "complete", "rows": 10},
                "fields": [{"name": name, "present": 10, "numeric": n, "multivalue": 0}
                           for name, n in [("status_code", 10), ("latency", 10), ("service", 0)]]}

    def test_explicit_outline_and_changed_bindings(self):
        from capabilities.tools.dashboard_fit import assessment, binding_problem
        profile = self.profile()
        brief = assessment(profile)
        panels = brief["pages"][0]["panels"]
        self.assertEqual(len(set(panels)), 4)
        self.assertNotIn("status_code", str(panels))
        self.assertFalse(binding_problem(brief, profile))
        self.assertTrue(binding_problem(brief, None))
        profile["fields"][1]["numeric"] = 0
        self.assertTrue(binding_problem(brief, profile))

    def test_reject_single_total_missing_and_partial(self):
        from capabilities.tools.dashboard_fit import assessment
        for condition in ["single", "identifier", "missing", "partial", "multivalue", "empty"]:
            with self.subTest(condition=condition):
                p = self.profile()
                if condition == "single":
                    p["sample"]["rows"] = 1
                elif condition == "identifier":
                    p["fields"][1]["name"] = "user_id"
                elif condition == "missing":
                    p["fields"][2]["present"] = 2
                elif condition == "multivalue":
                    p["fields"][1]["multivalue"] = 5
                elif condition == "empty":
                    p = {"status": "empty"}
                else:
                    p["sample"]["completion"] = "partial"
                self.assertFalse(assessment(p)["pages"])
