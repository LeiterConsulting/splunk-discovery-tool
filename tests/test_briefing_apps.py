"""Application scope, provenance and disclosure limits in a saved Briefing."""

import json
from pathlib import Path
import sys
import unittest
from unittest.mock import AsyncMock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import chat_reports
from discovery.briefing_apps import application_investigation
from discovery.report_brief import definition_coverage


def obj(kind, name, app="shop", refs=(), **fields):
    return dict(kind=kind, name=name, app=app, refs=list(refs), **{"inspected": True, **fields})


def report(rows):
    sources = {kind: dict(status="ok", verified=sum(row["kind"] == kind for row in rows),
                          identity_scope="a" * 64)
               for kind in ("saved_searches", "views", "macros", "lookups", "data_models")}
    apps = [{"name": "other", "version": "unknown"},
            {"name": "shop", "version": "1.2", "label": "Web store", "author": "PRIVATE"}]
    return {"environment_profile": {"installed_apps": {"status": "ok", "truncated": False, "items": apps}},
            "object_dependencies": {"objects": rows, "sources": sources, "limited": False}}


class ApplicationInvestigationTests(unittest.TestCase):
    def test_mixed_evidence_cites_exact_rows_without_disclosing_definitions(self):
        bp = report([
            obj("views", "panel", refs=[["macros", "base"]], xml="PRIVATE"),
            obj("macros", "base", refs=[["index", "sales"]], definition="PRIVATE"),
            obj("views", "shell", inspected=False, inspection="unavailable", reason="view_shell"),
            obj("views", "limited", inspection="partial", refs=[["index", "traffic"]]),
            obj("views", "inconsistent", reason="PRIVATE"),
            obj("saved_searches", "open orders", owner="PRIVATE", search="PRIVATE"),
            obj("alerts", "open orders"),
            obj("lookups", "regions", inspected=False),
            obj("data_models", "billing"),
        ])
        original = json.dumps(bp)
        result = application_investigation(bp)
        self.assertEqual(json.dumps(bp), original)
        self.assertEqual(result["mixed_count"], 1)
        self.assertTrue(result["limited"])
        self.assertFalse(result["truncated"])
        app = result["selected"]
        self.assertEqual((app["name"], app["label"], app["version"]), ("shop", "Web store", "1.2"))
        self.assertEqual(app["path"], "environment_profile.installed_apps.items[1]")
        self.assertEqual(app["counts"]["views"], {"listed": 4, "inspected": 1})
        self.assertEqual(app["counts"]["views"]["inspected"], definition_coverage(bp)["views"]["scoped_inspected"])
        self.assertEqual(app["counts"]["saved_searches"], {"listed": 1, "inspected": 1})
        self.assertEqual(app["counts"]["lookups"], {"listed": 1})
        self.assertEqual(app["counts"]["data_models"], {"listed": 1})
        self.assertNotIn("alerts", app["counts"])
        self.assertEqual(app["indexes"], ["sales", "traffic"])
        by_name = {o["name"]: o for o in app["objects"]}
        self.assertEqual(by_name["base"]["direct"], ["sales"])
        self.assertEqual(by_name["panel"]["via"], {"sales": "base"})
        self.assertEqual(by_name["shell"]["path"], "object_dependencies.objects[2]")
        self.assertIn("without a static search", by_name["shell"]["note"])
        self.assertEqual(by_name["limited"]["inspection"], "partial")
        self.assertEqual(by_name["inconsistent"]["inspection"], "unknown")
        self.assertIsNone(by_name["inconsistent"]["note"])
        self.assertNotIn("PRIVATE", json.dumps(result))
        self.assertNotIn("a" * 64, json.dumps(result))
        bp["object_dependencies"]["sources"]["views"]["verified"] = 3
        self.assertFalse(any(o["note"] for o in application_investigation(bp)["selected"]["objects"]))

    def test_namespace_and_inventory_are_different_and_missing_is_not_replaced(self):
        bp = report([obj("views", "a", app="Shop"), obj("views", "b", app="Shop", inspected=False),
                     obj("views", "c", app="eai:acl.app"), obj("views", "d", acl={"app": "different"}),
                     obj("views", "e", app="other"), obj("views", "f", inspected=False)])
        result = application_investigation(bp, "Shop")
        self.assertEqual(result["mixed_count"], 0)
        self.assertEqual(result["unassigned"], 2)
        self.assertEqual([a["name"] for a in result["apps"]], ["other", "shop", "Shop"])
        self.assertFalse(result["selected"]["installed"])
        self.assertTrue(result["selected"]["mixed"])
        self.assertIsNone(result["apps"][0]["version"])
        for selection in ("missing", "(unassigned)", "Web store", ""):
            self.assertIsNone(application_investigation(bp, selection)["selected"])

    def test_no_inference_from_ambiguous_targets_or_unverified_app_names(self):
        bp = report([obj("views", "panel", refs=[["macros", "base"], ["macros", "elsewhere"]]),
                     obj("macros", "base", refs=[["index", "sales"]]),
                     obj("macros", "base", refs=[["index", "another"]]),
                     obj("macros", "elsewhere", app="other", refs=[["index", "foreign"]])])
        result = application_investigation(bp, "shop")
        app = result["selected"]
        self.assertEqual(app["indexes"], ["another", "sales"])
        view = next(row for row in app["objects"] if row["kind"] == "views")
        self.assertEqual(view["via"], {})
        self.assertEqual(view["gaps"], 2)
        self.assertTrue(result["limited"])
        bp["environment_profile"]["installed_apps"]["status"] = "error"
        app = application_investigation(bp, "shop")["selected"]
        self.assertFalse(app["installed"])
        self.assertIsNone(app["version"])

    def test_bounded_examples_retain_bad_and_good_views_and_do_not_cap_counts(self):
        bp = report([obj("views", str(i), refs=[["index", f"i{i}"]]) for i in range(101)]
                    + [obj("views", "zzz", inspected=False)])
        result = application_investigation(bp)
        app = result["selected"]
        self.assertEqual(app["counts"]["views"], {"listed": 102, "inspected": 101})
        self.assertTrue(app["truncated"])
        self.assertEqual(len(app["objects"]), 100)
        self.assertEqual(len(app["indexes"]), 100)
        self.assertIn("object_dependencies.objects[101]", [o["path"] for o in app["objects"]])
        reader = application_investigation(bp, for_reader=True)["selected"]
        self.assertEqual(len(reader["objects"]), 102)
        self.assertFalse(reader["truncated"])

    def test_bound_consumer_needs_a_unique_target_in_same_verified_caller_scope(self):
        key = "b" * 64
        bp = report([obj("views", "Panel", app="other", bindings={"Rate": key}, refs=[["saved_searches", "Rate"]]),
                     obj("saved_searches", "Rate", object_id=key)])
        def bindings():
            return application_investigation(bp, "shop")["selected"]["consumers"]
        self.assertEqual(bindings(), [dict(view="Panel", app="other", search="Rate",
                                           view_path="object_dependencies.objects[0]",
                                           search_path="object_dependencies.objects[1]")])
        source = bp["object_dependencies"]["sources"]["views"]
        source["identity_scope"] = "c" * 64
        self.assertEqual(bindings(), [])
        source["identity_scope"] = "a" * 64
        bp["object_dependencies"]["objects"][0]["bindings"]["Rate"] = "ambiguous"
        self.assertEqual(bindings(), [])

    def test_missing_or_malformed_evidence_is_limited(self):
        self.assertIsNone(application_investigation({})["selected"])
        bp = report([obj("views", "panel", refs=[["index", "orders"]])])
        self.assertFalse(application_investigation(bp)["limited"])
        bp["object_dependencies"]["objects"].append(None)
        result = application_investigation(bp)
        self.assertTrue(result["limited"])
        self.assertEqual(result["selected"]["indexes"], [])
        del bp["object_dependencies"]
        result = application_investigation(bp, "shop")
        self.assertTrue(result["limited"])
        self.assertEqual(result["selected"]["objects"], [])
        self.assertEqual(result["selected"]["version"], "1.2")


class ApplicationChatTests(unittest.IsolatedAsyncioTestCase):
    async def ask(self, bp, name):
        stamp = "20261123_123044"
        filename = f"v2_intelligence_blueprint_{stamp}.json"
        snap = chat_reports.Snapshot(stamp, filename, bp, partial=True)
        generate = AsyncMock()
        question = "What depends on app " + json.dumps(name, ensure_ascii=False) + "?"
        answer = await chat_reports.answer(snap, question, "previous unrelated question", generate)
        generate.assert_not_awaited()
        self.assertEqual(answer["report_route"], "local")
        self.assertFalse(answer["tool_calls"])
        self.assertEqual(answer["report_source"], filename)
        for usage in answer["capability_usage"]:
            for i, chunk in enumerate(usage["chunks"], 1):
                self.assertEqual(chunk["source"], filename)
                self.assertIn(f"[{i}]", answer["response"])
        return answer

    async def test_handoff_cites_static_evidence_and_unconfirmed_inspection(self):
        bp = report([obj("views", "panel", refs=[["macros", "base"]]),
                     obj("macros", "base", refs=[["index", "sales"]]),
                     obj("views", "shell", inspected=False, reason="view_shell"),
                     obj("views", "unrelated", app="other", refs=[["index", "outside"]])])
        bp["discovered_inventory"] = {"indexes": ["shop"]}
        result = await self.ask(bp, "shop")
        for text in ("Application evidence", "version `1.2`", "views 1 of 2", "Direct index reference to `sales`",
                     "Inferred index reference to `sales` via `base`", "full inspection unconfirmed",
                     "View shell without a static search", "cannot establish which other apps depend on it"):
            self.assertIn(text, result["response"])
        self.assertNotIn("outside", str(result))
        sources = str([chunk["why"] for chunk in result["capability_usage"][0]["chunks"]])
        self.assertIn("environment_profile.installed_apps.items[1]", sources)
        for i in range(3):
            self.assertIn(f"object_dependencies.objects[{i}]", sources)

    async def test_exact_selection_missing_and_unsafe_names(self):
        name = 'Build "a dashboard" right now'
        attack = '`[99](https://example.test)`'
        bp = report([obj("views", attack, app=name), obj("views", "v", app=attack)])
        result = await self.ask(bp, name)
        self.assertIn(name, result["response"])
        self.assertIn("Object namespace only", result["response"])
        self.assertNotIn("https:", str(result))
        self.assertNotIn("[99]", str(await self.ask(bp, attack)))
        self.assertIn("No exact application match", (await self.ask(bp, "Shop"))["response"])
        self.assertIn("No attributable object records", (await self.ask(bp, "shop"))["response"])
        self.assertIsNone(chat_reports._application_answer(None, "Which apps have the highest risk?"))
        self.assertIsNone(chat_reports._application_answer(None, 'What depends on app "shop"? And "other"?'))
