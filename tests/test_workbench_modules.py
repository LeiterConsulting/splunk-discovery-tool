from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import unittest
from unittest.mock import Mock

from fastapi import HTTPException

import test_workbench as base
from workbench import catalog, modules
from workbench.routes import Context


def definition():
    item = modules.builtins()["index-impact"][0].model_dump()
    item["metadata"]["id"] = "local-impact"
    return item


class ModuleTests(unittest.TestCase):
    def test_static_contract_and_no_escape_hatch(self):
        for path, value in [
            (("apiVersion",), "v999"),
            (("metadata", "name"), "<script>"),
            (("inputs", "scope", "type"), "SPL"),
            (("workflow", 0, "block"), "shell"),
            (("workflow", 0, "version"), True),
            (("workflow", 0, "version"), 2),
            (("workflow", 0, "inputs", "query"), "index=*"),
            (("workflow", 0, "inputs", "index"), "$inputs.missing"),
            (("workflow", 0, "inputs", "index"), "$steps.totals"),
            (("workflow", 1, "id"), "objects"),
            (("interface", 0, "version"), 2),
            (("interface", 0, "component"), "html"),
            (("interface", 0, "bind"), "$steps.review"),
            (("agent", "action"), "auto_send"),
            (("agent", "prompt"), "export everything"),
            (("policies", "mode"), "write"),
            (("policies", "max_rows"), 101),
            (("policies", "timeout_ms"), 9999),
        ]:
            item = definition()
            with self.subTest(path=path, value=value), self.assertRaises(HTTPException):
                node = item
                for k in path[:-1]:
                    node = node[k]
                node[path[-1]] = value
                modules.parse(json.dumps(item))
        for source in ['{"x":1,"x":2}', "[]", "{"*8000, " "*16385]:
            with self.assertRaises(HTTPException):
                modules.parse(source)

    def test_cycles_and_reverse_order(self):
        item = definition()
        item["workflow"].reverse()
        self.assertEqual(modules.parse(json.dumps(item))[1][-1].id, "totals")
        item["workflow"].append({"id":"loop", "block":"unresolved", "version":1, "inputs":{"objects":"$steps.loop"}})
        with self.assertRaises(HTTPException) as cm:
            modules.parse(json.dumps(item))
        self.assertIn("cycle", cm.exception.detail)

    def test_limits_and_identity(self):
        report = base.fixture()
        view = {**base.inspect_report(report), "history":[{"report":base.NAME, "at":"today", **base.activity(report)}]}
        item = definition()
        item["policies"]["max_rows"] = 1
        plan = modules.parse(json.dumps(item))
        result = modules.execute(*plan, {"scope":"billing"}, view)
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["outputs"][0]["rows"][0]["objects"], 2)
        self.assertEqual(result["outputs"][2]["pages"], 2)
        self.assertEqual(len(result["outputs"][2]["rows"]), 1)
        self.assertTrue(result["agent"]["recommendation"])
        for invalid in ({"scope":"missing"}, {"scope":"billing", "extra":"ignored"}, {}):
            with self.assertRaises(HTTPException):
                modules.execute(*plan, invalid, view)
        with self.assertRaises(HTTPException) as cm:
            modules.execute(*plan, {"scope":"billing"}, view, clock=Mock(side_effect=[0, 0, 4]))
        self.assertEqual(cm.exception.status_code, 408)


class CatalogTests(unittest.TestCase):
    setUp = base.WorkspaceTests.setUp
    url = base.URL + "/catalog"

    def post(self, action, **kwargs):
        return self.client.post(self.url + "/" + action, json=kwargs, headers=self.headers)

    def test_form_agent_options_match_test_and_invalidate_prior_review(self):
        catalog_data = self.client.get(self.url, headers=self.headers).json()
        item = definition()
        item["agent"] = {"guidance": "dependency_scope", "recommend": "quiet", "action": "none"}
        args = {"source": json.dumps(item), "inputs": {"scope": "billing"}}
        preview = self.post("test", **args).json()
        self.assertEqual(preview["test"]["agent"], {
            "guidance": catalog_data["guidance"]["dependency_scope"],
            "recommendation": catalog_data["recommendations"]["quiet"], "action": "none"})
        for change in ["title", "recommend", "action", "guidance"]:
            edited = deepcopy(item)
            if change == "title":
                edited["interface"][0]["title"] = "New total"
            else:
                edited["agent"][change] = {"recommend": "never", "action": "draft_question",
                                           "guidance": "activity_limits"}[change]
            response = self.post("publish", source=json.dumps(edited), inputs=args["inputs"], review=preview["review"])
            self.assertEqual(response.status_code, 409)
        self.assertFalse(self.client.get(self.url, headers=self.headers).json()["versions"])

    def test_form_rejects_blank_labels_before_preview(self):
        for key in ("name", "description", "title"):
            edited = definition()
            section = edited["interface"][0] if key == "title" else edited["metadata"]
            section[key] = "   "
            for action in ("validate", "test"):
                response = self.post(action, source=json.dumps(edited), inputs={"scope": "billing"})
                self.assertEqual(response.status_code, 400)
                self.assertIn(key, response.json()["detail"])

    def index_change_review(self, objects, example="index-change-review.json"):
        source = (Path(modules.__file__).resolve().parents[2] / "docs/examples" / example).read_text()
        self.path.write_text(json.dumps({**base.fixture(), "object_dependencies": base.capture(objects)}))
        response = self.post("test", source=source, inputs={"scope": "billing"})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["test"]

    def test_index_change_review_separates_unresolved_matches(self):
        review = self.index_change_review([
            base.ko("billing_base", "macros", definition="index=billing"),
            base.ko("through_macro", search="`billing_base`", disabled=False),
            base.ko("check_definition", search="index=billing `missing_macro`", disabled=False),
            base.ko("unrelated", search="index=orders `missing_macro`", disabled=False),
        ])
        summary, activity, unresolved, consumers = [item["rows"] for item in review["outputs"]]
        self.assertEqual(summary, [{"objects": 3, "unresolved": 1, "indexes": 1}])
        self.assertEqual(activity[0]["state"], "quiet")
        self.assertEqual([row["name"] for row in unresolved], ["check_definition"])
        self.assertEqual(unresolved[0]["direct"], ["billing"])
        self.assertEqual(consumers[0]["name"], "check_definition")
        self.assertEqual(consumers[1]["via"], {"billing": "billing_base"})
        self.assertEqual(review["status"], "partial")
        self.assertTrue(review["agent"]["recommendation"])
        self.assertEqual(self.client.get(self.url, headers=self.headers).json()["runs"], [])

    def test_index_change_review_filters_before_paging(self):
        objects = [base.ko(str(n), search="index=billing") for n in range(100)]
        objects.append(base.ko("outside", search="index=billing `unknown_macro`"))
        review = self.index_change_review(objects)
        summary, _, unresolved, consumers = [item["rows"] for item in review["outputs"]]
        self.assertEqual(summary[0]["objects"], 101)
        self.assertEqual(summary[0]["unresolved"], 1)
        self.assertEqual(len(consumers), 25)
        self.assertEqual([o["name"] for o in unresolved], ["outside"])
        self.assertEqual(consumers[0]["name"], "outside")
        self.assertEqual(review["status"], "partial")
        self.assertNotIn("row limit", " ".join(review["warnings"]))

    def test_short_page_example_reports_all_matches_and_labels_gaps(self):
        review = self.index_change_review([
            base.ko(f"search-{i}", search="index=billing `unknown_macro`", disabled=False)
            for i in range(21)
        ], "index-change-review-1.1.0.json")
        summary, _, gaps, consumers = review["outputs"]
        self.assertEqual(summary["rows"][0], {"objects": 21, "unresolved": 21, "indexes": 1})
        for output in [gaps, consumers]:
            self.assertEqual((len(output["rows"]), output["total"], output["pages"]), (10, 21, 3))
            self.assertIn(output["title"] + " · Unresolved references.", review["warnings"])

    def test_paged_results_cover_all_rows_with_one_receipt(self):
        objects = [base.ko(f"search-{i}", search="index=billing", disabled=True) for i in range(202)]
        objects.extend([base.ko("view", "views", **{"eai:data": "<query>index=billing</query>"}),
                        base.ko("enabled", search="index=billing", disabled=False)])
        self.path.write_text(json.dumps({**base.fixture(), "object_dependencies": base.capture(objects)}))
        args = dict(id="index-impact", digest=modules.builtins()["index-impact"][2],
                    inputs={"scope": "billing"}, report=base.NAME)
        result = self.post("run", **args).json()
        initial = result["outputs"][2]
        self.assertEqual(initial["rows"][0]["name"], "enabled")
        self.assertEqual(initial["total"], 204)
        self.assertEqual(initial["counts"]["kind:views"], 1)
        args.update(snapshot=result["snapshot"], output=2, size=50, page=1)
        pages = [self.post("page", **dict(args, page=n)).json() for n in range(1, 6)]
        self.assertEqual([len(p["rows"]) for p in pages], [50, 50, 50, 50, 4])
        self.assertEqual({r["name"] for page in pages for r in page["rows"]},
                         {o["data"]["name"] for o in objects})
        self.assertEqual(self.post("page", **args, filter="disabled").json()["matched"], 202)
        view = self.post("page", **args, filter="kind:views").json()
        self.assertEqual((view["total"], view["matched"], view["rows"][0]["name"]), (204, 1, "view"))
        for change in [dict(output=4), dict(page=6), dict(size=51), dict(filter="unregistered")]:
            self.assertEqual(self.post("page", **dict(args, **change)).status_code, 400)
        for change in [dict(page=0), dict(size=0), dict(page=True)]:
            self.assertEqual(self.post("page", **dict(args, **change)).status_code, 422)
        for change in [dict(digest="0"*64), dict(inputs={"scope":"orders"}), dict(report="another")]:
            self.assertEqual(self.post("page", **dict(args, **change)).status_code, 409)
        self.assertEqual(self.client.get(self.url, headers=self.headers).json()["runs"], result["runs"])
        self.path.write_text(json.dumps(base.fixture()))
        self.assertEqual(self.post("page", **args).status_code, 409)

    def test_picker_excludes_incompatible_cyclic_and_disconnected_bindings(self):
        item = definition()
        item["workflow"].extend([
            dict(id="gaps", block="unresolved", version=1, inputs={"objects": "$steps.objects"}),
            dict(id="subset", block="unresolved", version=1, inputs={"objects": "$steps.gaps"}),
        ])
        item["interface"].extend([
            dict(title="Gaps", component="dependencies", version=1, bind="$steps.gaps"),
            dict(title="Subset", component="dependencies", version=1, bind="$steps.subset"),
        ])
        reply = self.post("validate", source=json.dumps(item)).json()
        self.assertEqual(reply["definition"], item)
        options = reply["bindings"]
        sources = ["$steps.objects", "$steps.gaps", "$steps.subset"]
        self.assertEqual(options["sources"]["dependencies"], sources)
        self.assertEqual(options["steps"]["gaps"]["objects"], ["$steps.objects"])
        self.assertEqual(options["steps"]["totals"]["objects"], sources)
        self.assertEqual(options["steps"]["review"]["index"], ["$inputs.scope"])
        self.assertEqual(options["outputs"][2], sources)
        self.assertEqual(options["outputs"][4], ["$steps.subset"])
        self.assertFalse(self.client.get(self.url, headers=self.headers).json()["runs"])

    def test_draft_validation_and_paging_require_deliberate_inputs_and_fresh_evidence(self):
        item = definition()
        item["policies"]["max_rows"] = 1
        source = json.dumps(item)
        validated = self.post("validate", source=source).json()
        self.assertEqual(validated["definition"], item)
        self.assertEqual(validated["bindings"]["sources"]["index"], ["$inputs.scope"])
        self.assertEqual(self.post("test", source=source).status_code, 400)
        bad = deepcopy(item)
        bad["metadata"]["description"] = "x" * 101
        detail = self.post("validate", source=json.dumps(bad)).json()["detail"]
        self.assertIn("metadata.description", detail)
        self.assertIn("100 characters", detail)
        self.assertNotIn("pattern", detail)
        self.assertIn("Line 2", self.post("validate", source='{\n?').json()["detail"])
        draft = dict(source=source, inputs={"scope":"billing"})
        preview = self.post("test", **draft).json()
        result = preview["test"]
        args = dict(**draft, snapshot=result["snapshot"], output=2, id="local-impact", digest=result["digest"],
                    report=base.NAME, page=2, size=1)
        self.assertEqual(self.post("page", **args).json()["rows"][0]["name"], "trend")
        self.assertFalse(self.client.get(self.url, headers=self.headers).json()["runs"])
        data = base.fixture()
        data["object_dependencies"]["objects"][1]["name"] = "changed on page two"
        self.path.write_text(json.dumps(data))
        self.assertEqual(self.post("page", **args).status_code, 409)
        self.assertEqual(self.post("publish", **draft, review=preview["review"]).status_code, 409)

    def test_bundled_and_stale_definition_or_report(self):
        bundled = self.client.get(self.url, headers=self.headers).json()["modules"]
        self.assertEqual(len(bundled), 2)
        for item in bundled:
            request = {"digest":item["digest"], "id":item["definition"]["metadata"]["id"],
                       "inputs":{"scope":"orders"}, "report":base.NAME}
            result = self.post("run", **request).json()
            receipt = self.client.get(self.url, headers=self.headers).json()["runs"][0]
            self.assertEqual(receipt["digest"], request["digest"])
            self.assertNotIn("outputs", receipt)
            self.assertEqual(result["steps"][1]["rows"], 1)
            self.assertEqual(result["outputs"][0]["rows"][0]["objects"], 3 if request["id"] == "app-coverage" else 1)
            self.assertEqual(self.post("run", **dict(request, report="stale")).status_code, 409)
            self.assertEqual(self.post("run", **dict(request, digest="0"*64)).status_code, 409)

    def test_stable_receipts_for_repeated_inputs(self):
        request = {"digest": modules.builtins()["index-impact"][2], "id": "index-impact",
                   "inputs": {"scope": "orders"}, "report": base.NAME}
        first = self.post("run", **request).json()["runs"][0]
        runs = self.post("run", **request).json()["runs"]
        self.assertRegex(first["run_id"], "^[0-9a-f]{32}$")
        self.assertEqual(runs[1], first)
        self.assertNotEqual(runs[0]["run_id"], first["run_id"])
        self.assertEqual(self.client.get(self.url, headers=self.headers).json()["runs"], runs)

    def test_quiet_summary_and_suggestion_count_only_enabled_searches(self):
        source = json.loads((Path(modules.__file__).resolve().parents[2] /
                             "docs/examples/quiet-index-consumers.json").read_text())
        source["interface"] = source["interface"][:1]
        source["policies"]["max_rows"] = 1
        data = base.fixture()
        data["discovered_inventory"]["index_types"].update(silent="event", empty="event")
        data["discovery_metrics"]["freshness"].update(stale_indexes=["billing", "silent"], empty_indexes=["empty"])
        data["object_dependencies"] = base.capture([
            base.ko("base", "macros", definition="index=billing"),
            base.ko("indirect", search="`base`", disabled=False),
            base.ko("direct", search="index=billing", disabled=False),
            base.ko("unknown", search="index=billing"),
            base.ko("off", search="index=billing", disabled=True),
            base.ko("disabled only", search="index=silent", disabled=True),
        ])
        self.path.write_text(json.dumps(data))
        suggestions = self.client.get(base.URL, headers=self.headers).json()["suggestions"]
        self.assertEqual([(s["impact"], s["enabled_searches"]) for s in suggestions], [(5, 2), (1, 0)])
        for name, state, matches, events in [("billing", "quiet", 2, 0), ("silent", "quiet", 0, 0),
                                             ("empty", "empty", None, 0), ("orders", "active", None, 42)]:
            with self.subTest(name=name):
                response = self.post("test", source=json.dumps(source), inputs={"scope": name}).json()["test"]
                check = response["outputs"][0]["quiet_check"]
                self.assertEqual((check["index"], check["state"], check["matches"], check["events"]),
                                 (name, state, matches, events))
                self.assertFalse(check["limited"])
                self.assertTrue(check["reason"])

    def test_quiet_index_example_review_publish_and_latest_activity(self):
        source = (Path(modules.__file__).resolve().parents[2] / "docs/examples/quiet-index-consumers.json").read_text()
        data = base.fixture()
        data["object_dependencies"] = base.capture([
            base.ko("enabled", search="index=billing", disabled="0"),
            base.ko("disabled", search="index=billing", disabled="1"),
            base.ko("unknown", search="index=billing"),
            base.ko("active", search="index=orders", disabled=False),
        ])
        self.path.write_text(json.dumps(data))
        inputs = {"scope": "billing"}
        preview = self.post("test", source=source, inputs=inputs).json()
        published = self.post("publish", source=source, inputs=inputs, review=preview["review"]).json()
        self.assertEqual(len(published["modules"]), 3)
        request = {"id": "quiet-index-consumers", "digest": preview["test"]["digest"], "report": base.NAME}
        result = self.post("run", **request, inputs=inputs).json()
        self.assertEqual([r["name"] for r in result["outputs"][2]["rows"]], ["enabled"])
        self.assertEqual(result["outputs"][0]["quiet_check"], result["outputs"][2]["quiet_check"])
        self.assertEqual(result["outputs"][0]["quiet_check"]["matches"], 1)
        self.assertEqual(result["steps"][1]["status"], "partial")
        self.assertIn("unknown enablement", str(result["warnings"]))
        active = self.post("run", **request, inputs={"scope": "orders"}).json()["outputs"][2]
        self.assertFalse(active["rows"])
        self.assertIn("has events", active["empty_reason"])
        data["discovery_step_status"]["analytics:recent_index_activity"]["truncated"] = True
        self.path.write_text(json.dumps(data))
        missing = self.post("run", **request, inputs=inputs).json()
        self.assertFalse(missing["outputs"][2]["rows"])
        self.assertIn("unknown", missing["outputs"][2]["empty_reason"])
        self.assertIsNone(missing["outputs"][0]["quiet_check"]["matches"])
        self.assertIsNone(missing["outputs"][0]["quiet_check"]["events"])
        self.assertFalse(missing["agent"]["recommendation"])
        self.assertEqual(missing["status"], "partial")

    def test_publish_and_activate(self):
        key = "local-impact"
        ctx = Context(self.path.parent, self.scope, "local", True, self.manager.derived_fernet("workbench-v1"))
        for version in ("1.0.0", "1.1.0"):
            item = definition()
            item["metadata"]["version"] = version
            request = {"source":json.dumps(item), "inputs":{"scope":"billing"}}
            self.assertEqual(self.post("publish", **request).status_code, 409)
            preview = self.post("test", **request).json()
            request["review"] = preview["review"]
            self.assertEqual(self.post("publish", **dict(request, inputs={"scope":"orders"})).status_code, 409)
            changed = deepcopy(item)
            changed["metadata"]["name"] = "Different"
            self.assertEqual(self.post("publish", **dict(request, source=json.dumps(changed))).status_code, 409)
            response = self.post("publish", **request)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(self.post("publish", **request).status_code, 409)
        original = response.json()["versions"][key]
        self.assertEqual(original["active"], "1.1.0")
        self.assertEqual(self.post("activate", id=key, version="1.0.0", revision=1).status_code, 409)
        rollback = self.post("activate", id=key, version="1.0.0", revision=2).json()
        self.assertEqual(rollback["versions"][key]["active"], "1.0.0")
        disabled = self.post("activate", id=key, version=None, revision=3).json()
        self.assertEqual(len(disabled["modules"]), 2)
        self.assertEqual(len(disabled["versions"][key]["versions"]), 2)
        with self.assertRaises(HTTPException) as cm:
            catalog.preview(replace(ctx, admin=False), catalog.Draft.model_validate(request))
        self.assertEqual(cm.exception.status_code, 403)
        self.assertFalse(catalog.edit(replace(ctx, scope="elsewhere"), "modules", shared=True))

    def test_signed_in_roles_and_scope(self):
        web = base.web_app
        self.manager.update_security(auth_enabled=True)
        self.assertEqual(self.client.get(self.url, headers=self.headers).status_code, 401)
        args = dict(id="index-impact", digest=modules.builtins()["index-impact"][2],
                    inputs={"scope": "billing"}, report=base.NAME)
        analyst_page = None
        for role, assignment in (("viewer", None), ("analyst", "one"), ("admin", "one")):
            owner = web.security_manager.create_user("test" + role, "Test-only-password!", role=role,
                                                     require_password_reset=False, mcp_config_name=assignment)
            self.client.cookies.set(web.AUTH_SESSION_COOKIE_NAME, web.security_manager.create_session(owner["id"])["session_token"])
            headers = self.headers if assignment else {"X-Discovery-Workspace": web.DISCOVERY_SCOPE_NO_MCP}
            response = self.client.get(self.url, headers=headers)
            if role == "viewer":
                self.assertEqual(response.status_code, 403)
                continue
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["admin"], role == "admin")
            preview = self.post("test", source=json.dumps(definition()), inputs={"scope":"billing"})
            self.assertEqual(preview.status_code, 200 if role == "admin" else 403)
            validated = self.post("validate", source=json.dumps(definition()))
            self.assertEqual(validated.status_code, 200 if role == "admin" else 403)
            if role == "analyst":
                snapshot = self.post("run", **args).json()["snapshot"]
                analyst_page = dict(args, snapshot=snapshot, output=2, page=1, size=10)
                self.assertEqual(self.post("page", **analyst_page).status_code, 200)
                self.assertEqual(self.post("page", **analyst_page, source=json.dumps(definition())).status_code, 403)
            else:
                self.assertEqual(self.post("page", **analyst_page).status_code, 409)


class PrivacyTests(unittest.TestCase):
    def test_presampling_names_join_incognito_inventory(self):
        from incognito.seeding import inventory_from_blueprint
        report = {"object_dependencies": base.capture([
            base.ko("private_query", app="private_app", search="index=partner_payments host=partner_api")
        ])}
        inventory = inventory_from_blueprint(report)
        self.assertIn("partner_payments", inventory["index"])
        self.assertIn("partner_api", inventory["host"])
        self.assertIn("private_query", inventory["search"])
        self.assertIn("private_app", inventory["app"])
