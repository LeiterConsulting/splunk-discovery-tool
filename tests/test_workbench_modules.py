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
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["outputs"][0]["rows"][0]["objects"], 1)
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
        self.assertEqual(result["steps"][1]["status"], "partial")
        self.assertIn("unknown enablement", str(result["warnings"]))
        self.assertFalse(self.post("run", **request, inputs={"scope": "orders"}).json()["outputs"][2]["rows"])
        data["discovery_step_status"]["analytics:recent_index_activity"]["truncated"] = True
        self.path.write_text(json.dumps(data))
        missing = self.post("run", **request, inputs=inputs).json()
        self.assertFalse(missing["outputs"][2]["rows"])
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
            preview = self.post("test", source=json.dumps(definition()))
            self.assertEqual(preview.status_code, 200 if role == "admin" else 403)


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
