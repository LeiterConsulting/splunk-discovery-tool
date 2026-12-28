"""The report reader and shareable export must resolve the same signed-in workspace."""

import json
import secrets
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient

from tests.test_incognito_app import IncognitoAppCase
import web_app
from capabilities import CapabilityManager
from config_manager import ConfigManager
from security_manager import SecurityManager


# The base fixture also has a global blueprint at this timestamp.
STAMP = "20260101_000000"
BLUEPRINT = f"v2_intelligence_blueprint_{STAMP}.json"
SUMMARY = f"v2_ai_summary_{STAMP}.md"
RUNBOOK = f"v2_operator_runbook_{STAMP}.md"


class PrivateReportExportTests(IncognitoAppCase):
    def setUp(self):
        super().setUp()
        config = ConfigManager(str(self.temp_path / "config.encrypted"))
        self.assertTrue(config.update_security(auth_enabled=True))
        self.enterContext(patch.multiple(
            web_app,
            config_manager=config,
            capability_manager=CapabilityManager(config, registry=web_app.capability_registry),
            security_manager=SecurityManager(str(self.temp_path / "security.db")),
        ))
        self.first = self._workspace("north", 0, include_runbook=True)
        self.second = self._workspace("south", 73)
        self.assertNotEqual(self.first.scope, self.second.scope)

    def _workspace(self, name, count, *, include_runbook=False):
        self.assertTrue(web_app.config_manager.save_mcp_config(
            name, f"https://{name}.example.test/mcp", secrets.token_urlsafe(), activate=False,
        ))
        login = {"username": f"analyst-{name}", "password": secrets.token_urlsafe()}
        web_app.security_manager.create_user(
            **login, role="analyst", require_password_reset=False, mcp_config_name=name,
        )
        client = TestClient(web_app.app)
        self.addCleanup(client.close)
        self.assertEqual(client.post("/api/auth/login", json=login).status_code, 200)
        info = client.get("/connection-info").json()
        self.assertEqual(info["mcp"]["profile_name"], name)
        scope = info["workspace"]["scope_key"]
        client.headers["X-Discovery-Workspace"] = scope

        host, index = f"{name}-relay01", f"{name}_orders"
        data = {"discovered_inventory": {"hosts": [host], "indexes": [index]}, "events": count}
        files = {BLUEPRINT: json.dumps(data), SUMMARY: f"{count} events from {host} in {index}."}
        if include_runbook:
            files[RUNBOOK] = f"Check delivery from {host}."
        folder = web_app._discovery_scope_output_dir(scope)
        for filename, text in files.items():
            (folder / filename).write_text(text, encoding="utf-8")
        web_app.register_discovery_session(
            timestamp=STAMP, overview=SimpleNamespace(total_indexes=1, total_hosts=1),
            report_paths=list(files), mcp_capabilities={}, classifications={},
            recommendations=[], suggested_use_cases=[], discovery_step_count=1,
            discovery_scope={**info["workspace"], "active_mcp_config_name": name},
        )
        return SimpleNamespace(client=client, scope=scope, folder=folder, files=files, count=count)

    def _read(self, client, path):
        response = client.get(path)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn("no-store", response.headers["cache-control"])
        return response.json()

    def test_same_names_and_timestamp_preserve_scope_and_counts_in_both_formats(self):
        for workspace, enabled in ((self.first, True), (self.second, False)):
            with self.subTest(scope=workspace.scope, incognito=enabled):
                client = workspace.client
                choice = client.post("/api/incognito/preference", json={"enabled": enabled})
                self.assertEqual(choice.json()["state"]["active"], enabled)
                catalog = self._read(client, "/reports")
                self.assertEqual({row["name"] for row in catalog["reports"]}, set(workspace.files))
                self.assertEqual([row["scope_key"] for row in catalog["sessions"]], [workspace.scope])

                # Incognito does not replace the analyst's original report with the shareable copy.
                original = self._read(client, f"/reports/{BLUEPRINT}")
                self.assertEqual(original["content"], json.loads(workspace.files[BLUEPRINT]))
                self.assertIn("evidence_brief", original)
                self.assertEqual(self._read(client, f"/reports/{SUMMARY}")["content"], workspace.files[SUMMARY])

                shared = self._read(client, f"/api/incognito/export/report/{BLUEPRINT}")
                self.assertEqual(shared["filename"], f"v2_intelligence_blueprint_{STAMP}-stand-ins.json")
                masked = json.loads(shared["content"])
                [host] = masked["discovered_inventory"]["hosts"]
                [index] = masked["discovered_inventory"]["indexes"]
                self.assertRegex(host, r"^host_\d{4}$")
                self.assertRegex(index, r"^idx_\d{4}$")
                self.assertEqual(masked["events"], workspace.count)
                self.assertGreater(shared["masked_counts"]["host"], 0)
                summary = self._read(client, f"/api/incognito/export/report/{SUMMARY}")
                self.assertEqual(summary["content"], f"{workspace.count} events from {host} in {index}.")
                for export in (shared, summary):
                    self.assertNotRegex(json.dumps(export), r"north|south|contoso")
                for filename, text in workspace.files.items():
                    self.assertEqual((workspace.folder / filename).read_text(encoding="utf-8"), text)

    def test_absent_and_stale_selections_never_return_the_other_report(self):
        for prefix in ("/reports/", "/api/incognito/export/report/"):
            with self.subTest(prefix=prefix):
                self._read(self.first.client, prefix + RUNBOOK)
                self.assertEqual(self.second.client.get(prefix + RUNBOOK).status_code, 404)
                stale = self.first.client.get(prefix + BLUEPRINT, headers={"X-Discovery-Workspace": self.second.scope})
                self.assertEqual(stale.status_code, 409)
                self.assertEqual(stale.headers["X-Discovery-Workspace-Changed"], "1")
