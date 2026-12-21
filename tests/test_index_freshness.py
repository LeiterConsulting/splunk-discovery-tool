"""Discovery module acceptance tests. The simulated MCP transport never talks to Splunk."""
import asyncio
import copy
import hashlib
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import web_app  # noqa: E402
from capabilities import CapabilityManager  # noqa: E402
from capabilities.tools import index_freshness as module  # noqa: E402
from config_manager import ConfigManager  # noqa: E402
from security_manager import SecurityManager  # noqa: E402


def catalog():
    return {"ok": True, "tools": list(module.TOOLS), "schemas": {
        name: {"type": "object", "required": sorted(fields),
               "properties": {arg: {"type": "string"} for arg in fields}}
        for name, fields in module.TOOLS.items()}}


def envelope(row):
    return {"http_status": 200, "body": {"result": {"structuredContent": {
        "results": [row], "truncated": False, "total_rows": 1}}}}


class Gateway:
    def __init__(self):
        self.calls = []
        self.owner = "analyst"
        self.mode = "enabled"
        self.indexes = ["sample"]
        self.drop = False
        self.args = None
        self.reply = "complete"

    async def __call__(self, mcp, tool, args, timeout):
        self.calls.append((tool, args))
        base = {"schema_version": "1", "principal": self.owner}
        if tool == "splunk_get_user_info":
            return envelope({"username": self.owner})
        if tool == module.CAPS:
            return envelope({**base, "supported_contracts": ["1"], "index_freshness": {
                "mode": self.mode, "template": "index-event-activity@1", "max_runtime_seconds": 45,
                "max_window_seconds": 86400}})
        if tool == module.INDEXES:
            return envelope({**base, "indexes": self.indexes})
        rid = args["request_id"]
        sid = hashlib.sha256(f"v1\0{self.owner}\0{rid}".encode()).hexdigest()[:40]
        job = {**base, "request_id": rid, "job_ref": "discovery_freshness_" + sid}
        if tool == module.START:
            self.args = args
            if self.drop:
                raise asyncio.TimeoutError()
            return envelope({**job, "status": "accepted"})
        if tool == module.CANCEL:
            return envelope({**job, "status": "cancel_confirmed"})
        assert tool == module.STATUS
        return envelope({**job, **self.complete(), "status": self.reply})

    def complete(self):
        end = datetime.fromisoformat(self.args["latest_utc"].replace("Z", "+00:00"))
        return {
            "scope": {"index": "sample", "splunk_principal": self.owner, "job_owner": self.owner,
                      "template": "index-event-activity@1"},
            "completion": {"is_done": True, "is_failed": False, "is_finalized": False,
                           "dispatch_state": "DONE", "coverage": "complete", "limit_hit": False},
            "bounds": {"earliest_utc": self.args["earliest_utc"], "latest_utc": self.args["latest_utc"],
                       "server_max_runtime_seconds": 45, "mode": "historical", "runtime_limit_source": "job_max_time",
                       "sampled": False, "allow_partial_results": False},
            "result": {"source": "final", "event_count": 5, "total_rows": 1,
                       "latest_event_at": (end - timedelta(minutes=3)).strftime("%Y-%m-%dT%H:%M:%SZ")},
        }


class FreshnessTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.gateway = Gateway()
        self.mcp = SimpleNamespace(url="https://example.test/services/mcp", verify_ssl=True)
        self.service = module.Freshness(self.mcp, ["owner", "workspace", "token"], Fernet(Fernet.generate_key()),
                                        transport=self.gateway, clock=lambda: datetime(2026, 7, 2, tzinfo=timezone.utc).timestamp())
        self.view = await self.service.availability(catalog())
        self.data = {"revision": self.view["revision"], "index": "sample", "hours": 6, "threshold_minutes": 3}
        self.run_info = self.service.prepare(self.data, self.view)
        self.ticket = self.run_info["ticket"]

    async def test_lost_start_uses_status_only_and_exact_window(self):
        self.gateway.drop = True
        result = await self.service.run("start", self.ticket)
        self.assertEqual(result["finding"], "within_threshold")
        self.assertTrue(result["recovered"])
        self.assertEqual(result["age_seconds"], 180)
        self.assertEqual([name for name, _ in self.gateway.calls][-2:], [module.START, module.STATUS])
        args = self.gateway.args
        self.assertEqual(args, {"schema_version": "1", "request_id": self.run_info["request_id"],
                                "index": "sample", "earliest_utc": "2026-07-01T18:00:00Z",
                                "latest_utc": "2026-07-02T00:00:00Z", "max_runtime_seconds": "45"})
        self.assertEqual(self.gateway.calls[-1][1], {"schema_version": "1", "request_id": args["request_id"]})

    async def test_bounded_inputs_only(self):
        for change in ({"hours": True}, {"hours": 2}, {"index": "*"}, {"threshold_minutes": 361},
                       {"threshold_minutes": 0}, {"threshold_minutes": True}, {"query": "anything"}, {"revision": "old"}):
            with self.subTest(change=change), self.assertRaises(module.FreshnessError):
                self.service.prepare({**self.data, **change}, self.view)
        self.assertNotIn(module.START, dict(self.gateway.calls))

    async def test_missing_incompatible_off_probe_no_indexes_and_stale_catalog(self):
        self.assertEqual((await self.service.availability({"ok": True, "tools": []}))["state"], "missing")
        malformed = catalog()
        malformed["schemas"][module.START]["required"].pop()
        for bad in (malformed, dict(catalog(), error="timeout"), None):
            with self.assertRaises(module.FreshnessError):
                await self.service.availability(bad)
        for mode in ("off", "probe"):
            self.gateway.mode = mode
            view = await self.service.availability(catalog())
            self.assertEqual(view["state"], mode)
            with self.assertRaises(module.FreshnessError):
                self.service.prepare(self.data, view)
        self.gateway.mode = "enabled"
        self.gateway.indexes = []
        self.assertEqual((await self.service.availability(catalog()))["state"], "no_indexes")
        self.mcp.verify_ssl = False
        with self.assertRaises(module.FreshnessError):
            await self.service.availability(catalog())

    async def test_identity_workspace_account_and_ticket_change_stop_before_dispatch(self):
        original = self.service.binding
        for position in range(3):
            self.service.binding = list(original)
            self.service.binding[position] += "-changed"
            with self.assertRaises(module.FreshnessError):
                await self.service.run("start", self.ticket)
        self.service.binding = original
        with self.assertRaises(module.FreshnessError):
            await self.service.run("cancel", "changed")
        self.gateway.owner = "changed"
        with self.assertRaises(module.FreshnessError):
            await self.service.run("start", self.ticket)
        self.assertNotIn(module.START, dict(self.gateway.calls))

    async def test_incomplete_or_canceled_receipts_never_surface_aggregates(self):
        await self.service.run("start", self.ticket)
        for status in ("running", "incomplete", "dispatch_unconfirmed", "cancel_unconfirmed", "not_found"):
            self.gateway.reply = status
            result = await self.service.run("status", self.ticket)
            self.assertNotIn("result", result)
            self.assertNotIn("finding", result)
        self.assertEqual((await self.service.run("cancel", self.ticket))["status"], "cancel_confirmed")
        self.assertEqual(self.gateway.calls[-1][1], {"schema_version": "1", "request_id": self.run_info["request_id"]})

    async def test_positive_threshold_verified_zero_and_contradictions(self):
        await self.service.run("start", self.ticket)
        row = dict(self.gateway.complete(), job_ref="fixture", request_id=self.run_info["request_id"])

        def verify(candidate, threshold=None):
            return module.verify_complete(candidate, self.gateway.args, self.gateway.owner, threshold)

        self.assertEqual(verify(row)["finding"], "observed")
        self.assertEqual(verify(row, 1)["finding"], "over_threshold")
        zero = copy.deepcopy(row)
        zero["result"].update(event_count=0, latest_event_at=None)
        self.assertEqual(verify(zero, 1)["finding"], "empty")
        self.assertIsNone(verify(zero)["age_seconds"])
        for section, key, value in (
            ("bounds", "earliest_utc", "-1h"), ("bounds", "sampled", 0), ("bounds", "allow_partial_results", True),
            ("bounds", "server_max_runtime_seconds", 46), ("scope", "index", "elsewhere"),
            ("scope", "job_owner", "another"), ("completion", "is_finalized", True),
            ("completion", "limit_hit", True), ("completion", "coverage", "partial"), ("completion", "is_done", 1),
            ("result", "event_count", False), ("result", "event_count", 0), ("result", "total_rows", True),
            ("result", "latest_event_at", self.gateway.args["latest_utc"]), ("result", "latest_event_at", None),
            ("result", "source", "preview"), ("result", "raw", "private"),
        ):
            changed = copy.deepcopy(row)
            changed[section][key] = value
            with self.subTest(section=section, key=key), self.assertRaises(module.FreshnessError):
                verify(changed)
        del zero["result"]["latest_event_at"]
        with self.assertRaises(module.FreshnessError):
            verify(zero)

    async def test_invalid_envelopes_and_private_errors(self):
        row = {"schema_version": "1", "principal": "analyst"}
        for change in ({"truncated": True}, {"total_rows": True}, {"results": [row, row]}, {"results": []}):
            reply = envelope(row)
            reply["body"]["result"]["structuredContent"].update(change)
            with self.assertRaises(module.FreshnessError):
                module.receipt(reply, "analyst")
        reply = {"http_status": 200, "body": {"result": {"isError": True, "content": [
            {"text": json.dumps({"code": "pilot_capacity", "reason": "private"})}]}}}
        with self.assertRaises(module.FreshnessError) as caught:
            module.receipt(reply, "analyst")
        self.assertNotIn("private", str(caught.exception))
        self.assertEqual(caught.exception.code, "pilot_capacity")


class ModuleRouteTests(unittest.TestCase):
    url = "/api/modules/index-freshness"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(temp.name)
        self.manager = ConfigManager()
        self.assertTrue(self.manager.save_mcp_config("one", "https://one.example.test/services/mcp", "fixture", True, activate=True))
        self.security = SecurityManager("security.db")
        self.caps = CapabilityManager(self.manager, registry=web_app.capability_registry)
        self.gateway = Gateway()
        self.enterContext(patch.multiple(web_app, config_manager=self.manager, security_manager=self.security,
                                        capability_manager=self.caps, get_connection_tool_catalog=AsyncMock(return_value=catalog()),
                                        get_or_create_llm_client=unittest.mock.Mock(side_effect=AssertionError("AI called"))))
        self.enterContext(patch.object(module, "call_tool", self.gateway))
        self.client = TestClient(web_app.app)
        self.addCleanup(self.client.close)
        self.headers = {"X-Discovery-Workspace": web_app._mcp_workspace(self.manager.get())["scope_key"]}

    def enable(self):
        self.assertTrue(self.caps.install_capability(module.NAME).ok)
        self.assertTrue(self.caps.enable_capability(module.NAME).ok)

    def test_module_gate_stale_workspace_no_generic_mcp_and_rotated_token(self):
        self.assertEqual(self.client.get(self.url, headers=self.headers).status_code, 409)
        self.enable()
        self.assertEqual(self.client.get(self.url).status_code, 409)
        stale = self.client.get(self.url, headers={"X-Discovery-Workspace": "stale"})
        self.assertEqual(stale.headers.get("X-Discovery-Workspace-Changed"), "1")
        self.assertEqual(self.gateway.calls, [])
        view = self.client.get(self.url, headers=self.headers).json()
        self.assertEqual(view["state"], "ready")
        prepared = self.client.post(self.url + "/prepare", headers=self.headers,
                                    json={"revision": view["revision"], "index": "sample", "hours": 1}).json()
        self.manager.update_mcp(token="another-fixture")
        response = self.client.post(self.url + "/start", headers=self.headers, json={"ticket": prepared["ticket"]})
        self.assertEqual(response.status_code, 409)
        self.assertNotIn(module.START, dict(self.gateway.calls))
        with patch.object(web_app, "discover_mcp_tools", AsyncMock(return_value=set(module.TOOLS))):
            for name in module.TOOLS:
                result = asyncio.run(web_app.execute_mcp_tool_call({"params": {"name": name}}, self.manager.get()))
                self.assertEqual(result["status_code"], 403)

    def test_signed_in_role_assignment_and_owner_binding(self):
        self.enable()
        self.manager.update_security(auth_enabled=True)
        self.assertEqual(self.client.get(self.url, headers=self.headers).status_code, 401)
        for role, assignment, status in (("viewer", None, 403), ("admin", None, 409), ("analyst", "one", 200)):
            owner = self.security.create_user("test" + role, "Test-only-password!", role=role,
                                              require_password_reset=False, mcp_config_name=assignment)
            self.client.cookies.set(web_app.AUTH_SESSION_COOKIE_NAME, self.security.create_session(owner["id"])["session_token"])
            response = self.client.get(self.url, headers=self.headers if assignment or role == "admin" else
                                       {"X-Discovery-Workspace": web_app.DISCOVERY_SCOPE_NO_MCP})
            self.assertEqual(response.status_code, status, response.text)

    def prepare_one(self):
        self.enable()
        view = self.client.get(self.url, headers=self.headers).json()
        response = self.client.post(self.url + "/prepare", headers=self.headers,
                                    json={"revision": view["revision"], "index": "sample",
                                          "threshold_minutes": 10, "hours": 6})
        self.assertEqual(response.status_code, 200)
        return response.json()

    def test_reload_status_only_across_clients_and_repeat_start(self):
        request = self.prepare_one()
        data = {"ticket": request["ticket"]}
        original = {"request_id": request["request_id"]}
        self.assertFalse(self.client.get(self.url, headers=self.headers).json()["recent"])
        self.gateway.reply = "running"
        start = self.client.post(self.url + "/start", headers=self.headers, json=data)
        self.assertEqual(start.status_code, 200)
        self.gateway.reply = "complete"
        # New ConfigManager, HTTP client and recovery store open the same on-disk state.
        with patch.object(web_app, "config_manager", ConfigManager()):
            client = TestClient(web_app.app)
            self.addCleanup(client.close)
            recent = client.get(self.url, headers=self.headers).json()["recent"]
            self.assertEqual(len(recent), 1)
            self.assertNotIn("ticket", recent[0])
            self.assertEqual(recent[0]["hours"], 6)
            self.assertEqual(recent[0]["threshold_minutes"], 10)
            self.assertEqual(recent[0]["request_id"], original["request_id"])
            self.assertEqual(client.post(self.url + "/start", headers=self.headers, json=original).status_code, 409)
            for name, body in (("status", original), ("start", data)):
                restored = client.post(self.url + "/" + name, headers=self.headers, json=body).json()
                self.assertTrue(restored["recovered"])
                self.assertEqual(restored["finding"], "within_threshold")
                self.assertEqual(restored["request_id"], original["request_id"])
            self.assertEqual(client.post(self.url + "/cancel", headers=self.headers, json=original).json()["status"],
                             "cancel_confirmed")
        self.assertEqual(sum(t == module.START for t, _ in self.gateway.calls), 1)
        stored = Path("output/index_freshness/recovery.sqlite3").read_bytes()
        for value in (b"sample", b"analyst", b"fixture", request["request_id"].encode()):
            self.assertNotIn(value, stored)

    def test_untrusted_profile_blocks_module_before_catalog(self):
        self.enable()
        self.manager.update_mcp(verify_ssl=False)
        with patch.object(web_app, "get_connection_tool_catalog", AsyncMock()) as load:
            self.assertEqual(self.client.get(self.url, headers=self.headers).status_code, 409)
            load.assert_not_awaited()
        self.assertFalse(self.gateway.calls)

    def test_unavailable_storage_blocks_dispatch(self):
        request = self.prepare_one()
        with patch.object(web_app.RecoveryStore, "remember", side_effect=OSError("private path")):
            r = self.client.post(self.url + "/start", headers=self.headers, json={"ticket": request["ticket"]})
        self.assertEqual(r.json()["code"], "storage")
        self.assertNotIn("private path", r.text)
        self.assertNotIn(module.START, dict(self.gateway.calls))

    def test_recovery_prunes_expired_handles_and_rechecks_scope(self):
        request = self.prepare_one()
        self.client.post(self.url + "/start", headers=self.headers, json={"ticket": request["ticket"]})
        def get():
            return self.client.get(self.url, headers=self.headers).json().get("recent", [])

        original = {"request_id": request["request_id"]}
        self.gateway.indexes = ["other"]
        self.assertEqual(get(), [])
        self.gateway.indexes = ["sample"]
        self.gateway.owner = "someone_else"
        self.assertEqual(get(), [])
        self.assertEqual(self.client.post(self.url + "/status", headers=self.headers, json=original).status_code, 409)
        self.gateway.owner = "analyst"
        self.assertEqual(len(get()), 1)
        with patch.object(web_app, "owner_key", return_value="changed"):
            self.assertEqual(get(), [])
            self.assertEqual(self.client.post(self.url + "/status", headers=self.headers, json=original).status_code, 409)
        with patch.object(web_app, "RecoveryStore", return_value=web_app.RecoveryStore(clock=lambda: 9999999999)):
            self.assertEqual(get(), [])
        self.assertEqual(self.client.post(self.url + "/status", headers=self.headers, json=original).json()["code"], "expired")
        self.assertNotIn(module.STATUS, dict(self.gateway.calls))

    def test_diagnostics_are_explicit_read_only_and_do_not_activate(self):
        from discovery_dependencies import TOOL as dependencies
        self.enable()
        self.manager.save_mcp_config("two", "https://two.example.test/services/mcp", "fixture2", True, activate=False)
        url = "/api/mcp-configs/two/capabilities"
        catalog_data = catalog()
        catalog_data["tools"].extend(["splunk_get_user_info", dependencies])
        with patch.object(web_app, "get_connection_tool_catalog", AsyncMock(return_value=catalog_data)) as load:
            r = self.client.post(url)
            self.assertEqual(r.status_code, 200)
            self.assertIn("no-store", r.headers["cache-control"])
            self.assertEqual(load.call_args.args[0].mcp.url, "https://two.example.test/services/mcp")
            self.assertTrue(load.call_args.kwargs["force_refresh"])
            self.assertEqual(self.manager.get().active_mcp_config_name, "one")
            self.assertEqual(r.json()["companion"]["state"], "ready")
            self.assertTrue(r.json()["companion"]["dependencies_listed"])
            self.assertTrue(r.json()["companion"]["installed"])
            self.assertEqual(r.json()["constellation"]["state"], "missing")
            self.assertEqual([t for t, _ in self.gateway.calls], ["splunk_get_user_info", module.CAPS, module.INDEXES])
            self.assertNotIn("fixture2", r.text)
            self.assertNotIn("sample", r.text)
            catalog_data["schemas"][module.START]["required"].pop()
            self.assertEqual(self.client.post(url).json()["companion"]["incompatible"], [module.START])
            catalog_data["error"] = "private upstream details"
            bad = self.client.post(url)
            self.assertEqual(bad.json()["state"], "unavailable")
            self.assertNotIn("private upstream", bad.text)
            self.manager.get_mcp_config("two").verify_ssl = False
            self.assertEqual(self.client.post(url).json()["state"], "tls")
            self.assertEqual(load.call_count, 3)
        self.manager.update_security(auth_enabled=True)
        self.assertEqual(self.client.post(url).status_code, 401)
        owner = self.security.create_user("reader", "Test-only-password!", role="analyst",
                                          require_password_reset=False, mcp_config_name="one")
        self.client.cookies.set(web_app.AUTH_SESSION_COOKIE_NAME, self.security.create_session(owner["id"])["session_token"])
        self.assertEqual(self.client.post(url).status_code, 403)
