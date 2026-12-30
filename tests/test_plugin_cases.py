"""Offline route tests with synthetic identities, a local plugin and isolated encrypted files."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from capabilities import CapabilityManager, plugin_cases
from config_manager import ConfigManager
from incognito import IncognitoStore
import web_app


API = "/api/discovery/m26-14/cases"
PLUGIN = "m26_14_advisor"
PACK = "network_visibility_coverage"
URL = "https://example.invalid/mcp"
END = 1790000000


def fixture():
    primary = dict(match_count=8, observed_at_epoch=END + 3, earliest_epoch=END - 3600,
                   latest_epoch=END, newest_event_epoch=END - 90.5)
    native = dict(primary, with_endpoints=7, without_endpoints=1, source_types=2, observed_at_epoch=END + 60)
    reading = dict(checked_at="2026-11-01T23:00:00.003+00:00", timestamp="20260905_100302",
                   request_id="a" * 32, earliest_epoch=END - 3600, latest_epoch=END, cadence_minutes=5,
                   status="observed", complete=True, comparison="match", primary=primary, native=native)
    return dict(owner="Network duty team", rationale="Checked change record", closed=True, readings=[reading],
                records=[dict(state="Supported", reference=f"NOTE-{i}") for i in range(3)])


class PluginCaseTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        self.store = root / "cases"
        self.config = ConfigManager(str(root / "config.encrypted"))
        self.assertTrue(self.config.update_security(auth_enabled=True))
        self.assertTrue(self.config.save_mcp_config("lab", URL, "synthetic", activate=True))
        self.manager = CapabilityManager(self.config, registry=web_app.capability_registry)
        self.assertTrue(self.manager.install_capability(PLUGIN).ok)
        self.assertTrue(self.manager.enable_capability(PLUGIN).ok)
        self.privacy = IncognitoStore(root / "privacy", self.config.derived_fernet("incognito"))
        self.user = dict(id=3, role="analyst", username="reviewer", mcp_config_name="lab")
        for override in (
            patch.object(plugin_cases, "ROOT", self.store),
            patch.object(web_app, "config_manager", self.config),
            patch.object(web_app, "capability_manager", self.manager),
            patch.object(web_app, "incognito_store", self.privacy),
            patch.object(web_app, "ensure_local_auth_bootstrap_state"),
            patch.object(web_app.security_manager, "resolve_session", side_effect=lambda _: self.user),
            patch.object(web_app, "execute_mcp_tool_call", side_effect=AssertionError("No tool calls")),
        ):
            override.start()
            self.addCleanup(override.stop)
        self.client = TestClient(web_app.app, cookies={web_app.AUTH_SESSION_COOKIE_NAME: "fixture"})
        self.addCleanup(self.client.close)
        self.headers = {"X-Discovery-Workspace": web_app._mcp_workspace(self.config.get())["scope_key"]}

    def read(self):
        response = self.client.get(API, headers=self.headers)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn("no-store", response.headers["Cache-Control"])
        return response.json()

    def put(self, revision, cases):
        return self.client.put(API, headers=self.headers, json={"revision": revision, "cases": cases})

    def clear(self, revision):
        return self.client.request("DELETE", API, headers=self.headers, json={"revision": revision})

    def test_explicit_private_save_and_clear_keep_prior_and_partial_distinct(self):
        first = self.read()
        self.assertEqual(first["cases"], {})
        self.assertFalse(self.store.exists())
        self.assertEqual(first["scope_key"], self.headers["X-Discovery-Workspace"])
        self.assertEqual(first["plugin"]["sha256"], self.manager.get_capability_state(PLUGIN)["plugin_sha256"])
        case = fixture()
        case["records"][0]["reference"] = "0ab1234e567899fc/fd0cdccba99a010c"
        previous = case["readings"][0]
        previous["prior"] = {k: v for k, v in case.items() if k != "readings"}
        partial = {**previous, "checked_at": "2026-11-02T00:02:00Z", "timestamp": None, "request_id": "",
                   "complete": False, "status": "partial", "native": {}, "comparison": "unverified"}
        partial.pop("prior")
        case.update(closed=False, owner="", rationale="", records=[dict(state="Unreviewed", reference="")] * 3)
        case["readings"].append(partial)
        result = self.put(first["revision"], {PACK: case})
        self.assertEqual(result.status_code, 200, result.text)
        saved = self.read()
        self.assertEqual(result.json(), saved)
        self.assertEqual(saved["cases"], {PACK: case})
        data = next(self.store.glob("*.enc")).read_bytes()
        for value in (b"NOTE-1", b"Network duty team", b"reviewer", PACK.encode(), URL.encode()):
            self.assertNotIn(value, data)
        self.assertEqual(self.clear(first["revision"]).status_code, 409)
        cleared = self.clear(saved["revision"])
        self.assertEqual(cleared.status_code, 200, cleared.text)
        self.assertEqual(cleared.json(), self.read())
        self.assertEqual(cleared.json()["cases"], {})
        for old in (first, saved):
            self.assertEqual(self.put(old["revision"], {PACK: case}).status_code, 409)

    def test_scope_identity_and_privacy_apply_to_all_operations(self):
        first = self.read()
        saved = self.put(first["revision"], {PACK: fixture()}).json()
        self.user["id"] = 4
        self.assertEqual(self.read()["cases"], {})
        self.assertEqual(self.put(first["revision"], {PACK: fixture()}).status_code, 409)
        self.assertEqual(self.clear(saved["revision"]).status_code, 409)
        self.user["id"] = 3
        for credential, tls in (("rotated", True), ("synthetic", False)):
            self.assertTrue(self.config.save_mcp_config("lab", URL, credential, verify_ssl=tls, activate=True))
            self.assertEqual(self.read()["cases"], {})
            self.assertEqual(self.put(first["revision"], {PACK: fixture()}).status_code, 409)
        self.assertTrue(self.config.save_mcp_config("lab", URL, "synthetic", verify_ssl=True, activate=True))
        self.assertEqual(self.read(), saved)
        self.assertEqual(self.client.get(API).status_code, 409)
        self.assertEqual(self.client.get(API, headers={"X-Discovery-Workspace": "other"}).status_code, 409)
        self.privacy.set_preference("user_3", True)
        for method in ("GET", "PUT", "DELETE"):
            self.assertEqual(self.client.request(method, API, headers=self.headers).status_code, 403)
        self.privacy.set_preference("user_3", False)
        self.user["role"] = "viewer"
        self.assertEqual(self.client.get(API).status_code, 403)
        self.user["role"] = "admin"
        self.assertEqual(self.read(), saved)
        self.assertTrue(self.manager.disable_capability(PLUGIN).ok)
        self.assertEqual(self.client.get(API, headers=self.headers).status_code, 404)
        self.assertTrue(self.config.update_security(auth_enabled=False))
        self.assertEqual(self.client.get(API, headers=self.headers).status_code, 403)

    def test_concurrent_saves_reject_stale_revision_and_fail_closed_on_storage_errors(self):
        revision = self.read()["revision"]

        def save(owner):
            return self.put(revision, {PACK: dict(fixture(), owner=owner)})

        with ThreadPoolExecutor(max_workers=2) as pool:
            replies = list(pool.map(save, ["First", "Second"]))
        self.assertEqual(sorted(r.status_code for r in replies), [200, 409])
        saved = self.read()
        self.assertEqual(next(r.json() for r in replies if r.status_code == 200), saved)
        with patch.object(plugin_cases, "write_private_file", side_effect=OSError("private details")):
            failed = self.clear(saved["revision"])
            self.assertEqual(failed.status_code, 503)
            self.assertNotIn("private details", failed.text)
        self.assertEqual(self.read(), saved)
        file = next(self.store.glob("*.enc"))
        file.write_bytes(b"damaged file")
        self.assertEqual(self.client.get(API, headers=self.headers).status_code, 503)
        self.assertEqual(self.clear(saved["revision"]).status_code, 503)
        self.assertEqual(file.read_bytes(), b"damaged file")

    def test_recheck_after_request_rejects_changed_session_plugin_and_credentials(self):
        revision = self.read()["revision"]
        with patch.object(web_app.security_manager, "resolve_session", side_effect=[self.user, None]):
            self.assertEqual(self.put(revision, {PACK: fixture()}).status_code, 403)
        manifest, state = web_app._installed_evidence_plugin("m26-14")
        for field in ("plugin_sha256", "installed_at"):
            with self.subTest(field=field), patch.object(web_app, "_installed_evidence_plugin", side_effect=[
                    (manifest, state), (manifest, {**state, field: "changed"})]):
                self.assertEqual(self.put(revision, {PACK: fixture()}).status_code, 409)
        changed = deepcopy(self.config.get())
        changed.mcp.token = "replacement"
        resolve = web_app.resolve_effective_runtime_config

        def change_in_flight(*args, **kwargs):
            return resolve(*args, **kwargs) if kwargs.get("request") else changed

        with patch.object(web_app, "resolve_effective_runtime_config", side_effect=change_in_flight):
            self.assertEqual(self.put(revision, {PACK: fixture()}).status_code, 409)
        self.assertEqual(self.read()["cases"], {})

    def test_manifest_limits_numeric_keys_and_measurements_for_each_pack(self):
        manifest = json.loads((ROOT / "plugins" / PLUGIN / "plugin.json").read_text())
        cases = {}
        for pack in manifest["packs"]:
            case = fixture()
            reading = case["readings"][0]
            if pack["kind"] == "settings":
                row = dict(match_count=8, checked_count=8, inspected_count=8, observed_at_epoch=END)
                if "range" in pack:
                    row.update(min_seconds=60, max_seconds=120)
                reading.update(primary=row, earliest_epoch=None, latest_epoch=None, cadence_minutes=None)
            breakdown = {c["field"]: (END if c["type"] == "time" else 4)
                         for c in pack["verification"]["columns"]}
            reading["native"] = {**reading["primary"], **breakdown}
            cases[pack["id"]] = case
        result = self.put(self.read()["revision"], cases)
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(self.read()["cases"], cases)
        previous = self.read()
        bad = cases[PACK]["readings"][0]["native"]
        bad["unknown"] = 1
        self.assertEqual(self.put(previous["revision"], cases).status_code, 422)
        self.assertEqual(self.read(), previous)
        bad.pop("unknown")
        bad["with_endpoints"] = 3
        self.assertEqual(self.put(previous["revision"], cases).status_code, 422)

    def test_only_supported_matching_complete_readings_can_close_scoped_review(self):
        revision = self.read()["revision"]
        case = fixture()
        first = case["readings"][0]
        different = dict(first, comparison="different", native=dict(first["native"], match_count=9, with_endpoints=8))
        stale = dict(first, cadence_minutes=1, status="stale")
        zero = dict(first, status="gap", primary=dict(first["primary"], match_count=0, newest_event_epoch=None),
                    native=dict(first["native"], match_count=0, newest_event_epoch=None,
                                with_endpoints=0, without_endpoints=0, source_types=0))
        for reading in (different, stale, zero, dict(first, cadence_minutes=61),
                        dict(first, comparison="unverified", native={}),
                        dict(first, complete=False, status="partial", comparison="unverified", native={}, primary={})):
            with self.subTest(status=reading["status"], comparison=reading["comparison"]):
                case.update(readings=[reading])
                self.assertEqual(self.put(revision, {PACK: case}).status_code, 422)
                response = self.put(revision, {PACK: dict(case, closed=False)})
                self.assertEqual(response.status_code, 200, response.text)
                revision = response.json()["revision"]
        for state in ("Conflicts", "Confirmed absent", "Unavailable", "Unreviewed", "Supported"):
            case = fixture()
            case["records"][0].update(state=state, reference="" if state == "Supported" else "NOTE-3")
            self.assertEqual(self.put(revision, {PACK: case}).status_code, 422)
        for key in ("owner", "rationale"):
            self.assertEqual(self.put(revision, {PACK: {**fixture(), key: " "}}).status_code, 422)

    def test_invalid_or_unbounded_inputs_are_neither_echoed_nor_kept(self):
        revision = self.read()["revision"]
        case = fixture()
        reading = case["readings"][0]
        tag = "a" * 20 + "/10/3/1"
        bad = [
            dict(case, query="search index=private"), dict(case, rationale="index=private | stats count"),
            dict(case, owner=tag), dict(case, rationale="unexpected\nline"), dict(case, rationale="A" * 513),
            dict(case, readings=[reading] * 17), dict(case, readings=[]), dict(case, closed="true"),
            dict(case, records=[dict(state="Supported", reference=tag)] * 3),
            dict(case, records=case["records"][:-1]), dict(case, owner="A" * 97),
        ]
        for change in (
            dict(review_code=tag), dict(timestamp="../secret"), dict(cadence_minutes=0),
            dict(cadence_minutes=43201), dict(cadence_minutes=True), dict(earliest_epoch=END - 123),
            dict(primary=dict(reading["primary"], match_count=True)), dict(native={"private": 5}),
            dict(primary=dict(reading["primary"], match_count="8")), dict(latest_epoch=None),
            dict(native=dict(reading["native"], newest_event_epoch=END - 5)),
            dict(native=dict(reading["native"], earliest_epoch=END - 7200)),
        ):
            bad.append(dict(case, readings=[{**reading, **change}]))
        for i, invalid in enumerate(bad):
            with self.subTest(i=i):
                response = self.put(revision, {PACK: invalid})
                self.assertEqual(response.status_code, 422)
                self.assertNotIn(tag, response.text)
                self.assertNotIn("index=private", response.text)
        self.assertEqual(self.put(revision, {"unknown_pack": case}).status_code, 422)
        self.assertEqual(self.put(revision, {"payload": "x" * plugin_cases.MAX_BYTES}).status_code, 413)
        self.assertEqual(self.client.request("DELETE", API, headers=self.headers).status_code, 422)
        self.assertFalse(self.store.exists())
