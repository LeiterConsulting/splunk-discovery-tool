"""Isolated tests for the one-time Discovery 4 local runtime snapshot."""

import sqlite3
import sys
import tempfile
import unittest
from contextlib import chdir, closing
from pathlib import Path

from starlette.responses import PlainTextResponse
from starlette.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools"))

from config_manager import ConfigManager
from live_four import initialize, MARKER, SameOrigin
from security_manager import SecurityManager


class LiveFourTests(unittest.TestCase):
    def test_runtime_import_is_independent_and_cannot_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, target = Path(tmp)/"stable", Path(tmp)/"live"
            src.mkdir()
            with chdir(src):
                cfg = ConfigManager()
                self.assertTrue(cfg.update_security(auth_enabled=True, external_api_enabled=True))
                self.assertTrue(cfg.save_mcp_config("test", "https://example.invalid/mcp", "fixture", activate=True))
                security = SecurityManager()
                signed_in = security.create_user("operator", "local-test-only", role="admin",
                                                 require_password_reset=False, mcp_config_name="test")
                session = security.create_session(signed_in["id"])["session_token"]
                for name in ["chat_data", "runtime_jobs", ".decisions", "workbench", "reports"]:
                    (Path("output")/name).mkdir(parents=True)
                with closing(sqlite3.connect("output/reports/library.sqlite3")) as db:
                    db.execute("CREATE TABLE reports (id INTEGER)")
                (Path("output")/"reports"/"example.md").write_text("original")
                original = Path("config.encrypted").read_bytes()
            initialize(src, target)
            self.assertEqual(original, (src/"config.encrypted").read_bytes())
            with chdir(target):
                self.assertTrue(Path(MARKER).is_file())
                self.assertEqual([p.name for p in Path("output").iterdir()], ["reports"])
                clone = SecurityManager()
                self.assertIsNone(clone.resolve_session(session))
                self.assertEqual(clone.authenticate_local_user("operator","local-test-only")["mcp_config_name"],"test")
                live = ConfigManager().get()
                self.assertFalse(live.security.external_api_enabled)
                self.assertFalse(live.security.external_mcp_enabled)
                self.assertEqual(live.active_mcp_config_name,"test")
                with closing(sqlite3.connect("output/reports/library.sqlite3")) as db:
                    self.assertEqual(db.execute("SELECT count(*) FROM reports").fetchone(), (0,))
                Path("output/reports/example.md").write_text("new")
            with self.assertRaises(ValueError):
                initialize(src, target)
            self.assertEqual((src/"output/reports/example.md").read_text(), "original")
            self.assertEqual((target/"output/reports/example.md").read_text(), "new")

    def test_launcher_restricts_host_and_origin_and_preserves_classic(self):
        with closing(TestClient(SameOrigin(PlainTextResponse("ok")), base_url="http://127.0.0.1:8004")) as client:
            self.assertEqual(client.get("/", follow_redirects=False).headers["location"], "/?ui=4")
            self.assertEqual(client.get("/?ui=classic").status_code, 200)
            self.assertEqual(client.post("/check",headers={"Origin":"http://127.0.0.1:8003"}).status_code,403)
            self.assertEqual(client.post("/check",headers={"Origin":"http://127.0.0.1:8004"}).status_code,200)
            self.assertEqual(client.get("/check",headers={"Host":"elsewhere.invalid"}).status_code,403)
