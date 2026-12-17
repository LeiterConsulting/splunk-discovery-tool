from datetime import datetime, timezone
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from unittest import TestCase

from discovery_config import APP_ID
from discovery_operator import MCP_TOOLS, expected_tools, inspect_store, operator_allowed, operator_snapshot, read_catalog


def definition(tool):
    return {"tool_id": f"{APP_ID}:{APP_ID}_{tool['name']}", "_meta": {"external_app_id": APP_ID, "execution": {
        "type": "api", "method": tool["method"], "endpoint": tool["endpoint"],
    }}}


class OperatorStatusTests(TestCase):
    def test_operator_requires_same_user_admin_role_and_catalog_capability(self):
        context = {"username": "operator", "roles": ["admin"], "capabilities": ["mcp_tool_admin"]}
        self.assertTrue(operator_allowed(context, "operator"))
        self.assertFalse(operator_allowed(context, "different"))
        self.assertFalse(operator_allowed({**context, "roles": ["power"]}, "operator"))
        self.assertFalse(operator_allowed({**context, "capabilities": ["search"]}, "operator"))

    def test_snapshot_reports_expected_catalog_and_never_initializes_storage(self):
        expected = expected_tools()
        self.assertEqual(len(expected), 5)
        definitions = [definition(tool) for tool in expected]
        definitions[1]["_meta"]["execution"]["endpoint"] = "/wrong"
        enabled = [{"tool_id": definitions[0]["tool_id"]}]

        def fetch(path, **query):
            self.assertEqual(path, MCP_TOOLS)
            return {"enabled_tools": enabled} if query else {"tools": definitions[:3]}

        with TemporaryDirectory() as directory:
            root = Path(directory) / "never-created"
            snapshot = operator_snapshot(fetch, root, datetime(2026, 12, 3, tzinfo=timezone.utc))
            self.assertFalse(root.exists())
            self.assertEqual(snapshot["checked_at"], "2026-12-03T00:00:00Z")
            self.assertEqual(snapshot["store"], {"state": "not_initialized"})
            self.assertEqual(snapshot["catalog"]["registered"], 3)
            self.assertEqual(snapshot["catalog"]["enabled"], 1)
            self.assertEqual([t["registration"] for t in snapshot["catalog"]["tools"]],
                             ["registered", "mismatch", "registered", "missing", "missing"])

    def test_unavailable_enablement_keeps_registration_readback(self):
        expected = expected_tools()

        def fetch(path, **query):
            if query:
                raise OSError("private upstream failure")
            return {"tools": [definition(tool) for tool in expected]}

        status = read_catalog(fetch, expected)
        self.assertEqual(status["registered"], 5)
        self.assertIsNone(status["enabled"])
        self.assertTrue(all(t["enabled"] is None for t in status["tools"]))

    def test_read_only_database_reports_counts_and_missing_state(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            database = root / "requests.sqlite3"
            connection = sqlite3.connect(database)
            with connection:
                connection.execute("CREATE TABLE freshness_requests (owner TEXT)")
                connection.execute("INSERT INTO freshness_requests VALUES ('private-owner')")
            connection.close()
            before = database.read_bytes()
            self.assertEqual(inspect_store(root), {"state": "readable", "retained": 1})
            self.assertEqual(database.read_bytes(), before)
            database.unlink()
            (root / "initialized").touch()
            self.assertEqual(inspect_store(root), {"state": "unavailable"})
            self.assertFalse(database.exists())
