"""MCP verification defaults, without opening a network connection."""

import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi import Request

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import web_app
from capabilities.tools.dashboards import call_tool
from config_manager import ConfigManager, MCPCredential
from discovery.engine import DiscoveryEngine
from troubleshooting import build_mcp_draft


class MCPVerificationTests(unittest.IsolatedAsyncioTestCase):
    url = "https://example.invalid/services/mcp"

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "config.encrypted"
        self.manager = ConfigManager(str(self.path))
        self.enterContext(patch.object(web_app, "config_manager", self.manager))
        self.request = Request({"type": "http", "headers": []})

    def test_new_runtime_and_engine_verify_by_default(self):
        self.assertTrue(self.manager.get().mcp.verify_ssl)
        self.assertTrue(MCPCredential("Example", self.url, "").verify_ssl)
        self.assertTrue(web_app.MCPSettings(url=self.url).verify_ssl)
        self.assertTrue(DiscoveryEngine(self.url, "", None).verify_ssl)
        self.assertTrue(self.manager.save_mcp_config("Example", self.url, "fixture", activate=True))
        reloaded = ConfigManager(str(self.path))
        self.assertTrue(reloaded.get().mcp.verify_ssl)
        self.assertTrue(reloaded.get_mcp_config("Example").verify_ssl)

    async def test_profile_edits_preserve_opt_out_but_new_connections_verify(self):
        async def save(name, url=self.url, **fields):
            data = web_app.MCPConfigCreate(name=name, url=url, activate=False, **fields)
            await web_app.save_mcp_config(self.request, data)
            return ConfigManager(str(self.path)).get_mcp_config(name).verify_ssl

        self.assertFalse(await save("Existing", token="fixture", verify_ssl=False))
        self.assertTrue(self.manager.load_mcp_config("Existing"))
        self.assertFalse(await save("Existing", description="Edited"))
        self.assertFalse(self.manager.get().mcp.verify_ssl)
        self.assertTrue(await save("New"))
        self.assertTrue(await save("Existing", url="https://other.invalid/services/mcp"))

    async def test_connection_test_and_troubleshoot_agree_on_tls(self):
        self.assertTrue(self.manager.save_mcp_config("Existing", self.url, "fixture", verify_ssl=False))
        for overrides, expected in (
            ({}, True),
            ({"verify_ssl": False}, False),
            ({"name": "Existing"}, False),
            ({"name": "Existing", "verify_ssl": True}, True),
            ({"name": "Existing", "url": "https://other.invalid/mcp"}, True),
        ):
            payload = {"url": self.url, "token": "fixture", **overrides}
            with self.subTest(overrides=overrides):
                self.assertIs(build_mcp_draft(payload, self.manager).verify_ssl, expected)
                with patch("httpx.AsyncClient") as client:
                    post = AsyncMock()
                    post.return_value.status_code = 200
                    client.return_value.__aenter__.return_value.post = post
                    response = await web_app.test_mcp_connection(self.request, payload)
                    self.assertEqual(response["status"], "success")
                    self.assertIs(client.call_args.kwargs["verify"], expected)

    async def test_missing_verification_uses_verified_transport_and_cache_identity(self):
        config = SimpleNamespace(mcp=SimpleNamespace(url=self.url))
        default_identity = web_app._build_mcp_runtime_identity(config)
        for fields, expected in (({}, True), ({"verify_ssl": None}, True), ({"verify_ssl": False}, False)):
            config.mcp = SimpleNamespace(url=self.url, **fields)
            self.assertEqual(web_app._build_mcp_runtime_identity(config) == default_identity, expected)
            with patch("httpx.AsyncClient") as client:
                post = AsyncMock(return_value=SimpleNamespace(status_code=200, json=lambda: {}))
                client.return_value.__aenter__.return_value.post = post
                await call_tool(config.mcp, "fixture", {}, 1)
                self.assertIs(client.call_args.kwargs["verify"], expected)

    def test_unassigned_viewer_cannot_see_the_active_profile_or_trust_setting(self):
        self.assertTrue(self.manager.save_mcp_config("Existing", self.url, "fixture", verify_ssl=False, activate=True))
        self.assertIs(web_app._connection_info(self.request)["mcp"]["verify_ssl"], False)
        self.request.state.auth_user = {"id": "viewer", "role": "viewer"}
        with patch.object(web_app, "is_auth_enabled", return_value=True):
            mcp = web_app._connection_info(self.request)["mcp"]
            self.assertFalse(mcp["configured"])
            self.assertIsNone(mcp["verify_ssl"])
            self.assertIsNone(mcp["profile_name"])
            self.assertEqual(mcp["host"], "")
