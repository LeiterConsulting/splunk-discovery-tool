"""Official launchers share the same bind, sign-in and recovery requirements."""

import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))
from config_manager import ConfigManager, ConfigRecoveryError  # noqa: E402
from main import _bind_host, _resolve_startup_port  # noqa: E402
from security_manager import SecurityManager  # noqa: E402


class StartupTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.vault = ConfigManager(self.root / "config.encrypted")
        self.config = self.vault.get()
        self.db = self.root / "security.db"

    def test_new_and_legacy_demo_stay_local(self):
        for host in ("localhost", "127.0.0.1", "0.0.0.0", "::", "192.0.2.7"):
            self.config.server.host = host
            self.assertEqual(_bind_host(self.config, None), "127.0.0.1")
        self.assertEqual(_bind_host(self.config, None, "::1"), "::1")
        for override in ("0.0.0.0", "192.0.2.7", "::", "", "invalid"):
            with self.assertRaises(ValueError):
                _bind_host(self.config, None, override)

    def test_network_setup_requires_sign_in_and_a_ready_administrator(self):
        self.config.server.host = "0.0.0.0"
        self.config.security.auth_enabled = True
        accounts = SecurityManager(str(self.db))
        self.assertEqual(_bind_host(self.config, accounts), "127.0.0.1")
        with self.assertRaises(ValueError):
            _bind_host(self.config, accounts, "0.0.0.0")
        accounts.ensure_bootstrap_admin(require_password_reset=False)
        with self.assertRaises(ValueError):
            _bind_host(self.config, accounts, "0.0.0.0")
        user_id = accounts.list_users()[0]["id"]
        accounts.update_password(user_id, "local-test-only", require_password_reset=True)
        self.assertFalse(accounts.network_admin_ready())
        accounts.update_password(user_id, "local-test-only-2")
        self.assertEqual(_bind_host(self.config, accounts, "0.0.0.0"), "0.0.0.0")
        self.config.security.auth_provider = "oidc"
        with self.assertRaises(ValueError):
            _bind_host(self.config, accounts, "::")
        self.config.security.oidc.issuer_url = "https://example.invalid"
        self.config.security.oidc.client_id = self.config.security.oidc.client_secret = "fixture"
        self.assertEqual(_bind_host(self.config, accounts, "::"), "::")

    def test_port_selection_leaves_busy_listener_alone_and_never_wraps(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            sock.listen(2)
            port = sock.getsockname()[1]
            with self.assertRaises(ValueError):
                _resolve_startup_port(port, 0)
            self.assertEqual(sock.getsockname()[1], port)
        with patch("main._is_port_available", side_effect=[False, True]):
            self.assertEqual(_resolve_startup_port(43000), 43001)
        with patch("main._is_port_available", return_value=False) as probe, self.assertRaises(ValueError):
            _resolve_startup_port(65535)
        probe.assert_called_once()
        for value in (0, True, 65536, "8000"):
            with self.assertRaises(ValueError):
                _resolve_startup_port(value)

    def test_missing_or_invalid_account_store_stops_before_reinitialization(self):
        SecurityManager.check_existing_database(str(self.db), required=False)
        with self.assertRaises(ConfigRecoveryError):
            SecurityManager.check_existing_database(str(self.db), required=True)
        self.assertFalse(self.db.exists())
        self.db.write_bytes(b"unreadable")
        for required in (True, False):
            with self.assertRaises(ConfigRecoveryError):
                SecurityManager.check_existing_database(str(self.db), required=required)
        self.assertEqual(self.db.read_bytes(), b"unreadable")

    def test_both_entrypoints_refuse_partial_restore_before_serving(self):
        self.assertTrue(self.vault.update_security(auth_enabled=True))
        before = self.vault.config_path.read_bytes()
        for entry in ("main.py", "web_app.py"):
            proc = subprocess.run(
                [sys.executable, "-B", str(SRC / entry)], cwd=self.root, timeout=40,
                capture_output=True, text=True, env={**os.environ, "DISCOVERY_BIND_HOST": "127.0.0.1"},
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("configuration recovery required", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)
            self.assertNotIn("Web Interface:", proc.stdout)
            self.assertFalse(self.db.exists())
            self.assertEqual(self.vault.config_path.read_bytes(), before)

    def test_fixed_sign_in_blocks_live_mode_switch_before_other_settings(self):
        # Use a separate interpreter so no other suite's web_app globals carry over.
        code = """
import asyncio
from unittest.mock import patch
import web_app as web
web.app.state.fixed_sign_in = True
with patch.object(web, 'require_admin_user'), patch.object(web.config_manager, 'update_server') as save:
    for change in ({'auth_enabled': False}, {'auth_provider': 'oidc'}):
        try:
            asyncio.run(web.update_config(None, web.ConfigUpdate(server={'host':'127.0.0.1','port':8282,'cors_origins':[],'trusted_hosts':[]}, security=change)))
        except web.HTTPException as error:
            assert error.status_code == 400
        else:
            raise AssertionError('sign-in change was accepted')
    save.assert_not_called()
"""
        subprocess.run([sys.executable, "-B", "-c", code], cwd=self.root, check=True,
                       env={**os.environ, "PYTHONPATH": str(SRC)}, timeout=40)
