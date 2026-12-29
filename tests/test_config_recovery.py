"""Configuration startup and recovery in isolated Discovery runtimes."""

import copy
import os
import sys
import tempfile
import unittest
from contextlib import chdir
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from config_manager import ConfigManager, ConfigRecoveryError


class ConfigRecoveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.config = self.root / "config.encrypted"
        self.key = self.root / ".config.key"

    def snapshot(self):
        return {
            path.relative_to(self.root): path.read_bytes() if path.is_file() else None
            for path in self.root.rglob("*")
        }

    def assert_refused(self):
        before = self.snapshot()
        with patch.object(Fernet, "generate_key") as generate, self.assertRaises(ConfigRecoveryError) as error:
            ConfigManager(self.config)
        generate.assert_not_called()
        self.assertEqual(self.snapshot(), before)
        message = str(error.exception)
        for expected in ("config.encrypted", ".config.key", "backup"):
            self.assertIn(expected, message)
        self.assertNotIn("private-marker", message)

    def test_first_run_and_restart_keep_matching_files_beside_the_configuration(self):
        other = self.root / "other"
        other.mkdir()
        (other / ".config.key").write_bytes(b"private-marker")
        (self.root / "output").mkdir()
        (self.root / "output/notes.txt").write_text("unrelated")
        with chdir(other):
            manager = ConfigManager(self.config)
            self.assertEqual(manager.get().server.host, "127.0.0.1")
            self.assertTrue(manager.update_server(host="0.0.0.0", port=8123))
            self.assertTrue(manager.update_security(auth_enabled=True))
            self.assertTrue(manager.save_credential("test", "custom", "private-marker", "local"))
        self.assertEqual((other / ".config.key").read_bytes(), b"private-marker")
        if os.name != "nt":
            for path in self.config, self.key:
                self.assertEqual(path.stat().st_mode & 0o077, 0)
        before = self.snapshot()
        restored = ConfigManager(self.config).get()
        self.assertEqual((restored.server.host, restored.server.port), ("0.0.0.0", 8123))
        self.assertIs(restored.security.auth_enabled, True)
        self.assertEqual(restored.saved_credentials["test"].api_key, "private-marker")
        self.assertEqual(self.snapshot(), before)

    def test_either_file_missing_invalid_or_mismatched_stops_without_replacing_it(self):
        manager = ConfigManager(self.config)
        for path, replacement in (
            (self.key, None), (self.config, None), (self.key, b"private-marker"),
            (self.key, Fernet.generate_key()), (self.config, b""), (self.config, b"private-marker"),
        ):
            with self.subTest(file=path.name, missing=replacement is None):
                original = path.read_bytes()
                if replacement is None:
                    path.unlink()
                else:
                    path.write_bytes(replacement)
                self.assert_refused()
                self.assertFalse(manager.save(manager.get()))
                if replacement is None:
                    self.assertFalse(path.exists())
                else:
                    self.assertEqual(path.read_bytes(), replacement)
                path.write_bytes(original)

    def test_existing_private_data_or_prior_settings_block_initialization(self):
        for name in (
            "security.db", "security.db-wal", "security.db-shm", "security.db-journal",
            "config.encrypted.corrupted-20260101", ".discovery-4-live", ".discovery-plugins/plugin.json",
            "output/.decisions/reviews.sqlite3", "output/.plugin-cases/test", "output/incognito/test",
            "output/chat_data/goals/local.json", "output/knowledge_library/assets.json",
            "output/scopes/test/data", "output/v2_intelligence_blueprint_20260101_000000.json",
        ):
            with self.subTest(marker=name), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"private-marker")
                with self.assertRaises(ConfigRecoveryError):
                    ConfigManager(root / "config.encrypted")
                self.assertFalse((root / "config.encrypted").exists())
                self.assertFalse((root / ".config.key").exists())
                self.assertEqual(path.read_bytes(), b"private-marker")

    def test_malformed_authenticated_payload_never_becomes_demo_mode(self):
        manager = ConfigManager(self.config)
        for data in (
            {"server": {}, "version": "3.9.0"}, {"server": {}, "security": {}},
            {}, [], {"server": None}, {"server": {}, "security": None},
            {"server": {}, "security": {"auth_enabled": "false"}},
            {"server": {}, "security": {"auth_enabled": 1}},
            {"server": {}, "security": {"auth_enabled": True, "auth_provider": "private-marker"}},
            {"server": {}, "security": {"auth_enabled": True, "oidc": {"private-marker": "invalid"}}},
        ):
            with self.subTest(data=data):
                self.config.write_bytes(manager._encrypt(data))
                self.assert_refused()

    def test_older_config_still_loads_without_a_rewrite(self):
        manager = ConfigManager(self.config)
        self.config.write_bytes(manager._encrypt({"server": {"port": 8081}, "future_field": True}))
        before = self.snapshot()
        config = ConfigManager(self.config).get()
        self.assertEqual(config.server.port, 8081)
        self.assertEqual(config.server.host, "127.0.0.1")
        self.assertEqual(self.snapshot(), before)

    def test_read_failure_does_not_print_underlying_private_error(self):
        ConfigManager(self.config)
        before = self.snapshot()
        with patch.object(Path, "read_bytes", side_effect=PermissionError("private-marker")), \
                patch("builtins.print") as log, self.assertRaises(ConfigRecoveryError) as error:
            ConfigManager(self.config)
        log.assert_not_called()
        self.assertNotIn("private-marker", str(error.exception))
        self.assertEqual(self.snapshot(), before)

    def test_stale_credential_writes_preserve_active_and_saved_profiles_and_newer_file(self):
        stale = ConfigManager(self.config)
        for name in ("first", "second"):
            activate = name == "first"
            self.assertTrue(stale.save_credential(name, "custom", f"key-{name}", name, activate=activate))
            self.assertTrue(stale.save_mcp_config(name, f"https://{name}.invalid", f"token-{name}", activate=activate))
        original = copy.deepcopy(stale.get())
        latest = ConfigManager(self.config)
        self.assertTrue(latest.update_server(port=8123))
        on_disk = self.snapshot()

        for operation, attempt in (
            ("edit credential", lambda: stale.save_credential("first", "custom", "changed", "new", activate=True)),
            ("activate credential", lambda: stale.load_credential("second")),
            ("delete credential", lambda: stale.delete_credential("first")),
            ("edit profile", lambda: stale.save_mcp_config("first", "https://new.invalid", "changed", activate=True)),
            ("activate profile", lambda: stale.load_mcp_config("second")),
            ("delete profile", lambda: stale.delete_mcp_config("first")),
            ("edit active model", lambda: stale.update_llm(model="new")),
            ("edit active connection", lambda: stale.update_mcp(url="https://new.invalid")),
        ):
            with self.subTest(operation=operation):
                self.assertFalse(attempt())
                self.assertIn("changed", stale.last_save_error or "")
                self.assertEqual(stale.get(), original)
                self.assertEqual(self.snapshot(), on_disk)
        self.assertEqual(ConfigManager(self.config).get(), latest.get())

    def test_failed_rename_never_truncates_original(self):
        manager = ConfigManager(self.config)
        before = self.snapshot()
        with patch("config_manager.os.replace", side_effect=PermissionError), \
                patch("builtins.print"), patch("traceback.print_exc"):
            self.assertFalse(manager.save_mcp_config("test", "https://test.invalid", "private-marker"))
        self.assertEqual(before, self.snapshot())
