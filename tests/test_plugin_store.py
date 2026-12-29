"""Exercise the installed package lifecycle using disposable encrypted configs."""

import hashlib
import json
import os
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from capabilities import plugin_store
from capabilities.install_manager import CapabilityManager
from capabilities.models import CapabilityConfig
from config_manager import ConfigManager


NAME = "m26_14_advisor"
SOURCE = ROOT / "plugins" / NAME / "plugin.json"
RELEASE = plugin_store.PLUGIN_CATALOG[NAME]


class PluginLifecycleTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(self.root)
        # The working directory and the config directory deliberately differ.
        self.path = self.root / "private" / "config.encrypted"
        self.path.parent.mkdir()
        self.runtime = self.path.parent / ".discovery-plugins" / f"{NAME}.json"
        self.manager = self.restart()

    def restart(self):
        return CapabilityManager(ConfigManager(str(self.path)))

    def activate(self):
        self.assertTrue(self.manager.install_capability(NAME).ok)
        self.assertTrue(self.manager.enable_capability(NAME).ok)
        self.assertTrue(self.manager.test_capability(NAME).ok)

    def test_install_disable_remove_and_reinstall_preserve_settings_only(self):
        data = SOURCE.read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), RELEASE.sha256)
        self.assertFalse(self.runtime.parent.exists())
        self.assertIsNone(self.manager.load_plugin(NAME))
        self.assertFalse(self.manager.enable_capability(NAME).ok)
        installed = self.manager.install_capability(NAME)
        self.assertTrue(installed.ok)
        self.assertTrue(installed.state["plugin_verified"])
        self.assertEqual(installed.state["version"], RELEASE.version)
        self.assertTrue(installed.state["config"]["allow_bespoke_follow_up"])
        self.assertFalse(installed.state["enabled"])
        self.assertIsNone(self.manager.load_plugin(NAME))
        self.assertEqual(self.runtime.read_bytes(), data)
        if os.name != "nt":
            self.assertEqual(self.runtime.parent.stat().st_mode & 0o777, 0o700)
            self.assertEqual(self.runtime.stat().st_mode & 0o777, 0o600)
        self.assertTrue(self.manager.update_capability_config(NAME, {"allow_bespoke_follow_up": False}).ok)
        self.activate()  # Repeating install is idempotent.
        self.manager = self.restart()
        self.assertEqual(self.manager.load_plugin(NAME), json.loads(data))
        self.manager.load_plugin(NAME)["packs"].clear()
        self.assertTrue(self.manager.load_plugin(NAME)["packs"])
        disabled = self.manager.disable_capability(NAME)
        self.assertTrue(disabled.ok)
        self.assertTrue(disabled.state["plugin_verified"])
        self.assertIsNone(disabled.state["workspace"])
        self.assertIsNone(self.manager.load_plugin(NAME))
        self.assertTrue(self.runtime.is_file())
        self.assertTrue(self.manager.enable_capability(NAME).ok)
        sibling = self.runtime.with_name("leave-alone.json")
        sibling.write_bytes(b"untouched")
        removed = self.manager.uninstall_capability(NAME)
        self.assertTrue(removed.ok)
        self.assertFalse(removed.state["installed"])
        self.assertFalse(removed.state["plugin_verified"])
        self.assertIsNone(removed.state["version"])
        self.assertIsNone(removed.state["installed_at"])
        self.assertEqual(removed.state["runtime_state"], {})
        self.assertFalse(self.runtime.exists())
        self.assertIsNone(self.manager.load_plugin(NAME))
        self.assertEqual(sibling.read_bytes(), b"untouched")
        self.assertEqual(SOURCE.read_bytes(), data)
        self.manager = self.restart()
        self.assertIsNone(self.manager.load_plugin(NAME))
        self.assertTrue(self.manager.uninstall_capability(NAME).ok)
        reinstalled = self.manager.install_capability(NAME)
        self.assertTrue(reinstalled.ok)
        self.assertFalse(reinstalled.state["enabled"])
        self.assertFalse(reinstalled.state["config"]["allow_bespoke_follow_up"])
        self.assertTrue(self.manager.enable_capability(NAME).ok)
        self.assertEqual(self.manager.load_plugin(NAME), json.loads(data))

    def test_bundled_state_never_activates_a_plugin(self):
        legacy = CapabilityConfig(
            name=NAME, installed=True, enabled=True, version="bundled", health_status="ready",
            config={"allow_bespoke_follow_up": False, "live_validation_limit": 2},
            runtime_state={"historical": "old"},
        )
        self.assertTrue(self.manager.config_manager.save_capability(legacy))
        manager = self.restart()
        state = manager.get_capability_state(NAME)
        self.assertEqual(state["install_method"], "plugin")
        self.assertFalse(state["installed"])
        self.assertFalse(state["enabled"])
        self.assertEqual(state["runtime_state"], {})
        self.assertFalse(self.runtime.exists())
        self.assertFalse(manager.enable_capability(NAME).ok)
        installed = manager.install_capability(NAME)
        self.assertTrue(installed.ok)
        self.assertFalse(installed.state["enabled"])
        self.assertFalse(installed.state["config"]["allow_bespoke_follow_up"])
        self.assertEqual(installed.state["config"]["live_validation_limit"], 2)

    def test_reupgrade_preserves_verified_installation_and_enablement_without_media(self):
        self.activate()
        self.assertTrue(self.manager.update_capability_config(NAME, {"allow_bespoke_follow_up": False}).ok)
        original = self.manager.config_manager.get_capability(NAME)
        with patch.object(plugin_store, "DISTRIBUTION_ROOT", self.root / "no-media"):
            for enabled in (True, False):
                with self.subTest(enabled=enabled):
                    if not enabled:
                        self.assertTrue(self.manager.disable_capability(NAME).ok)
                    # 3.9 also merges its own bundled defaults into saved options.
                    rolled_back = replace(
                        self.manager.config_manager.get_capability(NAME), install_method="internal",
                        config={"live_validation_limit": 6, **original.config},
                    )
                    self.assertTrue(self.manager.config_manager.save_capability(rolled_back))
                    self.manager = self.restart()
                    state = self.manager.get_capability_state(NAME)
                    self.assertTrue(state["plugin_verified"])
                    self.assertEqual(state["enabled"], enabled)
                    self.assertEqual(state["installed_at"], original.installed_at)
                    self.assertEqual(state["version"], original.version)
                    self.assertEqual(state["runtime_state"], original.runtime_state)
                    self.assertEqual(state["config"], rolled_back.config)
                    saved = self.restart()
                    self.assertEqual(saved.config_manager.get_capability(NAME).install_method, "plugin")
                    self.assertEqual(saved.load_plugin(NAME) is not None, enabled)

    def test_reupgrade_requires_complete_record_and_installed_bytes(self):
        self.activate()
        vault = self.manager.config_manager
        record = replace(vault.get_capability(NAME), install_method="internal")
        for changes in (
            {"installed": False}, {"enabled": "yes"}, {"version": "bundled"}, {"install_method": "pip"},
            {"installed_at": None}, {"installed_at": "invalid"}, {"installed_at": "2026-01-01"},
            {"restart_required": True}, {"runtime_state": {}}, {"runtime_state": {"sha256": "wrong"}},
            {"runtime_state": {**record.runtime_state, "historical": True}},
        ):
            with self.subTest(changes=changes):
                # Restart can persist the rejected record as uninstalled.
                # Start each case with a fresh view of the vault.
                self.assertTrue(ConfigManager(self.path).save_capability(replace(record, **changes)))
                manager = self.restart()
                self.assertFalse(manager.get_capability_state(NAME)["installed"])
                self.assertIsNone(manager.load_plugin(NAME))
                self.assertEqual(self.runtime.read_bytes(), SOURCE.read_bytes())
        for damage in ("modified", "missing"):
            with self.subTest(damage=damage):
                self.assertTrue(ConfigManager(self.path).save_capability(record))
                if damage == "modified":
                    self.runtime.write_bytes(SOURCE.read_bytes() + b" ")
                else:
                    self.runtime.unlink()
                manager = self.restart()
                self.assertIsNone(manager.load_plugin(NAME))
                self.assertFalse(manager.get_capability_state(NAME)["plugin_verified"])
                self.assertEqual(self.runtime.exists(), damage == "modified")

    def test_reupgrade_does_not_reinstall_removed_plugin(self):
        self.activate()
        self.assertTrue(self.manager.uninstall_capability(NAME).ok)
        vault = self.manager.config_manager
        self.assertTrue(vault.save_capability(replace(vault.get_capability(NAME), install_method="internal")))
        manager = self.restart()
        self.assertFalse(manager.get_capability_state(NAME)["installed"])
        self.assertIsNone(manager.load_plugin(NAME))
        self.assertFalse(self.runtime.exists())

    def test_host_and_installed_runtime_work_without_install_media(self):
        self.activate()
        with patch.object(plugin_store, "DISTRIBUTION_ROOT", self.root / "no-media"):
            manager = self.restart()
            self.assertEqual(manager.load_plugin(NAME)["id"], NAME)
            self.assertFalse(manager.get_capability_state(NAME)["package_available"])
            self.assertTrue(manager.uninstall_capability(NAME).ok)
            manager = self.restart()
            state = manager.list_capabilities(refresh_health=False)[NAME]
            self.assertFalse(state["runtime_available"])
            self.assertIsNone(state["workspace"])
            self.assertIsNone(manager.load_plugin(NAME))
            self.assertFalse(manager.install_capability(NAME).ok)
            self.assertTrue(manager.install_capability("rag_local").ok)

    def test_runtime_damage_never_falls_back_to_install_media_or_cached_health(self):
        for damage in ("modified", "missing"):
            with self.subTest(damage=damage):
                self.activate()
                if damage == "modified":
                    self.runtime.write_bytes(SOURCE.read_bytes() + b" ")
                else:
                    self.runtime.unlink()
                self.assertIsNone(self.manager.load_plugin(NAME))
                state = self.manager.get_capability_state(NAME, refresh_health=False)
                self.assertFalse(state["plugin_verified"])
                self.assertFalse(state["enabled"])
                self.assertIsNone(state["workspace"])
                self.assertEqual(state["health_status"], "unavailable")
                self.assertFalse(self.manager.enable_capability(NAME).ok)
                self.assertFalse(self.manager.test_capability(NAME).ok)
                self.manager = self.restart()
                self.assertFalse(self.manager.config_manager.get_capability(NAME).enabled)
                self.assertTrue(self.manager.uninstall_capability(NAME).ok)
                self.assertFalse(self.runtime.exists())

    def test_unreviewed_or_incompatible_package_is_refused_before_write(self):
        media = self.root / "media"
        target = media / NAME / "plugin.json"
        target.parent.mkdir(parents=True)
        with patch.object(plugin_store, "DISTRIBUTION_ROOT", media):
            target.write_bytes(SOURCE.read_bytes() + b" ")
            self.assertFalse(self.manager.install_capability(NAME).ok)
            self.assertFalse(self.runtime.exists())
            for update in ({"id": "different"}, {"version": "2.0.0"}, {"api_version": 2}, {"api_version": True}):
                with self.subTest(update=update):
                    data = json.dumps({**json.loads(SOURCE.read_bytes()), **update}).encode()
                    target.write_bytes(data)
                    release = replace(RELEASE, sha256=hashlib.sha256(data).hexdigest())
                    with patch.dict(plugin_store.PLUGIN_CATALOG, {NAME: release}):
                        self.assertFalse(self.manager.install_capability(NAME).ok)
                        self.assertFalse(self.runtime.exists())

    def test_no_path_or_pip_install_and_no_overwrite_of_unrecorded_files(self):
        with patch("capabilities.install_manager.subprocess.run") as run:
            for name in ("../outside", "https://invalid.example/plugin.json", NAME + "/other"):
                self.assertFalse(self.manager.install_capability(name).ok)
                self.assertIsNone(self.manager.load_plugin(name))
                self.assertFalse(self.manager.uninstall_capability(name).ok)
            self.assertFalse(self.manager.install_capability(NAME, strategy="public_pypi").ok)
            run.assert_not_called()
        self.runtime.parent.mkdir(mode=0o700)
        self.runtime.write_bytes(b"unrelated")
        self.assertFalse(self.manager.install_capability(NAME).ok)
        self.assertFalse(self.manager.uninstall_capability(NAME).ok)
        self.assertEqual(self.runtime.read_bytes(), b"unrelated")

    def test_settings_cannot_supply_an_install_source_or_change_verification(self):
        self.activate()
        for updates in ({"source": "../other.json"}, {"sha256": "unreviewed"},
                        {"allow_bespoke_follow_up": "false"}, {"live_validation_limit": True},
                        {"require_live_validation_confirmation": False}):
            with self.subTest(updates=updates):
                self.assertFalse(self.manager.update_capability_config(NAME, updates).ok)
        state = self.restart().get_capability_state(NAME)
        self.assertTrue(state["plugin_verified"])
        self.assertEqual(state["plugin_sha256"], RELEASE.sha256)
        self.assertEqual(state["config"], json.loads(SOURCE.read_bytes())["default_config"])

    @unittest.skipIf(os.name == "nt", "Windows link creation may require elevated privileges")
    def test_linked_directory_and_linked_runtime_file_are_never_followed(self):
        outside = self.root / "outside"
        outside.mkdir(mode=0o700)
        self.runtime.parent.symlink_to(outside, target_is_directory=True)
        self.assertFalse(self.manager.install_capability(NAME).ok)
        self.assertEqual(list(outside.iterdir()), [])
        self.runtime.parent.unlink()
        self.activate()
        self.runtime.unlink()
        external = outside / "other.json"
        external.write_bytes(SOURCE.read_bytes())
        self.runtime.symlink_to(external)
        self.assertIsNone(self.manager.load_plugin(NAME))
        self.assertFalse(self.manager.uninstall_capability(NAME).ok)
        self.assertEqual(external.read_bytes(), SOURCE.read_bytes())

    def test_failed_save_and_failed_removal_are_honest_and_retryable(self):
        with patch.object(self.manager.config_manager, "save", return_value=False):
            self.assertFalse(self.manager.install_capability(NAME).ok)
            self.assertFalse(self.runtime.exists())
        self.assertTrue(self.manager.install_capability(NAME).ok)
        with patch.object(self.manager.config_manager, "save", return_value=False):
            self.assertFalse(self.manager.enable_capability(NAME).ok)
            self.assertIsNone(self.manager.load_plugin(NAME))
        self.assertTrue(self.manager.enable_capability(NAME).ok)
        with patch.object(self.manager.plugin_store, "remove", side_effect=plugin_store.PluginError("Unavailable")):
            failed = self.manager.uninstall_capability(NAME)
            self.assertFalse(failed.ok)
            self.assertFalse(failed.state["enabled"])
            self.assertTrue(self.runtime.is_file())
        self.manager = self.restart()
        self.assertIsNone(self.manager.load_plugin(NAME))
        self.assertTrue(self.manager.uninstall_capability(NAME).ok)
        self.assertFalse(self.runtime.exists())
