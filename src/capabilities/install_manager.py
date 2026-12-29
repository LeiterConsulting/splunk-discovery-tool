"""Capability install, state, and health orchestration."""

import importlib
import os
import re
import subprocess
import sys
from dataclasses import asdict, replace
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path
from threading import RLock
from typing import Any, Dict, Optional

from capabilities.health import CapabilityHealthService
from capabilities.models import CapabilityActionResult, CapabilityConfig, CapabilityDefinition
from capabilities.plugin_store import PLUGIN_CATALOG, PluginError, PluginStore, package_available
from capabilities.rag.chromadb_provider import ChromaRAGProvider
from capabilities.rag.lightweight import LightweightRAGProvider
from capabilities.registry import CapabilityRegistry
from capabilities.tools import DeterministicExportProvider, SplunkDeepLinkProvider, VisualizationPreviewProvider
from capabilities.tools.dashboards import normalize_web_base

# (minimum, maximum) seconds for the dashboard capability's timing settings.
DASHBOARD_TIMING_LIMITS = {
    "create_timeout_seconds": (30, 900),
    "status_timeout_seconds": (5, 60),
    "max_wait_seconds": (60, 3600),
}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _coerce_bool(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() not in {"0", "false", "no", "off", ""}
    return bool(value)


class CapabilityManager:
    """Coordinate registry definitions with persisted config and health."""

    _supported_install_strategies = {None, "public_pypi"}

    _pip_install_failure_patterns = [
        (
            re.compile(r"no matching distribution found|could not find a version", re.IGNORECASE),
            "The active Python environment could not resolve a compatible package from the configured package index.",
        ),
        (
            re.compile(r"temporary failure in name resolution|connection timed out|connection reset|proxyerror|ssl", re.IGNORECASE),
            "The install attempt looks blocked by package-index connectivity, SSL inspection, or proxy policy.",
        ),
        (
            re.compile(r"failed building wheel|could not build wheels|microsoft visual c\+\+|build tools|rust compiler", re.IGNORECASE),
            "pip appears to be missing a required wheel or native build toolchain for one of the ChromaDB dependencies.",
        ),
        (
            re.compile(r"permission denied|access is denied|not permitted|winerror 5", re.IGNORECASE),
            "The install failed because the current Python environment does not have permission to modify packages.",
        ),
    ]

    # pip reports a dependency it cannot install in several forms, depending on the pip version and on how many
    # versions of the parent package it tried.
    _unavailable_dependency_patterns = [
        r"no matching distribution found for\s+{name}(?![\w.-])",
        r"could not find a version that satisfies the requirement\s+{name}(?![\w.-])",
        r"no matching distributions available for your environment:(?:\s+[\w.-]+)*?\s+{name}(?![\w.-])",
        r"(?s)depends on\s+{name}(?![\w.-]).*resolutionimpossible",
    ]

    def __init__(self, config_manager, registry: Optional[CapabilityRegistry] = None, health_service: Optional[CapabilityHealthService] = None):
        self.config_manager = config_manager
        self.registry = registry or CapabilityRegistry()
        self.health_service = health_service or CapabilityHealthService(config_manager=self.config_manager)
        if getattr(self.health_service, "config_manager", None) is None:
            self.health_service.config_manager = self.config_manager
        self.plugin_store = PluginStore(config_manager.config_path)
        self.health_service.plugin_store = self.plugin_store
        self._plugin_lock = RLock()
        self._bootstrap_known_capabilities(at_startup=True)

    def refresh(self) -> None:
        """Re-apply registry defaults after the underlying config reloads."""
        self._bootstrap_known_capabilities()

    def _verified_rollback_plugin(self, definition: CapabilityDefinition, config: CapabilityConfig) -> bool:
        # 3.9 rewrites the advisor's method to internal but retains the encrypted
        # install record. Its original timestamp also identifies private worksheets.
        if (
            definition.name != "m26_14_advisor" or config.name != definition.name
            or config.install_method != "internal" or type(config.enabled) is not bool
            or config.restart_required is not False or not isinstance(config.installed_at, str)
            or not isinstance(config.runtime_state, dict) or set(config.runtime_state) != {"sha256"}
        ):
            return False
        try:
            installed_at = datetime.fromisoformat(config.installed_at)
        except ValueError:
            return False
        candidate = replace(config, install_method="plugin")
        return installed_at.tzinfo == timezone.utc and self.plugin_store.installed_manifest(candidate) is not None

    def _bootstrap_known_capabilities(self, at_startup: bool = False) -> None:
        changed = False
        for definition in self.registry.list_definitions():
            config = self.config_manager.get_capability(definition.name)
            if config is None:
                config = CapabilityConfig(
                    name=definition.name,
                    install_method=definition.install_method,
                    config=dict(definition.default_config),
                )
                self.config_manager._config.capabilities[definition.name] = config
                changed = True
                continue

            if config.install_method != definition.install_method:
                if definition.install_method == "plugin" and not self._verified_rollback_plugin(definition, config):
                    # An older bundled capability was never an approved plugin installation.
                    self._mark_not_installed(config)
                    config.runtime_state = {}
                    config.last_tested_at = None
                config.install_method = definition.install_method
                changed = True

            if definition.install_method == "plugin" and config.enabled:
                report = self.health_service.check(definition, config)
                if report.status != "ready":
                    config.enabled = False
                    config.health_status = report.status
                    config.health_message = report.message
                    changed = True

            merged_config = dict(definition.default_config)
            merged_config.update(config.config or {})
            normalized_config = self._normalize_capability_config(definition, merged_config)
            if normalized_config != (config.config or {}):
                config.config = normalized_config
                changed = True

            if config.restart_required and definition.runtime_available:
                if self._dependencies_available(definition):
                    config.restart_required = False
                    changed = True
                elif at_startup and config.installed and definition.install_method == "pip":
                    # The app has restarted and the packages still do not import, so another restart will not
                    # help. Marking the capability not installed brings back Install, which repairs the packages.
                    self._mark_not_installed(config)
                    print(
                        f"Warning: {definition.title} packages did not load after a restart; "
                        "it is shown as not installed so it can be installed again."
                    )
                    changed = True

            if not config.health_message:
                config.health_message = "Capability is not installed." if not config.installed else "Capability state not tested yet."
                changed = True

        if changed:
            self.config_manager.save(self.config_manager.get())

    def list_capabilities(self, refresh_health: bool = True, *, discovery_dir: Optional[Path] = None) -> Dict[str, Dict[str, Any]]:
        capabilities = {}
        for definition in self.registry.list_definitions():
            capabilities[definition.name] = self.get_capability_state(definition.name, refresh_health=refresh_health, discovery_dir=discovery_dir)
        return capabilities

    def get_summary(self, *, states: Optional[Dict[str, Dict[str, Any]]] = None) -> Dict[str, int]:
        capabilities = (states if states is not None else self.list_capabilities()).values()
        return {
            "total": len(capabilities),
            "installed": sum(1 for item in capabilities if item.get("installed")),
            "enabled": sum(1 for item in capabilities if item.get("enabled")),
            "ready": sum(1 for item in capabilities if item.get("health_status") == "ready"),
            "restart_required": sum(1 for item in capabilities if item.get("restart_required")),
        }

    def get_capability_state(self, name: str, refresh_health: bool = False, *, discovery_dir: Optional[Path] = None) -> Dict[str, Any]:
        definition = self.registry.get_definition(name)
        if definition is None:
            raise KeyError(name)
        config = self._get_or_create_config(definition)
        if definition.install_method == "plugin":
            # Cached health must never keep a workspace visible after its file disappears.
            report = self.health_service.check(definition, config)
            config = replace(
                config, enabled=report.status == "ready",
                health_status=report.status, health_message=report.message,
                last_tested_at=report.checked_at if config.installed else None,
                last_error=report.message if report.status == "unavailable" else None,
            )
        elif definition.name == "rag_chromadb" and self._uses_discovery_workspace(discovery_dir):
            # A shared health record describes the global index. Compute the workspace
            # message from the same storage as the counts, without persisting it globally.
            scoped = self._get_rag_provider(definition, config, discovery_dir)
            report = self.health_service.check(definition, scoped.config)
            config = replace(
                config, health_status=report.status, health_message=report.message,
                last_tested_at=report.checked_at,
                last_error=report.message if report.status in {"degraded", "unavailable"} else None,
            )
        elif refresh_health:
            self._sync_health_state(definition, config)
        payload = asdict(config)
        payload.update(
            {
                "title": definition.title,
                "category": definition.category,
                "description": definition.description,
                "purpose": definition.purpose,
                "intent": definition.intent,
                "capability_set": list(definition.capability_set),
                "dependency_packages": list(definition.dependency_packages),
                "runtime_available": definition.runtime_available,
                "requires_restart_on_install": definition.requires_restart_on_install,
                "maturity": definition.maturity,
                "workspace": definition.workspace.to_dict() if definition.workspace else None,
                "required_mcp_tools": list(definition.required_mcp_tools),
                "splunk_requirements": [requirement.to_dict() for requirement in definition.splunk_requirements],
            }
        )
        payload.update(self._extra_capability_state(definition, config, discovery_dir))
        return payload

    def install_capability(self, name: str, strategy: Optional[str] = None) -> CapabilityActionResult:
        definition = self.registry.get_definition(name)
        if definition is None:
            return CapabilityActionResult(False, name, "install", "Unknown capability.")
        if definition.install_method == "plugin":
            if strategy is not None:
                return self._result(name, "install", False, "Plugins install only from the reviewed local package.")
            return self._plugin_action(definition, "install")

        config = self._get_or_create_config(definition)
        if strategy not in self._supported_install_strategies:
            return CapabilityActionResult(
                ok=False,
                capability=name,
                action="install",
                message="Unknown install strategy.",
                state=self.get_capability_state(name),
                details={"strategy": strategy},
            )

        if not definition.runtime_available and definition.install_method == "internal":
            return self._result(definition.name, "install", False, "Capability runtime is not implemented yet.")

        if config.installed and not config.restart_required:
            return self._result(definition.name, "install", True, "Capability is already installed.")

        if definition.install_method == "internal":
            config.installed = True
            config.version = config.version or "bundled"
            config.installed_at = config.installed_at or _utc_now_iso()
            config.restart_required = False
            config.last_error = None
            config.health_status = "disabled"
            config.health_message = "Capability is installed but disabled."
            self.config_manager.save_capability(config)
            return self._result(definition.name, "install", True, "Capability installed.")

        if not definition.runtime_available:
            return self._result(definition.name, "install", False, "Capability runtime is not implemented yet.")

        return self._install_python_capability(definition, config, strategy=strategy)

    def enable_capability(self, name: str) -> CapabilityActionResult:
        definition = self.registry.get_definition(name)
        if definition is None:
            return CapabilityActionResult(False, name, "enable", "Unknown capability.")
        if definition.install_method == "plugin":
            return self._plugin_action(definition, "enable")
        config = self._get_or_create_config(definition)

        if not config.installed:
            return self._result(definition.name, "enable", False, "Install the capability before enabling it.")
        if config.restart_required:
            return self._result(definition.name, "enable", False, "Restart the application before enabling this capability.")
        if not definition.runtime_available:
            return self._result(definition.name, "enable", False, "Capability runtime is not implemented yet.")

        config.enabled = True
        report = self._sync_health_state(definition, config)
        message = report.message if report.status == "ready" else f"Capability enabled. {report.message}"
        return CapabilityActionResult(
            ok=True,
            capability=definition.name,
            action="enable",
            message=message,
            state=self.get_capability_state(definition.name),
            details=report.to_dict(),
        )

    def disable_capability(self, name: str) -> CapabilityActionResult:
        definition = self.registry.get_definition(name)
        if definition is None:
            return CapabilityActionResult(False, name, "disable", "Unknown capability.")
        if definition.install_method == "plugin":
            return self._plugin_action(definition, "disable")
        config = self._get_or_create_config(definition)

        config.enabled = False
        config.health_status = "disabled" if config.installed else "not_installed"
        config.health_message = "Capability is installed but disabled." if config.installed else "Capability is not installed."
        self.config_manager.save_capability(config)
        return self._result(definition.name, "disable", True, "Capability disabled.")

    def uninstall_capability(self, name: str) -> CapabilityActionResult:
        """Turn a capability off and mark it not installed.

        Local plugin files are removed. Python dependencies, settings and
        indexed knowledge are retained.
        """
        definition = self.registry.get_definition(name)
        if definition is None:
            return CapabilityActionResult(False, name, "uninstall", "Unknown capability.")
        if definition.install_method == "plugin":
            return self._plugin_action(definition, "uninstall")
        config = self._get_or_create_config(definition)

        if not config.installed and not config.enabled:
            return self._result(definition.name, "uninstall", True, "Capability is not installed.")

        self._mark_not_installed(config)
        self.config_manager.save_capability(config)
        return self._result(definition.name, "uninstall", True, "Capability removed.")

    @staticmethod
    def _mark_not_installed(config: CapabilityConfig) -> None:
        config.enabled = False
        config.installed = False
        config.version = None
        config.installed_at = None
        config.restart_required = False
        config.last_error = None
        config.health_status = "not_installed"
        config.health_message = "Capability is not installed."

    def load_plugin(self, name: str) -> Optional[Dict[str, Any]]:
        """Return a fresh verified manifest only for an active plugin."""
        definition = self.registry.get_definition(name)
        if definition is None or definition.install_method != "plugin" or not definition.runtime_available:
            return None
        with self._plugin_lock:
            config = self.config_manager.get_capability(name)
            if config is None or config.name != name or config.enabled is not True or config.restart_required:
                return None
            return self.plugin_store.installed_manifest(config)

    def _save_plugin(self, definition: CapabilityDefinition, config: CapabilityConfig) -> None:
        # Publish to the in-memory configuration only after the encrypted write succeeds.
        report = self.health_service.check(definition, config)
        if config.enabled and report.status != "ready":
            raise PluginError(report.message)
        config.health_status = report.status
        config.health_message = report.message
        config.last_tested_at = report.checked_at if config.installed else None
        config.last_error = report.message if report.status == "unavailable" else None
        current = self.config_manager.get()
        candidate = replace(current, capabilities={**current.capabilities, definition.name: config})
        if not self.config_manager.save(candidate):
            raise PluginError("Could not save the plugin state.")

    def _plugin_action(self, definition: CapabilityDefinition, action: str) -> CapabilityActionResult:
        name = definition.name
        with self._plugin_lock:
            config = replace(self._get_or_create_config(definition))
            try:
                if action == "install":
                    if config.installed:
                        if self.plugin_store.installed_manifest(config) is None:
                            raise PluginError("Installed plugin failed verification. Remove and reinstall it.")
                        return self._result(name, action, True, "Plugin is already installed.")
                    manifest = self.plugin_store.install(name)
                    config = replace(
                        config, installed=True, enabled=False, install_method="plugin",
                        version=manifest["version"], installed_at=_utc_now_iso(), restart_required=False,
                        runtime_state={"sha256": PLUGIN_CATALOG[name].sha256},
                        config={**manifest.get("default_config", {}), **config.config},
                    )
                    try:
                        self._save_plugin(definition, config)
                    except PluginError:
                        self.plugin_store.remove(name)
                        raise
                    message = "Plugin installed and verified. Enable it to open the workspace."
                elif action == "uninstall":
                    # Revoke access durably before deleting the package. A failed unlink is retryable.
                    if config.enabled:
                        self._save_plugin(definition, replace(config, enabled=False))
                    self.plugin_store.remove(name, recorded=config.installed)
                    self._mark_not_installed(config)
                    config.runtime_state = {}
                    self._save_plugin(definition, config)
                    message = "Installed plugin removed. Saved settings were kept."
                else:
                    if action == "enable" and not config.installed:
                        raise PluginError("Install the plugin before enabling it.")
                    config.enabled = action == "enable"
                    self._save_plugin(definition, config)
                    message = "Plugin enabled." if config.enabled else "Plugin disabled."
            except PluginError as exc:
                return self._result(name, action, False, str(exc))
            return self._result(name, action, True, message)

    def test_capability(self, name: str, action: str = "test") -> CapabilityActionResult:
        definition = self.registry.get_definition(name)
        if definition is None:
            return CapabilityActionResult(False, name, action, "Unknown capability.")
        config = self._get_or_create_config(definition)
        report = self._sync_health_state(
            definition,
            config,
            network_probe=definition.name == "splunk_deeplink_tools",
        )

        ok = report.status in {"ready", "disabled"}
        details = report.to_dict()
        if definition.name == "splunk_deeplink_tools" and report.status == "ready":
            provider = self._get_deeplink_provider(definition, config)
            if provider is not None:
                details["sample_deeplink"] = provider.build_sample_search_link()
        return CapabilityActionResult(
            ok=ok,
            capability=definition.name,
            action=action,
            message=report.message,
            state=self.get_capability_state(definition.name),
            details=details,
        )

    def update_capability_config(self, name: str, updates: Dict[str, Any]) -> CapabilityActionResult:
        definition = self.registry.get_definition(name)
        if definition is None:
            return CapabilityActionResult(False, name, "update-config", "Unknown capability.")
        if definition.install_method == "plugin":
            with self._plugin_lock:
                config = self._get_or_create_config(definition)
                manifest = self.plugin_store.installed_manifest(config)
                if manifest is None:
                    return self._result(name, "update-config", False, "Install a verified plugin to change its settings.")
                defaults = manifest.get("default_config", {})
                if any(key not in defaults or type(value) is not type(defaults[key]) for key, value in updates.items()):
                    return self._result(name, "update-config", False, "Unknown plugin setting or invalid value type.")
                try:
                    self._save_plugin(definition, replace(config, config={**config.config, **updates}))
                except PluginError as exc:
                    return self._result(name, "update-config", False, str(exc))
                return self._result(name, "update-config", True, "Plugin settings saved.")
        config = self._get_or_create_config(definition)
        if definition.name == "splunk_dashboards" and "splunk_web_urls" in (updates or {}):
            problem = self._splunk_web_urls_problem(updates.get("splunk_web_urls"))
            if problem:
                return self._result(definition.name, "update-config", False, problem)
        merged = dict(config.config)
        merged.update(updates or {})
        config.config = self._normalize_capability_config(definition, merged)
        if definition.name == "splunk_deeplink_tools" and "web_base_url" in (updates or {}):
            config.runtime_state = {}
        self.config_manager.save_capability(config)
        return self._result(definition.name, "update-config", True, "Capability configuration updated.")

    @staticmethod
    def _splunk_web_urls_problem(value: Any) -> Optional[str]:
        if not isinstance(value, dict):
            return "Splunk Web addresses must map each connection name to an address."
        for connection_name, address in value.items():
            if str(address or "").strip() and normalize_web_base(address) is None:
                label = str(connection_name or "").strip() or "the active connection"
                return (
                    f"Enter an HTTPS Splunk Web address for {label}, such as https://splunk.example.com:8000, "
                    "with no user name, password, or query."
                )
        return None

    def reindex_capability(self, name: str, *, discovery_dir: Optional[Path] = None) -> CapabilityActionResult:
        definition = self.registry.get_definition(name)
        if definition is None:
            return CapabilityActionResult(False, name, "reindex", "Unknown capability.")

        config = self._get_or_create_config(definition)
        if not config.installed:
            return self._result(definition.name, "reindex", False, "Install the capability before indexing content.")
        if config.restart_required:
            return self._result(definition.name, "reindex", False, "Restart the application before indexing this capability.")

        provider = self._get_rag_provider(definition, config, discovery_dir)
        if provider is None or not hasattr(provider, "reindex"):
            return self._result(definition.name, "reindex", False, "Capability does not expose indexing controls.")

        try:
            index_summary = provider.reindex()
        except Exception as exc:
            if not self._uses_discovery_workspace(discovery_dir):
                config.last_error = str(exc)
                self.config_manager.save_capability(config)
            return CapabilityActionResult(
                ok=False,
                capability=definition.name,
                action="reindex",
                message="Capability reindex failed.",
                state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
                details={"error": str(exc)},
            )

        if self._uses_discovery_workspace(discovery_dir):
            return CapabilityActionResult(
                ok=True, capability=definition.name, action="reindex",
                message="The workspace Knowledge Base was reindexed.",
                state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
                details={"index_summary": index_summary},
            )

        report = self._sync_health_state(definition, config)
        message = "Capability reindex completed."
        if report.status == "ready":
            message = "Capability reindex completed and the index is ready."
        elif report.status == "degraded":
            message = f"Capability reindex completed. {report.message}"

        return CapabilityActionResult(
            ok=True,
            capability=definition.name,
            action="reindex",
            message=message,
            state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
            details={
                "index_summary": index_summary,
                "health": report.to_dict(),
            },
        )

    def list_rag_assets(self, name: str = "rag_chromadb", *, discovery_dir: Optional[Path] = None) -> CapabilityActionResult:
        definition = self.registry.get_definition(name)
        if definition is None:
            return CapabilityActionResult(False, name, "list-assets", "Unknown capability.")

        config = self._get_or_create_config(definition)
        provider = self._get_rag_provider(definition, config, discovery_dir)
        if provider is None or not hasattr(provider, "list_managed_assets"):
            return self._result(definition.name, "list-assets", False, "Capability does not expose managed knowledge assets.")

        try:
            asset_summary = provider.list_managed_assets()
        except Exception as exc:
            return CapabilityActionResult(
                ok=False,
                capability=definition.name,
                action="list-assets",
                message="Failed to load managed knowledge assets.",
                state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
                details={"error": str(exc)},
            )

        return CapabilityActionResult(
            ok=True,
            capability=definition.name,
            action="list-assets",
            message="Managed knowledge assets loaded.",
            state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
            details=asset_summary,
        )

    def get_rag_asset_detail(self, name: str, asset_id: str, *, discovery_dir: Optional[Path] = None) -> CapabilityActionResult:
        definition = self.registry.get_definition(name)
        if definition is None:
            return CapabilityActionResult(False, name, "get-asset-detail", "Unknown capability.")

        config = self._get_or_create_config(definition)
        provider = self._get_rag_provider(definition, config, discovery_dir)
        if provider is None or not hasattr(provider, "get_managed_asset_detail"):
            return self._result(definition.name, "get-asset-detail", False, "Capability does not expose managed knowledge asset detail.")

        try:
            detail = provider.get_managed_asset_detail(asset_id)
        except Exception as exc:
            return CapabilityActionResult(
                ok=False,
                capability=definition.name,
                action="get-asset-detail",
                message="Failed to load managed knowledge asset detail.",
                state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
                details={"error": str(exc)},
            )

        if detail is None:
            return CapabilityActionResult(
                ok=False,
                capability=definition.name,
                action="get-asset-detail",
                message="Knowledge asset was not found.",
                state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
                details={},
            )

        return CapabilityActionResult(
            ok=True,
            capability=definition.name,
            action="get-asset-detail",
            message="Managed knowledge asset detail loaded.",
            state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
            details=detail,
        )

    def import_rag_text_asset(self, name: str, payload: Dict[str, Any], *, discovery_dir: Optional[Path] = None) -> CapabilityActionResult:
        definition = self.registry.get_definition(name)
        if definition is None:
            return CapabilityActionResult(False, name, "import-asset", "Unknown capability.")

        config = self._get_or_create_config(definition)
        provider = self._get_rag_provider(definition, config, discovery_dir)
        if provider is None or not hasattr(provider, "import_text_asset"):
            return self._result(definition.name, "import-asset", False, "Capability does not support managed knowledge asset import.")

        auto_reindex = self._should_auto_reindex_rag_assets(definition, config)
        try:
            details = provider.import_text_asset(
                title=payload.get("title") or "",
                asset_type=payload.get("asset_type") or "reference_document",
                content=payload.get("content") or "",
                source_label=payload.get("source_label") or "",
                description=payload.get("description") or "",
                tags=payload.get("tags") or [],
                attributes=payload.get("attributes") or {},
                auto_reindex=auto_reindex,
            )
        except Exception as exc:
            return CapabilityActionResult(
                ok=False,
                capability=definition.name,
                action="import-asset",
                message="Knowledge asset import failed.",
                state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
                details={"error": str(exc)},
            )

        if auto_reindex and config.installed and not self._uses_discovery_workspace(discovery_dir):
            self._sync_health_state(definition, config)

        import_action = str(details.get("asset_import_action") or "created").strip().lower()
        is_refresh = import_action == "updated"
        message = "Knowledge asset refreshed." if is_refresh else "Knowledge asset imported."
        if details.get("auto_reindexed"):
            message = "Knowledge asset refreshed and indexed." if is_refresh else "Knowledge asset imported and indexed."
        elif not config.enabled:
            message = (
                "Knowledge asset refreshed. Enable indexed retrieval to use it in context previews and chat."
                if is_refresh
                else "Knowledge asset imported. Enable indexed retrieval to use it in context previews and chat."
            )

        return CapabilityActionResult(
            ok=True,
            capability=definition.name,
            action="import-asset",
            message=message,
            state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
            details=details,
        )

    def import_rag_file_asset(
        self,
        name: str,
        filename: str,
        content_bytes: bytes,
        payload: Dict[str, Any],
        *, discovery_dir: Optional[Path] = None,
    ) -> CapabilityActionResult:
        definition = self.registry.get_definition(name)
        if definition is None:
            return CapabilityActionResult(False, name, "import-asset", "Unknown capability.")

        config = self._get_or_create_config(definition)
        provider = self._get_rag_provider(definition, config, discovery_dir)
        if provider is None or not hasattr(provider, "import_file_asset"):
            return self._result(definition.name, "import-asset", False, "Capability does not support managed knowledge asset import.")

        auto_reindex = self._should_auto_reindex_rag_assets(definition, config)
        try:
            details = provider.import_file_asset(
                filename=filename,
                content_bytes=content_bytes,
                title=payload.get("title") or None,
                asset_type=payload.get("asset_type") or "reference_document",
                source_label=payload.get("source_label") or "",
                description=payload.get("description") or "",
                tags=payload.get("tags") or [],
                attributes=payload.get("attributes") or {},
                auto_reindex=auto_reindex,
            )
        except Exception as exc:
            return CapabilityActionResult(
                ok=False,
                capability=definition.name,
                action="import-asset",
                message="Knowledge asset import failed.",
                state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
                details={"error": str(exc)},
            )

        if auto_reindex and config.installed and not self._uses_discovery_workspace(discovery_dir):
            self._sync_health_state(definition, config)

        import_action = str(details.get("asset_import_action") or "created").strip().lower()
        is_refresh = import_action == "updated"
        message = "Knowledge asset refreshed." if is_refresh else "Knowledge asset uploaded."
        if details.get("auto_reindexed"):
            message = "Knowledge asset refreshed and indexed." if is_refresh else "Knowledge asset uploaded and indexed."
        elif not config.enabled:
            message = (
                "Knowledge asset refreshed. Enable indexed retrieval to use it in context previews and chat."
                if is_refresh
                else "Knowledge asset uploaded. Enable indexed retrieval to use it in context previews and chat."
            )

        return CapabilityActionResult(
            ok=True,
            capability=definition.name,
            action="import-asset",
            message=message,
            state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
            details=details,
        )

    def delete_rag_asset(self, name: str, asset_id: str, *, discovery_dir: Optional[Path] = None) -> CapabilityActionResult:
        definition = self.registry.get_definition(name)
        if definition is None:
            return CapabilityActionResult(False, name, "delete-asset", "Unknown capability.")

        config = self._get_or_create_config(definition)
        provider = self._get_rag_provider(definition, config, discovery_dir)
        if provider is None or not hasattr(provider, "delete_managed_asset"):
            return self._result(definition.name, "delete-asset", False, "Capability does not expose managed knowledge assets.")

        auto_reindex = self._should_auto_reindex_rag_assets(definition, config)
        try:
            details = provider.delete_managed_asset(asset_id=asset_id, auto_reindex=auto_reindex)
        except Exception as exc:
            return CapabilityActionResult(
                ok=False,
                capability=definition.name,
                action="delete-asset",
                message="Knowledge asset deletion failed.",
                state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
                details={"error": str(exc)},
            )

        if not details.get("deleted"):
            return CapabilityActionResult(
                ok=False,
                capability=definition.name,
                action="delete-asset",
                message="Knowledge asset was not found.",
                state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
                details=details,
            )

        if auto_reindex and config.installed and not self._uses_discovery_workspace(discovery_dir):
            self._sync_health_state(definition, config)

        message = "Knowledge asset deleted."
        if details.get("auto_reindexed"):
            message = "Knowledge asset deleted and index refreshed."

        return CapabilityActionResult(
            ok=True,
            capability=definition.name,
            action="delete-asset",
            message=message,
            state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
            details=details,
        )

    def check_in_rag_asset(self, name: str, asset_id: str, *, discovery_dir: Optional[Path] = None) -> CapabilityActionResult:
        return self._set_rag_asset_library_status(name, asset_id, "checked_in", discovery_dir=discovery_dir)

    def check_out_rag_asset(self, name: str, asset_id: str, *, discovery_dir: Optional[Path] = None) -> CapabilityActionResult:
        return self._set_rag_asset_library_status(name, asset_id, "checked_out", discovery_dir=discovery_dir)

    def _set_rag_asset_library_status(
        self,
        name: str,
        asset_id: str,
        library_status: str,
        *, discovery_dir: Optional[Path] = None,
    ) -> CapabilityActionResult:
        definition = self.registry.get_definition(name)
        if definition is None:
            action = "check-in-asset" if library_status == "checked_in" else "check-out-asset"
            return CapabilityActionResult(False, name, action, "Unknown capability.")

        config = self._get_or_create_config(definition)
        provider = self._get_rag_provider(definition, config, discovery_dir)
        provider_method_name = "check_in_managed_asset" if library_status == "checked_in" else "check_out_managed_asset"
        action = "check-in-asset" if library_status == "checked_in" else "check-out-asset"
        if provider is None or not hasattr(provider, provider_method_name):
            return self._result(definition.name, action, False, "Capability does not expose managed knowledge asset library controls.")

        auto_reindex = self._should_auto_reindex_rag_assets(definition, config)
        try:
            details = getattr(provider, provider_method_name)(asset_id=asset_id, auto_reindex=auto_reindex)
        except Exception as exc:
            return CapabilityActionResult(
                ok=False,
                capability=definition.name,
                action=action,
                message="Knowledge asset library action failed.",
                state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
                details={"error": str(exc)},
            )

        if not details.get("found"):
            return CapabilityActionResult(
                ok=False,
                capability=definition.name,
                action=action,
                message="Knowledge asset was not found.",
                state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
                details=details,
            )

        if auto_reindex and config.installed and details.get("changed") and not self._uses_discovery_workspace(discovery_dir):
            self._sync_health_state(definition, config)

        state_label = "checked in" if library_status == "checked_in" else "checked out"
        if not details.get("changed"):
            message = f"Knowledge asset already {state_label}."
        elif details.get("auto_reindexed"):
            message = f"Knowledge asset {state_label} and index refreshed."
        else:
            message = f"Knowledge asset {state_label}."

        return CapabilityActionResult(
            ok=True,
            capability=definition.name,
            action=action,
            message=message,
            state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
            details=details,
        )

    def build_rag_context_preview(self, name: str, query: str, max_chunks: int = 4, *, discovery_dir: Optional[Path] = None) -> CapabilityActionResult:
        definition = self.registry.get_definition(name)
        if definition is None:
            return CapabilityActionResult(False, name, "build-context", "Unknown capability.")

        config = self._get_or_create_config(definition)
        if not config.installed:
            return self._result(definition.name, "build-context", False, "Install the capability before building RAG context previews.")
        if config.restart_required:
            return self._result(definition.name, "build-context", False, "Restart the application before using this capability.")
        if not config.enabled:
            return self._result(definition.name, "build-context", False, "Enable the capability before building RAG context previews.")

        provider = self._get_rag_provider(definition, config, discovery_dir)
        if provider is None or not hasattr(provider, "build_context_preview"):
            return self._result(definition.name, "build-context", False, "Capability does not expose context preview generation.")

        try:
            details = provider.build_context_preview(query=query, max_chunks=max_chunks)
        except Exception as exc:
            return CapabilityActionResult(
                ok=False,
                capability=definition.name,
                action="build-context",
                message="RAG context preview generation failed.",
                state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
                details={"error": str(exc)},
            )

        return CapabilityActionResult(
            ok=True,
            capability=definition.name,
            action="build-context",
            message=details.get("message") or "RAG context preview generated.",
            state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
            details=details,
        )

    def record_rag_spl_query_feedback(
        self,
        name: str,
        query: str,
        status: str,
        feedback: Optional[Dict[str, Any]] = None,
        *, discovery_dir: Optional[Path] = None,
    ) -> CapabilityActionResult:
        definition = self.registry.get_definition(name)
        if definition is None:
            return CapabilityActionResult(False, name, "record-feedback", "Unknown capability.")

        config = self._get_or_create_config(definition)
        provider = self._get_rag_provider(definition, config, discovery_dir)
        if provider is None or not hasattr(provider, "record_spl_query_feedback"):
            return self._result(definition.name, "record-feedback", False, "Capability does not expose SPL query feedback updates.")

        try:
            details = provider.record_spl_query_feedback(query=query, status=status, feedback=feedback or {})
        except Exception as exc:
            return CapabilityActionResult(
                ok=False,
                capability=definition.name,
                action="record-feedback",
                message="SPL query feedback update failed.",
                state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
                details={"error": str(exc)},
            )

        if not details.get("found"):
            return CapabilityActionResult(
                ok=False,
                capability=definition.name,
                action="record-feedback",
                message="No matching SPL library asset was found for feedback.",
                state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
                details=details,
            )

        return CapabilityActionResult(
            ok=True,
            capability=definition.name,
            action="record-feedback",
            message="SPL query feedback recorded.",
            state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
            details=details,
        )

    def build_deeplink(self, name: str, link_type: str, payload: Dict[str, Any]) -> CapabilityActionResult:
        definition = self.registry.get_definition(name)
        if definition is None:
            return CapabilityActionResult(False, name, "build", "Unknown capability.")

        config = self._get_or_create_config(definition)
        if not config.installed:
            return self._result(definition.name, "build", False, "Install the capability before building deeplinks.")
        if config.restart_required:
            return self._result(definition.name, "build", False, "Restart the application before using this capability.")
        if not config.enabled:
            return self._result(definition.name, "build", False, "Enable the capability before building deeplinks.")

        provider = self._get_deeplink_provider(
            definition,
            config,
            mcp_url_override=payload.get("mcp_url_override"),
        )
        if provider is None:
            return self._result(definition.name, "build", False, "Capability does not expose deeplink generation.")

        try:
            if str(link_type or "search").strip().lower() != "search":
                raise ValueError("Only search deeplinks are implemented in this phase.")
            deeplink = provider.build_search_link(
                spl_query=payload.get("query") or payload.get("spl_query") or "",
                earliest=payload.get("earliest"),
                latest=payload.get("latest"),
                app=payload.get("app"),
                base_url_override=payload.get("web_base_override"),
            )
        except Exception as exc:
            return CapabilityActionResult(
                ok=False,
                capability=definition.name,
                action="build",
                message="Splunk deeplink generation failed.",
                state=self.get_capability_state(definition.name),
                details={"error": str(exc)},
            )

        return CapabilityActionResult(
            ok=True,
            capability=definition.name,
            action="build",
            message="Splunk deeplink generated.",
            state=self.get_capability_state(definition.name),
            details={"deeplink": deeplink},
        )

    def build_visualization(self, name: str, payload: Dict[str, Any]) -> CapabilityActionResult:
        definition = self.registry.get_definition(name)
        if definition is None:
            return CapabilityActionResult(False, name, "build", "Unknown capability.")

        config = self._get_or_create_config(definition)
        if not config.installed:
            return self._result(definition.name, "build", False, "Install the capability before generating visualization previews.")
        if config.restart_required:
            return self._result(definition.name, "build", False, "Restart the application before using this capability.")
        if not config.enabled:
            return self._result(definition.name, "build", False, "Enable the capability before generating visualization previews.")

        provider = self._get_visualization_provider(definition, config)
        if provider is None:
            return self._result(definition.name, "build", False, "Capability does not expose visualization generation.")

        try:
            visualization = provider.build_preview(
                rows=payload.get("rows") or payload.get("results") or [],
                payload=payload,
            )
        except Exception as exc:
            return CapabilityActionResult(
                ok=False,
                capability=definition.name,
                action="build",
                message="Visualization preview generation failed.",
                state=self.get_capability_state(definition.name),
                details={"error": str(exc)},
            )

        return CapabilityActionResult(
            ok=True,
            capability=definition.name,
            action="build",
            message="Visualization preview generated.",
            state=self.get_capability_state(definition.name),
            details={"visualization": visualization},
        )

    def build_export(self, name: str, payload: Dict[str, Any], *, discovery_dir: Optional[Path] = None) -> CapabilityActionResult:
        definition = self.registry.get_definition(name)
        if definition is None:
            return CapabilityActionResult(False, name, "build", "Unknown capability.")

        config = self._get_or_create_config(definition)
        if not config.installed:
            return self._result(definition.name, "build", False, "Install the capability before generating report packages.")
        if config.restart_required:
            return self._result(definition.name, "build", False, "Restart the application before using this capability.")
        if not config.enabled:
            return self._result(definition.name, "build", False, "Enable the capability before generating report packages.")

        provider = self._get_export_provider(definition, config, discovery_dir)
        if provider is None:
            return self._result(definition.name, "build", False, "Capability does not support report package generation.")

        try:
            export_payload = provider.build_export(payload=payload)
        except Exception as exc:
            return CapabilityActionResult(
                ok=False,
                capability=definition.name,
                action="build",
                message="Report package generation failed.",
                state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
                details={"error": str(exc)},
            )

        return CapabilityActionResult(
            ok=True,
            capability=definition.name,
            action="build",
            message="Report package generated.",
            state=self.get_capability_state(definition.name, discovery_dir=discovery_dir),
            details={"export": export_payload},
        )

    def get_rag_context(self, user_message: str, max_chunks: int = 3, discovery_dir: Optional[Path] = None) -> Dict[str, Any]:
        """Context from the first enabled Knowledge Base provider that finds any.

        ``discovery_dir`` is the requester's discovery scope folder; passages from other scopes' reports are left out.
        """
        preferred_order = {"rag_chromadb": 0, "rag_local": 1}
        definitions = sorted(
            self.registry.rag_definitions(),
            key=lambda definition: preferred_order.get(definition.name, 99),
        )
        for definition in definitions:
            config = self._get_or_create_config(definition)
            if not definition.runtime_available or not config.installed or not config.enabled or config.restart_required:
                continue
            provider = self._get_rag_provider(definition, config, discovery_dir)
            if provider is None:
                continue
            result = provider.get_context(
                user_message=user_message,
                max_chunks=max_chunks,
                discovery_dir=None if self._uses_discovery_workspace(discovery_dir) else discovery_dir,
            )
            if result.get("context_text"):
                return result
        return {
            "capability": None,
            "provider": None,
            "context_text": "",
            "chunks": [],
        }

    def _install_python_capability(
        self,
        definition: CapabilityDefinition,
        config: CapabilityConfig,
        strategy: Optional[str] = None,
    ) -> CapabilityActionResult:
        if self._dependencies_available(definition):
            config.installed = True
            config.version = self._resolve_version(definition)
            config.installed_at = config.installed_at or _utc_now_iso()
            config.restart_required = False
            config.last_error = None
            self.config_manager.save_capability(config)
            return self._result(definition.name, "install", True, "Capability dependencies already available.")

        command, install_env = self._build_python_install_command(definition, strategy=strategy)
        strategy_label = " using the alternate public PyPI method" if strategy == "public_pypi" else ""
        skipped_dependencies: list[str] = []

        try:
            completed = subprocess.run(command, capture_output=True, text=True, timeout=600, check=False, env=install_env)
            if completed.returncode != 0:
                skipped_dependencies = self._unavailable_skippable_dependencies(definition, completed)
                if skipped_dependencies:
                    completed = self._install_without_dependencies(definition, skipped_dependencies, strategy=strategy)
        except Exception as exc:
            config.last_error = str(exc)
            config.health_message = "Capability is not installed. The last install attempt failed; review the install guidance and retry."
            self.config_manager.save_capability(config)
            return CapabilityActionResult(
                ok=False,
                capability=definition.name,
                action="install",
                message=f"Capability installation failed{strategy_label}. Review the next steps below and retry once the environment issue is resolved.",
                state=self.get_capability_state(definition.name),
                details={
                    "error": str(exc),
                    "strategy": strategy,
                    "skipped_dependencies": skipped_dependencies,
                    "install_guidance": self._build_install_guidance(
                        definition,
                        config,
                        failure_text=str(exc),
                        skipped_dependencies=skipped_dependencies,
                    ),
                },
            )

        if completed.returncode != 0:
            config.last_error = (completed.stderr or completed.stdout or "pip install failed").strip()[-4000:]
            config.health_message = "Capability is not installed. The last install attempt failed; review the install guidance and retry."
            self.config_manager.save_capability(config)
            return CapabilityActionResult(
                ok=False,
                capability=definition.name,
                action="install",
                message=f"Capability installation failed{strategy_label}. Review the next steps below and retry once the environment issue is resolved.",
                state=self.get_capability_state(definition.name),
                details={
                    "return_code": completed.returncode,
                    "stderr": completed.stderr[-4000:],
                    "stdout": completed.stdout[-4000:],
                    "strategy": strategy,
                    "skipped_dependencies": skipped_dependencies,
                    "install_guidance": self._build_install_guidance(
                        definition,
                        config,
                        return_code=completed.returncode,
                        stdout=completed.stdout,
                        stderr=completed.stderr,
                        skipped_dependencies=skipped_dependencies,
                    ),
                },
            )

        config.installed = True
        config.version = self._resolve_version(definition)
        config.installed_at = config.installed_at or _utc_now_iso()
        config.restart_required = bool(definition.requires_restart_on_install)
        config.last_error = None
        self.config_manager.save_capability(config)
        message = f"Capability installed successfully{strategy_label}."
        if skipped_dependencies:
            message = f"{message} {self._describe_skipped_dependencies(skipped_dependencies)}"
        return CapabilityActionResult(
            ok=True,
            capability=definition.name,
            action="install",
            message=message,
            state=self.get_capability_state(definition.name),
            details={
                "restart_required": config.restart_required,
                "stdout": completed.stdout[-4000:],
                "strategy": strategy,
                "skipped_dependencies": skipped_dependencies,
            },
        )

    def _unavailable_skippable_dependencies(
        self,
        definition: CapabilityDefinition,
        completed: subprocess.CompletedProcess,
    ) -> list[str]:
        output = f"{completed.stdout or ''}\n{completed.stderr or ''}"
        unavailable: list[str] = []
        for name in definition.skippable_dependencies:
            escaped_name = re.escape(name)
            if any(
                re.search(pattern.format(name=escaped_name), output, re.IGNORECASE)
                for pattern in self._unavailable_dependency_patterns
            ):
                unavailable.append(name)
        return unavailable

    def _install_without_dependencies(
        self,
        definition: CapabilityDefinition,
        skipped_dependencies: list[str],
        strategy: Optional[str] = None,
    ) -> subprocess.CompletedProcess:
        command, install_env = self._build_python_install_command(definition, strategy=strategy, extra_args=["--no-deps"])
        steps = [subprocess.run(command, capture_output=True, text=True, timeout=600, check=False, env=install_env)]
        if steps[-1].returncode == 0:
            remaining = self._remaining_requirements(definition, skipped_dependencies)
            if remaining:
                command, install_env = self._build_python_install_command(definition, strategy=strategy, packages=remaining)
                steps.append(subprocess.run(command, capture_output=True, text=True, timeout=600, check=False, env=install_env))
        return subprocess.CompletedProcess(
            args=steps[-1].args,
            returncode=steps[-1].returncode,
            stdout="".join(step.stdout or "" for step in steps),
            stderr="".join(step.stderr or "" for step in steps),
        )

    def _remaining_requirements(self, definition: CapabilityDefinition, skipped_dependencies: list[str]) -> list[str]:
        """Return what the installed packages declare, minus skipped dependencies and optional extras."""
        importlib.invalidate_caches()
        skipped_names = {self._normalize_distribution_name(name) for name in skipped_dependencies}
        remaining: list[str] = []
        for package in definition.dependency_packages:
            for declared in metadata.requires(self._requirement_name(package)) or []:
                name = self._requirement_name(declared)
                if not name or self._normalize_distribution_name(name) in skipped_names:
                    continue
                if re.search(r";.*\bextra\s*==", declared):
                    continue
                if declared not in remaining:
                    remaining.append(declared)
        return remaining

    @staticmethod
    def _requirement_name(requirement: str) -> str:
        match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", str(requirement or ""))
        return match.group(1) if match else ""

    @staticmethod
    def _normalize_distribution_name(name: str) -> str:
        return re.sub(r"[-_.]+", "-", str(name or "")).lower()

    @staticmethod
    def _describe_skipped_dependencies(skipped_dependencies: list[str], retry_failed: bool = False) -> str:
        names = ", ".join(skipped_dependencies)
        pronoun = "it" if len(skipped_dependencies) == 1 else "them"
        if retry_failed:
            return (
                f"pip could not install {names} in this environment, so the app retried without {pronoun}. "
                f"This capability does not use {pronoun}. The retry also failed, and the output below comes from the retry."
            )
        return f"Skipped {names} because pip could not install {pronoun} in this environment. This capability does not use {pronoun}."

    @staticmethod
    def _format_install_target(definition: CapabilityDefinition) -> str:
        packages = definition.dependency_packages or [definition.name]
        # Quote version specifiers so shells do not treat < or > as redirection.
        return " ".join(package if re.fullmatch(r"[A-Za-z0-9._-]+", package) else f'"{package}"' for package in packages)

    def _build_python_install_command(
        self,
        definition: CapabilityDefinition,
        strategy: Optional[str] = None,
        packages: Optional[list[str]] = None,
        extra_args: Optional[list[str]] = None,
    ) -> tuple[list[str], Optional[Dict[str, str]]]:
        targets = [*(extra_args or []), *(definition.dependency_packages if packages is None else packages)]
        command = [sys.executable, "-m", "pip", "install", *targets]
        install_env: Optional[Dict[str, str]] = None

        if strategy == "public_pypi":
            command = [
                sys.executable,
                "-m",
                "pip",
                "install",
                "--index-url",
                "https://pypi.org/simple",
                "--no-cache-dir",
                *targets,
            ]
            install_env = os.environ.copy()
            install_env.pop("PIP_INDEX_URL", None)
            install_env.pop("PIP_EXTRA_INDEX_URL", None)
            install_env.pop("PIP_NO_INDEX", None)
            install_env["PIP_CONFIG_FILE"] = os.devnull

        return command, install_env

    def _build_install_guidance(
        self,
        definition: CapabilityDefinition,
        config: CapabilityConfig,
        failure_text: str = "",
        return_code: Optional[int] = None,
        stdout: str = "",
        stderr: str = "",
        skipped_dependencies: Optional[list[str]] = None,
    ) -> Dict[str, Any]:
        if definition.install_method != "pip":
            return {}

        install_target = self._format_install_target(definition)
        runtime_profile = self._build_pip_install_preflight(definition)
        combined_output = "\n".join(
            part.strip()
            for part in (stdout, stderr, failure_text, config.last_error or "")
            if part and part.strip()
        )
        failure_excerpt = (stderr or stdout or failure_text or config.last_error or "").strip()
        package_indexes = self._merge_package_indexes(
            runtime_profile.get("package_indexes"),
            self._extract_pip_indexes(combined_output),
        )
        guidance = {
            "summary": (
                "The Knowledge Base installs ChromaDB into the Python environment that runs Splunk Discovery Tool. "
                "First-time installs can take a few minutes while pip resolves transitive packages and unpacks wheels."
            ),
            "dependency_packages": list(definition.dependency_packages),
            "expected_duration_label": "This first-time install can take a few minutes on Windows while pip resolves and unpacks ChromaDB dependencies.",
            "operator_notes": [
                "Splunk Discovery Tool runs this install with the same Python interpreter that runs the app.",
                "If the install succeeds, restart the app, then enable the Knowledge Base and run Reindex before using it in chat.",
                "If the install keeps failing, run the commands below in the same Python environment so you can see the pip output.",
            ],
            "next_steps": [
                "Confirm Splunk Discovery Tool is using the intended virtual environment or Python installation before retrying.",
                "Verify the host can reach the configured Python package index and that SSL or proxy policy is not blocking pip.",
                "Upgrade pip, setuptools, and wheel in the active environment, then retry the ChromaDB install command directly.",
                "After a successful install, restart Splunk Discovery Tool, enable the Knowledge Base, and run Reindex to build the index.",
            ],
            "install_commands": [
                f'"{sys.executable}" -m pip install --upgrade pip setuptools wheel',
                f'"{sys.executable}" -m pip install {install_target}',
            ],
            "documentation": [
                "README.md",
                "docs/OPTIONAL_CAPABILITIES_ARCHITECTURE.md",
            ],
        }

        if runtime_profile:
            guidance["preflight_status"] = runtime_profile.get("status") or "ready"
            if runtime_profile.get("preflight_warning"):
                guidance["preflight_warning"] = runtime_profile["preflight_warning"]
            if runtime_profile.get("preflight_reason"):
                guidance["preflight_reason"] = runtime_profile["preflight_reason"]
            if runtime_profile.get("active_config_source"):
                guidance["active_config_source"] = runtime_profile["active_config_source"]
            if runtime_profile.get("alternative_methods"):
                guidance["alternative_methods"] = runtime_profile["alternative_methods"]

        if package_indexes:
            primary_index = package_indexes[0]
            guidance["package_indexes"] = package_indexes
            guidance["summary"] = f'{guidance["summary"]} pip reported the active package index as {primary_index}.'

        no_matching_distribution = self._is_no_matching_distribution_error(failure_excerpt)
        if no_matching_distribution and package_indexes:
            primary_index = package_indexes[0]
            guidance["next_steps"] = [
                f"Review the active pip index configuration ({primary_index}) and confirm it is the intended package source for Splunk Discovery Tool.",
                "If this host uses a private mirror or offline repository, verify that chromadb and its transitive dependencies are published there.",
                *guidance["next_steps"],
            ]
            guidance["install_commands"] = [
                f'"{sys.executable}" -m pip config list',
                *guidance["install_commands"],
            ]

        likely_issue = self._classify_pip_install_failure(failure_excerpt, package_indexes=package_indexes)
        if likely_issue:
            guidance["likely_issue"] = likely_issue
            guidance["next_steps"] = [likely_issue, *guidance["next_steps"]]

        if skipped_dependencies:
            guidance["skipped_dependencies"] = list(skipped_dependencies)
            guidance["next_steps"] = [
                self._describe_skipped_dependencies(skipped_dependencies, retry_failed=True),
                *guidance["next_steps"],
            ]

        diagnostic_excerpt = combined_output[-1600:] if combined_output else ""
        if diagnostic_excerpt:
            guidance["diagnostic_excerpt"] = diagnostic_excerpt
        if return_code is not None:
            guidance["return_code"] = return_code

        return guidance

    def _classify_pip_install_failure(self, failure_excerpt: str, package_indexes: Optional[list[str]] = None) -> str:
        if not failure_excerpt:
            return ""

        if self._is_no_matching_distribution_error(failure_excerpt):
            if package_indexes:
                visible_indexes = ", ".join(package_indexes[:2])
                if len(package_indexes) > 2:
                    visible_indexes = f"{visible_indexes}, +{len(package_indexes) - 2} more"
                return (
                    f"pip did not find any chromadb distributions on the active package index ({visible_indexes}). "
                    "If Splunk Discovery Tool is using a private mirror or filtered repository, verify that chromadb and its dependencies are published there before retrying."
                )
            return (
                "The active Python environment could not resolve a compatible chromadb package from the current package index. "
                "Verify Python and pip compatibility and, if this host uses a private mirror, confirm that chromadb is available there."
            )

        for pattern, message in self._pip_install_failure_patterns:
            if pattern.search(failure_excerpt):
                return message
        return ""

    def _extract_pip_indexes(self, pip_output: str) -> list[str]:
        indexes: list[str] = []
        for raw_line in str(pip_output or "").splitlines():
            match = re.search(r"Looking in indexes:\s*(.+)", raw_line, re.IGNORECASE)
            if not match:
                continue
            for candidate in match.group(1).split(","):
                normalized = candidate.strip()
                if normalized and normalized not in indexes:
                    indexes.append(normalized)
        return indexes

    def _is_no_matching_distribution_error(self, failure_excerpt: str) -> bool:
        normalized_excerpt = str(failure_excerpt or "").lower()
        return "no matching distribution found" in normalized_excerpt or "could not find a version" in normalized_excerpt

    def _build_pip_install_preflight(self, definition: CapabilityDefinition) -> Dict[str, Any]:
        install_target = self._format_install_target(definition)
        env_index = str(os.environ.get("PIP_INDEX_URL") or "").strip()
        env_extra_indexes = self._split_pip_index_value(os.environ.get("PIP_EXTRA_INDEX_URL") or "")
        env_no_index = _coerce_bool(os.environ.get("PIP_NO_INDEX"), False)
        pip_config = self._load_pip_config_values()
        config_index = pip_config.get("global.index-url") or pip_config.get("install.index-url") or ""
        config_extra_indexes = self._split_pip_index_value(
            pip_config.get("global.extra-index-url") or pip_config.get("install.extra-index-url") or ""
        )
        package_indexes = self._merge_package_indexes(
            [env_index] if env_index else [],
            env_extra_indexes,
            [config_index] if config_index else [],
            config_extra_indexes,
        )
        active_config_source = "default"
        if env_no_index or env_index or env_extra_indexes:
            active_config_source = "environment"
        elif config_index or config_extra_indexes:
            active_config_source = "pip_config"

        if env_no_index:
            return {
                "status": "warning",
                "active_config_source": active_config_source,
                "package_indexes": package_indexes,
                "preflight_warning": "This install is likely to fail because pip is currently configured with no package index.",
                "preflight_reason": (
                    "Optional capability installs inherit the host Python environment, and PIP_NO_INDEX is active for this Splunk Discovery Tool process. "
                    "Clear that override or use a direct public-PyPI install path before retrying in the UI."
                ),
                "alternative_methods": self._build_pip_alternative_methods(install_target, requires_clearing_no_index=True),
            }

        primary_index = package_indexes[0] if package_indexes else ""
        if primary_index and not self._is_public_pypi_index(primary_index):
            return {
                "status": "warning",
                "active_config_source": active_config_source,
                "package_indexes": package_indexes,
                "preflight_warning": f"This install is likely to fail because the active pip index ({primary_index}) is not public PyPI.",
                "preflight_reason": (
                    "Optional capability installs inherit the current Python environment. "
                    "If this dev-space mirror or filtered repository does not publish chromadb and its dependencies, the install will fail before Splunk Discovery Tool can recover."
                ),
                "alternative_methods": self._build_pip_alternative_methods(install_target),
            }

        return {
            "status": "ready",
            "active_config_source": active_config_source,
            "package_indexes": package_indexes,
            "alternative_methods": [],
        }

    def _load_pip_config_values(self) -> Dict[str, str]:
        try:
            completed = subprocess.run(
                [sys.executable, "-m", "pip", "config", "list"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except Exception:
            return {}

        if completed.returncode != 0:
            return {}

        config_values: Dict[str, str] = {}
        for raw_line in str(completed.stdout or "").splitlines():
            line = raw_line.strip()
            if not line or "=" not in line:
                continue
            key, raw_value = line.split("=", 1)
            key = key.strip()
            value = raw_value.strip().strip("\"'")
            if key:
                config_values[key] = value
        return config_values

    def _split_pip_index_value(self, value: str) -> list[str]:
        indexes: list[str] = []
        for candidate in re.split(r"[\s,]+", str(value or "").strip()):
            normalized = candidate.strip()
            if normalized and normalized not in indexes:
                indexes.append(normalized)
        return indexes

    def _merge_package_indexes(self, *collections: Optional[list[str]]) -> list[str]:
        merged: list[str] = []
        for collection in collections:
            for candidate in collection or []:
                normalized = str(candidate or "").strip()
                if normalized and normalized not in merged:
                    merged.append(normalized)
        return merged

    def _is_public_pypi_index(self, value: str) -> bool:
        normalized = str(value or "").strip().rstrip("/").lower()
        return normalized in {
            "https://pypi.org/simple",
            "http://pypi.org/simple",
            "https://pypi.python.org/simple",
            "http://pypi.python.org/simple",
        }

    def _build_pip_alternative_methods(self, install_target: str, requires_clearing_no_index: bool = False) -> list[Dict[str, Any]]:
        direct_commands: list[str] = []
        installer_commands: list[str] = []

        if sys.platform.startswith("win"):
            if requires_clearing_no_index:
                direct_commands.append("Remove-Item Env:PIP_NO_INDEX -ErrorAction SilentlyContinue")
            direct_commands.append(f'"{sys.executable}" -m pip install --index-url https://pypi.org/simple --no-cache-dir {install_target}')
            installer_commands.append(".\\install.ps1 -PublicOnly")
        else:
            if requires_clearing_no_index:
                direct_commands.append("unset PIP_NO_INDEX")
            direct_commands.append(f'"{sys.executable}" -m pip install --index-url https://pypi.org/simple --no-cache-dir {install_target}')
            installer_commands.append("./install.sh --public_only")

        return [
            {
                "label": "Force public PyPI for the active environment",
                "description": "Bypass the inherited pip source and install the capability dependency directly from public PyPI before retrying in the app.",
                "commands": direct_commands,
                "strategy": "public_pypi",
                "app_action_supported": True,
                "app_action_label": "Please try alternate method",
            },
            {
                "label": "Re-run the installer in public-only mode",
                "description": "Use the installer fallback path that skips private or local package indexes before trying the in-app capability install again.",
                "commands": installer_commands,
                "app_action_supported": False,
            },
        ]

    def _extra_capability_state(self, definition: CapabilityDefinition, config: CapabilityConfig, discovery_dir: Optional[Path] = None) -> Dict[str, Any]:
        if definition.install_method == "plugin":
            release = PLUGIN_CATALOG.get(definition.name)
            verified = config.installed and config.health_status in {"ready", "disabled"}
            available = package_available(definition.name)
            return {
                "plugin_version": release.version if release else None,
                "plugin_sha256": release.sha256 if verified and release else None,
                "plugin_verified": verified,
                "package_available": available,
                "runtime_available": verified if config.installed else available,
                "workspace": definition.workspace.to_dict() if config.enabled and definition.workspace else None,
            }
        if definition.name == "rag_chromadb":
            provider = self._get_rag_provider(definition, config, discovery_dir)
            asset_summary = provider.get_knowledge_asset_summary()
            index_summary = provider.get_index_summary()
            return {
                "install_guidance": self._build_install_guidance(definition, config),
                "index_summary": index_summary,
                "index_freshness": provider.get_index_freshness(index_summary),
                "knowledge_asset_summary": {
                    key: value
                    for key, value in asset_summary.items()
                    if key != "assets"
                },
            }
        if definition.name == "splunk_deeplink_tools":
            provider = self._get_deeplink_provider(definition, config)
            return provider.get_runtime_summary() if provider is not None else {}
        if definition.name == "visualization_tools":
            provider = self._get_visualization_provider(definition, config)
            return provider.get_runtime_summary() if provider is not None else {}
        if definition.name == "export_tools":
            provider = self._get_export_provider(definition, config, discovery_dir)
            return provider.get_runtime_summary() if provider is not None else {}
        return {}

    @staticmethod
    def _uses_discovery_workspace(discovery_dir: Optional[Path]) -> bool:
        return discovery_dir is not None and Path(discovery_dir).parent == Path("output/scopes")

    def _get_rag_provider(
        self, definition: CapabilityDefinition, config: CapabilityConfig, discovery_dir: Optional[Path] = None
    ):
        if self._uses_discovery_workspace(discovery_dir):
            folder = Path(discovery_dir)
            config = replace(config, config={
                **config.config,
                "source_dir": str(folder),
                "asset_dir": str(folder / "rag" / "assets"),
                "storage_dir": str(folder / "rag" / "chromadb"),
            })
        if definition.name == "rag_local":
            return LightweightRAGProvider(config=config, definition=definition)
        if definition.name == "rag_chromadb":
            return ChromaRAGProvider(config=config, definition=definition)
        return None

    def _get_deeplink_provider(
        self,
        definition: CapabilityDefinition,
        config: CapabilityConfig,
        mcp_url_override: Optional[str] = None,
    ):
        if definition.name != "splunk_deeplink_tools":
            return None
        mcp_url = str(mcp_url_override or self.config_manager.get().mcp.url or "").strip()
        return SplunkDeepLinkProvider(config=config, definition=definition, mcp_url=mcp_url)

    def _get_visualization_provider(self, definition: CapabilityDefinition, config: CapabilityConfig):
        if definition.name != "visualization_tools":
            return None
        return VisualizationPreviewProvider(config=config, definition=definition)

    def _get_export_provider(
        self, definition: CapabilityDefinition, config: CapabilityConfig, discovery_dir: Optional[Path] = None
    ):
        if definition.name != "export_tools":
            return None
        if self._uses_discovery_workspace(discovery_dir):
            folder = Path(discovery_dir)
            config = replace(config, config={
                **config.config,
                "source_dir": str(folder),
                "export_dir": str(folder / "exports"),
            })
        return DeterministicExportProvider(config=config, definition=definition)

    def _sync_health_state(
        self,
        definition: CapabilityDefinition,
        config: CapabilityConfig,
        network_probe: bool = False,
    ):
        report = self.health_service.check(definition, config, network_probe=network_probe)
        if definition.install_method == "plugin" and report.status == "unavailable":
            config.enabled = False
        self._update_runtime_state_from_health(definition, config, report)
        config.last_tested_at = report.checked_at
        config.health_status = report.status
        config.health_message = report.message
        config.last_error = report.message if report.status in {"degraded", "unavailable"} else None
        self.config_manager.save_capability(config)
        return report

    def _update_runtime_state_from_health(
        self,
        definition: CapabilityDefinition,
        config: CapabilityConfig,
        report,
    ) -> None:
        if definition.name != "splunk_deeplink_tools":
            return

        details = report.details if isinstance(report.details, dict) else {}
        probe = details.get("web_probe") if isinstance(details.get("web_probe"), dict) else None
        if probe is None:
            return

        runtime_state = dict(getattr(config, "runtime_state", {}) or {})
        runtime_state["last_probe"] = {
            "checked_at": report.checked_at,
            "reachable": bool(probe.get("reachable")),
            "resolved_web_base_url": probe.get("resolved_web_base_url"),
            "status_code": probe.get("status_code"),
            "probe_url": probe.get("probe_url"),
            "error": probe.get("message") or probe.get("error"),
            "used_alternate_scheme": bool(probe.get("used_alternate_scheme")),
        }

        if probe.get("reachable") and str(probe.get("resolved_web_base_url") or "").strip():
            probe_source = str(probe.get("resolved_web_base_url_source") or "").strip()
            if probe_source.startswith("mcp.url"):
                runtime_state["verified_web_base_url"] = str(probe.get("resolved_web_base_url") or "").strip()
                runtime_state["verified_from_mcp_url"] = str(self.config_manager.get().mcp.url or "").strip()
                runtime_state["verified_from_source"] = probe_source
                runtime_state["verified_at"] = report.checked_at
            else:
                runtime_state.pop("verified_web_base_url", None)
                runtime_state.pop("verified_from_mcp_url", None)
                runtime_state.pop("verified_from_source", None)
                runtime_state.pop("verified_at", None)
        else:
            runtime_state.pop("verified_web_base_url", None)
            runtime_state.pop("verified_from_mcp_url", None)
            runtime_state.pop("verified_from_source", None)
            runtime_state.pop("verified_at", None)

        config.runtime_state = runtime_state

    def _result(self, name: str, action: str, ok: bool, message: str) -> CapabilityActionResult:
        return CapabilityActionResult(
            ok=ok,
            capability=name,
            action=action,
            message=message,
            state=self.get_capability_state(name),
        )

    def _get_or_create_config(self, definition: CapabilityDefinition) -> CapabilityConfig:
        config = self.config_manager.get_capability(definition.name)
        if config is not None:
            config.config = self._normalize_capability_config(definition, dict(config.config or {}))
            return config

        config = CapabilityConfig(
            name=definition.name,
            install_method=definition.install_method,
            config=self._normalize_capability_config(definition, dict(definition.default_config)),
        )
        self.config_manager.save_capability(config)
        return config

    def _normalize_capability_config(self, definition: CapabilityDefinition, config: Dict[str, Any]) -> Dict[str, Any]:
        normalized = dict(config or {})
        if definition.name == "rag_chromadb":
            configured_extensions = normalized.get("allowed_extensions")
            if isinstance(configured_extensions, list):
                filtered_extensions = []
                for item in configured_extensions:
                    cleaned = str(item or "").strip().lower()
                    if cleaned and not cleaned.startswith("."):
                        cleaned = f".{cleaned}"
                    if cleaned and cleaned not in filtered_extensions:
                        filtered_extensions.append(cleaned)
            else:
                filtered_extensions = []
            normalized["allowed_extensions"] = filtered_extensions or list(definition.default_config.get("allowed_extensions", []))

            normalized["asset_dir"] = str(normalized.get("asset_dir") or "").strip()
            normalized["auto_reindex_on_asset_change"] = _coerce_bool(
                normalized.get("auto_reindex_on_asset_change"),
                bool(definition.default_config.get("auto_reindex_on_asset_change", True)),
            )

            for key in ("max_files", "max_scan_chars", "max_document_chars", "max_documents", "max_sections_per_file", "context_preview_limit"):
                value = normalized.get(key)
                try:
                    parsed = int(value)
                    normalized[key] = parsed if parsed > 0 else int(definition.default_config.get(key, 1))
                except (TypeError, ValueError):
                    normalized[key] = int(definition.default_config.get(key, 1))

        if definition.name == "splunk_dashboards":
            for key, (minimum, maximum) in DASHBOARD_TIMING_LIMITS.items():
                default_value = int(definition.default_config.get(key, minimum))
                try:
                    parsed = int(normalized.get(key))
                except (TypeError, ValueError):
                    parsed = default_value
                normalized[key] = max(minimum, min(parsed, maximum))
            addresses = normalized.get("splunk_web_urls")
            cleaned_addresses = {}
            if isinstance(addresses, dict):
                for connection_name, address in addresses.items():
                    web_base = normalize_web_base(address)
                    if web_base:
                        cleaned_addresses[str(connection_name or "").strip()[:200]] = web_base
            normalized["splunk_web_urls"] = cleaned_addresses

        if definition.name == "export_tools":
            supported_outputs = {"bundle_zip", "manifest_json", "summary_markdown"}
            configured_formats = normalized.get("formats")
            if isinstance(configured_formats, list):
                filtered_formats = [item for item in configured_formats if item in supported_outputs]
            else:
                filtered_formats = []
            normalized["formats"] = filtered_formats or list(definition.default_config.get("formats", []))
        return normalized

    def _should_auto_reindex_rag_assets(self, definition: CapabilityDefinition, config: CapabilityConfig) -> bool:
        auto_reindex = _coerce_bool(
            config.config.get("auto_reindex_on_asset_change"),
            bool(definition.default_config.get("auto_reindex_on_asset_change", True)),
        )
        return bool(auto_reindex and config.installed and config.enabled and not config.restart_required and definition.runtime_available)

    def _dependencies_available(self, definition: CapabilityDefinition) -> bool:
        if not definition.module_probes:
            return True
        for module_name in definition.module_probes:
            try:
                __import__(module_name)
            except Exception:
                return False
        return True

    def _resolve_version(self, definition: CapabilityDefinition) -> Optional[str]:
        for requirement in definition.dependency_packages:
            distribution = re.split(r"[<>=!~]", requirement, maxsplit=1)[0].strip()
            if not distribution:
                continue
            try:
                return metadata.version(distribution)
            except metadata.PackageNotFoundError:
                continue
        return "bundled" if definition.install_method == "internal" else None
