import importlib.util
from datetime import datetime, timezone
from io import BytesIO
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
import zipfile


ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


from capabilities.install_manager import CapabilityManager
from capabilities.models import CapabilityConfig
from capabilities.rag.asset_manager import KnowledgeAssetManager
from capabilities.rag.indexer import ArtifactSourceIndexer
from capabilities.registry import CapabilityRegistry
from capabilities.tools import DeterministicExportProvider, SplunkDeepLinkProvider, VisualizationPreviewProvider
from config_manager import ConfigManager


def build_simple_pdf_bytes(text: str) -> bytes:
    safe_text = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    objects = []
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    objects.append(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n")
    objects.append(b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>\nendobj\n")
    stream = f"BT\n/F1 12 Tf\n72 720 Td\n({safe_text}) Tj\nET\n".encode("latin-1")
    objects.append(b"4 0 obj\n<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"endstream\nendobj\n")
    objects.append(b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")
    pdf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(pdf))
        pdf.extend(obj)
    xref_offset = len(pdf)
    pdf.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    pdf.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        pdf.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    pdf.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode("ascii"))
    return bytes(pdf)


def build_simple_docx_bytes(title: str, paragraphs: list[str], table_rows: list[list[str]] | None = None) -> bytes:
    from docx import Document

    buffer = BytesIO()
    document = Document()
    if title:
        document.add_heading(title, level=1)
    for paragraph in paragraphs:
        document.add_paragraph(paragraph)
    if table_rows:
        column_count = max(len(row) for row in table_rows if row)
        if column_count > 0:
            table = document.add_table(rows=0, cols=column_count)
            for row_values in table_rows:
                row_cells = table.add_row().cells
                for index in range(column_count):
                    row_cells[index].text = row_values[index] if index < len(row_values) else ""
    document.save(buffer)
    return buffer.getvalue()


class CapabilityInstallGuidanceTests(unittest.TestCase):
    def test_rag_chromadb_public_pypi_strategy_uses_isolated_public_index(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            manager = ConfigManager(str(config_path))
            capability_manager = CapabilityManager(config_manager=manager, registry=CapabilityRegistry())

            with patch.object(capability_manager, "_dependencies_available", return_value=False):
                with patch.object(capability_manager, "_load_pip_config_values", return_value={}):
                    with patch.object(capability_manager, "_resolve_version", return_value="test-version"):
                        with patch("capabilities.install_manager.subprocess.run") as mock_run:
                            mock_run.return_value = subprocess.CompletedProcess(
                                args=[sys.executable, "-m", "pip", "install", "chromadb"],
                                returncode=0,
                                stdout="Installed from public PyPI\n",
                                stderr="",
                            )

                            result = capability_manager.install_capability("rag_chromadb", strategy="public_pypi")

            self.assertTrue(result.ok)
            self.assertIn("alternate public PyPI method", result.message)
            self.assertEqual(result.details.get("strategy"), "public_pypi")
            call_kwargs = mock_run.call_args.kwargs
            command = mock_run.call_args.args[0]
            self.assertIn("--index-url", command)
            self.assertIn("https://pypi.org/simple", command)
            self.assertIn("--no-cache-dir", command)
            self.assertEqual(call_kwargs["env"].get("PIP_CONFIG_FILE"), os.devnull)
            self.assertNotIn("PIP_INDEX_URL", call_kwargs["env"])
            self.assertNotIn("PIP_EXTRA_INDEX_URL", call_kwargs["env"])
            self.assertNotIn("PIP_NO_INDEX", call_kwargs["env"])

    def test_rag_chromadb_install_guidance_surfaces_preflight_warning_for_custom_index(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            manager = ConfigManager(str(config_path))
            capability_manager = CapabilityManager(config_manager=manager, registry=CapabilityRegistry())

            with patch.dict(os.environ, {"PIP_INDEX_URL": "https://repo.example.invalid/simple"}, clear=False):
                with patch("capabilities.install_manager.subprocess.run") as mock_run:
                    mock_run.return_value = subprocess.CompletedProcess(
                        args=[sys.executable, "-m", "pip", "config", "list"],
                        returncode=0,
                        stdout="",
                        stderr="",
                    )

                    state = capability_manager.get_capability_state("rag_chromadb")

            guidance = state.get("install_guidance")
            self.assertIsInstance(guidance, dict)
            self.assertEqual(guidance.get("preflight_status"), "warning")
            self.assertIn("likely to fail", guidance.get("preflight_warning", "").lower())
            self.assertIn("repo.example.invalid/simple", guidance.get("preflight_warning", ""))
            self.assertIn("dev-space mirror or filtered repository", guidance.get("preflight_reason", ""))
            self.assertEqual(guidance.get("package_indexes"), ["https://repo.example.invalid/simple"])
            self.assertTrue(any(method.get("label") == "Force public PyPI for the active environment" for method in guidance.get("alternative_methods", [])))
            self.assertTrue(any(method.get("app_action_supported") and method.get("strategy") == "public_pypi" for method in guidance.get("alternative_methods", [])))

    def test_rag_chromadb_install_failure_returns_actionable_guidance(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            manager = ConfigManager(str(config_path))
            capability_manager = CapabilityManager(config_manager=manager, registry=CapabilityRegistry())

            with patch.object(capability_manager, "_dependencies_available", return_value=False):
                with patch("capabilities.install_manager.subprocess.run") as mock_run:
                    mock_run.return_value = subprocess.CompletedProcess(
                        args=[sys.executable, "-m", "pip", "install", "chromadb"],
                        returncode=1,
                        stdout="Collecting chromadb\n",
                        stderr="ERROR: Could not build wheels for chromadb which use PEP 517 and cannot be installed directly\n",
                    )

                    result = capability_manager.install_capability("rag_chromadb")

            self.assertFalse(result.ok)
            self.assertIn("Review the next steps below", result.message)
            self.assertIsInstance(result.details, dict)
            guidance = result.details.get("install_guidance")
            self.assertIsInstance(guidance, dict)
            self.assertIn("pip appears to be missing a required wheel or native build toolchain", guidance.get("likely_issue", ""))
            self.assertIn("Upgrade pip, setuptools, and wheel", " ".join(guidance.get("next_steps", [])))
            pip_install_calls = [call for call in mock_run.call_args_list if call.args[0][3:4] == ["install"]]
            self.assertEqual(len(pip_install_calls), 1)
            self.assertTrue(any("chromadb" in command for command in guidance.get("install_commands", [])))
            self.assertIn("Could not build wheels for chromadb", guidance.get("diagnostic_excerpt", ""))
            self.assertIn("install_guidance", result.state)
            self.assertIn("last install attempt failed", result.state.get("health_message", "").lower())

    def test_rag_chromadb_install_guidance_surfaces_active_package_index_for_no_match_errors(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            manager = ConfigManager(str(config_path))
            capability_manager = CapabilityManager(config_manager=manager, registry=CapabilityRegistry())

            with patch.object(capability_manager, "_dependencies_available", return_value=False):
                with patch("capabilities.install_manager.subprocess.run") as mock_run:
                    mock_run.return_value = subprocess.CompletedProcess(
                        args=[sys.executable, "-m", "pip", "install", "chromadb"],
                        returncode=1,
                        stdout="Looking in indexes: http://127.0.0.1:9/simple\n",
                        stderr=(
                            "ERROR: Could not find a version that satisfies the requirement chromadb (from versions: none)\n"
                            "ERROR: No matching distribution found for chromadb\n"
                        ),
                    )

                    result = capability_manager.install_capability("rag_chromadb")

            self.assertFalse(result.ok)
            guidance = result.details.get("install_guidance")
            self.assertEqual(guidance.get("package_indexes"), ["http://127.0.0.1:9/simple"])
            self.assertIn("http://127.0.0.1:9/simple", guidance.get("summary", ""))
            self.assertIn("http://127.0.0.1:9/simple", guidance.get("likely_issue", ""))
            self.assertIn("private mirror or offline repository", " ".join(guidance.get("next_steps", [])))
            self.assertTrue(any("pip config list" in command for command in guidance.get("install_commands", [])))
            self.assertIn("Looking in indexes: http://127.0.0.1:9/simple", guidance.get("diagnostic_excerpt", ""))


ONNXRUNTIME_RESOLUTION_FAILURE = (
    "ERROR: Cannot install chromadb==1.5.8 and chromadb==1.5.9 because these package versions have conflicting dependencies.\n"
    "The conflict is caused by:\n"
    "    chromadb 1.5.9 depends on onnxruntime>=1.14.1\n"
    "    chromadb 1.5.8 depends on onnxruntime>=1.14.1\n"
    "Additionally, some packages in these conflicts have no matching distributions available for your environment:\n"
    "    onnxruntime\n"
    "ERROR: ResolutionImpossible: for help visit https://pip.pypa.io/en/latest/topics/dependency-resolution/\n"
)

CHROMADB_DECLARED_REQUIREMENTS = [
    "pydantic>=2.0",
    "uvicorn[standard]>=0.18.3",
    "onnxruntime>=1.14.1",
    "numpy>=1.22.5",
    "graphlib-backport>=1.0.3 ; python_full_version < '3.9'",
    "chroma-hnswlib==0.7.6 ; extra == 'dev'",
]


class ChromaInstallWithoutOnnxruntimeTests(unittest.TestCase):
    def _manager(self, temp_dir: str) -> CapabilityManager:
        manager = ConfigManager(str(Path(temp_dir) / "config.encrypted"))
        return CapabilityManager(config_manager=manager, registry=CapabilityRegistry())

    def _completed(self, returncode: int, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess(args=[sys.executable, "-m", "pip", "install"], returncode=returncode, stdout=stdout, stderr=stderr)

    def _install(self, capability_manager: CapabilityManager, run_results: list, strategy=None):
        with patch.object(capability_manager, "_dependencies_available", return_value=False):
            with patch.object(capability_manager, "_load_pip_config_values", return_value={}):
                with patch.object(capability_manager, "_resolve_version", return_value="1.5.9"):
                    with patch("capabilities.install_manager.metadata.requires", return_value=list(CHROMADB_DECLARED_REQUIREMENTS)) as mock_requires:
                        with patch("capabilities.install_manager.subprocess.run", side_effect=run_results) as mock_run:
                            result = capability_manager.install_capability("rag_chromadb", strategy=strategy)
        return result, mock_run, mock_requires

    def test_retries_without_onnxruntime_when_pip_cannot_install_it(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            capability_manager = self._manager(temp_dir)
            result, mock_run, mock_requires = self._install(
                capability_manager,
                [
                    self._completed(1, stdout="Collecting chromadb\n", stderr=ONNXRUNTIME_RESOLUTION_FAILURE),
                    self._completed(0, stdout="Successfully installed chromadb-1.5.9\n"),
                    self._completed(0, stdout="Successfully installed pydantic numpy\n"),
                ],
            )

        self.assertTrue(result.ok)
        self.assertIn("Skipped onnxruntime", result.message)
        self.assertEqual(result.details.get("skipped_dependencies"), ["onnxruntime"])
        self.assertTrue(result.details.get("restart_required"))
        self.assertEqual(mock_run.call_count, 3)
        mock_requires.assert_called_once_with("chromadb")

        first_command = mock_run.call_args_list[0].args[0]
        self.assertIn("chromadb>=1.0,<2", first_command)
        self.assertNotIn("--no-deps", first_command)

        no_deps_command = mock_run.call_args_list[1].args[0]
        self.assertEqual(no_deps_command[-2:], ["--no-deps", "chromadb>=1.0,<2"])

        remaining_command = mock_run.call_args_list[2].args[0]
        self.assertEqual(remaining_command[:4], [sys.executable, "-m", "pip", "install"])
        self.assertEqual(
            remaining_command[4:],
            [
                "pydantic>=2.0",
                "uvicorn[standard]>=0.18.3",
                "numpy>=1.22.5",
                "graphlib-backport>=1.0.3 ; python_full_version < '3.9'",
            ],
        )

    def test_does_not_retry_when_a_different_package_is_missing(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            capability_manager = self._manager(temp_dir)
            result, mock_run, _ = self._install(
                capability_manager,
                [
                    self._completed(
                        1,
                        stdout="Collecting onnxruntime>=1.14.1\n  Using cached onnxruntime-1.31.1.whl\nCollecting pybase64>=1.4.1\n",
                        stderr=(
                            "ERROR: Could not find a version that satisfies the requirement pybase64>=1.4.1 (from chromadb) (from versions: none)\n"
                            "ERROR: No matching distribution found for pybase64>=1.4.1\n"
                        ),
                    ),
                ],
            )

        self.assertFalse(result.ok)
        self.assertEqual(mock_run.call_count, 1)
        self.assertEqual(result.details.get("skipped_dependencies"), [])
        self.assertNotIn("skipped_dependencies", result.details.get("install_guidance", {}))

    def test_failed_retry_reports_the_retry_output(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            capability_manager = self._manager(temp_dir)
            result, mock_run, mock_requires = self._install(
                capability_manager,
                [
                    self._completed(1, stderr=ONNXRUNTIME_RESOLUTION_FAILURE),
                    self._completed(1, stderr="ERROR: Could not install packages due to an OSError: Connection reset by peer\n"),
                ],
                strategy="public_pypi",
            )

        self.assertFalse(result.ok)
        self.assertEqual(mock_run.call_count, 2)
        mock_requires.assert_not_called()
        for call in mock_run.call_args_list:
            self.assertIn("https://pypi.org/simple", call.args[0])
            self.assertEqual(call.kwargs["env"].get("PIP_CONFIG_FILE"), os.devnull)
        self.assertIn("--no-deps", mock_run.call_args_list[1].args[0])
        self.assertEqual(result.details.get("skipped_dependencies"), ["onnxruntime"])
        self.assertIn("Connection reset by peer", result.details.get("stderr", ""))
        guidance = result.details.get("install_guidance")
        self.assertEqual(guidance.get("skipped_dependencies"), ["onnxruntime"])
        self.assertIn("retried without it", guidance.get("next_steps", [""])[0])
        self.assertIn("Connection reset by peer", guidance.get("diagnostic_excerpt", ""))
        self.assertNotIn("ResolutionImpossible", guidance.get("diagnostic_excerpt", ""))

    def test_detects_each_pip_report_of_an_unavailable_onnxruntime(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            capability_manager = self._manager(temp_dir)
            definition = capability_manager.registry.get_definition("rag_chromadb")
            unavailable_outputs = [
                ONNXRUNTIME_RESOLUTION_FAILURE,
                "ERROR: Could not find a version that satisfies the requirement onnxruntime>=1.14.1 (from chromadb) (from versions: none)\n",
                "ERROR: No matching distribution found for onnxruntime>=1.14.1\n",
                "The conflict is caused by:\n    chromadb 1.0.0 depends on onnxruntime>=1.14.1\nERROR: ResolutionImpossible\n",
            ]
            available_outputs = [
                "ERROR: No matching distribution found for onnxruntime-gpu>=1.14.1\n",
                "Collecting onnxruntime>=1.14.1\nERROR: Could not build wheels for numpy\n",
            ]
            for output in unavailable_outputs:
                with self.subTest(output=output):
                    self.assertEqual(
                        capability_manager._unavailable_skippable_dependencies(definition, self._completed(1, stderr=output)),
                        ["onnxruntime"],
                    )
            for output in available_outputs:
                with self.subTest(output=output):
                    self.assertEqual(
                        capability_manager._unavailable_skippable_dependencies(definition, self._completed(1, stderr=output)),
                        [],
                    )

    def test_install_guidance_quotes_the_version_range(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            capability_manager = self._manager(temp_dir)
            with patch.dict(os.environ, {"PIP_INDEX_URL": "https://repo.example.invalid/simple"}, clear=False):
                with patch.object(capability_manager, "_load_pip_config_values", return_value={}):
                    definition = capability_manager.registry.get_definition("rag_chromadb")
                    config = capability_manager._get_or_create_config(definition)
                    guidance = capability_manager._build_install_guidance(definition, config, failure_text="failed")

        self.assertIn(f'"{sys.executable}" -m pip install "chromadb>=1.0,<2"', guidance.get("install_commands", []))
        alternative_commands = [command for method in guidance.get("alternative_methods", []) for command in method.get("commands", [])]
        self.assertTrue(any(command.endswith('--no-cache-dir "chromadb>=1.0,<2"') for command in alternative_commands))


class CapabilityRestartRecoveryTests(unittest.TestCase):
    """A pip capability waiting for a restart whose packages still fail to import after one."""

    def _seed_install_waiting_for_restart(self, config_path: Path) -> CapabilityManager:
        manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())
        config = manager._get_or_create_config(manager.registry.get_definition("rag_chromadb"))
        config.installed = True
        config.restart_required = True
        config.version = "0.3.23"
        config.installed_at = "2026-11-12T14:00:00+00:00"
        manager.config_manager.save_capability(config)
        return manager

    def _run_in_temp_dir(self, test):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            original_cwd = Path.cwd()
            try:
                os.chdir(temp_path)
                test(temp_path / "config.encrypted")
            finally:
                os.chdir(original_cwd)

    def test_startup_offers_install_again_when_packages_still_do_not_load(self):
        def test(config_path):
            self._seed_install_waiting_for_restart(config_path)

            with patch.object(CapabilityManager, "_dependencies_available", return_value=False):
                with patch("builtins.print") as mock_print:
                    restarted = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())

            state = restarted.get_capability_state("rag_chromadb")
            self.assertFalse(state["installed"])
            self.assertFalse(state["enabled"])
            self.assertFalse(state["restart_required"])
            self.assertIsNone(state["version"])
            self.assertEqual(state["health_status"], "not_installed")
            self.assertIn("did not load after a restart", mock_print.call_args.args[0])

            saved = ConfigManager(str(config_path)).get_capability("rag_chromadb")
            self.assertFalse(saved.installed)
            self.assertFalse(saved.restart_required)

        self._run_in_temp_dir(test)

    def test_refresh_without_a_restart_keeps_waiting_for_the_restart(self):
        def test(config_path):
            manager = self._seed_install_waiting_for_restart(config_path)

            with patch.object(manager, "_dependencies_available", return_value=False):
                manager.refresh()

            state = manager.get_capability_state("rag_chromadb")
            self.assertTrue(state["installed"])
            self.assertTrue(state["restart_required"])
            self.assertEqual(state["version"], "0.3.23")

        self._run_in_temp_dir(test)

    def test_startup_finishes_the_install_when_packages_load(self):
        def test(config_path):
            self._seed_install_waiting_for_restart(config_path)

            with patch.object(CapabilityManager, "_dependencies_available", return_value=True):
                restarted = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())

            state = restarted.get_capability_state("rag_chromadb")
            self.assertTrue(state["installed"])
            self.assertFalse(state["restart_required"])
            self.assertEqual(state["version"], "0.3.23")

        self._run_in_temp_dir(test)


class ConfigManagerSecurityFoundationTests(unittest.TestCase):
    def test_default_config_exports_demo_mode_security_defaults(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = ConfigManager(str(config_path))

                safe_config = manager.export_safe()

                self.assertIn("security", safe_config)
                self.assertFalse(safe_config["security"]["auth_enabled"])
                self.assertEqual(safe_config["security"]["auth_provider"], "local_password")
                self.assertFalse(safe_config["security"]["external_api_enabled"])
                self.assertFalse(safe_config["security"]["external_mcp_enabled"])
                self.assertEqual(safe_config["security"]["external_api_rate_limit_requests"], 30)
                self.assertEqual(safe_config["security"]["external_api_rate_limit_window_seconds"], 60)
                self.assertEqual(safe_config["security"]["external_mcp_rate_limit_requests"], 30)
                self.assertEqual(safe_config["security"]["external_mcp_rate_limit_window_seconds"], 60)
                self.assertEqual(safe_config["security"]["session_timeout_minutes"], 480)
                self.assertEqual(safe_config["security"]["password_min_length"], 12)
                self.assertTrue(safe_config["security"]["require_password_reset_on_first_login"])
                self.assertIn("oidc", safe_config["security"])
                self.assertEqual(safe_config["security"]["oidc"]["issuer_url"], "")
                self.assertEqual(safe_config["security"]["oidc"]["client_id"], "")
                self.assertFalse(safe_config["security"]["oidc"]["client_secret_configured"])
                self.assertEqual(safe_config["security"]["oidc"]["scopes"], ["openid", "profile", "email"])
            finally:
                os.chdir(original_cwd)

    def test_security_settings_round_trip_without_disturbing_existing_config(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = ConfigManager(str(config_path))
                manager.save_mcp_config(
                    name="ops-primary",
                    url="https://splunk.example.com:8089/services/mcp",
                    token="secret-token",
                    verify_ssl=True,
                    description="Primary Splunk MCP connection",
                )

                success = manager.update_security(
                    auth_enabled=True,
                    external_api_enabled=True,
                    external_api_rate_limit_requests=12,
                    external_api_rate_limit_window_seconds=45,
                    external_mcp_rate_limit_requests=8,
                    external_mcp_rate_limit_window_seconds=30,
                    session_timeout_minutes=90,
                    password_min_length=14,
                )

                self.assertTrue(success)

                reloaded = ConfigManager(str(config_path))
                safe_config = reloaded.export_safe()

                self.assertTrue(safe_config["security"]["auth_enabled"])
                self.assertTrue(safe_config["security"]["external_api_enabled"])
                self.assertFalse(safe_config["security"]["external_mcp_enabled"])
                self.assertEqual(safe_config["security"]["external_api_rate_limit_requests"], 12)
                self.assertEqual(safe_config["security"]["external_api_rate_limit_window_seconds"], 45)
                self.assertEqual(safe_config["security"]["external_mcp_rate_limit_requests"], 8)
                self.assertEqual(safe_config["security"]["external_mcp_rate_limit_window_seconds"], 30)
                self.assertEqual(safe_config["security"]["session_timeout_minutes"], 90)
                self.assertEqual(safe_config["security"]["password_min_length"], 14)
                self.assertIn("ops-primary", safe_config["saved_mcp_configs"])
                self.assertEqual(safe_config["saved_mcp_configs"]["ops-primary"]["token"], "***")
            finally:
                os.chdir(original_cwd)

    def test_oidc_settings_round_trip_masks_secret_and_preserves_existing_secret(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = ConfigManager(str(config_path))

                success = manager.update_security(
                    auth_provider="oidc",
                    oidc={
                        "issuer_url": "https://idp.example.com/application/o/dt4sms/",
                        "client_id": "dt4sms-client",
                        "client_secret": "super-secret-client-value",
                        "audience": "dt4sms-api",
                        "scopes": ["openid", "profile", "email", "groups"],
                        "username_claim": "preferred_username",
                        "email_claim": "email",
                        "role_claim": "roles",
                        "default_role": "viewer",
                        "mcp_assignment_claim": "splunk_tenant",
                    },
                )
                self.assertTrue(success)

                secret_preserved = manager.update_security(
                    oidc={
                        "issuer_url": "https://idp.example.com/application/o/dt4sms-v2/",
                        "client_secret": "***",
                    }
                )
                self.assertTrue(secret_preserved)

                reloaded = ConfigManager(str(config_path))
                safe_config = reloaded.export_safe()

                self.assertEqual(safe_config["security"]["auth_provider"], "oidc")
                self.assertEqual(safe_config["security"]["oidc"]["issuer_url"], "https://idp.example.com/application/o/dt4sms-v2/")
                self.assertEqual(safe_config["security"]["oidc"]["client_id"], "dt4sms-client")
                self.assertEqual(safe_config["security"]["oidc"]["client_secret"], "***")
                self.assertTrue(safe_config["security"]["oidc"]["client_secret_configured"])
                self.assertEqual(safe_config["security"]["oidc"]["audience"], "dt4sms-api")
                self.assertEqual(safe_config["security"]["oidc"]["scopes"], ["openid", "profile", "email", "groups"])
                self.assertEqual(safe_config["security"]["oidc"]["mcp_assignment_claim"], "splunk_tenant")
            finally:
                os.chdir(original_cwd)


class CapabilityFrameworkTests(unittest.TestCase):
    def test_bootstrap_persists_known_capabilities(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())

                safe_config = manager.config_manager.export_safe()
                self.assertIn("rag_local", safe_config["capabilities"])
                self.assertIn("rag_chromadb", safe_config["capabilities"])
                self.assertFalse(safe_config["capabilities"]["rag_local"]["installed"])
                self.assertEqual(safe_config["capabilities"]["rag_local"]["install_method"], "internal")

                reloaded = ConfigManager(str(config_path))
                self.assertIn("rag_local", reloaded.export_safe()["capabilities"])
            finally:
                os.chdir(original_cwd)

    def test_capability_state_describes_the_workspace_tab_it_adds(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = CapabilityManager(ConfigManager(str(temp_path / "config.encrypted")), registry=CapabilityRegistry())
                states = manager.list_capabilities(refresh_health=False)

                advisor = "m26_14_advisor"
                self.assertEqual(states[advisor]["install_method"], "plugin")
                self.assertIsNone(states[advisor]["workspace"])
                self.assertTrue(manager.install_capability(advisor).ok)
                self.assertIsNone(manager.get_capability_state(advisor)["workspace"])
                self.assertTrue(manager.enable_capability(advisor).ok)
                advisor_workspace = manager.get_capability_state(advisor)["workspace"]
                self.assertEqual(advisor_workspace["id"], "m26-14")
                self.assertEqual(advisor_workspace["label"], "M-26-14")
                self.assertTrue(advisor_workspace["description"])
                self.assertTrue(manager.uninstall_capability(advisor).ok)
                self.assertIsNone(manager.get_capability_state(advisor)["workspace"])
                self.assertIsNone(states["rag_local"]["workspace"])
                json.dumps(states)
            finally:
                os.chdir(original_cwd)

    def test_rag_local_install_enable_and_query_flow(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            ConfigManager(temp_path / "config.encrypted")
            output_dir = temp_path / "output"
            output_dir.mkdir(parents=True, exist_ok=True)
            (output_dir / "v2_insights_brief_test.md").write_text(
                "Platform health needs attention. _internal shows ingestion delays and queue pressure. "
                "Recommended next step: validate platform health and ingestion.",
                encoding="utf-8",
            )
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                config_manager = ConfigManager(str(config_path))
                manager = CapabilityManager(config_manager, registry=CapabilityRegistry())

                install_result = manager.install_capability("rag_local")
                self.assertTrue(install_result.ok)

                config_result = manager.update_capability_config(
                    "rag_local",
                    {"source_dir": str(output_dir)},
                )
                self.assertTrue(config_result.ok)

                enable_result = manager.enable_capability("rag_local")
                self.assertTrue(enable_result.ok)
                self.assertEqual(enable_result.details["status"], "ready")

                rag_result = manager.get_rag_context("What should I improve for platform health next?", max_chunks=2)

                self.assertEqual(rag_result["capability"], "rag_local")
                self.assertIn("OPTIONAL LOCAL RAG CONTEXT", rag_result["context_text"])
                self.assertGreaterEqual(len(rag_result["chunks"]), 1)

                reloaded_manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())
                state = reloaded_manager.get_capability_state("rag_local")

                self.assertTrue(state["installed"])
                self.assertTrue(state["enabled"])
                self.assertEqual(state["config"]["source_dir"], str(output_dir))
                self.assertEqual(state["health_status"], "ready")
                self.assertTrue(state["purpose"])
                self.assertTrue(state["intent"])
                self.assertGreaterEqual(len(state["capability_set"]), 1)
            finally:
                os.chdir(original_cwd)

    def test_enable_returns_success_when_capability_health_is_degraded(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            empty_output_dir = temp_path / "output"
            empty_output_dir.mkdir(parents=True, exist_ok=True)
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())

                install_result = manager.install_capability("rag_local")
                self.assertTrue(install_result.ok)

                manager.update_capability_config("rag_local", {"source_dir": str(empty_output_dir)})
                enable_result = manager.enable_capability("rag_local")

                self.assertTrue(enable_result.ok)
                self.assertTrue(enable_result.state["enabled"])
                self.assertEqual(enable_result.state["health_status"], "degraded")
                self.assertIn("Capability enabled", enable_result.message or "Capability enabled")
            finally:
                os.chdir(original_cwd)

    def test_chroma_indexer_collects_typed_documents(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            ConfigManager(temp_path / "config.encrypted")
            output_dir = temp_path / "output"
            output_dir.mkdir(parents=True, exist_ok=True)
            (output_dir / "v2_intelligence_blueprint_test.json").write_text(
                json.dumps(
                    {
                        "readiness_score": 76,
                        "overview": {
                            "total_indexes": 47,
                            "total_sourcetypes": 24,
                            "total_hosts": 4,
                            "total_sources": 12,
                            "data_volume_24h": "~26.2GB",
                            "splunk_version": "10.0.1",
                        },
                        "recommendations": [
                            {
                                "title": "Platform Health and Splunk Operational Monitoring",
                                "priority": "high",
                                "description": "Validate ingestion, queue pressure, and scheduler health.",
                            }
                        ],
                        "coverage_gaps": [
                            {
                                "gap": "Network connectivity monitoring",
                                "priority": "medium",
                                "why_it_matters": "Packet loss and latency are not yet covered.",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            (output_dir / "v2_operator_runbook_test.md").write_text(
                "## Queue Pressure\n\nOperators should validate queue pressure and ingestion delays in _internal before escalating.",
                encoding="utf-8",
            )
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())
                manager.update_capability_config(
                    "rag_chromadb",
                    {
                        "source_dir": str(output_dir),
                        "storage_dir": str(output_dir / "rag" / "chromadb"),
                    },
                )

                definition = manager.registry.get_definition("rag_chromadb")
                config = manager.config_manager.get_capability("rag_chromadb")
                indexer = ArtifactSourceIndexer(config=config, definition=definition)
                documents = indexer.collect_documents()

                self.assertGreaterEqual(len(documents), 3)
                source_types = {document.source_type for document in documents}
                self.assertIn("discovery_artifact", source_types)
                self.assertIn("runbook", source_types)
                self.assertTrue(any("Platform Health" in document.content for document in documents))
            finally:
                os.chdir(original_cwd)

    def test_rag_chromadb_reindex_and_query_flow(self):
        if importlib.util.find_spec("chromadb") is None:
            self.skipTest("chromadb is not installed in the active environment")

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            ConfigManager(temp_path / "config.encrypted")
            output_dir = temp_path / "output"
            output_dir.mkdir(parents=True, exist_ok=True)
            (output_dir / "v2_operator_runbook_test.md").write_text(
                "Queue pressure and ingestion delays require validation in _internal. Scheduler lag and blocked pipelines should be checked next.",
                encoding="utf-8",
            )
            (output_dir / "v2_ai_summary_test.json").write_text(
                json.dumps(
                    {
                        "ai_summary": "The latest artifacts call out queue pressure, ingestion delay, and scheduler backlog as the top operational concerns."
                    }
                ),
                encoding="utf-8",
            )
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())

                install_result = manager.install_capability("rag_chromadb")
                self.assertTrue(install_result.ok)

                manager.update_capability_config(
                    "rag_chromadb",
                    {
                        "source_dir": str(output_dir),
                        "storage_dir": str(output_dir / "rag" / "chromadb"),
                    },
                )

                enable_result = manager.enable_capability("rag_chromadb")
                self.assertTrue(enable_result.ok)
                self.assertTrue(enable_result.state["enabled"])

                reindex_result = manager.reindex_capability("rag_chromadb")
                self.assertTrue(reindex_result.ok)
                self.assertGreater(reindex_result.details["index_summary"]["document_count"], 0)

                test_result = manager.test_capability("rag_chromadb")
                self.assertTrue(test_result.ok)
                self.assertEqual(test_result.state["health_status"], "ready")

                rag_result = manager.get_rag_context("What do the artifacts say about queue pressure and ingestion delays?", max_chunks=2)

                self.assertEqual(rag_result["capability"], "rag_chromadb")
                self.assertIn("OPTIONAL CHROMADB RAG CONTEXT", rag_result["context_text"])
                self.assertGreaterEqual(len(rag_result["chunks"]), 1)
                self.assertIn("source_type", rag_result["chunks"][0]["metadata"])
            finally:
                os.chdir(original_cwd)

    def test_rag_index_freshness_flags_missing_and_changed_sources_but_not_bookkeeping(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_dir = Path(temp_dir) / "output"
            storage_dir = output_dir / "rag" / "chromadb"
            output_dir.mkdir(parents=True)
            definition = CapabilityRegistry().get_definition("rag_chromadb")
            config = CapabilityConfig(
                name="rag_chromadb",
                installed=True,
                enabled=True,
                config={**definition.default_config, "source_dir": str(output_dir), "storage_dir": str(storage_dir)},
            )
            indexer = ArtifactSourceIndexer(config, definition)

            self.assertEqual(indexer.get_index_freshness({})["state"], "nothing_to_index")
            (output_dir / "runtime_state.json").write_text("{}", encoding="utf-8")
            self.assertEqual(indexer.get_index_freshness({})["state"], "nothing_to_index")
            runbook = output_dir / "v2_operator_runbook_20260101_000000.md"
            runbook.write_text("Check queue pressure first.", encoding="utf-8")
            self.assertEqual(indexer.get_index_freshness({})["state"], "not_indexed")

            storage_dir.mkdir(parents=True)
            indexed_at = datetime(2026, 1, 1, tzinfo=timezone.utc)
            summary = {
                "last_indexed_at": indexed_at.isoformat(),
                "document_count": 2,
                "index_schema_version": ArtifactSourceIndexer.INDEX_SCHEMA_VERSION,
            }
            before, after = indexed_at.timestamp() - 60, indexed_at.timestamp() + 60
            os.utime(runbook, (before, before))
            self.assertEqual(
                indexer.get_index_freshness(summary),
                {"state": "current", "reason": "", "changed_count": 0, "changed_by_type": {}, "last_indexed_at": indexed_at.isoformat()},
            )

            # Runtime bookkeeping, chat memory, and imports (reindexed by the next search) do not make the index outdated.
            for relative in ("runtime_state.json", "runtime_jobs/request.json", "chat_memory/session.json", "rag/assets/note.md"):
                path = output_dir / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("{}", encoding="utf-8")
                os.utime(path, (after, after))
            self.assertEqual(indexer.get_index_freshness(summary)["state"], "current")

            os.utime(runbook, (after, after))
            freshness = indexer.get_index_freshness(summary)
            self.assertEqual((freshness["state"], freshness["reason"], freshness["changed_count"]), ("outdated", "changed_files", 1))
            self.assertEqual(freshness["changed_by_type"], {"runbook": 1})

            older_format = {**summary, "index_schema_version": ArtifactSourceIndexer.INDEX_SCHEMA_VERSION - 1}
            self.assertEqual(indexer.get_index_freshness(older_format)["reason"], "index_format")

    def test_rag_chromadb_tells_the_user_to_reindex_when_the_index_is_missing_or_outdated(self):
        if importlib.util.find_spec("chromadb") is None:
            self.skipTest("chromadb is not installed in the active environment")

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            ConfigManager(temp_path / "config.encrypted")
            output_dir = temp_path / "output"
            output_dir.mkdir(parents=True, exist_ok=True)
            (output_dir / "v2_operator_runbook_test.md").write_text(
                "Queue pressure and ingestion delays require validation in _internal.",
                encoding="utf-8",
            )
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = CapabilityManager(ConfigManager(str(temp_path / "config.encrypted")), registry=CapabilityRegistry())
                self.assertTrue(manager.install_capability("rag_chromadb").ok)
                manager.update_capability_config(
                    "rag_chromadb",
                    {"source_dir": str(output_dir), "storage_dir": str(output_dir / "rag" / "chromadb")},
                )
                self.assertTrue(manager.enable_capability("rag_chromadb").ok)

                state = manager.get_capability_state("rag_chromadb", refresh_health=True)
                self.assertEqual(state["index_freshness"]["state"], "not_indexed")
                self.assertIn("has not been indexed yet. Select Reindex", state["health_message"])

                self.assertTrue(manager.reindex_capability("rag_chromadb").ok)
                state = manager.get_capability_state("rag_chromadb", refresh_health=True)
                self.assertEqual(state["index_freshness"]["state"], "current")
                self.assertEqual(state["health_status"], "ready")
                self.assertEqual(state["health_message"], "Ready. Chat can search the Knowledge Base.")

                indexed_at = datetime.fromisoformat(state["index_summary"]["last_indexed_at"]).timestamp()
                brief = output_dir / "v2_insights_brief_test.md"
                brief.write_text("Scheduler backlog grew after the last change window.", encoding="utf-8")
                os.utime(brief, (indexed_at + 5, indexed_at + 5))
                state = manager.get_capability_state("rag_chromadb", refresh_health=True)
                self.assertEqual(state["index_freshness"]["state"], "outdated")
                self.assertEqual(state["index_freshness"]["changed_by_type"], {"generated_summary": 1})
                self.assertEqual(state["health_status"], "ready")
                self.assertIn("1 file changed since the last index. Select Reindex", state["health_message"])
            finally:
                os.chdir(original_cwd)

    def test_rag_chromadb_managed_asset_import_and_listing_flow(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            ConfigManager(temp_path / "config.encrypted")
            output_dir = temp_path / "output"
            output_dir.mkdir(parents=True, exist_ok=True)
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())
                manager.update_capability_config(
                    "rag_chromadb",
                    {
                        "source_dir": str(output_dir),
                        "storage_dir": str(output_dir / "rag" / "chromadb"),
                    },
                )

                import_result = manager.import_rag_text_asset(
                    "rag_chromadb",
                    {
                        "title": "Indexer cluster dependencies",
                        "asset_type": "connected_system_context",
                        "source_label": "Production Splunk Platform",
                        "description": "Connectivity and service dependencies for the production indexer tier.",
                        "tags": ["splunk", "network", "dependencies"],
                        "content": "Indexers receive data from heavy forwarders, rely on shared storage, and forward alerts to external paging systems.",
                    },
                )

                self.assertTrue(import_result.ok)
                self.assertEqual(import_result.details["asset"]["asset_type"], "connected_system_context")
                self.assertFalse(import_result.details["auto_reindexed"])
                self.assertGreaterEqual(len(import_result.details["asset"]["focus_terms"]), 1)
                self.assertGreaterEqual(len(import_result.details["asset"]["key_points"]), 1)
                self.assertGreaterEqual(len(import_result.details["asset"]["usage_guidance"]), 1)

                list_result = manager.list_rag_assets("rag_chromadb")
                self.assertTrue(list_result.ok)
                self.assertEqual(list_result.details["asset_count"], 1)
                self.assertEqual(list_result.details["assets"][0]["title"], "Indexer cluster dependencies")
                self.assertGreaterEqual(len(list_result.details["assets"][0]["focus_terms"]), 1)

                capability_state = manager.get_capability_state("rag_chromadb")
                self.assertEqual(capability_state["knowledge_asset_summary"]["asset_count"], 1)

                reloaded_manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())
                reloaded_assets = reloaded_manager.list_rag_assets("rag_chromadb")
                self.assertTrue(reloaded_assets.ok)
                self.assertEqual(reloaded_assets.details["asset_count"], 1)
            finally:
                os.chdir(original_cwd)

    def test_rag_chromadb_spl_library_asset_persists_structured_attributes(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            ConfigManager(temp_path / "config.encrypted")
            output_dir = temp_path / "output"
            output_dir.mkdir(parents=True, exist_ok=True)
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())
                manager.update_capability_config(
                    "rag_chromadb",
                    {
                        "source_dir": str(output_dir),
                        "storage_dir": str(output_dir / "rag" / "chromadb"),
                    },
                )
                (output_dir / "discovery_sessions.json").write_text(
                    json.dumps([
                        {
                            "timestamp": "20260514_120000",
                            "created_at": "2026-05-14T12:00:00",
                            "overview": {"splunk_version": "10.0.1"},
                            "mcp_capabilities": {"tools": ["splunk_run_query"]},
                            "report_paths": ["v2_intelligence_blueprint_20260514_120000.json"],
                            "readiness_score": 92,
                        }
                    ]),
                    encoding="utf-8",
                )
                (output_dir / "v2_intelligence_blueprint_20260514_120000.json").write_text(
                    json.dumps(
                        {
                            "generated_at": "2026-05-14T12:00:00",
                            "readiness_score": 92,
                            "overview": {"splunk_version": "10.0.1"},
                            "finding_ledger": [
                                {"title": "Analyzing index: _internal", "data": {"title": "_internal", "totalEventCount": "12"}},
                                {"title": "Analyzing sourcetype: splunkd", "data": {"sourcetype": "splunkd"}},
                            ],
                        }
                    ),
                    encoding="utf-8",
                )

                import_result = manager.import_rag_text_asset(
                    "rag_chromadb",
                    {
                        "title": "Saved SPL Library Query",
                        "asset_type": "spl_query_library",
                        "source_label": "Chat assistant",
                        "description": "Saved reusable SPL for later chat and Splunk execution.",
                        "tags": ["spl", "library", "chat"],
                        "content": "Saved SPL query for reuse. Query summary: search index=_internal | stats count by sourcetype.",
                        "attributes": {
                            "spl_query": "search index=_internal | stats count by sourcetype",
                            "app": "search",
                            "earliest": "-24h",
                            "latest": "now",
                            "origin_kind": "chat_assistant",
                        },
                    },
                )

                self.assertTrue(import_result.ok)
                self.assertEqual(import_result.details["asset"]["asset_type"], "spl_query_library")
                self.assertEqual(
                    import_result.details["asset"]["attributes"]["spl_query"],
                    "search index=_internal | stats count by sourcetype",
                )
                self.assertEqual(import_result.details["asset"]["attributes"]["origin_kind"], "chat_assistant")
                self.assertEqual(
                    import_result.details["asset"]["attributes"]["spl_intelligence"]["indexes"],
                    ["_internal"],
                )
                self.assertEqual(
                    import_result.details["asset"]["attributes"]["spl_intelligence"]["query_intent"],
                    "inventory_aggregation",
                )
                self.assertEqual(
                    import_result.details["asset"]["attributes"]["spl_intelligence"]["environment_fit"]["status"],
                    "strong",
                )
                self.assertTrue(
                    import_result.details["asset"]["attributes"]["spl_intelligence"]["environment_fit"]["score"] >= 80
                )
                self.assertEqual(
                    import_result.details["asset"]["attributes"]["spl_intelligence"]["validation"]["status"],
                    "unvalidated",
                )
                self.assertEqual(
                    import_result.details["asset"]["attributes"]["spl_intelligence"]["reuse"]["tier"],
                    "preferred",
                )

                list_result = manager.list_rag_assets("rag_chromadb")
                self.assertTrue(list_result.ok)
                self.assertEqual(list_result.details["asset_count"], 1)
                self.assertEqual(list_result.details["asset_type_counts"]["spl_query_library"], 1)
                self.assertEqual(
                    list_result.details["assets"][0]["attributes"]["spl_query"],
                    "search index=_internal | stats count by sourcetype",
                )

                detail_result = manager.get_rag_asset_detail(
                    "rag_chromadb",
                    import_result.details["asset"]["asset_id"],
                )
                self.assertTrue(detail_result.ok)
                self.assertEqual(
                    detail_result.details["asset"]["attributes"]["app"],
                    "search",
                )
                self.assertEqual(
                    detail_result.details["asset"]["attributes"]["spl_intelligence"]["environment_fit"]["splunk_version"],
                    "10.0.1",
                )

                reloaded_manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())
                reloaded_assets = reloaded_manager.list_rag_assets("rag_chromadb")
                self.assertTrue(reloaded_assets.ok)
                self.assertEqual(
                    reloaded_assets.details["assets"][0]["attributes"]["spl_query"],
                    "search index=_internal | stats count by sourcetype",
                )
                self.assertEqual(
                    reloaded_assets.details["assets"][0]["attributes"]["spl_intelligence"]["environment_fit"]["status"],
                    "strong",
                )
            finally:
                os.chdir(original_cwd)

    def test_rag_chromadb_managed_asset_library_check_out_and_check_in_flow(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            ConfigManager(temp_path / "config.encrypted")
            output_dir = temp_path / "output"
            output_dir.mkdir(parents=True, exist_ok=True)
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())
                manager.update_capability_config(
                    "rag_chromadb",
                    {
                        "source_dir": str(output_dir),
                        "storage_dir": str(output_dir / "rag" / "chromadb"),
                    },
                )

                import_result = manager.import_rag_text_asset(
                    "rag_chromadb",
                    {
                        "title": "SOAR integration routing notes",
                        "asset_type": "integration_context",
                        "source_label": "SOAR platform",
                        "description": "Routing dependencies for the SOAR handoff path.",
                        "tags": ["soar", "routing", "handoff"],
                        "content": "SOAR alert escalation depends on the webhook relay, the shared certificate rotation path, and the on-call routing roster.",
                    },
                )

                self.assertTrue(import_result.ok)
                asset_id = import_result.details["asset"]["asset_id"]
                self.assertEqual(import_result.details["asset"]["library_status"], "checked_in")
                self.assertTrue(import_result.details["asset"].get("last_checked_in_at"))
                self.assertFalse(import_result.details["asset"].get("checked_out_at"))

                list_result = manager.list_rag_assets("rag_chromadb")
                self.assertTrue(list_result.ok)
                self.assertEqual(list_result.details["asset_count"], 1)
                self.assertEqual(list_result.details["checked_in_asset_count"], 1)
                self.assertEqual(list_result.details["checked_out_asset_count"], 0)
                self.assertEqual(list_result.details["library_status_counts"]["checked_in"], 1)

                definition = manager.registry.get_definition("rag_chromadb")
                config = manager.config_manager.get_capability("rag_chromadb")
                indexer = ArtifactSourceIndexer(config=config, definition=definition)
                checked_in_documents = [
                    document for document in indexer.collect_documents() if document.source_type == "knowledge_asset"
                ]
                self.assertGreaterEqual(len(checked_in_documents), 1)
                self.assertTrue(all(document.metadata.get("asset_library_status") == "checked_in" for document in checked_in_documents))

                check_out_result = manager.check_out_rag_asset("rag_chromadb", asset_id)
                self.assertTrue(check_out_result.ok)
                self.assertTrue(check_out_result.details["changed"])
                self.assertEqual(check_out_result.details["asset"]["library_status"], "checked_out")
                self.assertTrue(check_out_result.details["asset"].get("checked_out_at"))
                self.assertEqual(check_out_result.details["asset_summary"]["checked_in_asset_count"], 0)
                self.assertEqual(check_out_result.details["asset_summary"]["checked_out_asset_count"], 1)

                checked_out_documents = [
                    document for document in ArtifactSourceIndexer(config=config, definition=definition).collect_documents()
                    if document.source_type == "knowledge_asset"
                ]
                self.assertEqual(len(checked_out_documents), 0)

                check_in_result = manager.check_in_rag_asset("rag_chromadb", asset_id)
                self.assertTrue(check_in_result.ok)
                self.assertTrue(check_in_result.details["changed"])
                self.assertEqual(check_in_result.details["asset"]["library_status"], "checked_in")
                self.assertTrue(check_in_result.details["asset"].get("last_checked_in_at"))
                self.assertEqual(check_in_result.details["asset_summary"]["checked_in_asset_count"], 1)
                self.assertEqual(check_in_result.details["asset_summary"]["checked_out_asset_count"], 0)

                checked_back_in_documents = [
                    document for document in ArtifactSourceIndexer(config=config, definition=definition).collect_documents()
                    if document.source_type == "knowledge_asset"
                ]
                self.assertGreaterEqual(len(checked_back_in_documents), 1)
                self.assertTrue(all(document.metadata.get("asset_library_status") == "checked_in" for document in checked_back_in_documents))

                capability_state = manager.get_capability_state("rag_chromadb")
                self.assertEqual(capability_state["knowledge_asset_summary"]["checked_in_asset_count"], 1)
                self.assertEqual(capability_state["knowledge_asset_summary"]["checked_out_asset_count"], 0)
            finally:
                os.chdir(original_cwd)

    def test_chat_search_library_distinguishes_windows_and_reuses_exact_match(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            manager = KnowledgeAssetManager(base / "assets", base / "manifest.json")
            query = "| tstats count as event_count where index=orders"

            def save(start):
                return manager.import_text_asset(
                    "Orders", "spl_query_library", "## Query\n" + query,
                    attributes={"spl_query": query, "earliest": start, "latest": "now", "origin_kind": "chat_search"},
                )

            day, week = save("-24h"), save("-7d")
            self.assertNotEqual(day.asset_id, week.asset_id)
            self.assertNotEqual(day.content_path, week.content_path)
            self.assertEqual(save("-24h").asset_id, day.asset_id)
            manager = KnowledgeAssetManager(base / "assets", base / "manifest.json")
            self.assertEqual(manager.list_assets()["asset_count"], 2)
            for asset, start in ((day, "-24h"), (week, "-7d")):
                attrs = manager.get_asset(asset.asset_id).attributes
                self.assertEqual((attrs["spl_query"], attrs["earliest"], attrs["latest"]), (query, start, "now"))
                self.assertTrue((base / "assets" / asset.content_path).is_file())
            validated = manager.record_spl_query_feedback(query, "success", {"earliest_time": "-7d", "latest_time": "now"})
            self.assertEqual(validated.asset_id, week.asset_id)
            self.assertIsNone(manager.record_spl_query_feedback(query, "success", {"earliest_time": "-1h", "latest_time": "now"}))

    def test_rag_chromadb_spl_library_duplicate_save_refreshes_existing_asset(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            ConfigManager(temp_path / "config.encrypted")
            output_dir = temp_path / "output"
            output_dir.mkdir(parents=True, exist_ok=True)
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())
                manager.update_capability_config(
                    "rag_chromadb",
                    {
                        "source_dir": str(output_dir),
                        "storage_dir": str(output_dir / "rag" / "chromadb"),
                    },
                )

                initial_result = manager.import_rag_text_asset(
                    "rag_chromadb",
                    {
                        "title": "Saved SPL Library Query",
                        "asset_type": "spl_query_library",
                        "source_label": "Chat assistant",
                        "description": "Original reusable SPL entry.",
                        "tags": ["spl", "library", "chat"],
                        "content": "Saved SPL query for reuse.\n\n## Query\nsearch index=_internal | stats count by sourcetype",
                        "attributes": {
                            "spl_query": "search index=_internal | stats count by sourcetype",
                            "app": "search",
                            "earliest": "-24h",
                            "latest": "now",
                            "origin_kind": "chat_assistant",
                        },
                    },
                )

                self.assertTrue(initial_result.ok)
                self.assertEqual(initial_result.details["asset_import_action"], "created")
                initial_asset = initial_result.details["asset"]

                refreshed_result = manager.import_rag_text_asset(
                    "rag_chromadb",
                    {
                        "title": "Top Sourcetypes SPL",
                        "asset_type": "spl_query_library",
                        "source_label": "Report viewer",
                        "description": "Refreshed metadata for the same reusable SPL entry.",
                        "tags": ["spl", "library", "report"],
                        "content": "Saved SPL query for reuse.\n\n## Query\nsearch   index=_internal   |   stats count by sourcetype\n\n## Context\nDetected in report output.",
                        "attributes": {
                            "spl_query": "search   index=_internal   |   stats count by sourcetype",
                            "app": "search",
                            "earliest": "-7d",
                            "latest": "now",
                            "origin_kind": "report_viewer",
                            "origin_label": "summary_report.md",
                        },
                    },
                )

                self.assertTrue(refreshed_result.ok)
                self.assertEqual(refreshed_result.message, "Knowledge asset refreshed. Enable indexed retrieval to use it in context previews and chat.")
                self.assertEqual(refreshed_result.details["asset_import_action"], "updated")
                refreshed_asset = refreshed_result.details["asset"]
                self.assertEqual(refreshed_asset["asset_id"], initial_asset["asset_id"])
                self.assertEqual(refreshed_asset["content_path"], initial_asset["content_path"])
                self.assertEqual(refreshed_asset["created_at"], initial_asset["created_at"])
                self.assertGreaterEqual(refreshed_asset["updated_at"], initial_asset["updated_at"])
                self.assertEqual(refreshed_asset["title"], "Top Sourcetypes SPL")
                self.assertEqual(refreshed_asset["source_label"], "Report viewer")
                self.assertEqual(refreshed_asset["attributes"]["earliest"], "-7d")
                self.assertEqual(refreshed_asset["attributes"]["origin_kind"], "report_viewer")

                list_result = manager.list_rag_assets("rag_chromadb")
                self.assertTrue(list_result.ok)
                self.assertEqual(list_result.details["asset_count"], 1)
                self.assertEqual(list_result.details["asset_type_counts"]["spl_query_library"], 1)
                self.assertEqual(list_result.details["assets"][0]["title"], "Top Sourcetypes SPL")

                detail_result = manager.get_rag_asset_detail("rag_chromadb", refreshed_asset["asset_id"])
                self.assertTrue(detail_result.ok)
                self.assertIn("Detected in report output.", detail_result.details["context_body"])
                self.assertEqual(detail_result.details["asset"]["attributes"]["origin_label"], "summary_report.md")

                reloaded_manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())
                reloaded_assets = reloaded_manager.list_rag_assets("rag_chromadb")
                self.assertTrue(reloaded_assets.ok)
                self.assertEqual(reloaded_assets.details["asset_count"], 1)
                self.assertEqual(reloaded_assets.details["assets"][0]["asset_id"], initial_asset["asset_id"])
                self.assertEqual(reloaded_assets.details["assets"][0]["attributes"]["earliest"], "-7d")
            finally:
                os.chdir(original_cwd)

    def test_rag_chromadb_asset_detail_exposes_stored_sections_and_chunk_browser(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            ConfigManager(temp_path / "config.encrypted")
            output_dir = temp_path / "output"
            output_dir.mkdir(parents=True, exist_ok=True)
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())
                manager.update_capability_config(
                    "rag_chromadb",
                    {
                        "source_dir": str(output_dir),
                        "storage_dir": str(output_dir / "rag" / "chromadb"),
                    },
                )

                import_result = manager.import_rag_text_asset(
                    "rag_chromadb",
                    {
                        "title": "Forwarder trust guidance",
                        "asset_type": "connected_system_context",
                        "source_label": "Forwarder trust path",
                        "description": "Support note for certificate and dependency review.",
                        "tags": ["forwarders", "certificates"],
                        "content": "## Dependency Summary\n- Universal forwarders depend on certificate trust and the indexer path.\n- Operators should review certificate status before escalating.\n",
                    },
                )
                self.assertTrue(import_result.ok)

                detail_result = manager.get_rag_asset_detail(
                    "rag_chromadb",
                    import_result.details["asset"]["asset_id"],
                )

                self.assertTrue(detail_result.ok)
                self.assertEqual(detail_result.details["asset"]["title"], "Forwarder trust guidance")
                self.assertGreaterEqual(len(detail_result.details["stored_sections"]), 3)
                self.assertTrue(any(section["title"] == "Dependency Summary" for section in detail_result.details["stored_sections"]))
                self.assertIn("certificate trust", detail_result.details["context_body"])
                self.assertGreaterEqual(len(detail_result.details["chunk_sections"]), 1)
                self.assertEqual(
                    detail_result.details["chunk_sections"][0]["metadata"]["asset_type"],
                    "connected_system_context",
                )
            finally:
                os.chdir(original_cwd)

    def test_rag_chromadb_spl_library_feedback_updates_validation_state(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            ConfigManager(temp_path / "config.encrypted")
            output_dir = temp_path / "output"
            output_dir.mkdir(parents=True, exist_ok=True)
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())
                manager.update_capability_config(
                    "rag_chromadb",
                    {
                        "source_dir": str(output_dir),
                        "storage_dir": str(output_dir / "rag" / "chromadb"),
                    },
                )
                (output_dir / "discovery_sessions.json").write_text(
                    json.dumps([
                        {
                            "timestamp": "20260514_120000",
                            "created_at": "2026-05-14T12:00:00",
                            "overview": {"splunk_version": "10.0.1"},
                            "mcp_capabilities": {"tools": ["splunk_run_query"]},
                            "report_paths": ["v2_intelligence_blueprint_20260514_120000.json"],
                            "readiness_score": 92,
                        }
                    ]),
                    encoding="utf-8",
                )
                (output_dir / "v2_intelligence_blueprint_20260514_120000.json").write_text(
                    json.dumps(
                        {
                            "generated_at": "2026-05-14T12:00:00",
                            "readiness_score": 92,
                            "overview": {"splunk_version": "10.0.1"},
                            "finding_ledger": [
                                {"title": "Analyzing index: _internal", "data": {"title": "_internal", "totalEventCount": "12"}},
                            ],
                        }
                    ),
                    encoding="utf-8",
                )

                import_result = manager.import_rag_text_asset(
                    "rag_chromadb",
                    {
                        "title": "Saved SPL Library Query",
                        "asset_type": "spl_query_library",
                        "source_label": "Chat assistant",
                        "description": "Saved reusable SPL for later chat and Splunk execution.",
                        "tags": ["spl", "library", "chat"],
                        "content": "Saved SPL query for reuse.",
                        "attributes": {
                            "spl_query": "search index=_internal | stats count by sourcetype",
                            "app": "search",
                            "earliest": "-24h",
                            "latest": "now",
                            "origin_kind": "chat_assistant",
                        },
                    },
                )

                self.assertTrue(import_result.ok)

                success_feedback = manager.record_rag_spl_query_feedback(
                    "rag_chromadb",
                    "search index=_internal | stats count by sourcetype",
                    "success",
                    {
                        "row_count": 4,
                        "earliest_time": "-24h",
                        "latest_time": "now",
                    },
                )
                self.assertTrue(success_feedback.ok)
                self.assertEqual(
                    success_feedback.details["asset"]["attributes"]["spl_intelligence"]["validation"]["status"],
                    "known_good",
                )
                self.assertEqual(
                    success_feedback.details["asset"]["attributes"]["spl_intelligence"]["validation"]["success_count"],
                    1,
                )
                self.assertEqual(
                    success_feedback.details["asset"]["attributes"]["spl_intelligence"]["reuse"]["tier"],
                    "known_good",
                )

                failure_feedback = manager.record_rag_spl_query_feedback(
                    "rag_chromadb",
                    "search index=_internal | stats count by sourcetype",
                    "failure",
                    {
                        "error": "Search failed due to permissions.",
                        "earliest_time": "-24h",
                        "latest_time": "now",
                    },
                )
                self.assertTrue(failure_feedback.ok)
                self.assertEqual(
                    failure_feedback.details["asset"]["attributes"]["spl_intelligence"]["validation"]["status"],
                    "mixed",
                )
                self.assertEqual(
                    failure_feedback.details["asset"]["attributes"]["spl_intelligence"]["validation"]["failure_count"],
                    1,
                )
                self.assertEqual(
                    failure_feedback.details["asset"]["attributes"]["spl_intelligence"]["validation"]["last_error"],
                    "Search failed due to permissions.",
                )

                reloaded_manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())
                reloaded_assets = reloaded_manager.list_rag_assets("rag_chromadb")
                self.assertTrue(reloaded_assets.ok)
                self.assertEqual(
                    reloaded_assets.details["assets"][0]["attributes"]["spl_intelligence"]["validation"]["execution_count"],
                    2,
                )
                self.assertEqual(
                    reloaded_assets.details["assets"][0]["attributes"]["spl_intelligence"]["validation"]["status"],
                    "mixed",
                )
            finally:
                os.chdir(original_cwd)

    def test_rag_chromadb_search_surfaces_known_good_reusable_spl_queries(self):
        if importlib.util.find_spec("chromadb") is None:
            self.skipTest("chromadb is not installed in the active environment")

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            ConfigManager(temp_path / "config.encrypted")
            output_dir = temp_path / "output"
            output_dir.mkdir(parents=True, exist_ok=True)
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())
                manager.update_capability_config(
                    "rag_chromadb",
                    {
                        "source_dir": str(output_dir),
                        "storage_dir": str(output_dir / "rag" / "chromadb"),
                    },
                )
                (output_dir / "discovery_sessions.json").write_text(
                    json.dumps([
                        {
                            "timestamp": "20260514_120000",
                            "created_at": "2026-05-14T12:00:00",
                            "overview": {"splunk_version": "10.0.1"},
                            "mcp_capabilities": {"tools": ["splunk_run_query"]},
                            "report_paths": ["v2_intelligence_blueprint_20260514_120000.json"],
                            "readiness_score": 92,
                        }
                    ]),
                    encoding="utf-8",
                )
                (output_dir / "v2_intelligence_blueprint_20260514_120000.json").write_text(
                    json.dumps(
                        {
                            "generated_at": "2026-05-14T12:00:00",
                            "readiness_score": 92,
                            "overview": {"splunk_version": "10.0.1"},
                            "finding_ledger": [
                                {"title": "Analyzing index: _internal", "data": {"title": "_internal", "totalEventCount": "12"}},
                                {"title": "Analyzing index: netops", "data": {"title": "netops", "totalEventCount": "12"}},
                            ],
                        }
                    ),
                    encoding="utf-8",
                )

                manager.import_rag_text_asset(
                    "rag_chromadb",
                    {
                        "title": "Internal Sourcetype Counts",
                        "asset_type": "spl_query_library",
                        "source_label": "Chat assistant",
                        "description": "Check top sourcetypes in internal logs.",
                        "tags": ["spl", "internal"],
                        "content": "Reusable SPL for internal telemetry analysis.",
                        "attributes": {
                            "spl_query": "search index=_internal | stats count by sourcetype",
                            "app": "search",
                            "earliest": "-24h",
                            "latest": "now",
                        },
                    },
                )
                manager.import_rag_text_asset(
                    "rag_chromadb",
                    {
                        "title": "Netops Host Counts",
                        "asset_type": "spl_query_library",
                        "source_label": "Chat assistant",
                        "description": "Check top hosts in network operations data.",
                        "tags": ["spl", "netops"],
                        "content": "Reusable SPL for network operations telemetry.",
                        "attributes": {
                            "spl_query": "search index=netops | stats count by host",
                            "app": "search",
                            "earliest": "-24h",
                            "latest": "now",
                        },
                    },
                )
                manager.record_rag_spl_query_feedback(
                    "rag_chromadb",
                    "search index=_internal | stats count by sourcetype",
                    "success",
                    {"row_count": 3, "earliest_time": "-24h", "latest_time": "now"},
                )

                definition = manager.registry.get_definition("rag_chromadb")
                config = manager.config_manager.get_capability("rag_chromadb")
                indexer = ArtifactSourceIndexer(config=config, definition=definition)
                indexer.reindex()
                search_result = indexer.search("Help me reuse a query to inspect internal sourcetype counts.", max_chunks=3)

                self.assertTrue(search_result["reusable_spl_queries"])
                self.assertEqual(
                    search_result["reusable_spl_queries"][0]["query"],
                    "search index=_internal | stats count by sourcetype",
                )
                self.assertTrue(search_result["reusable_spl_queries"][0]["known_good"])
                self.assertIn("REUSABLE SPL QUERY CANDIDATES", search_result["context_text"])
            finally:
                os.chdir(original_cwd)

    def test_rag_chromadb_search_migrates_legacy_saved_spl_library_assets(self):
        if importlib.util.find_spec("chromadb") is None:
            self.skipTest("chromadb is not installed in the active environment")

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            ConfigManager(temp_path / "config.encrypted")
            output_dir = temp_path / "output"
            output_dir.mkdir(parents=True, exist_ok=True)
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())
                manager.update_capability_config(
                    "rag_chromadb",
                    {
                        "source_dir": str(output_dir),
                        "storage_dir": str(output_dir / "rag" / "chromadb"),
                    },
                )

                import_result = manager.import_rag_text_asset(
                    "rag_chromadb",
                    {
                        "title": "SPL Library: | tstats count where index=* by index | sort - count | head 25",
                        "asset_type": "reference_document",
                        "source_label": "Chat assistant response",
                        "description": "Saved reusable SPL query for direct Splunk launch and chat reuse.",
                        "tags": ["spl", "spl-library", "chat-assistant"],
                        "content": (
                            "Saved SPL query for reuse in Splunk Web and follow-on chat workflows.\n"
                            "Query summary: | tstats count where index=* by index | sort - count | head 25\n"
                            "Saved from: Chat assistant response."
                        ),
                        "attributes": {},
                    },
                )
                self.assertTrue(import_result.ok)
                self.assertEqual(import_result.details["asset"]["asset_type"], "reference_document")

                definition = manager.registry.get_definition("rag_chromadb")
                config = manager.config_manager.get_capability("rag_chromadb")
                indexer = ArtifactSourceIndexer(config=config, definition=definition)
                indexer.reindex()

                migrated_assets = manager.list_rag_assets("rag_chromadb")
                self.assertTrue(migrated_assets.ok)
                self.assertEqual(migrated_assets.details["asset_type_counts"]["spl_query_library"], 1)
                self.assertEqual(
                    migrated_assets.details["assets"][0]["attributes"]["spl_query"],
                    "| tstats count where index=* by index | sort - count | head 25",
                )

                search_result = indexer.search("top indexes by event count", max_chunks=3)

                self.assertTrue(search_result["reusable_spl_queries"])
                self.assertEqual(
                    search_result["reusable_spl_queries"][0]["query"],
                    "| tstats count where index=* by index | sort - count | head 25",
                )
                self.assertIn("REUSABLE SPL QUERY CANDIDATES", search_result["context_text"])
            finally:
                os.chdir(original_cwd)

    def test_rag_chromadb_import_file_asset_supports_pdf_uploads(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            ConfigManager(temp_path / "config.encrypted")
            output_dir = temp_path / "output"
            output_dir.mkdir(parents=True, exist_ok=True)
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())
                manager.update_capability_config(
                    "rag_chromadb",
                    {
                        "source_dir": str(output_dir),
                        "storage_dir": str(output_dir / "rag" / "chromadb"),
                    },
                )

                import_result = manager.import_rag_file_asset(
                    "rag_chromadb",
                    filename="forwarder-trust.pdf",
                    content_bytes=build_simple_pdf_bytes("Forwarders need certificate trust before data reaches the indexer tier."),
                    payload={
                        "title": "Forwarder PDF guidance",
                        "asset_type": "connected_system_context",
                        "source_label": "Forwarder PDF",
                        "description": "PDF validation asset",
                        "tags": ["forwarders", "pdf"],
                    },
                )

                self.assertTrue(import_result.ok)
                self.assertEqual(import_result.details["asset"]["original_filename"], "forwarder-trust.pdf")
                self.assertEqual(import_result.details["asset"]["import_method"], "file_upload")
                self.assertIn("Forwarders need certificate trust", import_result.details["asset"]["summary"])

                detail_result = manager.get_rag_asset_detail(
                    "rag_chromadb",
                    import_result.details["asset"]["asset_id"],
                )
                self.assertTrue(detail_result.ok)
                self.assertIn("PDF Page 1", detail_result.details["context_body"])
                self.assertTrue(any(section["title"] == "PDF Page 1" for section in detail_result.details["stored_sections"]))
            finally:
                os.chdir(original_cwd)

    def test_rag_chromadb_import_file_asset_supports_docx_uploads(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            ConfigManager(temp_path / "config.encrypted")
            output_dir = temp_path / "output"
            output_dir.mkdir(parents=True, exist_ok=True)
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())
                manager.update_capability_config(
                    "rag_chromadb",
                    {
                        "source_dir": str(output_dir),
                        "storage_dir": str(output_dir / "rag" / "chromadb"),
                    },
                )

                import_result = manager.import_rag_file_asset(
                    "rag_chromadb",
                    filename="forwarder-escalation.docx",
                    content_bytes=build_simple_docx_bytes(
                        "Forwarder Escalation",
                        [
                            "Verify certificate trust before escalating indexer path issues.",
                            "Confirm the forwarding queue is healthy before involving platform operations.",
                        ],
                        table_rows=[
                            ["Owner", "Platform Operations"],
                            ["Queue", "Forwarding Pipeline"],
                        ],
                    ),
                    payload={
                        "title": "Forwarder DOCX guidance",
                        "asset_type": "runbook_context",
                        "source_label": "Forwarder DOCX",
                        "description": "DOCX validation asset",
                        "tags": ["forwarders", "docx"],
                    },
                )

                self.assertTrue(import_result.ok)
                self.assertEqual(import_result.details["asset"]["original_filename"], "forwarder-escalation.docx")
                self.assertEqual(import_result.details["asset"]["import_method"], "file_upload")
                self.assertIn("Verify certificate trust", import_result.details["asset"]["summary"])

                detail_result = manager.get_rag_asset_detail(
                    "rag_chromadb",
                    import_result.details["asset"]["asset_id"],
                )
                self.assertTrue(detail_result.ok)
                self.assertIn("Forwarder Escalation", detail_result.details["context_body"])
                self.assertTrue(any(section["title"] == "Forwarder Escalation" for section in detail_result.details["stored_sections"]))
                self.assertTrue(any(section["title"] == "DOCX Table 1" for section in detail_result.details["stored_sections"]))
            finally:
                os.chdir(original_cwd)

    def test_chroma_indexer_collects_knowledge_asset_metadata(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            ConfigManager(temp_path / "config.encrypted")
            output_dir = temp_path / "output"
            output_dir.mkdir(parents=True, exist_ok=True)
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())
                manager.update_capability_config(
                    "rag_chromadb",
                    {
                        "source_dir": str(output_dir),
                        "storage_dir": str(output_dir / "rag" / "chromadb"),
                    },
                )
                manager.import_rag_text_asset(
                    "rag_chromadb",
                    {
                        "title": "Updated Splunk auth notes",
                        "asset_type": "splunk_documentation",
                        "source_label": "Internal documentation",
                        "tags": ["splunk", "authentication"],
                        "content": "Search head authentication now depends on the enterprise IdP group sync job and the secret rotation schedule.",
                    },
                )

                definition = manager.registry.get_definition("rag_chromadb")
                config = manager.config_manager.get_capability("rag_chromadb")
                indexer = ArtifactSourceIndexer(config=config, definition=definition)
                documents = indexer.collect_documents()

                knowledge_documents = [document for document in documents if document.source_type == "knowledge_asset"]
                self.assertGreaterEqual(len(knowledge_documents), 1)
                self.assertTrue(any(document.metadata.get("asset_id") for document in knowledge_documents))
                self.assertTrue(any(document.metadata.get("asset_type") == "splunk_documentation" for document in knowledge_documents))
                self.assertTrue(any(document.metadata.get("asset_focus_terms") for document in knowledge_documents))
            finally:
                os.chdir(original_cwd)

    def test_rag_chromadb_context_preview_and_delete_flow_for_managed_assets(self):
        if importlib.util.find_spec("chromadb") is None:
            self.skipTest("chromadb is not installed in the active environment")

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            ConfigManager(temp_path / "config.encrypted")
            output_dir = temp_path / "output"
            output_dir.mkdir(parents=True, exist_ok=True)
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())

                install_result = manager.install_capability("rag_chromadb")
                self.assertTrue(install_result.ok)

                manager.update_capability_config(
                    "rag_chromadb",
                    {
                        "source_dir": str(output_dir),
                        "storage_dir": str(output_dir / "rag" / "chromadb"),
                    },
                )

                enable_result = manager.enable_capability("rag_chromadb")
                self.assertTrue(enable_result.ok)

                import_result = manager.import_rag_text_asset(
                    "rag_chromadb",
                    {
                        "title": "Payments platform integration notes",
                        "asset_type": "integration_context",
                        "source_label": "Payments API",
                        "tags": ["payments", "api", "splunk"],
                        "content": "The payments API sends structured JSON events through heavy forwarders, depends on the shared certificate rotation process, and escalates through the payments support group roster.",
                    },
                )
                self.assertTrue(import_result.ok)
                self.assertTrue(import_result.details["auto_reindexed"])

                asset_path = output_dir / "rag" / "assets" / import_result.details["asset"]["content_path"]
                stored_asset = asset_path.read_text(encoding="utf-8")
                self.assertIn("## Focus Terms", stored_asset)
                self.assertIn("## Key Points", stored_asset)
                before_focus_terms, after_focus_terms = stored_asset.split("## Focus Terms", 1)
                _, after_key_points_marker = after_focus_terms.split("## Key Points", 1)
                asset_path.write_text(
                    f"{before_focus_terms}## Focus Terms\n\n- the\n- payments\n\n## Key Points{after_key_points_marker}",
                    encoding="utf-8",
                )

                preview_result = manager.build_rag_context_preview(
                    "rag_chromadb",
                    "What does Splunk need to know about the payments API integration?",
                    max_chunks=3,
                )
                self.assertTrue(preview_result.ok)
                self.assertIn("Knowledge asset context preview", preview_result.details["context_text"])
                self.assertIn("Operator context brief", preview_result.details["operator_brief"])
                self.assertGreaterEqual(len(preview_result.details["chunks"]), 1)
                self.assertEqual(preview_result.details["chunks"][0]["metadata"].get("source_type"), "knowledge_asset")
                self.assertTrue(preview_result.details["chunks"][0]["document_id"])
                self.assertGreaterEqual(len(preview_result.details["matched_assets"]), 1)
                self.assertTrue(preview_result.details["matched_assets"][0]["why_matched"])
                self.assertGreaterEqual(len(preview_result.details["matched_assets"][0]["key_points"]), 1)
                self.assertGreaterEqual(len(preview_result.details["matched_assets"][0]["matched_chunk_ids"]), 1)
                self.assertGreaterEqual(len(preview_result.details["matched_assets"][0]["matched_chunks"]), 1)
                self.assertNotIn("the", [term.lower() for term in preview_result.details["matched_assets"][0]["focus_terms"]])
                self.assertGreaterEqual(len(preview_result.details["recommended_uses"]), 1)
                self.assertGreaterEqual(len(preview_result.details["retrieved_key_points"]), 1)
                self.assertIn(
                    "Use for ownership, escalation, and support-routing questions.",
                    preview_result.details["operator_brief"],
                )

                asset_id = import_result.details["asset"]["asset_id"]
                detail_result = manager.get_rag_asset_detail("rag_chromadb", asset_id)
                self.assertTrue(detail_result.ok)
                preview_chunk_ids = set(preview_result.details["matched_assets"][0]["matched_chunk_ids"])
                detail_chunk_ids = {section["document_id"] for section in detail_result.details["chunk_sections"]}
                self.assertTrue(preview_chunk_ids.issubset(detail_chunk_ids))

                refreshed_asset = asset_path.read_text(encoding="utf-8")
                self.assertNotIn("\n- the\n", refreshed_asset)

                delete_result = manager.delete_rag_asset("rag_chromadb", asset_id)
                self.assertTrue(delete_result.ok)
                self.assertTrue(delete_result.details["deleted"])
                self.assertEqual(delete_result.details["asset_summary"]["asset_count"], 0)
            finally:
                os.chdir(original_cwd)

    def test_deeplink_provider_derives_web_base_url_from_mcp_url(self):
        definition = CapabilityRegistry().get_definition("splunk_deeplink_tools")
        config = CapabilityConfig(
            name="splunk_deeplink_tools",
            installed=True,
            enabled=True,
            config=dict(definition.default_config),
        )

        provider = SplunkDeepLinkProvider(
            config=config,
            definition=definition,
            mcp_url="https://splunk.example.local:8089/services/mcp",
        )

        self.assertEqual(provider.resolve_web_base_url(), "https://splunk.example.local:8000")
        self.assertEqual(provider.resolve_base_url_source(), "mcp.url")

    def test_search_and_probe_apply_locale_once_under_proxy_prefix(self):
        definition = CapabilityRegistry().get_definition("splunk_deeplink_tools")
        for path, expected in [("", "/en-US"), ("/en-US/", "/en-US"), ("/proxy", "/proxy/en-US"),
                               ("/proxy/fr-FR", "/proxy/fr-FR")]:
            base = "https://web.example.test:8000"
            provider = SplunkDeepLinkProvider(
                CapabilityConfig(name="splunk_deeplink_tools", config={"web_base_url": base + path}), definition,
            )
            with self.subTest(path=path):
                link = provider.build_search_link("| tstats count", earliest="1797773340", latest="1797776940")
                self.assertEqual(link["url"].split("?")[0], base + expected + "/app/search/search")
                self.assertEqual(link["base_url"], base + path.rstrip("/"))
                with patch.object(provider, "_probe_url", return_value={"reachable": True}):
                    probe = provider.probe_web_base_url()
                    self.assertEqual(probe["probe_url"], base + expected + "/account/login")

    def test_deeplink_provider_prefers_override_and_encodes_search_params(self):
        definition = CapabilityRegistry().get_definition("splunk_deeplink_tools")
        config = CapabilityConfig(
            name="splunk_deeplink_tools",
            installed=True,
            enabled=True,
            config={
                **definition.default_config,
                "web_base_url": "http://splunkweb.example.local/splunk",
                "default_app": "search",
            },
        )

        provider = SplunkDeepLinkProvider(
            config=config,
            definition=definition,
            mcp_url="https://ignored.example.local:8089/services/mcp",
        )
        deeplink = provider.build_search_link(
            "index=_internal error | stats count by host",
            earliest="-2h",
            latest="now",
        )
        parsed = urlsplit(deeplink["url"])
        params = parse_qs(parsed.query)

        self.assertEqual(f"{parsed.scheme}://{parsed.netloc}{parsed.path.rsplit('/en-US/', 1)[0]}", "http://splunkweb.example.local/splunk")
        self.assertEqual(params["q"][0], "search index=_internal error | stats count by host")
        self.assertEqual(params["earliest"][0], "-2h")
        self.assertEqual(params["latest"][0], "now")
        self.assertEqual(deeplink["base_url_source"], "capability_config.web_base_url")

        exact = '| makeresults\n| eval label="a  b"'
        redirected = provider.build_search_link(exact, earliest="-1h", latest="now", base_url_override="https://active.example.com/web")
        parsed = urlsplit(redirected["url"])
        self.assertEqual(parsed.hostname, "active.example.com")
        self.assertEqual(parse_qs(parsed.query), {"q": [exact], "earliest": ["-1h"], "latest": ["now"]})

    def test_deeplink_provider_probe_falls_back_to_http_candidate(self):
        definition = CapabilityRegistry().get_definition("splunk_deeplink_tools")
        config = CapabilityConfig(
            name="splunk_deeplink_tools",
            installed=True,
            enabled=True,
            config=dict(definition.default_config),
        )
        provider = SplunkDeepLinkProvider(
            config=config,
            definition=definition,
            mcp_url="https://splunk.example.local:8089/services/mcp",
        )

        def fake_probe(_provider, probe_url, timeout_seconds=1.5, verify_ssl=True):
            if probe_url.startswith("https://splunk.example.local:8000/"):
                return {"reachable": False, "error": "timed out"}
            if probe_url.startswith("http://splunk.example.local:8000/"):
                return {"reachable": True, "status_code": 200, "final_url": probe_url}
            raise AssertionError(f"Unexpected probe URL: {probe_url}")

        with patch.object(SplunkDeepLinkProvider, "_probe_url", autospec=True, side_effect=fake_probe):
            probe = provider.probe_web_base_url(verify_ssl=False)

        self.assertTrue(probe["reachable"])
        self.assertEqual(probe["resolved_web_base_url"], "http://splunk.example.local:8000")
        self.assertEqual(
            [attempt["base_url"] for attempt in probe["attempts"]],
            [
                "https://splunk.example.local:8000",
                "http://splunk.example.local:8000",
            ],
        )
        self.assertTrue(probe["used_alternate_scheme"])

    def test_deeplink_install_enable_test_and_build_flow(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())
                manager.config_manager.update_mcp(url="https://splunk.example.local:8089/services/mcp")

                def fake_probe(_provider, probe_url, timeout_seconds=1.5, verify_ssl=True):
                    if probe_url.startswith("https://splunk.example.local:8000/"):
                        return {"reachable": False, "error": "connection refused"}
                    if probe_url.startswith("http://splunk.example.local:8000/"):
                        return {"reachable": True, "status_code": 200, "final_url": probe_url}
                    raise AssertionError(f"Unexpected probe URL: {probe_url}")

                with patch.object(SplunkDeepLinkProvider, "_probe_url", autospec=True, side_effect=fake_probe):
                    install_result = manager.install_capability("splunk_deeplink_tools")
                    self.assertTrue(install_result.ok)

                    enable_result = manager.enable_capability("splunk_deeplink_tools")
                    self.assertTrue(enable_result.ok)
                    self.assertEqual(enable_result.state["health_status"], "ready")

                    test_result = manager.test_capability("splunk_deeplink_tools")
                    self.assertTrue(test_result.ok)
                    self.assertIn("sample_deeplink", test_result.details)
                    self.assertTrue(test_result.details["details"]["web_probe"]["reachable"])
                    self.assertEqual(
                        test_result.details["sample_deeplink"]["base_url"],
                        "http://splunk.example.local:8000",
                    )

                    capability_state = manager.get_capability_state("splunk_deeplink_tools")
                    self.assertEqual(capability_state["resolved_web_base_url"], "http://splunk.example.local:8000")
                    self.assertEqual(capability_state["base_url_source"], "runtime_state.verified_web_base_url")

                    build_result = manager.build_deeplink(
                        "splunk_deeplink_tools",
                        "search",
                        {
                            "query": "index=_internal | stats count by sourcetype",
                            "earliest": "-7d",
                            "latest": "now",
                        },
                    )
                    self.assertTrue(build_result.ok)
                    deeplink = build_result.details["deeplink"]
                    params = parse_qs(urlsplit(deeplink["url"]).query)

                    self.assertEqual(deeplink["base_url"], "http://splunk.example.local:8000")
                    self.assertEqual(params["q"][0], "search index=_internal | stats count by sourcetype")
                    self.assertEqual(params["earliest"][0], "-7d")
                    self.assertEqual(params["latest"][0], "now")
            finally:
                os.chdir(original_cwd)

    def test_deeplink_test_action_reports_unreachable_web_base_url(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())
                manager.config_manager.update_mcp(url="https://splunk.example.local:8089/services/mcp")

                def fake_probe(_provider, probe_url, timeout_seconds=1.5, verify_ssl=True):
                    return {"reachable": False, "error": f"unreachable: {probe_url}"}

                with patch.object(SplunkDeepLinkProvider, "_probe_url", autospec=True, side_effect=fake_probe):
                    install_result = manager.install_capability("splunk_deeplink_tools")
                    self.assertTrue(install_result.ok)

                    enable_result = manager.enable_capability("splunk_deeplink_tools")
                    self.assertTrue(enable_result.ok)

                    test_result = manager.test_capability("splunk_deeplink_tools")
                    self.assertFalse(test_result.ok)
                    self.assertIn("not reachable", test_result.message.lower())
                    self.assertFalse(test_result.details["details"]["web_probe"]["reachable"])

                    capability_state = manager.get_capability_state("splunk_deeplink_tools")
                    self.assertEqual(capability_state["health_status"], "degraded")
                    self.assertEqual(capability_state["resolved_web_base_url"], "https://splunk.example.local:8000")
            finally:
                os.chdir(original_cwd)

    def test_deeplink_enable_can_succeed_while_health_is_degraded(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())
                manager.config_manager.update_mcp(url="")

                install_result = manager.install_capability("splunk_deeplink_tools")
                self.assertTrue(install_result.ok)

                enable_result = manager.enable_capability("splunk_deeplink_tools")
                self.assertTrue(enable_result.ok)
                self.assertEqual(enable_result.state["health_status"], "degraded")
                self.assertIn("base url", enable_result.message.lower())
            finally:
                os.chdir(original_cwd)

    def test_visualization_provider_builds_line_and_bar_previews(self):
        definition = CapabilityRegistry().get_definition("visualization_tools")
        config = CapabilityConfig(
            name="visualization_tools",
            installed=True,
            enabled=True,
            config=dict(definition.default_config),
        )
        provider = VisualizationPreviewProvider(config=config, definition=definition)

        line_preview = provider.build_preview(
            [
                {"_time": "2026-04-19 14:00:00.000 EDT", "count": "42"},
                {"_time": "2026-04-19 15:00:00.000 EDT", "count": "57"},
                {"_time": "2026-04-19 16:00:00.000 EDT", "count": "39"},
            ],
            payload={"query_shape": "time_series", "row_count": 12},
        )
        bar_preview = provider.build_preview(
            [
                {"sourcetype": "WinEventLog:Security", "count": "18"},
                {"sourcetype": "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational", "count": "11"},
                {"sourcetype": "splunkd", "count": "7"},
            ],
            payload={"query_shape": "aggregation"},
        )

        self.assertEqual(line_preview["chart_type"], "line")
        self.assertEqual(line_preview["x_field"], "_time")
        self.assertEqual(line_preview["y_field"], "count")
        self.assertEqual(len(line_preview["points"]), 3)
        self.assertEqual(line_preview["source_row_count"], 3)
        self.assertEqual(line_preview["total_row_count"], 12)
        self.assertEqual(bar_preview["chart_type"], "bar")
        self.assertEqual(bar_preview["x_field"], "sourcetype")
        self.assertEqual(bar_preview["y_field"], "count")
        self.assertGreaterEqual(len(bar_preview["points"]), 2)
        self.assertEqual(
            bar_preview["points"][1]["full_label"],
            "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
        )
        self.assertTrue(bar_preview["points"][1]["label"].endswith("..."))
        rows = [{"index": f"sample{n}", "count": n} for n in range(10)]
        # Duplicated labels and unchartable rows must not inflate the denominator.
        ranked = provider.build_preview(rows + [rows[0], {"count": 2}], payload={"query_shape": "aggregation"})
        self.assertEqual(ranked["category_count"], 10)
        self.assertIn("8 of 10 categories shown", ranked["summary_text"])
        sample = provider.build_preview(rows[:8], payload={"row_count": 10, "group_count": 10})
        self.assertIn("8 of 10 categories shown", sample["summary_text"])
        unknown = provider.build_preview(rows[:8], payload={"row_count": 10})
        self.assertIn("8 of 10 rows", unknown["summary_text"])

        # Index time and other Splunk bookkeeping fields are numbers, but charting them says nothing about the data.
        with self.assertRaises(ValueError):
            provider.build_preview(
                [
                    {"_time": f"2026-11-17T12:3{minute}:00", "_indextime": str(1794936927 + minute), "linecount": "1"}
                    for minute in range(4)
                ],
                payload={"query_shape": "event_sample"},
            )

    def test_visualization_install_enable_test_and_build_flow(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())

                install_result = manager.install_capability("visualization_tools")
                self.assertTrue(install_result.ok)

                enable_result = manager.enable_capability("visualization_tools")
                self.assertTrue(enable_result.ok)
                self.assertEqual(enable_result.state["health_status"], "ready")

                test_result = manager.test_capability("visualization_tools")
                self.assertTrue(test_result.ok)
                self.assertIn("supported_chart_types", test_result.details["details"])

                build_result = manager.build_visualization(
                    "visualization_tools",
                    {
                        "rows": [
                            {"_time": "2026-04-19 14:00:00.000 EDT", "count": "42"},
                            {"_time": "2026-04-19 15:00:00.000 EDT", "count": "57"},
                            {"_time": "2026-04-19 16:00:00.000 EDT", "count": "39"},
                        ],
                        "query_shape": "time_series",
                    },
                )
                self.assertTrue(build_result.ok)
                self.assertEqual(build_result.details["visualization"]["chart_type"], "line")
                self.assertEqual(build_result.state["preview_enabled"], True)
            finally:
                os.chdir(original_cwd)

    def test_uninstall_turns_capability_off_and_keeps_settings(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())

                self.assertTrue(manager.install_capability("visualization_tools").ok)
                self.assertTrue(manager.enable_capability("visualization_tools").ok)
                self.assertTrue(manager.update_capability_config("visualization_tools", {"max_preview_points": 12}).ok)

                uninstall_result = manager.uninstall_capability("visualization_tools")
                self.assertTrue(uninstall_result.ok)
                self.assertEqual(uninstall_result.action, "uninstall")
                self.assertEqual(uninstall_result.message, "Capability removed.")
                self.assertFalse(uninstall_result.state["installed"])
                self.assertFalse(uninstall_result.state["enabled"])
                self.assertEqual(uninstall_result.state["health_status"], "not_installed")
                self.assertIsNone(uninstall_result.state["version"])
                self.assertIsNone(uninstall_result.state["installed_at"])
                self.assertEqual(uninstall_result.state["config"]["max_preview_points"], 12)

                reloaded = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())
                reloaded_state = reloaded.get_capability_state("visualization_tools", refresh_health=True)
                self.assertFalse(reloaded_state["installed"])
                self.assertFalse(reloaded_state["enabled"])
                self.assertEqual(reloaded_state["health_status"], "not_installed")
                self.assertEqual(reloaded_state["config"]["max_preview_points"], 12)
                self.assertFalse(reloaded.enable_capability("visualization_tools").ok)

                repeat_result = reloaded.uninstall_capability("visualization_tools")
                self.assertTrue(repeat_result.ok)
                self.assertEqual(repeat_result.message, "Capability is not installed.")

                reinstall_result = reloaded.install_capability("visualization_tools")
                self.assertTrue(reinstall_result.ok)
                self.assertTrue(reinstall_result.state["installed"])
                self.assertFalse(reinstall_result.state["enabled"])
                self.assertEqual(reinstall_result.state["config"]["max_preview_points"], 12)

                unknown_result = reloaded.uninstall_capability("not_a_capability")
                self.assertFalse(unknown_result.ok)
                self.assertEqual(unknown_result.message, "Unknown capability.")
            finally:
                os.chdir(original_cwd)

    def test_export_provider_builds_bundle_and_manifest(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            ConfigManager(temp_path / "config.encrypted")
            output_dir = temp_path / "output"
            output_dir.mkdir(parents=True, exist_ok=True)
            timestamp = "20260419_154500"
            (output_dir / f"v2_intelligence_blueprint_{timestamp}.json").write_text(
                json.dumps({"overview": {"total_indexes": 47, "total_sourcetypes": 24, "total_hosts": 4, "data_volume_24h": "~26.2GB"}}),
                encoding="utf-8",
            )
            (output_dir / f"v2_insights_brief_{timestamp}.md").write_text(
                "Executive brief for the latest discovery session.",
                encoding="utf-8",
            )
            (output_dir / "discovery_sessions.json").write_text(
                json.dumps(
                    [
                        {
                            "timestamp": timestamp,
                            "created_at": "2026-04-19T15:45:00",
                            "overview": {
                                "total_indexes": 47,
                                "total_sourcetypes": 24,
                                "total_hosts": 4,
                                "data_volume_24h": "~26.2GB",
                            },
                            "report_paths": [
                                f"v2_intelligence_blueprint_{timestamp}.json",
                                f"v2_insights_brief_{timestamp}.md",
                            ],
                        }
                    ]
                ),
                encoding="utf-8",
            )

            definition = CapabilityRegistry().get_definition("export_tools")
            config = CapabilityConfig(
                name="export_tools",
                installed=True,
                enabled=True,
                config={
                    **definition.default_config,
                    "source_dir": str(output_dir),
                    "export_dir": str(output_dir / "exports"),
                },
            )
            provider = DeterministicExportProvider(config=config, definition=definition)

            export_result = provider.build_export(
                {
                    "timestamp": timestamp,
                    "persona": "admin",
                    "voice": "evidence",
                    "runbook_markdown": "# Admin Runbook\n\nValidate queue pressure and ingestion delays.",
                    "runbook_filename": f"runbook_admin_evidence_{timestamp}.md",
                    "title": "Platform Health Export",
                }
            )

            zip_path = Path(export_result["bundle_path"])
            self.assertTrue(zip_path.exists())
            self.assertTrue((output_dir / "exports" / export_result["manifest_name"]).exists())
            self.assertTrue((output_dir / "exports" / export_result["summary_name"]).exists())
            self.assertEqual(export_result["artifact_count"], 2)
            self.assertEqual(export_result["operator_voice"], "evidence")
            self.assertEqual(export_result["operator_voice_label"], "Evidence-led")
            self.assertIn("_admin_evidence_", export_result["bundle_name"])
            self.assertIn(f"v2_intelligence_blueprint_{timestamp}.json", export_result["included_files"])

            manifest = json.loads((output_dir / "exports" / export_result["manifest_name"]).read_text(encoding="utf-8"))
            summary_markdown = (output_dir / "exports" / export_result["summary_name"]).read_text(encoding="utf-8")
            self.assertEqual(manifest["operator_voice"], "evidence")
            self.assertEqual(manifest["operator_voice_label"], "Evidence-led")
            self.assertIn("- Style: Evidence-led", summary_markdown)

            with zipfile.ZipFile(zip_path, "r") as archive:
                names = set(archive.namelist())
                self.assertIn("manifest.json", names)
                self.assertIn("README.md", names)
                self.assertIn(f"artifacts/v2_intelligence_blueprint_{timestamp}.json", names)
                self.assertIn(f"generated/runbook_admin_evidence_{timestamp}.md", names)

    def test_export_install_enable_test_and_build_flow(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            temp_path = Path(temp_dir)
            config_path = temp_path / "config.encrypted"
            ConfigManager(temp_path / "config.encrypted")
            output_dir = temp_path / "output"
            output_dir.mkdir(parents=True, exist_ok=True)
            timestamp = "20260419_160000"
            (output_dir / f"v2_intelligence_blueprint_{timestamp}.json").write_text(
                json.dumps({"overview": {"total_indexes": 47, "total_sourcetypes": 24, "total_hosts": 4}}),
                encoding="utf-8",
            )
            (output_dir / f"v2_operator_runbook_{timestamp}.md").write_text(
                "Operator runbook content.",
                encoding="utf-8",
            )
            (output_dir / "discovery_sessions.json").write_text(
                json.dumps(
                    [
                        {
                            "timestamp": timestamp,
                            "created_at": "2026-04-19T16:00:00",
                            "overview": {"total_indexes": 47, "total_sourcetypes": 24, "total_hosts": 4},
                            "report_paths": [
                                f"v2_intelligence_blueprint_{timestamp}.json",
                                f"v2_operator_runbook_{timestamp}.md",
                            ],
                        }
                    ]
                ),
                encoding="utf-8",
            )
            original_cwd = Path.cwd()

            try:
                os.chdir(temp_path)
                manager = CapabilityManager(ConfigManager(str(config_path)), registry=CapabilityRegistry())

                install_result = manager.install_capability("export_tools")
                self.assertTrue(install_result.ok)

                config_result = manager.update_capability_config(
                    "export_tools",
                    {
                        "source_dir": str(output_dir),
                        "export_dir": str(output_dir / "exports"),
                    },
                )
                self.assertTrue(config_result.ok)

                enable_result = manager.enable_capability("export_tools")
                self.assertTrue(enable_result.ok)
                self.assertEqual(enable_result.state["health_status"], "ready")

                test_result = manager.test_capability("export_tools")
                self.assertTrue(test_result.ok)
                self.assertEqual(test_result.details["details"]["latest_session_timestamp"], timestamp)

                build_result = manager.build_export(
                    "export_tools",
                    {
                        "timestamp": timestamp,
                        "persona": "executive",
                        "voice": "executive",
                        "runbook_markdown": "# Executive Runbook\n\nFocus on readiness and business impact.",
                        "runbook_filename": f"runbook_executive_executive_{timestamp}.md",
                    },
                )
                self.assertTrue(build_result.ok)
                export_payload = build_result.details["export"]
                self.assertEqual(export_payload["session_timestamp"], timestamp)
                self.assertEqual(export_payload["persona"], "executive")
                self.assertEqual(export_payload["operator_voice"], "executive")
                self.assertEqual(export_payload["operator_voice_label"], "Executive")
                self.assertIn("_executive_executive", export_payload["bundle_name"])
                self.assertTrue(Path(export_payload["bundle_path"]).exists())
            finally:
                os.chdir(original_cwd)


class KnowledgeBasePrivacyAndScopeTests(unittest.TestCase):
    SCOPE_FOLDER = "bWNwOnRlbmFudC1i"

    @staticmethod
    def _indexer(output_dir):
        definition = CapabilityRegistry().get_definition("rag_chromadb")
        config = CapabilityConfig(
            name="rag_chromadb",
            installed=True,
            enabled=True,
            config={**definition.default_config, "source_dir": str(output_dir), "storage_dir": str(output_dir / "rag" / "chromadb")},
        )
        return ArtifactSourceIndexer(config, definition)

    def _write_reports(self, output_dir):
        scoped_dir = output_dir / "scopes" / self.SCOPE_FOLDER
        scoped_dir.mkdir(parents=True)
        (output_dir / "v2_operator_runbook_20260101_000000.md").write_text(
            "## Queue pressure\n\nGlobal marker: queue pressure on the contoso indexers needs review in _internal.", encoding="utf-8"
        )
        (scoped_dir / "v2_operator_runbook_20260102_000000.md").write_text(
            "## Queue pressure\n\nScoped marker: queue pressure on the example indexers needs review in _internal.", encoding="utf-8"
        )
        (output_dir / "queue_reference.md").write_text(
            "## Queue pressure\n\nShared marker: queue pressure reference guide for every team that reviews _internal.", encoding="utf-8"
        )
        return scoped_dir

    def test_chat_scratchpads_and_environment_records_are_never_indexed(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_dir = Path(temp_dir) / "output"
            runbook = output_dir / "v2_operator_runbook_20260101_000000.md"
            for path in (
                runbook,
                output_dir / "chat_memory" / "chat_memory_chat_1.json",
                output_dir / "chat_data" / "memory" / "local" / "chat_memory_chat_1.json",
                output_dir / "environment_memory" / "record.json",
                output_dir / "scopes" / "bWNwOmNvbnRvc28" / "environment_memory" / "record.json",
            ):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('{"last_user_message": "a private question about the contoso payroll hosts"}', encoding="utf-8")
            self.assertEqual(self._indexer(output_dir)._select_source_files(), [runbook])

    def test_an_index_that_still_holds_chat_scratchpads_is_rebuilt_before_the_next_search(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            indexer = self._indexer(Path(temp_dir) / "output")
            indexer.get_storage_dir().mkdir(parents=True)
            summary = {
                "index_schema_version": ArtifactSourceIndexer.INDEX_SCHEMA_VERSION,
                "document_count": 4,
                "last_indexed_at": "2026-01-01T00:00:00+00:00",
                "source_type_counts": {"runbook": 4},
            }
            indexer.get_summary_path().write_text(json.dumps(summary), encoding="utf-8")
            with patch.object(indexer, "reindex", return_value={"rebuilt": True}) as reindex:
                self.assertEqual(indexer._ensure_asset_index_current()["document_count"], 4)
                reindex.assert_not_called()

                summary["source_type_counts"]["chat_memory_derived"] = 2
                indexer.get_summary_path().write_text(json.dumps(summary), encoding="utf-8")
                self.assertEqual(indexer._ensure_asset_index_current(), {"rebuilt": True})
                reindex.assert_called_once()

    def test_search_keeps_discovery_reports_to_the_askers_scope(self):
        if importlib.util.find_spec("chromadb") is None:
            self.skipTest("chromadb is not installed in the active environment")
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_dir:
            output_dir = Path(temp_dir) / "output"
            scoped_dir = self._write_reports(output_dir)
            indexer = self._indexer(output_dir)
            indexer.reindex()

            def markers(discovery_dir):
                text = indexer.search("queue pressure review", max_chunks=6, discovery_dir=discovery_dir)["context_text"]
                return {marker for marker in ("Global marker", "Scoped marker", "Shared marker") if marker in text}

            self.assertEqual(markers(output_dir), {"Global marker", "Shared marker"})
            self.assertEqual(markers(scoped_dir), {"Scoped marker", "Shared marker"})
            self.assertEqual(markers(None), {"Global marker", "Scoped marker", "Shared marker"})

    def test_quick_report_search_reads_the_askers_scope_folder(self):
        from capabilities.rag.lightweight import LightweightRAGProvider

        definition = CapabilityRegistry().get_definition("rag_local")
        with tempfile.TemporaryDirectory() as temp_dir:
            output_dir = Path(temp_dir) / "output"
            scoped_dir = self._write_reports(output_dir)
            config = CapabilityConfig(name="rag_local", installed=True, enabled=True, config={**definition.default_config, "source_dir": str(output_dir)})
            provider = LightweightRAGProvider(config, definition)

            global_text = provider.get_context("queue pressure", max_chunks=6, discovery_dir=output_dir)["context_text"]
            scoped_text = provider.get_context("queue pressure", max_chunks=6, discovery_dir=scoped_dir)["context_text"]
        self.assertIn("Global marker", global_text)
        self.assertNotIn("Scoped marker", global_text)
        self.assertIn("Scoped marker", scoped_text)
        self.assertNotIn("Global marker", scoped_text)


if __name__ == "__main__":
    unittest.main()
