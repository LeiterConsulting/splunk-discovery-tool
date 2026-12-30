import shutil
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


import frontend_delivery


class FrontendDeliveryTests(unittest.TestCase):
    def test_offline_bundle_verifies_dependencies_and_notices(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "static"
            shutil.copytree(frontend_delivery.STATIC_DIR, target)
            self.assertTrue(frontend_delivery.get_frontend_sync_status(target)["ok"])
            for name in ("vendor/react/react.production.min.js", "THIRD_PARTY_NOTICES.txt"):
                (target / name).unlink()
                status = frontend_delivery.get_frontend_sync_status(target)
                self.assertFalse(status["ok"])
                self.assertIn(str(Path("static") / name), status["missing_files"])
                shutil.copyfile(frontend_delivery.STATIC_DIR / name, target / name)
            (target / "vendor/fontawesome/webfonts/fa-solid-900.woff2").write_bytes(b"truncated")
            status = frontend_delivery.get_frontend_sync_status(target)
            self.assertFalse(status["ok"])
            self.assertEqual(status["missing_files"], [])

    def test_authentication_only_changes_presentation_for_four(self):
        from frontend_legacy import style_auth_page

        form = '<body><form id="login-form"></form><script>submit()</script></body>'
        source = "<head></head>" + form
        self.assertEqual(style_auth_page(source, four=False), source)
        themed = style_auth_page(source, four=True)
        self.assertIn("dt4sms_theme_preference", themed)
        self.assertIn("data-appearance=neo", themed)
        self.assertTrue(themed.endswith(form))

    def test_static_bundle_matches_legacy_frontend_source(self):
        status = frontend_delivery.get_frontend_sync_status()
        self.assertTrue(status["ok"], "\n".join(status["issues"]))

    def test_build_manifest_matches_current_artifacts(self):
        manifest = frontend_delivery.load_build_manifest()
        self.assertEqual(
            manifest.get("source"),
            frontend_delivery.compute_source_fingerprint(),
            "Legacy frontend source fingerprint drifted from the recorded build manifest.",
        )
        self.assertEqual(
            manifest.get("artifacts"),
            frontend_delivery.compute_artifact_fingerprint(),
            "Generated frontend artifacts drifted from the recorded build manifest.",
        )

    def test_summary_verification_state_wiring_is_declared(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const [showHistory, setShowHistory] = useState(null);", template_source)
        self.assertIn("setShowHistory(showHistory === taskIndex ? null : taskIndex);", template_source)
        self.assertIn("{showHistory === taskIndex && (() => {", template_source)

    def test_summary_action_handlers_are_declared(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const launchChatInvestigation = async (prompt, options = {}) => {", template_source)
        self.assertIn("const buildRiskInvestigationPrompt = (risk) => [", template_source)
        self.assertIn("const buildUnknownEntityValidationChatPrompt = (item) => {", template_source)
        self.assertIn("const focusRiskControlPath = (risk) => {", template_source)
        self.assertIn("const focusQueriesForRisk = (risk) => {", template_source)
        self.assertIn("const focusQueriesForTask = (task) => {", template_source)
        self.assertIn("buildUnknownEntityValidationChatPrompt(item)", template_source)
        self.assertIn("const saveSummaryContextAssetToLibrary = async (action) => {", template_source)
        self.assertIn("const executeSummaryContextAction = async (action) => {", template_source)
        self.assertIn("const renderSummaryContextActionButtons = (actions, options = {}) => {", template_source)
        self.assertIn("renderSummaryContextActionButtons(item.actions)", template_source)
        self.assertIn("renderSummaryContextActionButtons(risk.actions)", template_source)
        self.assertIn("renderSummaryContextActionButtons(gap.actions)", template_source)
        self.assertIn("renderSummaryContextActionButtons(task.actions)", template_source)
        self.assertIn("data-testid={action.kind === 'save_context_asset' ? 'summary-context-save-action' : 'summary-context-action-button'}", template_source)

    def test_capability_detail_modal_wiring_is_declared(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const [selectedCapabilityDetailName, setSelectedCapabilityDetailName] = useState(null);", template_source)
        self.assertIn("const openCapabilityDetail = (name) => {", template_source)
        self.assertIn("const renderCapabilityDetailModal = () => {", template_source)
        self.assertIn("const capabilityOverlayTopOffset = Math.max(headerHeight, 0);", template_source)
        self.assertIn("const capabilityDetailOverlayStyle = {", template_source)
        self.assertIn("const windowedCapabilityDetailDialogStyle = {", template_source)
        self.assertIn("maxHeight: `calc(100dvh - ${capabilityOverlayTopOffset}px - 1.5rem)`", template_source)
        self.assertIn("style={capabilityDetailOverlayStyle}", template_source)
        self.assertIn("style={windowedCapabilityDetailDialogStyle}", template_source)
        self.assertIn("<div className=\"min-h-full w-full flex items-start justify-center\">", template_source)
        self.assertIn("<div className=\"min-h-0 flex-1 overflow-y-auto px-4 py-4 sm:px-6 sm:py-5\">", template_source)
        self.assertIn("renderCapabilityDetailModal()", template_source)
        self.assertIn("onClick={() => openCapabilityDetail(capability.name)}", template_source)

    def test_frontend_follow_on_list_extraction_wiring_is_declared(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const assistantFollowOnListItemPattern = /^\\s*(?:[-*•]+|\\d+[.)])\\s+(.+?)\\s*$/;", template_source)
        self.assertIn("const assistantFollowOnInlineMarkerPattern = /(?:(?<=^)|(?<=[\\s,;]))(?:\\d+[.)]|[-*•])\\s+/g;", template_source)
        self.assertIn("const assistantFollowOnTruncatedInlineContainerPattern = /:\\s*(?:\\d+[.)]?|[-*•])$/;", template_source)
        self.assertIn("const isAssistantFollowOnListLeadIn = (line) => {", template_source)
        self.assertIn("const isAssistantFollowOnWrapperPrompt = (prompt) => {", template_source)
        self.assertIn("const expandAssistantInlineFollowOnActions = (actionText) => {", template_source)
        self.assertIn("const extractAssistantListedFollowOnActions = (cleanedResponse, seenPrompts, ignoredPrefixes) => {", template_source)
        self.assertIn("actions.push(...extractAssistantListedFollowOnActions(cleanedResponse, seenPrompts, ignoredPrefixes));", template_source)
        self.assertIn("for (const pattern of inlineListPatterns) {", template_source)

    def test_spl_library_wiring_is_declared(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const SPL_LIBRARY_ASSET_TYPE = 'spl_query_library';", template_source)
        self.assertIn("const importKnowledgeAssetToLibrary = async (payload, options = {}) => {", template_source)
        self.assertIn("const saveSplQueryToLibrary = async (splQuery, options = {}) => {", template_source)
        self.assertIn("const savedAssetId = savedAsset?.asset_id || null;", template_source)
        self.assertIn("const useSplQueryInChat = (splQuery, options = {}) => {", template_source)
        self.assertIn("const renderSplQueryActionButtons = (splQuery, options = {}) => {", template_source)
        self.assertIn("const getKnowledgeAssetSplIntelligence = (attributes) => {", template_source)
        self.assertIn("const renderSplQueryIntelligence = (attributes, options = {}) => {", template_source)
        self.assertIn("asset_type: SPL_LIBRARY_ASSET_TYPE,", template_source)
        self.assertIn("const reportSplQueries = Array.isArray(reportContent?.spl_queries) ? reportContent.spl_queries : [];", template_source)
        self.assertIn("{ key: 'spl_library', label: `SPL Library (${ragSplLibraryAssetCount})` },", template_source)
        self.assertIn("renderSplQueryActionButtons(step.query, {", template_source)
        self.assertIn("renderSplQueryActionButtons(task.verification_spl, {", template_source)
        self.assertIn("reusable_queries: Array.isArray(usage?.reusable_queries)", template_source)
        self.assertIn("const renderCapabilityReusableQueryCards = (usage) => {", template_source)
        self.assertIn("data-testid=\"chat-capability-reusable-query-card\"", template_source)
        self.assertIn("data-testid=\"chat-capability-evidence\"", template_source)
        self.assertNotIn("open={msg.capability_usage.some((usage) => Array.isArray(usage?.reusable_queries) && usage.reusable_queries.length > 0)}", template_source)
        self.assertIn("const normalizeSummaryContextPatternEntry = (pattern) => {", template_source)
        self.assertIn("const normalizeSummaryContextPatterns = (rawPatterns) => {", template_source)
        self.assertIn("const contextPatterns = normalizeSummaryContextPatterns(contextExplorer?.patterns);", template_source)
        self.assertIn("const visibleContextPatterns = contextPatterns.slice(0, 4);", template_source)
        self.assertIn("Lead pattern", template_source)
        self.assertIn("const isSplLibraryOnlyView = ragLibraryFilter === 'spl_library' && Boolean(savedSplQuery);", template_source)
        self.assertIn("data-testid=\"report-viewer-spl-blocks\"", template_source)
        self.assertIn("data-testid=\"context-library-spl-query-card\"", template_source)
        self.assertIn("data-testid=\"context-library-spl-only-query\"", template_source)
        self.assertIn("testIdPrefix: isSplLibraryOnlyView ? 'context-library-spl' : '',", template_source)
        self.assertIn("buildTestId('fit-status')", template_source)
        self.assertIn("buildTestId('validation-status')", template_source)
        self.assertIn("buildTestId('reuse-tier')", template_source)
        self.assertIn("buildTestId('feedback-counts')", template_source)
        self.assertIn("data-testid=\"context-library-detail-spl-query\"", template_source)
        self.assertIn("renderSplQueryIntelligence(detailAttributes, { testIdPrefix: 'context-library-detail-spl' })", template_source)
        self.assertIn("data-testid=\"discovery-report-year-toggle\"", template_source)
        self.assertIn("data-testid=\"discovery-report-session-toggle\"", template_source)
        self.assertIn("data-testid=\"discovery-report-row\"", template_source)
        self.assertIn("data-testid=\"report-viewer-markdown\"", template_source)
        self.assertIn("const renderMarkdownDocument = (source, options = {}) => {", template_source)
        self.assertIn("const newestReportGroupKeys = (() => {", template_source)
        self.assertNotIn("dangerouslySetInnerHTML", template_source)

    def test_context_workspace_entrypoint_is_declared(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const openRagCapabilitiesWorkspace = (options = {}) => {", template_source)
        self.assertIn("if (options.libraryFilter) {", template_source)
        self.assertIn("setRagLibraryFilter(options.libraryFilter);", template_source)
        self.assertIn("id=\"workspace-tab-knowledge-base\"", template_source)
        self.assertIn("data-testid=\"workspace-tab-knowledge-base\"", template_source)
        self.assertIn("aria-selected={isCapabilitiesRagView}", template_source)
        self.assertIn("onClick={() => openRagCapabilitiesWorkspace({ libraryFilter: 'spl_library' })}", template_source)
        self.assertIn("'Refresh the Knowledge Base'", template_source)

    def test_evidence_workspace_is_driven_only_by_verified_plugin_metadata(self):
        source = (SRC_DIR / "frontend_legacy_template.html").read_text(encoding="utf-8")
        self.assertNotRegex(source, r"(?i)m[-_]?26[-_]?14|readiness_estimate|maturity_floor|priority_objectives")
        self.assertIn("capability.install_method === 'plugin' && capability.installed && capability.enabled", source)
        self.assertIn("capability.plugin_verified === true && !!capability.workspace?.id", source)
        self.assertIn("setWorkspaceTab('plugin:' + workspaceId)", source)
        self.assertIn("data-testid={`workspace-tab-${moduleTab.id}`}", source)
        self.assertIn("capability={activePlugin} request={fetch} workspaceKey={workspaceKey}", source)
        self.assertIn("invalid_package: [{ action: 'uninstall' }]", source)
        self.assertIn("package_unavailable: []", source)
        self.assertIn("Removed the installed package", source)

    def test_evidence_workspace_only_submits_reviewed_scoped_checks(self):
        source = (SRC_DIR / "frontend_legacy_template.html").read_text(encoding="utf-8")
        workspace = source.split("function EvidencePluginWorkspace(", 1)[1].split("function WorkspaceApp()", 1)[0]
        self.assertIn("encodeURIComponent(capability.workspace.id)", workspace)
        self.assertIn("cache: 'no-store'", workspace)
        self.assertIn("active.current?.abort()", workspace)
        self.assertIn("data.plugin?.sha256 !== capability.plugin_sha256", workspace)
        self.assertIn("result.scope?.scope_key !== workspaceKey", workspace)
        self.assertIn("if (busy || !capacity || (recheck ? !replaying", workspace)
        self.assertIn("block || badCadence || !confirmed", workspace)
        self.assertIn("const [includeAI, setIncludeAI] = useState(false)", workspace)
        self.assertIn("pack_id: pack.id, confirmed: true, include_ai: !recheck && aiAvailable && includeAI", workspace)
        self.assertIn("...(!settings && { earliest:span, latest:'now'", workspace)
        for bound in ("earliest_epoch", "latest_epoch"):
            self.assertIn(f"replay_{bound}:newest.{bound}", workspace)
            self.assertIn(f"result.time_range.{bound} !== newest.{bound}", workspace)
        self.assertIn("incognito === false && !!workspaceKey", workspace)
        self.assertIn("if (!canPersist || revision === null) return", workspace)
        self.assertIn("const limit = unit === 'd' ? 30 : 720", workspace)
        self.assertEqual(workspace.count("api('/validate'"), 1)
        self.assertIn("onClick={() => validate()}", workspace)
        self.assertIn("onClick={() => validate(true)}", workspace)
        for disallowed in ("localStorage", "sessionStorage", "window.fetch", "dangerouslySetInnerHTML"):
            self.assertNotIn(disallowed, workspace)
        for field in (
            "plugin-current-run", "plugin-baseline-run", "plugin-compare", "plugin-comparison",
            "plugin-evidence-area", "plugin-validation-pack", "plugin-query", "plugin-window-value",
            "plugin-window-unit", "plugin-confirm", "plugin-include-ai", "plugin-run-validation",
            "plugin-validation-result", "plugin-validation-grounding", "plugin-bounds",
            "plugin-validation-advisory", "plugin-validation-context", "plugin-incognito-note",
        ):
            self.assertIn(field, workspace)

    def test_evidence_workspace_keeps_receipts_separate_from_findings(self):
        source = (SRC_DIR / "frontend_legacy_template.html").read_text(encoding="utf-8")
        workspace = source.split("function EvidencePluginWorkspace(", 1)[1].split("function WorkspaceApp()", 1)[0]
        self.assertIn("receipt?.source === 'companion' && receipt.verified === true", workspace)
        self.assertIn("receipt.kind === range?.kind", workspace)
        self.assertIn("summary.complete === true ? 'Complete response'", workspace)
        self.assertIn('verifiedReceipt ? <p data-testid="plugin-validation-receipt"', workspace)
        self.assertIn("proof.pages.toLocaleString()", workspace)
        self.assertIn("proof.total.toLocaleString()", workspace)
        self.assertIn("Splunk job DONE", workspace)
        self.assertIn('summary.complete !== true && <p data-testid="plugin-validation-fallback"', workspace)
        details = workspace.split("Inspect the search and aggregate evidence", 1)[1].split("</details>", 1)[0]
        self.assertIn("verifiedReceipt && <p>Companion request ID", details)
        self.assertIn("{receipt.request_id}", details)

    def test_header_llm_status_is_config_driven_without_credential_load_toast(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("setSelectedModel(data.llm.model || '');", template_source)
        self.assertIn("const headerMcpConnected = !!connectionInfo?.mcp?.configured;", template_source)
        label = template_source.split("const headerLlmDisplayLabel =", 1)[1].split(";", 1)[0]
        self.assertIn("aiState === 'offline' ? 'AI off'", label)
        self.assertIn("aiState === 'unknown' ? aiStatus", label)
        self.assertIn("aiState === 'unconfigured' ? 'Not configured'", label)
        self.assertIn("connectionInfo.llm.display_label || connectionInfo.llm.model || aiStatus", label)
        self.assertIn("await loadConnectionInfo();", template_source)
        self.assertIn("{headerLlmDisplayLabel}", template_source)
        self.assertNotIn("await loadCredentialIntoSettings(data.active_credential_name);", template_source)
        self.assertNotIn("Credential Loaded!", template_source)

    def test_open_in_splunk_avoids_current_tab_redirect(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const openedWindow = options.openAfterBuild ? window.open('', '_blank') : null;", template_source)
        self.assertIn("openedWindow.location.href = deeplink.url;", template_source)
        self.assertIn("openedWindow.opener = null;", template_source)
        self.assertNotIn("buildDirectSplunkSearchUrl", template_source)
        self.assertIn("deeplinkOptions: range", template_source)
        self.assertIn("Unable to open Splunk in a new tab. Allow pop-ups for this site and retry.", template_source)
        self.assertNotIn("window.location.assign(directUrl);", template_source)

    def test_header_declares_authenticated_user_indicator_and_logout(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const currentAuthUser = authStatus?.user || null;", template_source)
        self.assertIn("const headerAuthVisible = authAccountsEnabled && !!currentAuthUser && !!authStatus?.authenticated;", template_source)
        self.assertIn("const headerAuthProviderLabel = authStatus?.auth_provider === 'oidc' ? 'OpenID Connect' : 'Local account';", template_source)
        self.assertIn("const handleAuthLogout = async () => {", template_source)
        self.assertIn("window.location.assign(providerLogout.url);", template_source)
        self.assertIn("window.location.assign('/');", template_source)
        self.assertIn("loadAuthStatus();", template_source)
        self.assertIn("data-testid=\"header-auth-indicator\"", template_source)
        self.assertIn("Signed in as {currentAuthUser.username}", template_source)
        self.assertIn("data-testid=\"header-logout-button\"", template_source)
        self.assertIn("<span className=\"hidden md:inline\">Sign Out</span>", template_source)
        self.assertIn("aria-label=\"Sign Out\"", template_source)

    def test_workspace_navigation_uses_core_tabs_and_module_metadata(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        for tab_id in ("overview", "findings", "discovery", "knowledge-base", "capabilities"):
            self.assertIn(f"id=\"workspace-tab-{tab_id}\"", template_source)
        for retired_tab_id in ("mission", "intelligence", "context"):
            self.assertNotIn(f"id=\"workspace-tab-{retired_tab_id}\"", template_source)
        self.assertIn("const moduleWorkspaceTabs = Object.values(capabilitiesData?.capabilities || {})", template_source)
        self.assertIn(".filter((capability) => capability?.installed && capability?.enabled && capability?.workspace?.id)", template_source)
        self.assertIn("dt4sms-shell-module-start", template_source)
        self.assertIn("const handleTablistKeyDown = (event) => {", template_source)
        self.assertGreaterEqual(template_source.count("onKeyDown={handleTablistKeyDown}"), 3)
        self.assertIn("data-testid=\"header-connection-status\"", template_source)
        self.assertNotIn("dt4sms-shell-quick-actions", template_source)
        self.assertNotIn("MCP Disconnected", template_source)
        self.assertIn("{ id: 'appearance', label: 'Appearance', icon: 'fa-adjust' },", template_source)
        self.assertIn("data-testid=\"settings-appearance-panel\"", template_source)
        self.assertIn("Stop Discovery", template_source)
        self.assertNotIn("Abort Discovery", template_source)
        self.assertNotIn("context library", template_source)

    def test_rag_install_notice_declares_progress_and_remediation_ui(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const [capabilityActionStartedAt, setCapabilityActionStartedAt] = useState({});", template_source)
        self.assertIn("const formatCapabilityActionElapsed = (totalSeconds) => {", template_source)
        self.assertIn("const getRagInstallProgressMeta = (elapsedSeconds, installGuidance = null) => {", template_source)
        self.assertIn("const expectedDurationLabel = installGuidance?.expected_duration_label || 'This install can take a few minutes.';", template_source)
        self.assertIn("Installing ChromaDB runtime", template_source)
        self.assertIn("Install Commands", template_source)
        self.assertIn("Diagnostic Excerpt", template_source)
        self.assertIn("{renderCapabilityNotice()}", template_source)
        self.assertIn("Installing... ${formatCapabilityActionElapsed(ragInstallElapsedSeconds)}", template_source)

    def test_rag_install_preflight_warning_declares_alternate_install_methods(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const ragInstallPreflightWarning = typeof ragInstallGuidance?.preflight_warning === 'string'", template_source)
        self.assertIn("const ragInstallAlternativeMethods = Array.isArray(ragInstallGuidance?.alternative_methods)", template_source)
        self.assertIn("const ragPreferredInstallAlternativeMethod = ragInstallAlternativeMethods.find((method) => method?.app_action_supported && typeof method?.strategy === 'string') || null;", template_source)
        self.assertIn("data-testid=\"rag-install-preflight-warning\"", template_source)
        self.assertIn("data-testid=\"rag-install-alternate-method-button\"", template_source)
        self.assertIn("Install will likely fail with the current package source", template_source)
        self.assertIn("Try This First", template_source)
        self.assertIn("{method?.label || 'Alternate install method'}", template_source)
        self.assertIn("rag-install-alt-method-", template_source)
        self.assertIn("runCapabilityAction('rag_chromadb', 'install', { strategy: ragPreferredInstallAlternativeMethod.strategy })", template_source)
        self.assertIn("Try Alternate Method", template_source)
        self.assertIn("text-sm font-semibold break-words", template_source)
        self.assertIn("text-sm break-words", template_source)
        self.assertIn("max-w-full break-all rounded-full", template_source)
        self.assertIn("max-w-full overflow-x-auto whitespace-pre-wrap break-all rounded-lg border", template_source)

    def test_settings_modal_declares_first_party_ollama_provider(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("<option value=\"ollama\">Ollama</option>", template_source)
        self.assertIn("selectedProvider === 'ollama' ? 'http://localhost:11434' :", template_source)
        self.assertIn("selectedProvider === 'ollama' ? 'gpt-oss:20b or llama3.2:1b' :", template_source)
        self.assertIn("Optional for local Ollama", template_source)
        self.assertIn("Ollama uses the native <span className=\"font-mono\">/api/tags</span> model inventory", template_source)
        self.assertIn("endpoint_url: (provider !== 'openai' && endpointUrlInput) ? endpointUrlInput.value : null", template_source)
        self.assertIn("const normalizeProvider = (provider, endpointUrl = '') => {", template_source)
        self.assertIn("if (value === 'custom' && (endpointValue.includes('ollama') || endpointValue.includes(':11434'))) return 'ollama';", template_source)
        self.assertIn("<span><span class=\"font-semibold text-gray-700\">Provider:</span> ${escapeSettingsHtml(provider)}</span>", template_source)

    def test_neo_theme_is_a_persisted_theme_option(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("{ value: 'neo', label: 'Neo' },", template_source)
        self.assertIn("if (THEME_PREFERENCE_OPTIONS.some((option) => option.value === savedTheme)) {", template_source)
        self.assertIn("const isNeoTheme = resolvedTheme === 'neo';", template_source)
        self.assertIn("const isDarkTheme = resolvedTheme === 'dark' || isNeoTheme;", template_source)
        self.assertIn("document.documentElement.setAttribute('data-theme', resolvedTheme);", template_source)
        self.assertIn("document.documentElement.setAttribute('data-color-scheme', resolvedTheme === 'light' ? 'light' : 'dark');", template_source)
        self.assertIn("const applyThemePreference = (nextTheme) => {", template_source)
        self.assertIn("data-testid={`settings-theme-option-${option.value}`}", template_source)
        self.assertIn("[data-theme='neo'] .dt4sms-top-shell", template_source)
        self.assertIn("[data-theme='neo'] .settings-modal-shell", template_source)
        self.assertIn("[data-theme='neo'] .dt4sms-neo-workspace", template_source)
        self.assertIn("[data-theme='neo'] .dt4sms-shell-tablist [role='tab'][aria-selected='true']", template_source)
        self.assertIn("dt4sms-neo-hero", template_source)
        self.assertIn("dt4sms-neo-section", template_source)
        self.assertIn("dt4sms-neo-runbook", template_source)
        self.assertNotIn("sessionStorage.setItem('dt4sms_construct", template_source)
        self.assertNotIn("data-theme='construct'", template_source)

    def test_discovery_status_declares_passive_polling_fallback(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const discoveryStatusPollIntervalMs = (discoveryStatus === 'starting' || discoveryStatus === 'running')", template_source)
        self.assertIn("? 1000", template_source)
        self.assertIn(": 5000;", template_source)
        self.assertIn("loadDiscoveryStatus();", template_source)
        self.assertIn("}, discoveryStatusPollIntervalMs);", template_source)

    def test_mission_workspace_declares_freshness_and_action_layers(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const parseMissionSessionDate = (value) => {", template_source)
        self.assertIn("const getMissionFreshnessMeta = (value) => {", template_source)
        self.assertIn("const selectedPackageSessionLabel = formatMissionSessionSelectionLabel(compareSelection.current);", template_source)
        self.assertIn("What the latest discovery run found and what to do next.", template_source)
        self.assertIn("const missionStatCards = [", template_source)
        self.assertIn("data-testid=\"overview-stats\"", template_source)
        self.assertIn("data-testid=\"overview-next-steps\"", template_source)
        self.assertIn("The latest run suggested no next steps.", template_source)
        self.assertNotIn("What Changed Since Last Run", template_source)
        self.assertIn("formatMissionSessionSelectionLabel(session.timestamp)", template_source)

    def test_workspace_declares_shared_operator_voice_control(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const OPERATOR_VOICE_PREFERENCE_KEY = 'dt4sms_operator_voice';", template_source)
        self.assertIn("const OPERATOR_VOICE_OPTIONS = [", template_source)
        self.assertIn("const [operatorVoice, setOperatorVoice] = useState(() => {", template_source)
        self.assertIn("data-testid=\"workspace-operator-voice-select\"", template_source)
        self.assertIn("operatorVoiceDefinition.label", template_source)
        self.assertIn("localStorage.setItem(OPERATOR_VOICE_PREFERENCE_KEY, operatorVoice);", template_source)
        self.assertIn("if (voice) params.set('voice', voice);", template_source)
        self.assertIn("const ensureCurrentRunbookPayload = async () => {", template_source)
        self.assertIn("String(runbookPayload?.voice || '').trim() === operatorVoice", template_source)
        self.assertIn("voice: operatorVoice,", template_source)

    def test_intelligence_workspace_declares_briefing_and_voice_layers(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const intelligenceHeadline = (() => {", template_source)
        self.assertIn("const findingsAdminItems = v2CoverageGaps.map((gap, idx) => {", template_source)
        self.assertIn("const findingsAnalystItems = v2UseCases.map((useCase, idx) => {", template_source)
        self.assertIn("Coverage gaps, investigations, and evidence from the latest discovery run.", template_source)
        self.assertIn("title: 'Coverage gaps',", template_source)
        self.assertIn("title: 'Investigations',", template_source)
        self.assertIn("title: 'Executive summary',", template_source)
        self.assertIn("This file has no executive narrative. Check the run’s separate summary.", template_source)
        self.assertIn(">Environment Profile</h3>", template_source)
        self.assertIn(">Key evidence</h3>", template_source)
        self.assertIn("renderWorkspaceRefreshButton(refreshIntelligenceWorkspace, 'Refresh findings')", template_source)
        self.assertNotIn(">Top priorities</h3>", template_source)

    def test_intelligence_workspace_declares_structured_notable_patterns_tile(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const intelligenceNotablePatterns = Array.isArray(v2Intelligence?.notable_patterns)", template_source)
        self.assertIn("const [showAllIntelligencePatterns, setShowAllIntelligencePatterns] = useState(false);", template_source)
        self.assertIn("const getIntelligencePatternEyebrowLabel = (pattern, idx) => {", template_source)
        self.assertIn("const getDistinctIntelligencePatternEvidence = (pattern) => {", template_source)
        self.assertIn("const hasExpandableIntelligencePatterns = intelligenceNotablePatterns.length > intelligencePatternDisplayLimit;", template_source)
        self.assertIn("const visibleIntelligenceNotablePatterns = showAllIntelligencePatterns", template_source)
        self.assertIn("const findingsExecutiveItems = (() => {", template_source)
        self.assertIn("data-testid=\"intelligence-notable-patterns\"", template_source)
        self.assertIn("data-testid=\"intelligence-notable-pattern-card\"", template_source)
        self.assertIn("data-testid=\"intelligence-notable-patterns-toggle\"", template_source)
        self.assertIn("{getIntelligencePatternEyebrowLabel(pattern, idx)}", template_source)
        self.assertIn("const distinctEvidenceItems = getDistinctIntelligencePatternEvidence(pattern);", template_source)
        self.assertIn("return 'Volume profile';", template_source)
        self.assertIn("View all ${intelligenceNotablePatterns.length} patterns", template_source)
        self.assertIn("Show fewer", template_source)
        self.assertIn("Key signal: {pattern.signal}", template_source)
        self.assertIn("Themes that came up repeatedly in the latest run.", template_source)

    def test_security_access_settings_gate_auth_enable_with_info_modal(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const [isAuthEnableInfoModalOpen, setIsAuthEnableInfoModalOpen] = useState(false);", template_source)
        self.assertIn("const [hasReviewedAuthEnableInfo, setHasReviewedAuthEnableInfo] = useState(false);", template_source)
        self.assertIn("const [pendingAuthEnableReview, setPendingAuthEnableReview] = useState(false);", template_source)
        self.assertIn("if (config?.security?.auth_enabled) {", template_source)
        self.assertIn("const authEnableGateActive = !securityConfig.auth_enabled && !hasReviewedAuthEnableInfo;", template_source)
        self.assertIn("data-testid=\"settings-auth-enable-info-button\"", template_source)
        self.assertIn("data-testid=\"settings-auth-enable-toggle\"", template_source)
        self.assertIn("data-testid=\"auth-enable-info-modal\"", template_source)
        self.assertIn("Read the authentication guide before you turn this on.", template_source)
        self.assertIn("Before you turn on sign-in", template_source)
        self.assertIn("title: 'Local passwords',", template_source)
        self.assertIn("title: 'Single sign-on (OIDC)',", template_source)
        self.assertIn("Settings in this section", template_source)
        self.assertIn("What changes when you turn on sign-in", template_source)
        self.assertIn("Continue to enable", template_source)
        self.assertIn("Mark as reviewed", template_source)
        self.assertIn("{renderAuthEnableInfoModal()}", template_source)

    def test_welcome_splash_modal_and_settings_reset_are_declared(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const WELCOME_SPLASH_PREFERENCE_KEY = 'dt4sms_welcome_splash_dismissed_v1';", template_source)
        self.assertIn("const loadWelcomePreference = () => {", template_source)
        self.assertIn("const persistWelcomePreference = (preference) => {", template_source)
        self.assertIn("const [isWelcomeSplashOpen, setIsWelcomeSplashOpen] = useState(null);", template_source)
        self.assertIn("needsConnectionSetup(connectionInfo)", template_source)
        self.assertIn("const renderWelcomeSplashModal = () => {", template_source)
        self.assertIn("data-testid=\"welcome-splash-modal\"", template_source)
        self.assertIn("data-testid=\"welcome-splash-dismiss-checkbox\"", template_source)
        self.assertIn("data-testid=\"settings-preview-welcome-splash\"", template_source)
        self.assertIn("data-testid=\"settings-reset-welcome-splash\"", template_source)
        self.assertIn("overflow-hidden bg-black/86", template_source)
        self.assertIn("<div className=\"h-full w-full relative flex items-start justify-center\">", template_source)
        self.assertIn("aria-hidden=\"true\"", template_source)
        self.assertIn("radial-gradient(circle at 50% 18%", template_source)
        self.assertIn("boxShadow: isDarkTheme", template_source)
        self.assertIn("Welcome to Splunk Discovery Tool", template_source)
        self.assertIn("Don&apos;t show this again on this browser.", template_source)
        self.assertIn("Show Welcome Screen", template_source)
        self.assertIn("Show Again Next Time", template_source)
        self.assertIn("{renderWelcomeSplashModal()}", template_source)

    def test_security_access_settings_reflect_live_oidc_provider_support(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const oidcCanEnableAuth = !!oidcStatus?.can_enable_auth;", template_source)
        self.assertIn("auth_enabled: !!current?.security?.auth_enabled,", template_source)
        self.assertIn("OIDC is ready to turn on with these provider settings.", template_source)
        self.assertIn("Ready to turn on", template_source)
        self.assertIn("Provider reachable", template_source)
        self.assertNotIn("provider runtime lands", template_source)
        self.assertNotIn("implementation pending", template_source)
        self.assertNotIn("future provider slice", template_source)

    def test_workspace_exports_surface_voice_metadata(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const packageTargetLabel = `${selectedPackageSessionLabel} reports, ${packagePersonaLabel} runbook, ${operatorVoiceDefinition.label} style`;", template_source)
        self.assertIn("written in the {operatorVoiceDefinition.label} style", template_source)
        self.assertIn("Style: {exportBuildState.bundle.operator_voice_label}", template_source)
        self.assertIn("const voiceOption = OPERATOR_VOICE_OPTIONS.find((option) => option.value === String(voice || '').toLowerCase());", template_source)

    def test_discovery_workspace_declares_runtime_monitoring(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const [discoveryLastUpdatedAt, setDiscoveryLastUpdatedAt] = useState(null);", template_source)
        self.assertIn("const [discoveryPhasePlan, setDiscoveryPhasePlan] = useState([]);", template_source)
        self.assertIn("const [discoveryActionDialog, setDiscoveryActionDialog] = useState(null);", template_source)
        self.assertIn("const loadDiscoveryStatus = async () => {", template_source)
        self.assertIn("const executeDiscoveryStart = async (evidenceOnly = false) => {", template_source)
        self.assertIn("if(evidenceOnly) params.set('evidence_only','true')", template_source)
        self.assertIn("if(fourActive && briefingDeadline) params.set('briefing_cutoff',briefingDeadline+'Z')", template_source)
        self.assertIn("fetch('/start-discovery'+(params.size?'?'+params:'')", template_source)
        self.assertIn("const executeDiscoveryAbort = async () => {", template_source)
        self.assertIn("const confirmDiscoveryAction = async () => {", template_source)
        self.assertIn("const discoverySummarySession = discoverySummarySessionTimestamp", template_source)
        self.assertIn("timestamp: discoverySummarySessionTimestamp,", template_source)
        self.assertIn("const isDiscoverySummaryReady = discoveryStatusNormalized === 'completed'", template_source)
        self.assertIn("&& !!discoverySummarySessionTimestamp;", template_source)
        self.assertIn("case 'discovery_status':", template_source)
        self.assertIn("const isMissionDiscoveryActive = discoveryStatus === 'starting' || discoveryStatus === 'running';", template_source)
        self.assertIn("data-testid=\"header-discovery-status\"", template_source)
        self.assertIn("const discoveryTabIndicator = (() => {", template_source)
        self.assertIn("data-testid=\"discovery-ledger-summary-action\"", template_source)
        self.assertIn("return 'Start a run here. You can switch tabs while it runs.';", template_source)
        self.assertIn("Discovery stages</h3>", template_source)
        self.assertIn("data-testid=\"discovery-run-details\"", template_source)
        self.assertIn(">Run details</h2>", template_source)
        self.assertIn(">Discovery status</div>", template_source)
        self.assertIn(">{discoveryStatusMeta.bannerTitle}</h2>", template_source)
        self.assertIn("{ label: 'Finished', value: discoveryCompletedLabel }", template_source)
        self.assertIn("Run discovery with a local AI model?", template_source)
        self.assertIn("Stop the current discovery run?", template_source)
        self.assertIn("onClick={openDiscoveryWorkspace}", template_source)

    def test_summary_surface_normalizes_numbered_markdown_section_titles(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const normalizeSummarySectionTitle = (value) => {", template_source)
        self.assertIn(".replace(/^\\d+[.)]\\s+/, '')", template_source)
        self.assertIn("title: normalizeSummarySectionTitle(headingMatch[1]),", template_source)
        self.assertIn("const normalizedTitle = normalizeSummarySectionTitle(title).toLowerCase();", template_source)

    def test_summary_surface_declares_first_party_local_runtime_dialog(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const [summaryActionDialog, setSummaryActionDialog] = useState(null);", template_source)
        self.assertIn("const executeSummaryOpen = async (sessionId, options = {}) => {", template_source)
        self.assertIn("const confirmSummaryAction = async () => {", template_source)
        self.assertIn("Create a summary with a local AI model?", template_source)
        self.assertIn("Opening a summary that already exists skips this question, because no new AI work is needed.", template_source)
        self.assertIn("openSummaryModal(session.timestamp, { hasSummary: session.hasSummary });", template_source)
        self.assertIn("openSummaryModal(discoverySummarySession.timestamp, { hasSummary: discoverySummaryIsSaved })", template_source)
        self.assertIn("{discoverySummaryIsSaved ? 'View Summary' : 'Summarize'}", template_source)
        self.assertNotIn("Continue with summarization?", template_source)

    def test_summary_surface_declares_worker_resume_and_abort_controls(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const summaryRequestAbortRef = useRef(null);", template_source)
        self.assertIn("const getSummaryProgressSnapshot = async (sessionId) => {", template_source)
        self.assertIn("Reconnect to the summary in progress?", template_source)
        self.assertIn("'To stop it, reconnect and select Stop Summary.'", template_source)
        self.assertIn("const abortSummaryRun = async () => {", template_source)
        self.assertIn("await fetch('/abort-summary', {", template_source)
        self.assertIn("summaryRequestAbortRef.current.abort();", template_source)
        self.assertIn("This summary keeps running if you close this window (process {summaryWorkerPid}).", template_source)
        self.assertIn("Stop Summary", template_source)

    def test_discovery_surface_polls_worker_snapshot_and_activity_log(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const discoveryStatusPollIntervalMs = (discoveryStatus === 'starting' || discoveryStatus === 'running')", template_source)
        self.assertIn("}, discoveryStatusPollIntervalMs);", template_source)
        self.assertIn("const nextActivityLog = Array.isArray(snapshot?.activity_log)", template_source)
        self.assertIn("setMessages(nextActivityLog);", template_source)
        self.assertIn("entry?.id || `${entry?.timestamp || 'discovery'}-${index}`", template_source)

    def test_workspace_shell_expands_full_width_when_no_sidebar_is_present(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("const workspaceShellWidthClass = 'max-w-[1800px]';", template_source)
        self.assertIn("const showWorkspaceRail = false;", template_source)
        self.assertIn("const workspaceShellClass = showWorkspaceRail", template_source)
        self.assertIn("const discoveryWorkspaceSplitClass = 'grid grid-cols-1 gap-6 lg:grid-cols-3';", template_source)
        self.assertIn("order-2 min-w-0 lg:order-1 lg:col-span-2", template_source)
        self.assertIn("<div className=\"order-1 min-w-0 lg:order-2 lg:col-span-1\" hidden={fourActive && !archiveOpen && !readerGroup}>", template_source)
        self.assertIn("const workspaceRailClass = showWorkspaceRail", template_source)
        self.assertIn("const workspaceRailListClass = showWorkspaceRail", template_source)
        self.assertIn("const renderReportViewerPanel = () => {", template_source)
        self.assertIn("const renderArtifactEmptyState = () => (", template_source)
        self.assertIn("const renderDiscoveryReportLibraryPanel = () => (", template_source)
        self.assertIn("const [isChatFullscreen, setIsChatFullscreen] = useState(false);", template_source)
        self.assertIn("const isChatTab = isChatFullscreen && workspaceTab === 'chat';", template_source)
        self.assertIn("const enterChatFullscreen = () => {", template_source)
        self.assertIn("const [isSummaryFullscreen, setIsSummaryFullscreen] = useState(false);", template_source)
        self.assertIn("const isSummaryTab = isSummaryFullscreen && workspaceTab === 'summary-workspace';", template_source)
        self.assertIn("const enterSummaryFullscreen = () => {", template_source)

    def test_chat_goal_bar_library_and_progress_wiring_is_declared(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        # The goal applies only after Set goal; the chat request carries the goal id.
        self.assertIn("createChatGoal(chatMission, { activate: true });", template_source)
        self.assertIn("goal_id: goalIdForRequest || null", template_source)
        self.assertNotIn("mission: chatMission.trim()", template_source)
        # Each recorded answer saves the chat under the goal and checks progress.
        self.assertIn("if (result.goal_turn_recorded && goalIdForRequest) {", template_source)
        self.assertIn("checkChatGoalProgress(goalIdForRequest);", template_source)
        self.assertIn("saveChatToGoal(pending.goalId, pending.chatId, chatMessages, { quiet: true });", template_source)
        self.assertIn("chatGoalPath(goalId, '/progress')", template_source)
        # Goal bar, kickoff, suggested questions, and the library with full editing.
        for test_id in (
            "chat-goal-bar",
            "chat-goal-progress-toggle",
            "chat-goal-progress",
            "chat-goal-empty-state",
            "chat-goal-questions",
            "chat-goal-library",
            "chat-goal-detail",
        ):
            self.assertIn(f'data-testid="{test_id}"', template_source)
        self.assertIn("Start on this goal", template_source)
        self.assertIn("const startOnChatGoal = () => {", template_source)
        for handler in (
            "const updateChatGoal = async (goalId, changes) => {",
            "const deleteChatGoal = async (goal) => {",
            "const replanChatGoal = async (goalId) => {",
            "const addChatGoalItem = (goalId, text) =>",
            "const updateChatGoalItem = (goalId, itemId, changes) =>",
            "const deleteChatGoalItem = (goalId, itemId) =>",
            "const openSavedGoalChat = async (goal, chat) => {",
            "const renameSavedGoalChat = async (goalId, chatId, title) => {",
            "const deleteSavedGoalChat = async (goalId, chat) => {",
        ):
            self.assertIn(handler, template_source)
        # Two goals never share one chat, and the "already saved" marker survives a reload.
        self.assertIn("const notice = prepareChatForGoal(goal.id);", template_source)
        self.assertIn("const savedGoalChatRef = useRef(loadSavedGoalChatMarker());", template_source)
        self.assertIn("saved.lastMessageId === lastChatMessageId(chatMessages)", template_source)
        # The goal's next-step suggestion is hidden once the chat has no goal.
        self.assertIn("{visibleFollowOnActions(msg).map((action, idx) => {", template_source)

    def test_chat_surface_layout_and_conversation_tools_are_declared(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        # Chat opens as a full page unless the user last chose a window.
        self.assertIn("const loadChatLayoutPreference = () => {", template_source)
        self.assertIn("saveChatLayoutPreference('page');", template_source)
        self.assertIn("saveChatLayoutPreference('window');", template_source)
        # Replies render Markdown, and their extras sit behind one row of toggles.
        self.assertIn("renderMarkdownDocument(msg.content, { compact: true, cards:inline?cards:undefined", template_source)
        self.assertIn('data-testid="chat-spl-card"', template_source)
        self.assertIn("toggleChatReplyPanel(msg.id, panel.key);", template_source)
        # Opening "What the AI saw" loads the saved record of what was sent.
        self.assertIn("if (panel.key === 'incognito' && !isOpen && msg.incognito?.ledger_id) {", template_source)
        # The side column lists this chat's questions, searches, and data in place of the old suggested questions.
        for test_id in (
            "chat-side-column",
            "chat-conversation-panel",
            "chat-search-totals",
            "chat-card-status",
            "chat-turn-list",
            "chat-turn",
            "chat-data-focus",
            "chat-export",
            "chat-stop",
            "chat-reply-copy",
            "chat-goal-questions-toggle",
        ):
            self.assertIn(f'data-testid="{test_id}"', template_source)
        for helper in (
            "const buildChatTurns = (messages) => {",
            "const collectChatDataFocus = (turns) => {",
            "const buildChatMarkdownExport = (messages, { goal = null, exportedAt = new Date() } = {}) => {",
            "const jumpToChatMessage = (messageId, options = {}) => {",
        ):
            self.assertIn(helper, template_source)
        for retired in ("suggestedChatQueries", "useSuggestedQuery", "chat-suggestions-panel", "Suggested questions"):
            self.assertNotIn(retired, template_source)
        # Stop aborts the request; the abort is reported as a notice rather than an error.
        self.assertIn("signal: requestController.signal", template_source)
        self.assertIn("chatAbortControllerRef.current?.abort();", template_source)
        self.assertIn("if (error?.name === 'AbortError') {", template_source)
        # Copy works on plain-http pages, where the clipboard API is missing.
        self.assertIn("const writeTextToClipboard = async (value) => {", template_source)
        self.assertIn("if (await writeTextToClipboard(text)) {", template_source)
        # Tailwind 2 has no max-h-none utility, so the goal list used to stay capped at max-h-72.
        self.assertIn("max-h-[50%] md:max-h-[none]", template_source)
        self.assertNotIn("md:max-h-none", template_source)
        # Chromium hides themed scrollbars when the standard scrollbar properties are also set.
        self.assertIn("@supports not selector(::-webkit-scrollbar) {", template_source)
    def test_chat_settings_modal_declares_auto_and_custom_modes(self):
        template_source = (ROOT / "src" / "frontend_legacy_template.html").read_text(encoding="utf-8")

        self.assertIn("data-testid={`chat-setting-mode-${settingKey}`}", template_source)
        self.assertIn("const returnChatSettingToAuto = (key) => {", template_source)
        self.assertIn("fetch('/api/chat/settings/reset'", template_source)
        self.assertIn('data-testid="chat-settings-model-notice"', template_source)
        self.assertIn("Custom values are saved and stay until the AI model changes.", template_source)
        for retired_setting in ("max_retry_delay", "max_retries", "quality_threshold", "query_sample_size"):
            for usage in (f"settingKey: '{retired_setting}'", f"chatSettings.{retired_setting}", f"chatSettings?.{retired_setting}"):
                self.assertFalse(usage in template_source, f"retired chat setting still in the modal: {usage}")
