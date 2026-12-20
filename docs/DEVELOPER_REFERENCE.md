# Splunk Discovery Tool Developer Reference

This reference is for developers who extend Splunk Discovery Tool or reuse it in their own projects.
For the 3.6 development examples, start with the [offline recipe catalog](../examples/recipes/README.md)
and [map each example to its implementation](../examples/README.md#from-examples-to-discovery).

## 1) Runtime Topology

- Entry point: src/main.py (finds a free port, prints the release version from src/app_version.py, and starts uvicorn)
- Web app and API live in `src/web_app.py`. The frontend build combines `src/frontend_legacy_template.html`, `src/workbench.jsx` and `src/spl_cards.jsx` into `src/static/`. Include new JSX components in the Tailwind source list.
- Discovery orchestration:
  - Engine (MCP calls and step-level findings): src/discovery/engine.py
  - Current primary pipeline: src/discovery/v2_pipeline.py
  - Environment profile (Splunk version, deployment type, installed apps): src/discovery/environment_profile.py
  - Durable discovery and summary jobs: src/runtime_job_worker.py
- LLM abstraction: src/llm/factory.py
  - Model profiles, ranking, and auto-tuning: src/llm/model_profiles.py, src/llm/runtime_tuning.py
  - Endpoint health tracking: src/llm/health_monitor.py
- Chat agent helpers (prompts, tool outcomes, evidence, loop guards): src/chat_agent.py
- Chat settings and chat goals: src/chat_settings.py, src/chat_goals.py
- MCP argument adaptation to advertised tool schemas: src/mcp_tool_args.py
- SPL safety, validation, and scoping helpers: src/spl/spl_utils.py
- Optional capabilities (registry, install manager, Knowledge Base indexer, Splunk dashboards through Constellation): src/capabilities/
- Knowledge library (reference sources, documentation index, ranking, scorecard): src/knowledge_library/
- Settings troubleshooting: src/troubleshooting.py
- Config and encrypted credentials: src/config_manager.py
- Local auth, OIDC, sessions, roles, and tokens: src/security_manager.py

## 2) Discovery Flow (Current)

The current discovery pipeline runs these stages (the labels match what the UI shows):

1. Survey the environment
   - get_quick_overview()
2. Collect details
   - discover_environment() yields step-level findings
3. Classify data, recommend actions, and suggest use cases
   - classify_data()
   - generate_recommendations()
   - generate_suggested_use_cases()
4. Assemble results and save reports
   - v2_intelligence_blueprint_<ts>.json
   - v2_insights_brief_<ts>.md
   - v2_operator_runbook_<ts>.md
   - v2_developer_handoff_<ts>.md
5. Session summarization (on demand)
   - POST /summarize-session
   - cached output: v2_ai_summary_<ts>.json

### Extension points

- Add a new synthesis stage in DiscoveryV2Pipeline.run()
- Add a new block to _build_v2_payload()
- Add a new artifact writer in _export_v2_bundle()

## 3) Chat with Splunk (Recursive)

Chat strategy combines deterministic and agentic logic:

1. Deterministic intent routes (preferred for common/demo asks)
   - detect_basic_inventory_intent()
   - route handlers in chat_with_splunk_logic()
2. Deterministic domain skills
   - edge processor templates
   - latest offline event lookup
   - latest index event lookup
3. Optional local RAG
   - build_lightweight_rag_context()
4. LLM agentic loop fallback
   - compact prompt (local/small-context models) or full grounded prompt (chat_agent.build_grounded_chat_prompt)
   - plan hints from discovery, including facts for entities named in the request or mission (build_query_plan_brief)
   - one tool call per step; repeats and empty index-by-index sweeps are skipped; unscoped searches get index=*
   - each result goes back through chat_agent.build_tool_feedback with the SPL, time range, and analysis brief

### Add a new deterministic intent

1. Update detect_basic_inventory_intent()
2. Add handler branch in chat_with_splunk_logic()
3. Return structured timeline/tool summaries for UI feedback

### Potential impact in Investigate

The workspace-authorized overview requests `environment(..., include_impact=True)`.
Its object rows have an additional `impact` field. `paths[index]` holds one path
per observed indirect category, `macro` or `other`. Each hop is a zero-based
offset into **that response's original objects array**. Resolve paths before
filtering or sorting. Never persist offsets or compare them between responses.
The separate `direct` array can include the same index. Existing modules,
comparisons, notes and chat keep the compact graph projection.

The review reads explicit, consistent owner metadata on the same row and
accepts timezone-aware `last_execution_at` or `last_run` only on a saved search
with a timezone-aware capture time at or after that execution. The reader
ignores placeholders, conflicting values and titles as identity evidence.
The ledger fallback applies only when the graph is absent. No additional
fields are collected from Splunk. See [the exercise](../examples/fixtures/potential-impact/)
and [qualification](QUALIFICATION_3_6.md#m47--understand-potential-impact).

### Chat goals and settings

- `src/chat_settings.py` and `src/chat_goals.py` have no FastAPI dependency. Both store JSON under `output/chat_data/` (relative to the working directory, like the rest of `output/`), and the RAG indexer skips that folder
- `resolve_chat_settings()` merges Auto values (`model_defaults()` from the runtime tuning) with saved Custom values. Custom values are saved with `model_identity()` (provider, endpoint, and model) and cleared when it changes. To add a setting, add it to `SETTING_LIMITS`, `SETTING_SOURCES`, and `model_defaults()`, then to the Chat Settings dialog
- `ChatGoalStore` keeps one file per library owner (`owner_key()`: `local` when sign-in is off, `user_<id>` when it is on) and makes every change as a locked read-modify-write
- A chat request with `goal_id` uses the stored goal text as the mission. `record_chat_goal_turn()` keeps the question and answer and sets `goal_turn_recorded`. The frontend then saves the chat under the goal and calls `POST /api/chat/goals/{goal_id}/progress`, which judges the latest unevaluated turns with `build_progress_messages()` and `parse_progress()`
- Each chat's scratchpad (`load_chat_memory`, `save_chat_memory`, `update_chat_memory`, all taking `owner`) is saved at `output/chat_data/memory/<owner>/chat_memory_<chat session>.json` and cached under `<owner>/<chat session>`, so one user's chat never loads another's. Scratchpads from before 2.2.2 in `output/chat_memory/` have no owner; `_adopt_legacy_chat_memory` moves one into the `local` folder when sign-in is off and ignores them when it is on
- `sync_chat_settings_for_request()` returns the settings for one answer, and `chat_with_splunk_logic` reads only that copy. `refresh_chat_session_settings()` swaps `chat_session_settings` for a new dict instead of clearing it
- `request_discovery_dir(request)` is the folder with the discovery reports of the requester's scope (`_build_discovery_scope_metadata`: `output/` for the global scope, `output/scopes/<scope>/` otherwise). The chat endpoints pass it to `run_chat_turn(discovery_dir=...)`, and chat uses it for `load_latest_report_knowledge(..., output_dir)`, `get_context_manager(output_dir)` (one `DiscoveryContextManager` per folder), and `get_optional_rag_context(..., discovery_dir)`. Goal planning passes it to `_goal_environment_brief`

### Environment memory

- `src/environment_memory/` has no FastAPI dependency. `EnvironmentMemory(folder)` reads and updates `<folder>/environment_memory/record.json` under a file lock (`update()` is a locked read-modify-write, and `write_private_file` replaces the file atomically with mode 0600). `EnvironmentSettingsStore` keeps the install-wide admin settings in `output/environment_memory/settings.json`
- Observations come from `observation_from_blueprint` (discovery runs), `observation_from_rows` (chat search rows from `HARVEST_TOOL_NAMES` tools, only values in result rows), and `observation_from_check` (the two `CHECK_QUERIES` searches). `merge_observation` returns the changes; a kind reports them only once its `baseline` is set by an observation that covered it in full, and chat observations never mark anything quiet
- `load_environment_record(folder)` merges discovery runs the record has not seen (`sync_discovery`; a new record starts from the last `BACKFILL_RUNS` = 2) and returns the record. `register_discovery_session`, the API, and `chat_with_splunk_logic` call it. `remember_chat_environment(discovery_dir, result)` runs in `run_chat_turn` after each answer and never fails the answer. `clear()` empties the record and marks the existing runs as read, so it starts over from the next run, check, or chat search
- `chat_with_splunk_logic` adds `environment_prompt_context(record, compact=...)` after the scratchpad context, and passes `environment_busiest_index(record)` to `build_follow_on_actions(known_index=...)` for the Investigate unusual events fallback. Under incognito mode, the record's index and host names are seeded into the masker first; if the masker is missing or fails, the block is left out
- `run_environment_check(scope_key, folder)` runs the check through `execute_mcp_tool_call` with `environment_check_config(scope_key)`, which is `None` without an MCP URL and token (a fresh install's placeholder URL alone does not count). `_environment_check_loop` starts on app startup (not in runtime workers) and calls `run_due_environment_checks()` every 60 seconds; it does nothing while `scheduled_check` is off

## 4) MCP Integration

Core contracts:

- Tool discovery: discover_mcp_tools()
- Tool alias resolution: resolve_tool_name()
- Argument normalization: normalize_tool_arguments(), then mcp_tool_args.adapt_tool_arguments() against the tool's input schema
- Execution: execute_mcp_tool_call()
- Outcome classification: chat_agent.classify_tool_result()

### Guidance

- Preserve alias maps for compatibility with tool naming differences
- Keep tool output normalization centralized (extract_results_from_mcp_response)
- Include status_code and error_message handling for robust UX

## 5) LLM Integration

LLM flow:

- get_or_create_llm_client() caches by config hash
- runtime_tuning.resolve_llm_tuning() resolves the model profile and tuned settings (auto_tune); build_chat_runtime_profile() turns them into per-step chat budgets
- Chat pipeline uses the compact reliability-first prompt for local and small-context models
- Tool-call extraction (extract_recoverable_tool_call) accepts tagged JSON, misspelled or missing closing tags, python-like dicts, and a tool-call JSON object that ends the reply (bare, backticked, or fenced)
- A reply with no tool call that promises a search, says it cannot run one (chat_agent.announces_unexecuted_search), or stops after a Responses API `commentary` preamble (OpenAIClient returns a `PreambleReply` with `ends_on_preamble`) gets a nudge asking for the TOOL_CALL, tried twice at most. The nudge sends the preamble back as a plain assistant message without its `commentary` phase: a commentary note followed by a user message instead of a tool call makes newer GPT models return an empty reply about one time in four. OpenAIClient keeps `phase` on assistant messages for the Responses API and drops it for Chat Completions, and other providers ignore it
- Promise-only assistant replies are left out of the history and continuity context sent to the model
- get_or_create_llm_client() returns the provider client wrapped in `incognito.IncognitoLLMClient`. When the current incognito session (a context variable) is on, `generate_response` and `analyze_data` mask the request, record what was sent, and restore names in the reply. A request that fails is recorded with its error (anything shaped like a credential hidden) before the error is raised again. Chat masks MCP result rows field by field before they go back to the model (`incognito_rows_for_llm`, raw events left out) and skips a tool call that uses stand-ins the model was never shown (`incognito_unknown_stand_ins`). See [INCOGNITO_MODE.md](INCOGNITO_MODE.md)

### Guidance

- Keep deterministic paths for high-value queries
- Reserve free-form agentic behavior for exploratory questions
- Track and expose reasoning timeline to users for transparency
- Run every new AI call that sends Splunk data inside `incognito_session_scope(incognito_session_for_request(request, "feature name"))`, and return `attach_incognito_result(session, result)` so the UI can show What the AI saw. Background jobs carry `incognito_job_payload(owner)` and open their session with `open_incognito_session_for_job`. Catch `IncognitoBlocked` and show its message; never retry without masking
- HTTPX AI requests, aiohttp provider generation, and the AI troubleshooter use `llm.factory.create_llm_ssl_context()`: Python's system CA store plus certifi's public CAs, with hostname and certificate verification enabled. `SSL_CERT_FILE` and `SSL_CERT_DIR`, when set before startup, replace that combined trust store. Keep new AI request paths on the same helper; MCP retains its separate Verify SSL and CA bundle settings.

## 6) Settings Surface (Preserved)

Requirement: preserve MCP + LLM settings behavior.

- Existing settings API endpoints should remain stable
- Existing credential load/save/update semantics should remain stable
- Visual refresh is allowed; function contract should not change
- Troubleshooting (`src/troubleshooting.py`) has no FastAPI dependency; `web_app.py` passes in the config manager, the startup state, the account, and the save endpoint's validation errors
  - `POST /api/troubleshoot/mcp` and `POST /api/troubleshoot/llm` take the same fields as the save endpoints plus `check_save` and `check_connection`, never save, and return `status`, `summary`, `summary_fix`, `stages[].checks[]` (`pass`/`warn`/`fail`/`info`/`skip`), and a redacted plain-text `report`
  - `GET /api/troubleshoot/server-status` compares the code fingerprint captured at startup with the install folder and returns `port`, `pid`, and (for admins) `install_dir`; a 404 tells the browser the server predates the page
  - When the server is out of date, the browser probes `server-status` and `/api/auth/status` on the configured port and the next 20 (the fallback range in `src/main.py`) to find other copies; the server-side other-copies check does the same from `127.0.0.1` and adds each listener's PID and folder from `lsof`/`ss`/`ps` (or `netstat` and `Win32_Process` on Windows)
  - The saving stage uses `ConfigManager.probe_save`, which writes, reads back, and deletes a temporary copy next to the settings file
  - When a save path gains a new failure mode, add a check with a plain-language title and fix, plus a case in `tests/test_troubleshooting.py`

## 7) Frontend Feedback Principle

Every button should communicate purpose:

- Use title and icon hints
- Show immediate status/disabled state for long-running actions
- Return timeline + follow-on suggestions for investigation flows

## 8) Workspace Endpoint Map (Current)

- `POST /start-discovery` → Start a discovery run (progress streams over `/ws`)
- `GET /api/discovery/status` and `GET /api/discovery/sessions` → Discovery run state and saved runs
- `POST /chat` and `POST /chat/stream` → Chat answers (`goal_id` ties a request to a chat goal)
- `GET` and `POST /api/chat/settings`, `POST /api/chat/settings/reset` → Chat settings with Auto, Custom, and effective values
- `GET` and `POST /api/chat/goals`; `GET`, `PATCH`, and `DELETE /api/chat/goals/{goal_id}`; `POST /api/chat/goals/{goal_id}/plan` and `/progress`; `POST`, `PATCH`, and `DELETE` on `/items`; `GET`, `PUT`, `PATCH`, and `DELETE` on `/chats/{chat_id}` → Chat goals, tracked questions, and saved chats
- `POST /api/llm/list-models`, `POST /api/llm/test-connection`, `POST /api/llm/assess-max-tokens`, `GET /api/llm/health` → AI model listing, ranking, tuning, and health
- `GET /api/discovery/dashboard` → Overview and Findings data
- `GET /api/discovery/compare` → Session delta metrics
- `GET /api/environment-memory` → The caller's scope, its environment record (counts, top entities, changes), the settings, and `can_manage`, `can_check`, and `check_running`
- `GET /api/environment-memory/changes` → The change log, newest first, filtered by `change` and `kind` (400 for an unknown value)
- `POST /api/environment-memory/check` → Run the 24-hour check for the caller's scope now (admin; 400 without a Splunk connection, 409 while one runs)
- `POST /api/environment-memory/clear` → Empty the caller's scope's record (admin)
- `GET` and `POST /api/environment-memory/settings` → Learn from chat, scheduled check, check interval, and quiet threshold (admin; 400 for a value out of range)
- `GET /api/discovery/runbook` → Persona runbook payload
- `GET /api/v2/intelligence` → Latest blueprint payload
- `GET /api/v2/artifacts` → Artifact catalog
- `GET /api/capabilities` → Capability registry with persisted state
- `GET /api/capabilities/health` → Capability health snapshot
- `GET /api/capabilities/rag/assets` → Managed RAG knowledge-asset catalog
- `GET /api/capabilities/rag/assets/{asset_id}` → Managed knowledge-asset detail with stored sections and chunk-browser output
- `POST /api/capabilities/rag/assets/import/text` → Import pasted text as a managed knowledge asset
- `POST /api/capabilities/rag/assets/import/file` → Import a supported text-based file as a managed knowledge asset
- `POST /api/capabilities/rag/assets/{asset_id}/delete` → Delete a managed knowledge asset
- `POST /api/capabilities/rag/context/build` → Build an operator-facing context preview from indexed managed knowledge assets, including traceable chunk references for matched assets, plus matching downloaded documentation in `details.library_matches` (documentation alone when the Knowledge Base is not ready)
- `POST /api/capabilities/{name}/install` → Install or prepare a capability (admin when sign-in is on, like the other capability actions below)
- `POST /api/capabilities/{name}/enable` → Enable an installed capability
- `POST /api/capabilities/{name}/disable` → Disable a capability
- `POST /api/capabilities/{name}/uninstall` → Turn a capability off and mark it not installed (Python packages, settings, and indexed knowledge stay)
- `POST /api/capabilities/{name}/test` → Run a capability health check
- `POST /api/capabilities/{name}/reindex` → Rebuild indexed retrieval content for capabilities that support it
- `POST /api/capabilities/{name}/config` → Persist capability-specific config
- `POST /api/capabilities/deeplinks/build` → Build a Splunk Web search deeplink through the optional deeplink capability
- `GET /api/capabilities/{name}/connections` → Whether each saved MCP connection lists the MCP tools the capability needs, with its Splunk Web address (admin)
- `GET /api/dashboards/status` → Whether the caller can create Splunk dashboards on their connection, the connection support state, and the first reason they cannot
- `POST /api/dashboards/propose` → Draft an editable dashboard plan from a discovery report (`report_name`, optional `focus`); 409 with `support` and `requirements` when dashboards cannot be created. Nothing is sent to Splunk
- `POST /api/dashboards/create` → Save a reviewed plan as a request and send it to Constellation in the background (`proposal_id`, `brief`, `binding_key`); 409 when the connection or Splunk user changed after the plan was made
- `GET /api/dashboards/operations` and `GET /api/dashboards/operations/{request_id}` → The caller's dashboard requests and their receipts
- `POST /api/dashboards/operations/{request_id}/check` → Ask Constellation for the request's current receipt on the same connection and Splunk user
- `GET /api/knowledge-library/status` → Environment profile, loaded library sources, refresh job, coverage scorecard, gaps, and the matched catalog for the latest discovery
- `POST /api/knowledge-library/settings` → Turn online library sources on or off (admin)
- `POST /api/knowledge-library/refresh` → Download the library sources again in the background, or only those named in an optional `{"sources": [...]}` body (admin; 400 when no named source is valid, 409 while online sources are off)
- `POST /api/knowledge-library/pack/import` → Load sources and documentation text from a library pack zip (admin; 400 for an unusable pack, 409 during a refresh or another import)
- `GET /api/knowledge-library/pack/export` → Download the loaded sources and documentation text as a library pack zip (404 when none are loaded)
- `POST /api/knowledge-library/search` → Rank downloaded Splunk documentation passages for a question, as chat does (400 for an empty question)
- `GET /reports` → Report/session list
- `GET /api/incognito/status` and `POST /api/incognito/preference` → The caller's incognito state and choice (409 when the policy locks it on)
- `GET` and `POST /api/incognito/policy`, `POST /api/incognito/rotate`, `POST /api/incognito/preview` → Incognito admin settings, stand-in reset, and preview (admin)
- `GET /api/incognito/ledger/{ledger_id}` → What the AI saw for one answer (only the person who asked)
- `POST /api/incognito/export` and `GET /api/incognito/export/report/{filename}` → A chat text or saved report with stand-ins (409 when a known name would remain, 400 for pictures)

### Capability notes

- `rag_chromadb` persists an `index_summary` alongside the local Chroma storage and surfaces that summary through `GET /api/capabilities`
- The indexer never reads `output/chat_data/`, `output/knowledge_library/`, any `environment_memory/` folder, or the old `output/chat_memory/` folder. An index whose summary still counts a `RETIRED_SOURCE_TYPES` type (`chat_memory_derived`, from versions before 2.2.2) is rebuilt by `_ensure_asset_index_current` before the next search
- `get_context(..., discovery_dir=...)` on both Knowledge Base providers limits discovery reports (`DISCOVERY_SOURCE_TYPES`) to the requester's scope: `_visible_in_scope` keeps a passage from `scopes/<scope>/` only for that scope and a passage from the top of `output/` only for the global scope. Imports and other documents are shared. `rag_local` reads the scope's folder instead of `output/`. Without `discovery_dir`, nothing is filtered
- `rag_chromadb` also reports `index_freshness` (`ArtifactSourceIndexer.get_index_freshness`): `not_indexed`, `nothing_to_index`, `current`, or `outdated` with reason `index_format` or `changed_files` and a count per source type. It compares source-file modification times with `last_indexed_at`. Files the app rewrites as bookkeeping (`FRESHNESS_EXEMPT_FILENAMES`, `FRESHNESS_EXEMPT_DIRS`) and imports do not count. The UI shows a Reindex needed notice from it. Both discovery completion paths await `_refresh_discovery_knowledge_base` after saving reports and registering the session; `_save_summary_and_index` saves the summary and updates the report catalog before refreshing the index. The refresh uses the existing capability reindex operation in a worker thread and respects its configured source and indexing limits. Only an installed, enabled Knowledge Base is refreshed; runtime workers reload current settings first. Discovery logs that the update started, and a summary enters the `indexing` stage only while the update runs; the summary cache does not report a summary complete while its worker is still `saving` or `indexing`. Any error from the refresh becomes a warning, so it never fails a run whose results are saved. Failed updates leave saved results available and surface a warning in discovery activity/progress or summary progress, with details in the server log. Manual Reindex remains available for retries and other source-file changes
- `rag_chromadb` now also supports managed knowledge assets stored under a capability-controlled asset directory, with catalog/list/delete behavior exposed through dedicated RAG endpoints
- managed knowledge assets now persist deterministic focus terms, key points, and usage guidance so preview results can explain why an asset matched and how it should be used
- managed knowledge assets refresh stored derived sections on load, and preview/search requests auto-reindex before retrieval if managed-asset timestamps are newer than the last Chroma index build
- `GET /api/capabilities/rag/assets/{asset_id}` returns a single managed asset plus stored-section detail and a chunk-browser payload generated from the same sectioning logic used by the indexer
- `/api/capabilities/rag/context/build` returns raw matched chunks plus an operator brief, recommended uses, basic coverage-gap signals, and stable matched-chunk identifiers that map back to asset-detail chunk-browser sections
- managed knowledge assets currently support pasted text plus `.md`, `.txt`, `.json`, `.log`, `.csv`, `.pdf`, and `.docx` uploads; richer document ingestion is intentionally deferred beyond staged PDF and DOCX extraction
- Chroma indexing uses a deterministic local hash-based embedding function so optional retrieval works without downloading an external embedding model
- Discovery resolves `splunk_deeplink_tools` search links on the server for the authenticated MCP workspace. The connection’s HTTPS Splunk Web mapping takes priority. A legacy `web_base_url` can supply a path or port on the same host. Otherwise the target comes from the active MCP host, with port 8089 mapped to 8000. A stale `X-Discovery-Workspace` receives HTTP 409.
- Chat returns `search_evidence_steps` in dispatch order. Each visible query carries recognized bounds after MCP schema adaptation, its state and available counts. The compatibility field `search_evidence` describes only the matching final dispatch. A `chat_search` SPL Library save uses the exact SPL and both time bounds to distinguish entries. Previous library entries retain their original refresh behavior.
- Deterministic inventory queries with a simple rolling duration of up to 30 days use one UTC end time per answer. `pin_window` converts the duration to epoch seconds before adapting the request to the tool schema. Days represent 24 hours. A separate `rolling_start` supports a fresh rerun or a rolling dashboard. The client validates the duration against both dispatched bounds on arrival and restore. Missing, calendar-aligned or legacy relative bounds never imply an exact historical interval.
- A single confirmed Top indexes dispatch carries an opaque `ranking_context` bound to its original UTC timestamps, returned names, Discovery user, workspace and effective MCP identity. The context survives a normal Chat reload. `POST /api/chat/index-check` requires an analyst or admin, the workspace header, this context and matching `earliest` and `latest` strings. Omit `index` to list enabled event indexes. Supply one exact name to revalidate the live inventory and dispatch a fixed `tstats` count with the recorded bounds. The server rejects supplied SPL, changed bounds and stale credentials. The picker uses the standard index inventory and caller-verified Companion metadata when available. The check skips the language model and SPL feedback. Only a single complete numeric aggregate establishes a count. Membership refers to the returned ranking rows, including rows omitted from the chart preview.
- `POST /api/chat/handoff` accepts the server's opaque `context`, optional `check` and `first_check` from the same ranking, a single-line `note` and a `masked` flag that defaults to true. Only fixed Top indexes or literal index counts qualify. Server records bind the original caller and effective connection, aggregate measurements, observation times, bounds and privacy state. The server checks exact dispatch membership, query identity and time order before comparing two direct counts. An omitted group has no initial count. Report-only replies, arbitrary SPL, raw rows and free-form assistant prose are excluded.
- The preview reads the current workspace's latest readable dependency snapshot for a dated direct-reference lead. It uses existing Incognito export masking and never includes links in masked mode. Real links come from the active Splunk Web capability. The client requests a fresh preview before copying. A changed preview requires review, and failed verification leaves the clipboard untouched. Preview and copy make no model, search or dashboard calls.
- Masked handoff previews set `note_masked` when masking changed the trimmed note. The warning belongs to the preview and stays out of the copied text.
- An explicit `POST /api/chat/run-spl` requires an analyst or administrator, `X-Discovery-Workspace`, and string fields `query`, `earliest` and `latest`. An optional `app` must survive gateway argument adaptation. The server checks a scoped read-only pipeline, resolves a relative duration against one end time or accepts fixed epoch seconds, and requires the MCP tool to preserve the query, window and 500-row limit. The controller waits up to 45 seconds and skips tool retries and retrieval feedback. It rechecks the workspace binding before returning a no-store result.
- `src/spl_card_policy.py` supplies the frontend build and server with shared rules. The server independently validates every dispatch. The `dbinspect` exception requires one index selector and a sum of `sizeOnDiskMB` by index, with optional sorting and a head limit. The result carries `storage: "buckets"` and keeps only the index and the aggregate.
- For an all-index bucket summary, **Check total index sizes** calls `POST /api/chat/index-sizes` with the same role and workspace checks. It takes no arguments. Discovery makes one bounded inventory request through `splunk_get_indexes` or its supported alias and rechecks the workspace. The no-store result carries `storage: "inventory"`, an observation time, coverage flags, a federated count and up to 500 rows of `index` and `currentDBSizeMB` sorted by descending size. The client never substitutes this action for running the displayed SPL.
- `src/spl_cards.py` bounds columns, individual cells and total retained field characters. The response includes the effective query, UTC bounds, tool, observation time, column names, rows, received count, row limit and separate `partial`, `limited` and `omitted` flags. The React card owns this transient result. Its presentation controls must never invoke the search route. Test the contract with `tests.test_spl_cards` and the interaction with `npm run test:examples-browser`.
- For grouped rankings the chart receives a `group_count` alongside the sampled rows. A generic query can have repeated labels, so its row count alone cannot supply a category count.
- `splunk_dashboards` is the first capability with `required_mcp_tools` and `splunk_requirements` on its `CapabilityDefinition`. `evaluate_connection_support()` in `src/capabilities/connection_support.py` compares the required tools with a connection's MCP tool list (cached per connection by `get_connection_tool_catalog`, 60 seconds, 30 after a failure) and returns `available`, `potential` (tools missing), `incompatible` (arguments do not match `TOOL_ARGUMENTS`), `checking`, or `unknown`. The UI shows `potential` and `incompatible` with the `splunk_requirements` links
- Dashboard requests go through `DashboardService` (`src/capabilities/tools/dashboard_service.py`). `resolve_dashboard_binding()` in `src/web_app.py` picks the connection: with sign-in on, only the admin's or analyst's assigned connection, with no fallback. `verify_splunk_user()` reads the Splunk user from `splunk_get_user_info`, and both Constellation calls send it as `expected_user`. The plan's `binding_key` ties it to that connection and user. The request is saved to `DashboardOperationStore` (`output/chat_data/dashboards/operations.json`) before it is sent, the identical request is resent once, only after a `not_found` and while Constellation still admits its ID (24 hours), and polling stops when the connection changes (`_dashboard_binding_is_current`)
- `dashboard_readiness()` blocks creation while incognito mode is active for the caller or `force_for_cloud` is set, because Constellation sends the plan to its own AI model. Receipts, links, request IDs, and Splunk user names stay out of AI prompts and the server log, and `normalize_receipt()` drops links that do not match the connection's Splunk Web address and the created resource
- `POST /api/dashboards/source-options` verifies the plan's binding and reads index names or up to 25 observed sourcetype names for a literal index and supported rolling range through the caller's Splunk MCP connection. The picker loads them on demand and discards outdated responses when the selected scope changes. Only names reach the browser.
- `POST /api/dashboards/inspect-source` calls the optional `constellation_inspect_dashboard_source` tool for a verified plan binding and exact source and range. Discovery coalesces concurrent reads and keeps bounded, sanitized metadata in memory for 60 seconds, keyed by Discovery owner, Splunk connection, Splunk caller, and normalized scope. `POST /api/dashboards/suggest-panels` uses that fresh server-side evidence under the existing model and Incognito policy. The browser reviews proposed pages before applying them. Create sends the same v1 brief as before.

### Knowledge library notes

- `src/knowledge_library/` has no FastAPI dependency: `sources.py` fetches, sanitizes, stores, and packs the sources; `profile.py` reads the blueprint's `environment_profile`; `catalog.py` matches sourcetypes, apps, and documentation; `docs.py` downloads, indexes, and ranks documentation text; `ranking.py` holds the shared ranking helpers; `scorecard.py` scores coverage and lists gaps; `service.py` runs one background refresh at a time and builds the status payload
- Sources live under `output/knowledge_library/` as one JSON file per source, and the RAG indexer skips that folder
- Online fetching is off by default (`config.library.allow_online_sources`). The HTTP client rejects any host outside `ALLOWED_HOSTS` and any non-HTTPS URL, including redirects
- Pack imports rebuild each source with `sanitize_source_payload`, which reuses the fetchers' normalizers, so a pack cannot store fields or links that a download would not produce
- When a scorecard dimension gains a new input, return `None` with a status (`needs_sources`, `needs_discovery`, `not_applicable`, `unavailable`) when the input is missing rather than a score of 0, and add a case in `tests/test_knowledge_library.py`
- `docs.py` plans which help.splunk.com manuals to download from the environment profile (`build_doc_plan`), downloads them (`sync_docs`), and stores sections in `output/knowledge_library/docs/library_docs.sqlite3` (`DocIndex`). The index uses FTS5 when SQLite has it and a LIKE scan plus in-memory BM25 otherwise; it rebuilds the FTS table when chunks were written without it
- Keep documentation downloads polite: `DOC_FETCH_CONCURRENCY`, `DOC_REQUEST_INTERVAL`, and `DOC_REFUSAL_LIMIT` bound the request rate, and `LibraryRefusedError` (HTTP 403 or 429) stops the run. help.splunk.com answers 403 to non-browser requests whose Accept header names `text/html`, so page requests send the HTTP client's default Accept header. Do not send a browser User-Agent
- `ranking.py` holds the shared BM25, reciprocal rank fusion, `coverage_weight`, and `EnvironmentTerms`. The documentation ranker (`docs.rank_doc_results`) and the Knowledge Base indexer (`ArtifactSourceIndexer._hybrid_scores`) both use it, so scores stay comparable in the preview
- Chat adds documentation through `get_optional_rag_context`, which runs only when the chat setting `enable_rag_context` is on
- Documentation has its own index, so it never needs a Knowledge Base reindex. `plan_coverage` lists each planned manual through `manual_status` (`missing`, `partial`, `changed`, `downloaded`), and `KnowledgeLibraryService.resolve_refresh_sources` validates the sources a refresh request names

## 9) Quality Gates

- `tests/test_ui_copy.py` fails when the template contains the old product name, "(s)" plurals, doubled words, listed jargon (such as "deterministic"), or dates not formatted with `formatMissionDateTime()`; the contrast browser check applies the same rules to the text each view shows
- `tests/test_version_consistency.py` fails when `src/app_version.py`, the installers, the README badge, and the latest CHANGELOG release name different versions

- lightweight repo linting now lives in `ruff.toml` with developer install support in `requirements-dev.txt`
- current lint baseline is intentionally narrow and correctness-focused: unused imports, undefined names, invalid local scope references, and syntax-level failures
- the public frontend now ships from checked-in local static assets under `src/static/`; rebuild them with `npm run build:frontend` whenever the source template in `src/frontend_legacy_template.html` changes
- `src/static/build-manifest.json` now records the expected source and artifact hashes for the shipped frontend bundle so drift can be detected without rebuilding during Python validation
- `.github/workflows/repo-validation.yml` now mirrors the documented local validation gates on GitHub-hosted Ubuntu and Windows runners for `push`, `pull_request`, and manual dispatch
- recommended validation commands for hardening work, from an activated `.venv` or equivalent, are:
   - `npm run build:frontend`
   - `python tools/check_frontend_sync.py`
   - `npm run test:browser`
   - `npm run test:settings-profiles-browser`
   - `npm run test:settings-troubleshoot-browser`
   - `npm run test:environment-memory-browser`
   - `npm run test:dashboards-browser`
   - `npm run test:workbench-browser`
   - `npm run test:examples-browser`
   - `npm run test:ui-contrast-browser`
   - `npm run test:auth-browser`
   - `npm run test:account-functions`
   - `python -m ruff check src tests`
   - `python -W error::SyntaxWarning -m compileall -q src tests`
   - `python -m unittest discover -v`
- For a release candidate, run the [isolated upgrade exercise](QUALIFICATION_3_6.md#repeat-the-isolated-upgrade-test) from a committed checkout with the original release tag. Check [saved SPL windows](QUALIFICATION_3_6.md#before-downgrading-saved-spl) before a downgrade.
- because the frontend source is maintained in `src/frontend_legacy_template.html` and then transpiled into shipped static assets, CSS selectors and JavaScript regex literals must keep build-safe escaping or strict compile validation will fail
- `tools/render_frontend_template.py` renders the legacy inline template, and `tools/build_frontend.mjs` transpiles its JSX, builds `src/static/app.css` with Tailwind's JIT engine from `tailwind.config.cjs`, and vendors pinned local assets so runtime delivery no longer depends on CDN-hosted React, Tailwind, Font Awesome, or in-browser Babel
- every Tailwind color reads its RGB channels from a CSS variable (`--c-<color>-<shade>`) defined per theme (`:root` for Light, `[data-theme='dark']`, `[data-theme='neo']`) at the top of the template's `<style>` block; change colors there rather than adding hex values in markup, then run `npm run test:ui-contrast-browser` to confirm every theme still meets WCAG AA contrast
- `tools/check_frontend_sync.py` and `tests/test_frontend_delivery.py` now enforce that the shipped static bundle still matches the legacy inline frontend source before release

## 10) Build-Your-Own Checklist

- Replace discovery recommendation logic with domain controls
- Add custom deterministic intents for your data model
- Create role-specific runbooks from the intelligence blueprint
- Add org-specific KPI cards over capability_graph and finding_ledger
- Keep settings contract stable for operator familiarity

## 11) Optional Capabilities

For the optional capability model (the Knowledge Base, exports, charts, Splunk search links, Splunk dashboards, and capability tabs), see:

- `docs/OPTIONAL_CAPABILITIES_ARCHITECTURE.md`

A capability can add its own workspace tab by setting `workspace` on its `CapabilityDefinition` to a `CapabilityWorkspace(id, label, description)`. `GET /api/capabilities` returns it as `workspace` (or `null`) on each capability, and the UI shows the tab after the core tabs while the capability is installed and enabled. The tab label comes from `label`; the frontend maps `id` to the view it opens in `MODULE_WORKSPACE_OPENERS`.

## 12) Releases and Versioning

The release version lives in `src/app_version.py` (`APP_VERSION`). The startup banner, the FastAPI app, the external runtime summary, and the inbound MCP server's `serverInfo` report it. The `version` field in the settings file records the version that created the file.

To cut a release:

1. Set `APP_VERSION`, `VERSION` in `install.sh`, `$VERSION` in `install.ps1`, and the README version badge to the new version. A new installer version makes existing installs update their Python packages on the next start
2. Move the changes into a `## [X.Y.Z] - <date>` section at the top of `CHANGELOG.md` (under `## [Unreleased]`) and add its link at the bottom
3. Run the quality gates above; `tests/test_version_consistency.py` checks that the numbers match
4. Tag the release commit `vX.Y.Z` and publish a GitHub release from the tag with the CHANGELOG section as its notes
