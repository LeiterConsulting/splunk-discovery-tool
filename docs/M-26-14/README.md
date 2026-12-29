# M-26-14 Evidence Advisor

**Discovery 4.0 development · optional plugin · local installation**

Use the Advisor to answer a narrow question about the Splunk data you can actually see. For example, how recently did this caller see a network event in the selected window? Open the supporting field or query before drawing a conclusion. A readiness score cannot answer that question.

The plugin describes five evidence areas and eight readiness investigations. Each has a separate calculation for Splunk Web, a supporting-record worksheet, conditional remediation and an owner handoff. It makes no determination of policy compliance. See the [investigation guide](../../plugins/m26_14_advisor/README.md#work-an-investigation) for the eight workflows.

## Try it

1. In **Capabilities**, find **M-26-14 Evidence Advisor**. Choose **Install**, then **Turn On**. When sign-in is enabled, an administrator manages the package. No restart or internet download is required.
2. Open **Investigate → Open M-26-14** or **Modules → M-26-14**. Choose the report you want to review. The saved observations name the report, fields and collection limits. Compare two runs to see counts together. A missing difference is not a measured zero.
3. For a live check, select the active connection, inspect the SPL, set the event window if applicable and confirm. An analyst or administrator can run it. The assigned MCP connection and its caller permissions apply. Each additional run requires a new confirmation. AI follow-up is optional and off for each new check by default. It follows the host's privacy settings.
4. Inspect the returned values, requested and returned bounds, timestamp and scope. For a partial or failed check, use the next check to obtain missing evidence. Saved results remain unchanged.
5. For a complete measurement, run the independent calculation in Splunk Web. Paste the final `review_code` into Discovery and check the returned breakdown. Review the independent source records and copy the handoff or explicitly save private cases before changing context.
6. Choose **Turn Off** to hide the workspace and keep the installed package. Choose **Remove** to delete its installed file. The host keeps the catalog description, encrypted preferences, reports and Knowledge Base. Reinstallation starts disabled. A previously enabled built-in Advisor also requires explicit installation and activation on upgrade.

## What is removable

| Location | Purpose |
|---|---|
| [plugins/m26_14_advisor/plugin.json](../../plugins/m26_14_advisor/plugin.json) | Optional installation media. The host can start without this directory. Removing a runtime installation leaves the distribution copy alone. |
| `.discovery-plugins/m26_14_advisor.json` beside the active encrypted configuration | Private runtime copy. The host reads this file for active operations and never falls back to installer media. |
| [Plugin store](../../src/capabilities/plugin_store.py) and [catalog](../../src/capabilities/registry.py) | Host-owned package identity, catalog information, expected version and SHA-256. |
| [Evidence engine](../../src/capabilities/evidence.py) and [check contract](../../src/capabilities/plugin_checks.py) | Shared operations for allowed report fields, receipt checks, comparisons and typed aggregates. The host also owns permissions, privacy, MCP dispatch and rendering. |

No plugin Python or JavaScript executes. A package can only select supported measurements and carry the exact reviewed search strings. The installer accepts no URL, custom path or caller-supplied digest. Update a package by reviewing its manifest, bumping its version, updating the host pin, and running the lifecycle checks. Verification of local bytes is distinct from signing a public distribution.

## Evidence contract

Version 1.2.1 uses the separately enabled [Companion 0.5.0 evidence tool](../../discovery-companion/README.md#development-build-for-discovery-4) when available. The user confirms the check. Chat cannot invoke this tool directly. The server verifies the caller, package query digest, unique request, requested scope and typed proof before displaying a receipt. The request ID is available in the evidence details. Jobs and settings have different proofs.

The optional `native_review` field carries a distinct, package-pinned read-only query with an appended numeric projection and a fresh correlation tag. The host offers it for complete, scoped measurements below the native settings cap. Opening the link sends the SPL to the selected Splunk Web destination. Pasted aggregates and record references stay in the current browser view. They are excluded from model requests, saved reports and the Knowledge Base. A clipboard export is an explicit user action. The interface keeps operator-supplied corroboration separate from the verified Companion receipt.

- **Event searches** show the actual native job outcome and a final aggregate. A verified zero applies only to this filter, caller and time window. Late indexing can change a repeat search over identical bounds.
- **Settings** show the number of pages and the stable total. Companion reads each page twice and compares the fields used by the reviewed SPL. The displayed SPL is the native comparison query. Unreadable settings still make a finding partial even when the inventory is complete.
- **Connections without the tool** retain the ordinary bounded SPL path. A missing or contradictory completion signal keeps the result provisional. Discovery never automatically issues another search after a failed Companion call.

- The existing profile, compare, validation-packs and validate URLs under `/api/discovery/m26-14/` are resolved through a generic workspace handler. They return 404 when no verified, enabled installation is available. Profile and comparison consumers should read `areas` and `comparison.areas`. The former score and score deltas are retired.
- A validation POST supplies the reviewed pack ID, `confirmed: true`, an optional selected report timestamp, optional `include_ai: true` and the active `X-Discovery-Workspace` header. A client cannot submit arbitrary SPL. The event range is a whole number of hours or days ending now, up to 30 days. The host fixes the range once and compares exact UTC epoch bounds. Settings checks inspect current configuration.
- An event check expects a single numeric aggregate with count, observation time, returned bounds and, for a positive count, newest event time. A settings check returns inspected, readable and matching counts. A populated result may still be partial. In particular, a gateway that returns only an HTTP success and a row count cannot establish search completion. Without explicit `complete: true` and consistent metadata, Discovery withholds a complete verdict. A failed MCP tool call produces an error and cannot become a cached empty result.
- New inventory records include a `rows_confirmed` indication. Historical counts that lack confirmation can show partial positive observations. Unverified zeros remain unknown. Only comparable complete measurements yield differences. Recommendations, free text and generated interpretations cannot create measurements.
- The host never treats saved notes as current check results. A check cannot confer extra access, send an external action or rewrite a saved report. The legacy [development ledger](DEVELOPMENT_LEDGER.md) and [implementation plan](FULL_V1_IMPLEMENTATION_PLAN.md) describe the earlier experiment.

### Rechecking and saving investigations

The optional integer `cadence_minutes` ranges from 1 to 43,200. Omitting it measures age without applying the package's legacy 24-hour fallback. For an exact recheck, send both `replay_earliest_epoch` and `replay_latest_epoch` with the matching relative duration. The absolute end must be in the past or now. Check `time_range.replayed`, requested epochs and returned epochs. The relative selector describes the original duration. It does not move the end on replay. Settings reject these fields.

The [private case store](../../src/capabilities/plugin_cases.py) accepts GET, PUT and DELETE under `/api/discovery/{workspace}/cases`. A write requires the revision returned by GET. Stale revisions receive 409. Incognito, anonymous accounts, viewers and synthetic previews cannot access it. Approved fields include numeric aggregates, source identifiers, decision history and short reviewer notes. The server checks scope, installation, permissions and current session again before committing. These are analyst statements, even after numeric checks pass.

The host keeps encrypted sets under `output/.plugin-cases`, partitioned by account, connection identity and plugin installation. Clearing retains an empty revision to reject stale updates. If retention is undesirable, clear saved cases before removing the plugin or rotating the connection. Uninstalling removes the installed package. It leaves encrypted user data in place, and a new installation does not automatically inherit that data.

## Reproduce locally

With the development Python environment, Node dependencies and Playwright Chromium installed, run from the project root.

```shell
npm run build:frontend
python -B tools/check_frontend_sync.py
python -B -m unittest tests.test_plugin_evidence tests.test_plugin_searches tests.test_plugin_store tests.test_readiness_investigations
python -B tools/check_plugin.py
```

The browser check creates a disposable installation and runs four fresh processes. It exercises installation, live-check confirmation against a simulated gateway, comparison, removal with the distribution absent, cold start with both copies absent, ordinary report reading and reinstallation. The test compares the report digests and installed bytes. The synthetic gateway cannot prove that a deployed Splunk MCP server returns completion metadata or that the searches run on a particular Splunk version. Verify those independently before deployment.

## Compare with native Splunk

1. Verify that the active Discovery workspace and native Splunk use the same server and authenticated Splunk identity. Record the package version and the selected report.
2. Run each reviewed check once. Open **Inspect the search and aggregate evidence**. For an event check, run the identical SPL with the exact requested epoch bounds through native Splunk. For a settings check, compare current snapshots back to back. Do not use a fresh relative window.
3. Compare counts, readable settings, extrema, returned bounds and the newest event time where applicable. The two observation times describe separate executions. Version 1.0.1 computes the readable retention count once and copies it after aggregation, because Splunk can collapse duplicate aggregations with distinct aliases.
4. If event counts differ, repeat both paths with the original bounds. Check for events indexed between executions before interpreting the difference. A fixed event interval can still receive late data.
5. Record agreement separately from coverage. Matching results cannot supply a missing completion signal. Compare the setting total with the caller's native REST paging total, including on later pages. The former 500-entry sample limit is retired. Companion refuses catalogs over 5,000 entries. The ordinary SPL fallback treats a result at the 5,000-entry bound as partial.
