# Discovery 4.0 implementation and release contract

P4.18 closed exploratory research. Starting with P5, test the working application at a recorded commit. Keep the public MIT project focused on Splunk and MCP. The primary workflow is to discover a consequential change, inspect and challenge it, then show a colleague how to reproduce it. Keep examples small enough to lift into another Splunk app. General-purpose agent marketplaces and unrelated enterprise orchestration are outside this release.

## Run the live P6 application

Use the project's Python 3.11+ environment and installed dependencies from the repository root. This development launcher is for one trusted local operator with an existing local-password Discovery installation. It uses loopback port **8004**. Keep stable Discovery on **8003**. Stop the synthetic preview before starting the live server on the same port.

```sh
# Once, using the runtime directory containing the existing config, accounts and reports
python tools/live_four.py --initialize-from /path/to/stable/discovery
# Start and restart the live app
python tools/live_four.py
```

Open [the live briefing](http://127.0.0.1:8004/?ui=4) and sign in again. The launcher uses a separate session cookie. The initial snapshot copies the encrypted settings **and installation key**, local user records, saved reports and Knowledge Base into a private directory at `~/.local/share/discovery-four-live`. Protect that directory like the source. Use `--home` on both commands to choose another new directory. The launcher disables external API and MCP serving. It leaves outbound MCP, model and Knowledge Base preferences as configured. It skips sessions, external access tokens, transient jobs, workbench state, decisions and chat history. Local passwords, revocations, assignments, settings and reports subsequently evolve independently. Review account access on each installation.

Initialization refuses an existing target. It takes separate SQLite backups and copies report files, so allow active collection and indexing to finish first. To return to stable, stop the 8004 process and use the original installation. Keep any new reports and decisions in the live directory. There is no automatic merge back into stable.

### Walk through a live investigation

1. Open **Connections** in the left rail. **Check MCP tools** verifies the effective caller and catalog. Distinguish the Companion dependency reader from the separate five-tool Index Freshness contract. A listed tool alone cannot prove index access or successful execution. Administrators can change the connection for their own account here. Save drafts first.
2. In **Discovery**, choose **Collect without AI** for MCP collection and local rules. The regular **Run Discovery** path can send evidence to the configured model. Check the four saved artifacts and Knowledge Base coverage after the run. Under **Connections**, search indexed reports for `index activity`. The results link to registered files on the current host. Retrieval ranks related files across this host's library. It does not change the pair in the briefing.
3. Choose two runs in **Briefing**. The current pair stays pinned when new reports arrive. **Inspect saved records** can independently reopen each record. **Recheck in Splunk** separately runs bounded counts for the typed event windows available in the original evidence. It checks the later window first, reuses identical windows and stops at a difference or inconclusive reply. Retention and permissions can affect reproduction. The live response is temporary and does not change a fact rating.
4. In **Trace dependencies**, expand **Review dashboard coverage**. Compare inspected views, view shells, other definitions without static searches and unresolved records. The first ten unresolved views show the app, name, reason and original record position. They describe the whole report. A missing match cannot establish absence of consumers. **Challenge in Chat** pins both source citations. General **Chat** keeps its selected source. Choose **Latest + live** and ask “What can you do on this connection?” to verify the active tool path without a model.
5. **Dashboards** checks Constellation authoring and allows a bounded source inspection where supported. Check sample completion before drafting a request. The Chat draft is editable and unsent. Review the proposed outline and panel SPL before explicitly choosing Create. Without authoring, draft a panel SPL request instead.
6. Switch connections and repeat. Confirm a request carrying the previous workspace is rejected, old results clear and the return profile remains available. Recheck the active connection after returning. Use the isolated profile regression with `npm run test:settings-profiles-browser`.

The [live controls](../src/discovery_four/live.jsx) accept the host application's authenticated request and navigation handlers. [assessReplay](../src/discovery_four/evidence.js) checks the returned workspace, pair, index, windows, counts and stop order independently of the UI. Keep these checks separate from the saved-record verifier.

### Reproduce the P6 integration checks

Use a dedicated local analyst with a saved connection assignment. Keep the MCP caller, time bounds, report filenames and request IDs in private test records. Collect before creating any new views. A later dashboard changes the next inventory.

* **Coverage.** Against the same caller's native Splunk inventory, compare the app, name and owner-scoped identity multiset for saved searches and views. Resolve shared panels in their owning app before comparing inspection states. Only verified Companion reasons can separate view shells and definitions without a static search from unresolved evidence. Custom views, missing Studio source maps and empty query elements remain unresolved. Runtime searches may exist in any of these categories. Discovery honors a declared maximum or, in its absence, a positive integer default page size up to 1,000. Older unadvertised schemas retain their previous bound. A full page can still be truncated.
* **Time windows.** Reopen both saved records, replay the same typed event index and independently count its events in Splunk with the exact saved epoch bounds. Check each count separately. The activity percentage measures the fraction of checked event indexes with events. It cannot establish event volume.
* **Freshness.** With Companion enabled for the test caller, use **Connections → Check MCP tools → Index Freshness**. Confirm the approved index count and select one event index and one hour. Drop the browser response after the single Start reaches Discovery. Reload, open **Recent requests** and check the original request. Verify one Start, the same job ID, owner, bounds, native completion, count and latest event time. A complete empty window has zero events and no latest time. Treat an unavailable result as unknown.
* **Saved Chat.** Ask both providers to interpret index inventory and recent activity, then challenge the event volume inference. Verify the two evidence snippets belong to the selected snapshot. Supported OpenAI models use a fixed answer and citation schema. Discovery validates source numbers for every provider. If validation fails, it preserves measured facts and offers a separate check. Ask whether all scheduled alerts fired. This check uses saved configuration and directs the analyst to trigger history without inventing log fields. Keep this deterministic route separate from model-backed turns in evaluation.
* **Constellation.** Check Status and Inspect first. On a connection without the tools, verify the panel SPL alternative. With write approval, submit a reviewed synthetic plan once, discard the Create response and sign back in. Reopen the original request in recent operations and check Status. Compare the IDs and links with a fresh gateway receipt and compare the native private view and draft definitions. Verify panel bindings as well as query results. Two single-value panels can share one aggregate search. Never use a probe Create as a connectivity check.

For a reproducible test source, use the last hour and the following SPL. Expect 12 requests, three failures, four requests per service and a five-minute trend totaling 12. The time bins move with the execution clock.

```spl
| makeresults count=12
| streamstats count AS n
| eval _time=relative_time(now(), "-50m") + n*180, service=case(n%3=0,"Search", n%3=1,"Checkout", true(),"Catalog"), failed=if(n%4=0,1,0)
| fields _time service failed
```

The P6 integration run exercised two live gateways, one with Constellation. Both used the same Discovery application code. OpenAI ran through the live server. Ollama ran through the authenticated application route in an isolated process with a local provider override so the saved provider stayed unchanged. P7 still covers independent analyst performance, broader model quality and failure rates, live role changes, privacy, accessibility, upgrades and rollback.

## Run the synthetic P5 application

Use the project's Python 3.11+ environment with the repository requirements installed. Start from the repository root.

```sh
python tools/preview_four.py
```

Open [the local preview](http://127.0.0.1:8004/). The launcher runs Discovery's FastAPI app on loopback with three generated blueprints and a report catalog in a temporary directory. Both development launchers redirect their root to `/?ui=4`. The ordinary app still opens classic. Port 8003 stays with 3.x. Stop the preview with Ctrl+C. No installation upgrade or data migration is required.

1. In **Bay**, compare all names, then **Same 62**. The second check includes 107 additional names. The share reporting events among the shared names went from 16/62 to 15/62. This measures membership. Total event volume remains unresolved.
2. Select **edge_proxy** and **Trace dependencies**. Inspect the indirect dashboard reference and the coverage warning. A saved reference alone cannot show that a search ran.
3. **Review the counts** and recheck each source. The earlier file records 851 events. The later file has no measured count. Change the earlier run to October 2025 to see how a recorded zero differs from an unknown count.
4. **Challenge in Chat** opens the shared streaming Chat beside the evidence. Expand the conversation and inspect both citations and **How Discovery answered**. Change the source to read just one report. Open the Report Library to start another conversation from a specific run.
5. Rate each fact, choose an action and add the next check. Select **Save decision**. Reload, open **Decisions** and reopen the record. Use **Save amendment** to revise it. Compare the dated versions in the history. Reopening the synthetic handoff link starts a separate assessment with blank judgments.

### What is available in P5

The new navigation hosts Overview, Findings, Investigate, Discovery, both libraries, Knowledge Base, Summaries, Dashboards, installed modules, Capabilities, examples and Settings. Discovery's existing React controls render inside the shell with their original service handlers. Chat uses the same transcript, report selectors, streaming parser, goals, settings, citations, SPL cards and exports in both layouts. The classic layout is available from the account button. The separate, reusable example lessons open in their own tabs.

The preview uses three synthetic discoveries and one saved synthetic summary. Model calls, live searches, changes to Splunk, provider setup and dashboard creation remain off. Report questions use the existing saved-report engine. Goal planning uses local starter questions. Preview goals, preferences and Chat settings are disposable. Chat history uses the existing browser storage rules. The independent synthetic handoff is a local demonstration, accessible to anyone with the file and preview. It is not an authenticated sharing mechanism. Private reports keep the existing protected export path.

### Saving decisions

- Save explicitly before changing reports, index or connection, refreshing or reloading. Unsaved edits are temporary. The journal lists the latest action for each report pair and index and retains earlier versions. Independent handoff links skip the journal. Notes are excluded from Chat, report generation and Knowledge Base ingestion.
- The server scopes the encrypted SQLite journal to the current Discovery account and workspace. With sign-in disabled, everyone using that installation shares its local account. The ordinary app stores the journal in `output/.decisions/reviews.sqlite3` under a key derived from the installation key. Back up the database and original `.config.key` together and protect the backup. Classic ignores the journal.
- The loopback preview instead stores `reviews.sqlite3` and `reviews.key` under `~/.local/share/discovery-four-preview/<port>/`. The files persist across restarts. Use `--ephemeral` for disposable tests. Keep private data out of synthetic examples. The preview journal and key reside under the same OS account.
- Each save reopens both registered reports, checks their content revisions and validates supported counts. If evidence changes, the old reason remains visible and the ratings must be reassessed. A concurrent edit requires a choice between the newer saved revision and the local draft. Choosing the draft leaves it unsaved for review. A fresh save appends a revision. An unreadable journal fails closed.

Use `npm run build:frontend` after UI changes. With the preview running and Playwright Chromium installed, run `npm run test:four-browser` in a second terminal. It checks the synthetic marker and refuses a configured MCP or model provider. Set `PREVIEW_PORT` to match a custom `--port`. Run `npm run test:workbench-browser` separately for classic regressions.

Run `python tools/test_four_restart.py` for a disposable, isolated browser test with two competing edits and a second server process. It uses a temporary home and a separate loopback port. The test verifies the original decision, both amendments and their supporting evidence after restart.

## Reuse the evidence checks

[evidence.js](../src/discovery_four/evidence.js) runs without React, a model or Splunk credentials. Pass the authorized response from `GET /api/discovery/compare/activity`, your expected workspace key and two chosen run timestamps in chronological order. Obtain an independent observation by posting the index and one timestamp to `/api/discovery/compare/record` with the same workspace header. Use the caller's authenticated session. A consumer must still enforce its own access controls.

```js
const {compareEvidence, expectedRecord, assessRecord} = require('./src/discovery_four/evidence.js')
const comparison = compareEvidence(pair, workspace, [earlier, later])
if (!comparison.ok) throw Error(comparison.reason)
const claim = expectedRecord(workspace, pair.sources[0], comparison.focus, 0)
const outcome = assessRecord(claim, independentlyReadRecord)
```

The browser example in [test_four_browser.mjs](../tools/test_four_browser.mjs) includes complete requests and failed, stale, changed and out-of-scope observations. A match verifies the saved field only. Independent native confirmation belongs to P6.

## Delivery order

| Stage | Work | Exit evidence |
|---|---|---|
| P5 · Implementation | Introduce the P3 navigation and briefing behind an opt-in entry. Use registered report data. Follow a finding to exact fields, challenge claims independently, ask Chat and prepare a handoff. Move each remaining screen behind the same component boundary. | Interactive build, reproducible local walkthrough and browser tests. Record native coverage and classic bridges separately for every row below. No mandatory data conversion. |
| P6 · Live integration | Wire the full investigation to MCP as the signed-in caller. Connect report collection, definition and dependency inspection, live Chat, scoped KB, Companion jobs and Constellation planning, inspection, creation and readback. | Per-connection native comparisons, no cross-workspace carryover. Demonstrate optional tools both present and absent. Reconnect and recover without repeating writes. |
| P7 · Qualification | Fresh analyst profiles, blind incoming shifts and unseen investigations on the actual UI. Separate OpenAI and Ollama runs. Exercise both labs, privacy, security, keyboard and narrow screens, upgrades and rollback. | Evidence register by commit, role, lab, model and build. Include failures, denominators, reproduction steps and retests. |
| P8 · Release candidate | Fix blockers, freeze contracts, resolve parity gaps, complete help, examples, operator and migration guides, installers, licensing, release notes and reproducible packaging. | Build **4.0.0-RC1** from a clean checkout. Verify checksums, clean install, smoke test, upgrade and restore from the exact archives. Keep the stable release and tag unchanged until release approval. |

## P5 work order

1. Put a new briefing and supporting-record path in the actual app. Start with two saved activity ledgers. Preserve the current report picker, identity, connection preconditions and Chat comparison implementation. Provide an isolated run with synthetic reports through the same backend.
2. Carry the selected question, objects and evidence into the dependency map, report viewer, findings and decision brief. Add evidence invalidation, immutable prior decisions and explicit conflict resolution on snapshot change. Make the colleague's handoff independently reopenable under their own access.
3. Move the full chat surface, SPL cards, goals and summaries into the shell. Make “How Discovery answered” show constraints, route, sources and limits. No implied live calls. Move library, configuration, module and capability screens incrementally. Keep every unfinished destination reachable in classic.
4. Check parity and upgrade safety in each increment. Run usability exercises against those screens as they land. Escalate a material architectural blocker directly. Do not add more exploratory phases.

## P4.19 recommendations adopted as P5 requirements

| Requirement | Application acceptance |
|---|---|
| Preserve selective question groups | Show the default records, optional additions, reason and full read cost before retrieval. Permit single-record checks and keep follow-up reads visible. Use the same grouping rules for outgoing and incoming readers. |
| Verify claims independently | Give each fact a stable link to the record, object and exact fields. Reopen it under the reader's current access. Test a decoy matching both object ID and version but from a different installation. Neither attached prose nor an identifier alone establishes support. |
| Show requested and returned scope together | Compare installation, caller, app and owner, run, record, version, window, observation time, coverage and outcome where available. Identify missing dimensions. A stale, failed, partial or wrong-scope response cannot certify a fact outside its scope. |
| Separate decisions and facts | Retain, qualify, defer or change an action independently of correcting its rationale. Preserve the original and the amendment. Require the next reader to assess individual claims independently and identify the resolving evidence. |
| Measure on the working app | Freeze rules before unseen cases. Use handoffs from the same outgoing build. Score action correctness, factual support, citation completeness, unsafe acceptance, receiving reads and total user inputs separately. The historical 138-read trial and 131-read revision are offline baselines only. |

## Architectural boundaries

- FastAPI owns authorization, workspace resolution, the registered report catalog, validated snapshots and tool execution. Browser identifiers are selectors only. Validate the request against the caller and workspace on every read. Use the existing workspace header, private responses and no fallback to latest on a missing selection.
- The adapter provides typed, bounded evidence. Keep requested and returned workspace, caller when available, artifact, run, object identity, namespace, revision, time bounds and pagination/completeness distinct. Mark unavailable fields unknown. A request receipt is evidence of a request. Only matching observations can support a fact.
- Pure functions derive coverage, intersections, known counts, unknowns and claim checks. Require two matching records for deltas. Keep metric indexes distinct. A later measurement cannot fill a missing historical field. A missing object, denied lookup, incomplete page set or reused title cannot prove deletion.
- The UI owns selection, navigation, question groups, drawer, review state and presentation. Scope state by authenticated user and connection, report pair, index and observation. Cancel obsolete requests and discard responses from earlier scopes. Keep raw documents, saved labels and model output as inert data. The classic adapter owns navigation to 3.9 surfaces while migration is in progress.
- Every claim needs its own source links, observed state, limitation and resolving check. Support independent re-reading without trusting outgoing prose. Separate the analyst’s assessment of each supporting fact from keep, pause or change for the decision. Preserve earlier statements, corrections, author and cutoff. A new or conflicting result invalidates prior endorsement until reconciled. Never infer a decision from attachment count.
- Show which records each question retrieves and its cost. Permit individual and optional checks, reuse verified records only within their authorized scope and count every underlying read. Compare requested and actual scope inline. Separate retrieval, verification and human judgment. Display conflicts and failed reads without replacing original evidence.
- Only the existing service layer may contact model providers, MCP or optional apps. Use scoped reports and KB, Incognito policy and explicit user review for writes. Bound searches and show exact SPL, caller, window, failures and omissions. Do deterministic work locally first. Retrieve selectively and measure tokens per correct completed investigation.
- Keep synthetic examples in a separate runtime data directory. No credentials, private captures, lab identifiers or scoring keys in published examples. Reusable components need a documented input contract, independent test, example and license. Avoid shared runtime globals in calculation code.

## 3.9 parity register

The reference is 3.9.0 plus the header fix at bdc46bd. A bridge means the existing handler or classic screen remains available. It does not count as a qualified 4.0 replacement. Check each row only after end-to-end verification on the release build.

- [ ] Briefing, overview, historical report pair, active membership, known volumes, missing evidence, a single report and empty states.
- [ ] Findings, discovery sessions and worker progress, reconnect, cancellation, Report Library, artifacts, exports and runbooks.
- [ ] Investigate, object and definition comparisons, index consumers, dependency map, guided checks, evidence links and shift handoffs.
- [ ] Chat in context and full page, follow-ups, editable scope and reset, historical citations, goals, saved conversations, streaming, provider selection and tuning.
- [ ] SPL cards, bounded time picker, run, expand, charts, timestamps, copy, native Splunk and library actions.
- [ ] Summaries, recommendations, admin tasks, query verification, infographic and reproducible developer examples.
- [ ] Knowledge Base, profile, source opt-in, local packs, history, reindexing, SPL Library and connection isolation.
- [ ] Capabilities, modules, freshness recovery, Companion, M-26-14, per-task readiness and optional removal.
- [ ] Constellation from chat and reports, inspection, reviewed outline and SPL, recovery, private draft editing and separate copies.
- [ ] Profile load/save/switch, connection diagnostics, troubleshooting, credentials, local and OIDC access, role enforcement, external MCP and RAG APIs.
- [ ] Incognito, required masking, export preview, offline examples, help, four themes, responsive navigation, keyboard and screen-reader use.
- [ ] Windows and Unix installation, frontend sync, persisted state, startup and rollback.

## Acceptance gates for RC1

1. Complete the register with linked tests or explicit approved exceptions. No unresolved critical/high defects, data loss, unauthorized operations, silent report substitution, cross-scope leakage, false proof of removal, incorrect zero or unsafe handoff acceptance.
2. Repeat the matched 36-decision benchmark on the app with all 96 required citations, at most 134 logical record reads and no hard stop. Report transport requests, payload, retrieval actions and receiving reads separately. Blind unseen cases must cover changed coverage, missing definitions, version reuse, pagination, contradictory corrections and wrong-scope receipts. Freeze their rubric before testing. Measure independent reproduction, challenges and time to the field against 3.9.
3. Compare both model routes on identical questions, including failures and recovery. Record correctness, required citations, calls, input/output tokens and latency per successful investigation. Keep saved evidence, model inference and live results distinguishable. Qualify each enabled tool against native Splunk on both labs, including graceful absence and lost replies. No duplicate job or dashboard creation.
4. Prove workspace isolation across users, tabs, profile changes, history and exports. Verify Incognito and offline defaults, redaction, access revocation, safe rendering and provider boundaries. Pass CI, accessibility and platform checks from a clean tree.
5. Test backup, upgrade from 3.9.0, rollback and re-upgrade on isolated copies. Compare connections, role assignments, reports, knowledge assets, saved SPL windows, goals and histories by identity and content. Document any restore-only path. Keep an intact backup until readback succeeds.
6. Deliver signed-off release notes, local examples, licenses, checksums, install and recovery instructions, packaging logs and residual risks alongside the exact candidate. RC qualification does not authorize a production upgrade or publication.
