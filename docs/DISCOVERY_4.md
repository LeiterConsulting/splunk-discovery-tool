# Discovery 4.0 implementation and release contract

P4.18 closed exploratory research. Starting with P5, test the working application at a recorded commit. Keep the public MIT project focused on Splunk and MCP. The primary workflow is to discover a consequential change, inspect and challenge it, then show a colleague how to reproduce it. Keep examples small enough to lift into another Splunk app. General-purpose agent marketplaces and unrelated enterprise orchestration are outside this release.

**Discovery 4.x is an upgrade from 3.x and is not fully reversible.** The [isolated rehearsal](QUALIFICATION_4_0.md#what-survived-the-version-switch) started with 3.9.0 and synthetic data. The 4.0 decision journal survived the rollback, but 3.9 could neither display nor edit its history. Take a [full backup](QUALIFICATION_4_0.md#preserve-the-runtime) before upgrading and a separate one before rolling back. Restoring the first backup omits all changes made since then. Preserve the newer runtime and its key so you can recover those changes.

For 4.1, see [the environment briefing, dependency traces and comparisons](QUALIFICATION_4_1.md). The [guided demo, Teaching Library and additional MCP providers](OPTIONAL_CAPABILITIES_ARCHITECTURE.md#future-capabilities) remain proposals.

## 4.0 feature freeze

**[Discovery 4.0.0](RELEASE_4_0_0.md) retains the feature set of [RC1](RELEASE_4_0_0_RC1.md).** P7 closed at `a068285` on `qualification/4.0-p7`. Only fixes to startup, recovery, evidence accuracy, parity, privacy, accessibility and reproducible delivery belong in this build. Record each fix against its failing check and repeat the affected qualification on the new commit. Optional capability teaching, new providers and Upgrade Intelligence remain future work. See the [P7 results and release decision](P7_PARITY.md).

## Briefing cutoffs and evidence checks

The Report Library searches the registered history for the active connection and shows eight groups per page. A new discovery no longer drops older registrations when the catalog passes 100 runs. This preserves the entries still in the catalog. If a previous version already removed a connection's registration, use a trusted backup to establish that history. An unregistered file on disk cannot establish workspace membership.

An optional UTC cutoff on a new discovery sets the time the briefing is about. It is saved with that run and leaves collection unchanged. API clients can pass a zoned ISO 8601 minute in the `briefing_cutoff` query parameter on `POST /start-discovery`. The Report Library uses a consistent saved deadline automatically. You can also set a comparison time locally, clear it, or return to the saved deadline with **Use briefing cutoff**. Check the original record for effective dates. A later observation can include earlier history. A clock without a date cannot establish a comparison.

In the evidence reader, distinguish inspection from support. Check the scope, caller, time and limits before marking a question **Supported**, **Evidence gap** or **Disputed**. These are your working assessments in the current view. Changing the cutoff or run clears them. The saved decision journal remains separate. Use the optional source hints to investigate a specific contradiction or an alternative that might fill a gap. The reader checks text from opened records first. An optional filename hint never opens a record. Cite the underlying facts and leave the next shift a resolving check for each material uncertainty.

### Choose what to share

**Hand off index** returns to the selected index comparison. Follow the remaining steps to review both dated records and record the next check. A live source report can be shared via **Export with Stand-ins** where available. This export omits the decision and analyst note. Keep the decision in Discovery. The downloadable example handoff uses synthetic data.

**Share summary** in a saved executive summary prepares a separate text copy with stand-ins for recognized values. Review the conclusion, coverage gaps, next check and sources. Masking can miss sensitive details. Only copy or download the text if the intended recipient may see it. The copy grants no access to the underlying run.

### Prepare a shift handoff

In a dated run, expand **Shift handoff** in the Report Library or the reader's source list. Choose **Use**, **Exclude** or **Hold** for the proposed action. State why and cite each supporting fact. Select a record to insert its reference at the cursor, or type the bracketed IDs shown for opened records. Give the next shift a specific check that could change the decision. A hold requires this check.

After you open a record in a dated run, use **Draft a provisional finding** to record a working decision before choosing more evidence. Select **Use**, **Exclude** or **Hold** and cite an opened record in your own words. Include a cited uncertainty or a next check if useful. You can also keep reading at any time. The grouping comes from filenames and cannot establish completeness.

**Save provisional finding** keeps your position in this tab for this run. It opens no records. When more evidence arrives, compare it with that position. Use **Revise finding** to change it or **Continue to handoff** to carry the same fields into review. You can start the full handoff directly. A provisional hold can omit the next check, but a reviewed hold needs one. Reloading or changing workspaces clears the draft.

Use **Still unknown** to capture an uncertainty while writing the first finding. Cite the opened record that shows the limit. For example, a file history might establish a deletion while leaving its cause and the location of a working replacement unresolved. State those gaps separately. The reader shows relevant inspection limits before review. It leaves the wording to you. Recording a gap does not open a file or trigger a search.

Use **Next check** to name one unresolved fact that could change your decision. For example, if the registry still lists an object, ask whether the original bookmark worked for that caller. Discovery can suggest a matching filename for that check or a question you marked **Evidence gap** or **Disputed**. Your explicit check takes priority. Check the displayed scope and observation time, then decide whether to open the file. A match is only a lead. You can still use **All files** or **More sources**. If no record can resolve the question, identify the missing evidence for the next shift.

#### Separate listings from inspections

A view can appear in many reports even when its saved definition is unavailable. **View history** separates the reported listing count from the inspection result. A shell result alone leaves the number of reports with definition inspections unknown. To resolve that gap, look for inspection outcomes tied to individual snapshots, the same caller and the same view.

For saved dependency rows, **Definition coverage in this file** shows how many views, saved searches and macros were listed and how many have evidence of full inspection. Missing or inconsistent flags leave inspection status unknown. Counts apply to rows in this file. Check the app, identity and collection limits before generalizing. The evidence review repeats these distinctions for the records you cite. It leaves your wording and decision up to you.

#### Check a claim before opening another record

Read the hint beside each additional record. A catalog can identify possible replacements. To verify that one does the same job, compare the bound definitions or look for a migration record. A recovery policy can indicate where to look for missing pages. Only the original run can establish what it returned.

Discovery compares the full source label on current observations, including the caller when recorded. A prior inventory can describe a different snapshot. It does not set the current scope. Conflicting current labels, a different workspace or source, and observations after or spanning the cutoff rule out an automatic suggestion. A record without a usable source label cannot match a known scope. Older runs with no source labels can still show filename hints marked **Scope unverified**. A matching label alone cannot establish identity, access or coverage.

**Different scope** records stay available for comparison. Opening one leaves the current scope unchanged. Its passages cannot suppress a suggestion for the current investigation. Use **All files** to inspect any record directly.

In a dated run, click any filename or a handoff suggestion to open the record directly. **Other files** is expanded by default. For an unread additional record you can instead choose **Check a claim** to review what you already know without fetching the file. Grouping and suggestions come from filenames. A matching document shows what it says. To show that an earlier author used that document, find their citation or an audit trail. Where relevant, the reader shows a gap or dispute you marked, your **Next check** and references you already opened. Decide what missing fact could change your action, explanation or next step.

You can type an optional question to compare it with passages from records you opened in this run. **Next check** uses the same comparison. Check the quotation, reference, observation time, scope and limits. A matching passage can contradict the claim. Only you can decide what it establishes.

The reader shows up to two matches. When a single passage matches all the significant terms and passes the timing and limit checks, the reader holds back the filename suggestion. A partial match, a record with limits or an unresolved question can still leave a filename suggestion visible. Marking a question disputed applies to the question as a whole. Each record keeps its own observation time and coverage. Changing an assessment requires another review. You can always choose another source. Nothing is fetched, assessed or cited automatically.

Matching runs in this tab. It uses short lines from text, rendered Markdown, JSON evidence briefs and summaries displayed in grouped reads. It keeps up to 64 lines of at most 360 characters from the first 8,192 characters of each of 32 recent records. A change of record revision invalidates its excerpts. An absent match says nothing about whether the evidence exists. Check the full record for context, other wording or longer passages.

For example, a missing dashboard and a broken bookmark are different claims. If the inventory already proves the dashboard moved, decide whether the next shift also needs proof of what happened at the old link.

- **Open selected record** works with a blank question, even if a passage already matches or a source is outside the cutoff.
- **Keep reviewing** or Escape closes the question and returns focus. Choosing **Check a claim** for a different record clears the previous question. Neither action reads a file.
- Question groups, primary files and revisits still open directly. The optional question stays in this view, separate from the handoff. It clears after a read or when the cutoff, sources or run change.

Opening a new record preserves the wording of the draft and requires a fresh review. Decide whether to cite it, revise the finding or retain the original conclusion. Suggestions and previews do not fetch evidence or insert claims.

Use **Review handoff** to check which records support each part of the handoff. Discovery groups the citations you entered. It leaves their importance and the decision to you.

- **Decision-critical evidence** belongs in **Finding**. Include what justifies the action, what challenges the preliminary explanation and any limits that change the conclusion. Cite at least one opened record here.
- **Still unknown** is optional. Identify what the cited evidence leaves unresolved for this scope and time.
- **Supporting detail** is optional. Include context that helps the next shift only if the finding stands on its own. Cite that context separately.
- **Next check** can reference records too. Say which observation would resolve a gap. A source ID on its own cannot explain a hold.

Use **Edit** on a row to return to that field. Citation buttons insert a reference in the last field you focused. A source cited in two fields appears in both rows and once in the list of cited records.

The preview shows exactly what you wrote alongside the cited filenames, observation scopes, timing, detected limits and your question assessments. Reopen a cited file to challenge it. Discovery checks references against records opened in this tab. It cannot determine whether your reasoning follows from them. An assessment change requires a fresh preview. A changed cutoff or revised source requires rechecking the evidence. If a reference now identifies another file, remove it and cite the intended record again.

The handoff is a private working draft for this run. Opening another run keeps it in memory. Reloading the page, switching workspaces or losing access clears the draft. Reviewing does not send it to a colleague, store it in the Knowledge Base or authorize sharing private records. Continue to use the protected export workflow for shared reports.

## Startup and recovery

Use the installer in the intended runtime folder. The standard launcher and both Python entry points open the 4.0 briefing at `/?ui=4`. New installations use `127.0.0.1` and prefer port 8003. A busy port is left alone. Check the printed URL for the actual port. A still-starting process can have a PID before it has a listener. Check the log and run installer status again before trying another start.

- **Local use.** A new installation starts with sign-in off. Anyone who can reach the listener has access. Enable sign-in and complete administrator setup locally. The dedicated 8004 launcher below always requires local sign-in.
- **Network use.** Old wildcard settings default to loopback. A saved specific non-loopback IP with sign-in enabled still requires a ready administrator or configured OIDC. Use `DISCOVERY_BIND_HOST=127.0.0.1` for local setup or a specific numeric bind IP for an intentional network launch. Complete all active local administrators' initial password changes or configure the OIDC issuer, client and secret first. Use your protected network and TLS termination for shared access. Stop and restart the standard launcher on loopback to switch or disable sign-in. This override leaves saved settings intact.
- **Unexpected empty workspace or recovery error.** Stop and check the working directory and permissions. Preserve the private folder. Do not generate a replacement key, initialize over the installation or copy settings alone. The loader checks the encrypted pair and the structure of the account database. It cannot establish that an arbitrary intact database belongs to that backup. Verify the whole [stopped backup](QUALIFICATION_4_0.md#preserve-the-runtime) and restore it into a separate directory with the matching code. Recheck the sign-in, connection assignments, reports, Knowledge Base, decisions and Advisor worksheets before use.
- **Changed settings on disk.** A stale writer can be refused. Save unsent edits separately, verify the correct installation and reopen the latest settings before reapplying changes. Run only one writer per runtime.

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

Open [the local preview](http://127.0.0.1:8004/). The launcher runs Discovery's FastAPI app on loopback with three generated blueprints and a report catalog in a temporary directory. Both development launchers and the standard P7 installers open the 4.0 briefing at `/?ui=4`. The preview leaves port 8003 alone. Stop the preview with Ctrl+C. No installation upgrade or data migration is required.

1. In **Bay**, start with **Indexes checked both times**, then select **Coverage of each run**. The second check includes 107 additional names. The share reporting events among the shared names went from 16/62 to 15/62. This measures membership. Total event volume remains unresolved.
2. Select **edge_proxy** and **Trace dependencies**. Inspect the indirect dashboard reference and the coverage warning. A saved reference alone cannot show that a search ran.
3. **Review the counts** and recheck each source. The earlier file records 851 events. The later file has no measured count. Change the earlier run to October 2025 to see how a recorded zero differs from an unknown count.
4. **Challenge in Chat** opens the shared streaming Chat beside the evidence. Expand the conversation and inspect both citations and **How Discovery answered**. Change the source to read just one report. Open the Report Library to start another conversation from a specific run.
5. Rate each fact, choose an action and add the next check. Select **Save decision**. Reload, open **Decisions** and reopen the record. Use **Save amendment** to revise it. Compare the dated versions in the history. Reopening the synthetic handoff link starts a separate assessment with blank judgments.

### What is available in P5

The new navigation hosts Overview, Findings, Investigate, Discovery, both libraries, Knowledge Base, Summaries, Dashboards, installed modules, Capabilities, examples and Settings. Discovery's existing React controls render inside the shell with their original service handlers. Chat uses the same transcript, report selectors, streaming parser, goals, settings, citations, SPL cards and exports in both layouts. The separate, reusable example lessons open in their own tabs.

### Using the 4.0 layout

See [Discovery reports, from collection to a decision](REPORT_PRODUCTS_4.md) for the product map, local evidence brief, generation rules and remaining qualification work.

- Select your name and role at the foot of the navigation to open the account menu. Choose **Sign out** to end your session or **Appearance** for theme and welcome preferences. In a local workspace without sign-in, **Appearance** opens directly. Light, Dark, Neo and System apply immediately. Analysts can use these controls without access to administrator configuration. Administrators also have Connections, Users, Security, Troubleshoot and Packages in Settings.
- **Appearance → Open classic · 3.9** switches layouts in the current page. Choose **Back to briefing** to return. Changing the layout leaves the running backend, saved reports and connection unchanged.
- **Investigate** keeps the application and index in scope across Dependencies, Activity history, Case notes and Modules. Typing narrows the index choices. Press Enter to apply an unambiguous match. If names differ only by capitalization, choose the exact spelling. Expand an object to inspect direct references, inferred paths and gaps. Use **Only objects with gaps** to examine incomplete definitions. Reference counts describe potential consumers. If an older report lacks verified index types, a name in its stale or empty list remains searchable. Its activity is unknown and cannot trigger a quiet-index suggestion. Activity history measures the index across applications, with metric points shown separately from events.
- **Case notes** keeps unsaved text separate for each case, application, index and snapshot while navigating within the same signed-in workspace. Save a note before reloading, changing accounts, switching connections or changing privacy mode.
- **Discovery** collects a run. **Report Library** filters the archive by date or filename and expands the files belonging to each run. Choose **Read findings**, then a section and a field. Use the breadcrumbs to return to a parent list. Long lists have local filtering and pagination. Counts here describe the file structure. **Section JSON** shows the current branch and **View full JSON** shows the saved document. Browsing back restores the filters and page for that branch. **Ask Chat** and **Ask about this run** select the report in the Chat panel and keep your current filter or reading position. **Use both reports in Chat** brings the selected pair into the same panel. **Browse archive** opens the run list alongside the reader on wide screens.
- **Chat** keeps the source selectors above the transcript. Check **Next question** above the composer. Earlier replies retain their source links when the selection changes. With a pair selected, **Ask Chat** sends the comparison question. **Side by side** opens the comparison. Check the scope in Overview, select **Index evidence** for individual changes and use **Verify sources** for the supporting reports. Exact name filtering is case-sensitive. Chat settings group answer limits, model behavior and sources. Changes take effect immediately.
- **Settings → Connections** separates MCP servers, AI models and memory settings. Loading a profile switches the connection immediately. Save named profiles in the corresponding editor. When adding a new MCP server, activation is an explicit choice. Review sign-in and API changes separately under **Security**. Administrators can search installed Python packages by name or version under **Packages**.
- **Dashboards** checks authoring on the current connection. **Plan in Chat** opens the panel alongside Dashboards with an unsent request. **Browse reports** lets you start from a saved report. If authoring is unavailable, **Draft panel SPL in Chat** still prepares a question. A plan opens on **Review**. Use **Brief**, **Source** and **Panels** to change the proposal. Inspect the SPL and window, review sampled fields, and reorder or replace the panel outline. Changing an inspected search or window requires another inspection. A pinned plan stays open across pages. If you close Chat and recall a previously inspected draft, inspect it again before creating the dashboard. Drafts stay in memory, with room for 32 recent proposals in the current workspace. Only **Create Dashboard** submits the reviewed plan. Recent requests distinguish the dashboard in Splunk from its editable Constellation draft. Check the original request when a write is uncertain.
- **Modules → Open module library** uses the same library as **Investigate → Modules**. **Run** uses saved evidence. **My runs** restores inputs for a new run against the current report. Administrators can **Build** a local draft, choose approved steps, edit results and recommendations, then test and review before publication. A draft stays in memory for the current snapshot across page changes. Download the definition before reloading or leaving the workspace. Returning to a draft requires a fresh test before publication. **Versions** shows activation history. Opening a saved version as a draft leaves the active version unchanged. Publish edits under a new version after a fresh test.
- **Settings → Users** filters local accounts by name, role, default connection and status. Select one account to review changes. Confirmation applies that account immediately. **Security** separates sign-in and API settings, Incognito when available, and access tokens. Review a token’s owner, scopes and expiry before issuing it. Its value is visible once. Leaving the token section clears the reveal. The access review applies only security settings. Changing tabs while editing an account requires a discard decision.
- **SPL Library** opens saved searches with their detail view. **All knowledge** returns to the full Knowledge Base. Use **Manage Knowledge Base** for indexing, installation and document import.

The [authoring components](../src/discovery_four/authoring.jsx) and [styles](../src/discovery_four/authoring.css) share section navigation, record filtering and confirmation dialogs. The host supplies the selected scope, drafts, validation and actions. [Browser workflows](../tools/four_workflows.mjs) exercise writes only on the disposable servers started by the dashboards, workbench and settings profile suites.

The shared [presentation components](../src/discovery_four/surfaces.jsx) receive state and actions from their caller. ReportSections takes a parsed report and needs no network access. The [interaction components](../src/discovery_four/interactions.jsx) include the view switcher, scope summary and keyboard focus handling for custom dialogs. PackageList receives a workspace-aware request function and only reads when opened. The [surface styles](../src/discovery_four/surfaces.css) use the 4.0 root and component classes. The [sign-in styles](../src/discovery_four/auth.css) are applied before the main application loads when the request selects 4.0. The layouts share service handlers, authorization and built assets.

The preview uses three synthetic discoveries and one saved synthetic summary. Model calls, live searches, changes to Splunk, provider setup and dashboard creation remain off. Report questions use the existing saved-report engine. Goal planning uses local starter questions. Preview goals, preferences and Chat settings are disposable. Chat history uses the existing browser storage rules. The independent synthetic handoff is a local demonstration, accessible to anyone with the file and preview. It is not an authenticated sharing mechanism. Private reports keep the existing protected export path.

### Checking a finding before sharing

- Check the AI status and open Incognito for the data path. The offline preview disables provider setup and live queries. In a configured installation, a model may receive earlier messages and relevant evidence. Incognito can miss names in free text. It leaves stored history intact and Splunk receives real search terms.
- An archived definition shows what that revision contained. Cite a dated binding to establish which revision was active. To say an earlier analyst used it, look for their source reference or an audit record. If either link is missing, state which one is unknown.
- Check the journal status in **Preview handoff**. Save decision edits separately if the next shift should find them in the journal. After requesting a download, use the suggested filename to verify the file in the browser. Review the contents before sharing.

### Saving decisions

- Save explicitly before changing reports, index or connection, refreshing or reloading. Unsaved edits are temporary. Opening the same decision in **Decisions** resumes its unsaved draft. When an in-app change would replace that draft, choose **Return to draft** to review or save it, **Cancel** to stay where you are, or **Discard and continue**. Reopened checks name their saved revision. Only new attempts count toward rechecks after reopening. The journal lists the latest action for each report pair and index and retains earlier versions. Independent handoff links skip the journal. Notes are excluded from Chat, report generation and Knowledge Base ingestion.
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

The workflow comparison uses 3.9.0 with the header fix at `bdc46bd`. A bridge means the existing handler or classic screen remains available. It does not count as a qualified 4.0 replacement. See the [workflow sign-off](P7_PARITY.md) for the tested scope at `a068285`. The [handoff exception](P7_PARITY.md#handoff-exception) records the limit on verifying analyst-authored prose. No decision was reversed.

- [x] Briefing, overview, historical report pair, active membership, known volumes, missing evidence, a single report and empty states.
- [x] Findings, discovery sessions and worker progress, reconnect, cancellation, Report Library, artifacts, exports and runbooks.
- [x] [Approved exception for analyst prose](P7_PARITY.md#handoff-exception) · Investigate, object and definition comparisons, index consumers, dependency map, guided checks, evidence links and shift handoffs.
- [x] Chat in context and full page, follow-ups, editable scope and reset, historical citations, goals, saved conversations, streaming, provider selection and tuning.
- [x] SPL cards, bounded time picker, run, expand, charts, timestamps, copy, native Splunk and library actions.
- [x] Summaries, recommendations, admin tasks, query verification, infographic and reproducible developer examples.
- [x] Knowledge Base, profile, source opt-in, local packs, history, reindexing, SPL Library and connection isolation.
- [x] Capabilities, modules, freshness recovery, Companion, M-26-14, per-task readiness and optional removal.
- [x] Constellation from chat and reports, inspection, reviewed outline and SPL, recovery, private draft editing and separate copies.
- [x] Profile load/save/switch, connection diagnostics, troubleshooting, credentials, local and OIDC access, role enforcement, external MCP and RAG APIs.
- [x] Incognito, required masking, export preview, offline examples, help, four themes, responsive navigation, keyboard and screen-reader use.
- [x] Windows and Unix installation, frontend sync, persisted state, startup and rollback.

## Acceptance gates for RC1

The [3.9 recovery rehearsal and privacy checks](QUALIFICATION_4_0.md#39-recovery-and-access-controls) record results for specific development builds. Keep the installation on 8003 separate. The optional 8004 development initializer omits private histories and cannot replace a [full backup](QUALIFICATION_4_0.md#preserve-the-runtime).

The [P7 register](QUALIFICATION_4_0.md) separates the initial analyst exercise, [blind shift transfers](QUALIFICATION_4_0.md#blind-shift-transfers) and subsequent controls. Both shifts independently reached the ten decisions, including five justified actions. Qualification remains open. A correct decision alone cannot establish that every supporting fact was present.

1. Complete the register with linked tests or explicit approved exceptions. No unresolved critical/high defects, data loss, unauthorized operations, silent report substitution, cross-scope leakage, false proof of removal, incorrect zero or unsafe handoff acceptance.
2. Repeat the matched 36-decision benchmark on the app with 36 defensible decisions and all 96 required citations. Verify the facts behind each decision independently. Track 134 logical record reads as an efficiency target only. Exceeding it does not block release. Keep all records accessible. Report transport requests, payload, retrieval actions and receiving reads separately. Blind unseen cases must cover changed coverage, missing definitions, version reuse, pagination, contradictory corrections and wrong-scope receipts. Freeze their rubric before testing. Measure independent reproduction, challenges and time to the field against 3.9.
3. Compare both model routes on identical questions, including failures and recovery. Record correctness, required citations, calls, input/output tokens and latency per successful investigation. Keep saved evidence, model inference and live results distinguishable. Qualify each enabled tool against native Splunk on both labs, including graceful absence and lost replies. No duplicate job or dashboard creation.
4. Prove workspace isolation across users, tabs, profile changes, history and exports. Verify Incognito and offline defaults, redaction, access revocation, safe rendering and provider boundaries. Pass CI, accessibility and platform checks from a clean tree.
5. Test backup, upgrade from 3.9.0, rollback and re-upgrade on isolated copies. Compare connections, role assignments, reports, knowledge assets, saved SPL windows, goals and histories by identity and content. Verify the 4.0 journal survives rollback and all decision revisions reopen on 4.0. Document what 3.9 cannot read and any restore-only path. Keep both backups intact until readback succeeds.
6. Deliver signed-off release notes, local examples, licenses, checksums, install and recovery instructions, packaging logs and residual risks alongside the exact candidate. RC qualification does not authorize a production upgrade or publication.
