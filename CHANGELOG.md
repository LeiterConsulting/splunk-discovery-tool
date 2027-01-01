# Changelog

All notable changes to the Splunk Discovery Tool will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Planned
- Iterative summarization with quality checks.

## [4.1.0-p5] - Local review

- Recognize the counted, untruncated metadata responses from Splunk MCP for installed applications and platform information. Keep incomplete observations separate from verified differences.
- Explain when an unconfirmed report prevents comparison. Existing reports retain their original evidence.

## [4.1.0-p4] - Local review

- Follow dependencies in both directions from an app, dashboard or other view, saved search, macro or alert candidate. Inspect the original records and ask Chat about the selected object.
- Separate saved bindings and alert settings from inferred local names. Stop at ambiguous targets, incomplete inventories and unverified cross-app execution contexts.

## [4.1.0-p3] - Local review

- Compare installed apps, Splunk and app versions, dashboards and other views, saved searches, macros and alert candidates in **What changed?**. Switch to **Index activity** to continue an index investigation.
- Read both source records for a changed field. Inspect coverage gaps, incomplete bindings and one-sided observations separately. A missing record alone cannot establish removal.
- Ask Chat about the selected pair or open its engineering brief. The comparison uses saved evidence locally.

## [4.1.0-p2] - Local review

- Explore a saved Splunk environment from the first report. Expand facts to inspect the supporting fields and review collection gaps before acting.
- Look up installed apps, versions and matching object namespaces. Verify view bindings, distinguish direct and inferred references and find definitions that need review.
- Open a dated engineering brief or draft a question in Chat for that same report. Compare index activity under **What changed?** when a second report is available.

## [4.1.0-p1] - Local review

- Ask Chat about installed apps, versions and object counts. Check the saved fields and inspection limits behind each answer.
- Read source counts, caller scope, lower bounds and definition coverage in the report. New inventories recognize KV Store collection names.
- Rebuild the local Knowledge Base from structured report passages. See [review and recovery](docs/QUALIFICATION_4_1.md).
- Try three offline examples covering dashboard dependencies, partial search results and a four-panel handoff. Each includes reusable Python.

## [4.0.0] - 2026-12-31

Changes since [3.9.0]. See the [installation and recovery guide](docs/RELEASE_4_0_0.md) and [qualification results](docs/P7_PARITY.md). The handoff reader checks citations. Analysts must verify that the cited records support their statements.

### Upgrading to 4.x
- **The upgrade from 3.x is not fully reversible.** Back up the complete stopped 3.x installation before upgrading. Keep a separate 4.x backup, including the data and key, before any rollback. In the 3.9.0 rehearsal the decision journal survived, but 3.9 could neither display nor edit 4.x decisions. A pre-upgrade restore excludes later work. Follow the [backup and recovery procedure](docs/QUALIFICATION_4_0.md#preserve-the-runtime).

### Added
- [Briefing](docs/DISCOVERY_4.md#walk-through-a-live-investigation) compares index activity across two saved runs. Inspect the underlying records, trace possible consumers and recheck eligible windows in Splunk. [Save a decision](docs/DISCOVERY_4.md#saving-decisions) and keep its earlier revisions when you amend it.
- **Collect without AI** runs discovery through the active MCP connection with local rules. **Check MCP tools** checks the catalog and caller without running an event search.
- The [evidence reader](docs/REPORT_PRODUCTS_4.md#read-the-sources-together) groups saved records by question. Check scope, timing and inspection limits, then cite a provisional finding and unresolved questions in a [shift handoff](docs/DISCOVERY_4.md#prepare-a-shift-handoff). These drafts clear on reload.
- [Tailor summary](docs/REPORT_PRODUCTS_4.md#define-a-summary-for-a-reader) builds a brief locally from selected report fields. Model interpretation is optional. Viewing an existing summary starts no generation.

### Changed
- Pin Chat beside the current page and follow evidence without losing your place. Browser Back and Forward preserve the saved summary entry. Report identity checks on Windows use consistent file metadata when reopening a saved report.
- Standard launchers open the [4.0 layout](docs/DISCOVERY_4.md#using-the-40-layout). Appearance offers Light, Dark, Neo, System and a switch to the classic interface. Missing window bounds stay visible on narrow screens. Keyboard users can skip navigation and dismiss the mobile menu or report picker with Escape.
- Briefing shows measured zeros and unknown counts separately. Compare the share of indexes reporting events with the selected index's event volume.
- In **Dashboards**, check authoring for the active connection and review recent requests. Edit the brief, source and panels separately before submitting a plan to Constellation.
- [M-26-14 Evidence Advisor](docs/M-26-14/README.md) is an optional, removable local plugin with eight investigations, exact-window rechecks and private worksheets. Upgrading a built-in Advisor requires explicit installation and activation. Verified plugin installations and worksheet identities are retained across a 3.9 rollback and re-upgrade. [Companion 0.5.0](discovery-companion/README.md#companion-for-discovery-4) adds a separately enabled evidence tool.
- [New installations](docs/DISCOVERY_4.md#startup-and-recovery) bind to loopback. Startup stops on an unreadable or incomplete configuration. Installers check that a saved process ID belongs to this installation before stopping it. Uninstall preserves private settings, keys, accounts, plugin data and reports.
- The frontend check now covers local scripts, styles, fonts and third-party notices. A tab that closes during the initial status update releases its subscription. With sign-in enabled, the debug stream requires an administrator session.

## [4.0.0-RC1] - Release candidate

The [evaluation build](docs/RELEASE_4_0_0_RC1.md) introduced the 4.0 workflows described above. The final build updates version labels and documentation. The browser test now waits for the selected workspace to finish loading.

## [3.9.0] - 2026-12-20

### Added
- Ask Chat what it can do on the active connection. Administrators can compare two Splunk profiles without activating another connection or sharing data between them.
- See dashboard availability separately from the local feature count. Try the [MIT example](examples/README.md#compare-two-splunk-connections-offline) with two synthetic profiles.
- Compare reports shows which activity windows can be replayed before you expand an index.

## [3.8.0] - 2026-12-20

### Added
- Check one index from Compare reports. Replay the exact recorded windows or request a new count for the last 24 hours. A difference or unconfirmed count stops the replay.
- [Measure only what the evidence supports](docs/QUALIFICATION_3_8.md). Discovery skips event analytics for complete metric-only inventories and withholds seven-day trends when the daily series is incomplete.
- Compare reports explains overlapping windows, separates report times from UTC search bounds and supports exact index-name filtering.

## [3.7.0] - 2026-12-20

### Added
- [Compare reports](docs/INVESTIGATE.md#compare-index-activity) shows activity for the same indexes on both sides, alongside all checked indexes, 24-hour volume and coverage differences. Inspect changes by name, open either report or continue in Chat.
- Historical Chat can now compare the positive event counts recorded in older, untyped ledgers. Missing types, missing checks and measured zeros remain distinct.
- [Verify saved fields](docs/QUALIFICATION_3_7.md) inline and rank event count differences. The subtotal includes only indexes reporting positive counts in both runs.

## [3.6.0] - 2026-12-20

Show How It Works pairs synthetic investigations with reusable source examples.
See the [verification results](docs/PUBLICATION_REVIEW_3_6.md) and the
[upgrade and rollback procedure](docs/QUALIFICATION_3_6.md#upgrading-and-rolling-back).

### Added
- The [offline kit](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/download/v3.6.0/discovery-examples-3.6.0.zip) includes the walkthrough, fixtures, example code, tests and MIT license. It runs independently of Discovery.
- A [read-only rollback check](docs/QUALIFICATION_3_6.md#before-downgrading-saved-spl) flags repeated SPL before switching back to 3.5.0. Editing the same query with different time windows on that older version can overwrite a saved window.
- [Twelve reusable examples](examples/recipes/README.md) cover Splunk MCP tool discovery, bounded search, evidence, modules, privacy and a Constellation preview. Export the offline MIT kit with its fixtures, tests and a five-minute alert exercise.
- Investigation sample batches pair readable UTC event and index times with the original Unix seconds. **Copy CSV** preserves the original data.
- **Show How It Works** compares investigation checks side by side, highlights changes and keeps evidence controls in place. Copy a link or a synthetic [shift handoff](docs/SHIFT_CHANGE_EXERCISE.md) to the selected check.
- [Run now](docs/INVESTIGATE.md#run-an-spl-card) runs a bounded, read-only search on the active MCP connection. The card flips to the result and suggests a compatible view. Expanding, sorting, filtering and paging reuse the same result.
- Chat recognizes conversational dashboard requests, explains how to use Constellation on the selected connection and offers four editable panel searches when dashboard creation is unavailable.
- Overview offers **Resume investigation** and **Resume chat** for the active workspace. Index pickers show matching choices and confirm the selected index.
- **Show How It Works** supports keyboard navigation across the map, time windows, evidence checks and dashboard panels.
- **Investigate → Environment** separates potential consumers, supporting definitions, alert listings and coverage gaps. Choose an index to filter paths, enabled states, ownership and recorded runs. The [offline exercise](examples/fixtures/potential-impact/) includes a missing owner and an uninspected view.
- **Show How It Works → Investigate** adds three reusable offline exercises. Compare a ranked list with an explicit index search, explain a changing count over fixed bounds and check an hourly gap behind a positive daily total.
- **Copy for handoff** previews an index investigation for the next shift. It keeps the original UTC bounds, observations, SPL and coverage limits together. Masking is on by default. Optional operator notes stay out of chat history, and Incognito excludes real names and Splunk Web links.
- **Check another index** runs a direct event count beside a new Chat index ranking. The count, original ranking membership and Splunk Web link use the same workspace and fixed UTC interval.
- [Show How It Works](examples/README.md) introduces a reusable offline example format and synthetic web traffic fixtures. A standalone Python walkthrough checks report references, grouped search results and four dashboard panel values.
- Open the interactive walkthrough from Overview, Discovery, Investigate or a dashboard plan. Its [portable HTML page](src/static/show-how-it-works.html) also works directly from disk, with an interactive dependency map, per-service event breakdowns and a dashboard preview.
- Investigate includes twelve offline experiments with grouping, rates, time buckets and capped results. Live Chat search details show the actual MCP tool and recognized time and limit arguments, with warnings for incomplete results.

### Fixed
- Chat tracks manual SPL runs and inventory checks per draft, separate from recorded searches. It shows when a result was observed and warns that reload clears temporary results and status.
- SPL charts and tables use the same UTC timestamps. Filter by the chart minute, sort by time and expand a timestamp to inspect the original Splunk value.
- SPL cards can run a bounded `dbinspect` size summary by index. An all-index summary offers a separate **Check total index sizes** action for current storage. Unsupported pipelines explain the limitation before you try to run them.
- SPL cards prefill the time picker using the search, its recorded range, the originating question or a panel description. All-time suggestions use a clearly labeled, bounded window. Relative starts such as `earliest=-1h` work without an explicit `latest=now`. The card flags duplicate time ranges before execution.
- Asking which indexes had events in a specified window retrieves ranked counts. Investigate restores the selected impact filters in the same tab. Handoff previews flag operator notes changed by masking before anyone copies them.
- Chat and Settings stay in place while the account controls load. Overview checks account access and Incognito first, then offers the available resume shortcuts.
- Masked shift handoffs keep the coverage warning and SPL instructions intact when an ordinary word also appears in the list of private host names.
- Configured MCP connections skip the welcome screen. The reply and chat sidebar show chart counts before opening a preview and after reloading.
- Inventory searches distinguish original UTC bounds from rolling reruns. Paired counts share an end time. Splunk Web links respect locale and reverse proxy paths.
- Dashboard availability follows the selected connection. Investigate restores committed filters for the same report in the current tab. Ranked chart previews disclose omitted categories.
- Chat preserves search scope across Splunk Web, chart details and saved SPL. Dashboard suggestions use the corresponding rolling duration. Search links use the signed-in connection. Baselines distinguish a measured zero from missing or incomplete results.
- Search evidence and coverage warnings survive reloads. Chat withholds dashboard suggestions when a result is capped, incomplete, empty or unconfirmed. Selecting a chart point now opens its source actions safely.

## [3.5.0] - 2026-12-19

Discovery 3.5.0 brings the 3.2–3.5 review builds together in one release. Start with a saved report, trace which searches and dashboards depend on an index, then compare a second report to see what changed.

### What's new

- **Chat with report history.** Choose **Ask in Chat** or use the **Source** picker. Compare two reports from one connection and open the citations for both. Saved answers distinguish changes in measured activity from differences in what Discovery could inspect.
- **Investigate dependencies.** Follow direct and inferred references, review application coverage and keep a private evidence timeline. [Quiet index consumers](docs/examples/quiet-index-consumers.json) and [Index change review](docs/INVESTIGATE.md#review-an-index-before-a-change) help identify what to check before a change.
- **Build local modules.** [Edit a draft](docs/INVESTIGATE.md#author-a-local-copy) with searchable blocks, compatible inputs, result titles and recommendations. Test and publish it in each workspace. Filter and page through each result list independently.
- **Review dashboard plans.** Chat and Report can suggest a four-panel layout from inspected data. Check the outline before creating a private dashboard and [open its editable draft in Constellation](docs/SPLUNK_DASHBOARDS.md#reopen-a-dashboard-or-recover-a-link).
- **Search older evidence.** Each connection's Knowledge Base follows eligible Report Library files beyond the old import limit. The previous index stays available during a rebuild.

### Evidence and compatibility

[Discovery Companion 0.4.6](discovery-companion/README.md) resolves visible dashboard searches in the caller's app and inspects supported Studio SPL2 sources. Discovery normalizes alert candidates across MCP versions, distinguishes event counts from metric points and attributes lookup files to their native apps. [Object comparisons](docs/INVESTIGATE.md#compare-object-evidence) flag incomplete coverage. Missing references alone cannot establish that an index is safe to retire.

### Install or upgrade

1. Download `splunk-discovery-tool-3.5.0.zip` and verify it against `SHA256SUMS`. Before upgrading, [back up your settings, encryption key, accounts and output](docs/QUALIFICATION_3_5.md#upgrading-and-rolling-back). Completed Knowledge Base rebuilds remain readable on rollback to 3.1.0.
2. For the optional Splunk app, verify and install `discovery_companion_lab-0.4.6.tgz`. Follow [Companion setup](discovery-companion/README.md#install-or-upgrade). Use `-registration.json` for Index Freshness and `-dependencies.json` for the separately enabled read-only dependency tool. Constellation is independent.
3. Run fresh discovery reports to use the new evidence. Earlier reports remain readable. [Verification results](docs/PUBLICATION_REVIEW_3_5.md) cover two labs and macOS installer tests. Companion qualification covers a single search head with local indexes. Search head clusters and Splunk Cloud remain unverified.

## [3.4.0] - Local review

Suggest dashboard plans from grouped reports and plotted chat results. Review a four-panel outline derived from inspected metadata and recheck explicit field bindings before Create.

## [3.3.0] - Local review

Save private evidence timelines, follow changes in quiet indexes, review scoped Knowledge Base references and prepare an unsent chat question.

## [3.2.0] - Local review

Investigate shows static dependencies, application data coverage and index activity across the last twelve saved discovery runs on the selected connection.

## [3.1.0] - 2026-12-17

### Added
- Optional [Index Freshness](docs/INDEX_FRESHNESS.md) checks one approved local event index over 1, 6 or 24 hours. Review the native job, owner, bounds and verified aggregate. A completed empty window leaves freshness unknown.
- [Discovery Companion 0.4.0](discovery-companion/README.md) provides five caller-bound MCP tools, a read-only operator page, an installation check and explicit setup commands. The portable archive ships with access off. Constellation remains independent.
- Encrypted recovery handles allow checking the original request after reloading or restarting Discovery. The ten-minute recovery window depends on the native job remaining available. No automatic resubmission.
- **Settings → Connections → Check capabilities** checks one saved MCP profile without loading it. Inspect verified TLS, the token user, available Discovery tools, Companion access and Constellation support. No job or dashboard is created.

### Fixed
- Incognito now rejects unsafe model inputs, omits structured raw event fields, redacts credentials and limits reply restoration to authorized substitutions. Preview and export follow the selected workspace. Administrator locks update across tabs and unreadable policies block protected calls. [Coverage and limits](docs/INCOGNITO_MODE.md#phase-4-review).
- Troubleshoot recognizes the additional SSL record layer error spelling.

### Upgrading from 3.0.0
- Back up the encrypted configuration, key and output folder, update Discovery and restart the installer. Existing settings are preserved. Both external Splunk apps are optional.
- For Index Freshness, follow the [operator guide](discovery-companion/README.md) to install the archive and configure verified local management TLS. An older lab install needs this step too. Install and enable Index Freshness under Capabilities in Discovery.

## [3.0.0] - 2026-11-23

Splunk Discovery Tool 3.0.0 ties the workspace to the active Splunk MCP connection and adds optional dashboard authoring from chat and reports through Constellation.

### Upgrading from 2.3.0

- Pull the new source in your install folder and run `./install.sh --restart` on macOS or Linux, or `.\install.ps1 -Restart` on Windows. Back up the encrypted configuration, its key, and `output/` as part of the upgrade.
- In **Settings > Connections**, use **Load** to switch to a saved MCP profile. **Save Settings** applies MCP edits to the loaded profile. When saving another profile, choose **Use this connection for my account after saving** to select it immediately.
- Prior Discovery artifacts stay in their existing directories. A workspace for a newly selected endpoint or profile may start with an empty Report Library. Run Discovery there to build its reports and Knowledge Base.
- Dashboard creation is optional. Install [Constellation 1.1.0](https://github.com/LeiterConsulting/constellation/releases/tag/v1.1.0) on each Splunk server where you want to create dashboards. Follow the [Splunk Dashboards guide](docs/SPLUNK_DASHBOARDS.md) to register the tools and configure authoring.

### Added

- Draft a dashboard from the current chat or a Discovery report. Review the source, time range, and ordered panel outline before Create. Discovery checks explicit panel counts and keeps the requested outline on one page when it fits.
- On connections that offer source inspection, view a bounded sample's coverage and observed fields. Discovery passes the inspected SPL unchanged through Create and asks for a fresh inspection after a source or time-range edit. **Suggest panels** offers a reviewable revision from observed fields.
- Constellation creates a private Dashboard Studio view and editable draft as the authenticated Splunk user. Discovery follows the receipt, offers specific recovery actions when available, and gives links to both artifacts. **Check Status** checks the original request when Splunk cannot confirm a save.
- The Capabilities tab checks dashboard support and authoring on the active connection. Admins can check each saved connection and configure its verified Splunk Web address.

### Changed

- The active MCP connection selects the Report Library, Discovery evidence, Knowledge Base, environment memory, and chat context. The header and libraries identify the profile and server. Profile switches refresh the active workspace automatically.
- With sign-in enabled, admins manage optional capabilities. Admins and analysts can create dashboards through their assigned MCP connection when Constellation authorizes that Splunk identity.
- A dashboard plan uses scoped Knowledge Base passages when **Search the Knowledge Base** is on. Discovery's bundled dashboard design guidance informs the first plan and panel revisions.

### Fixed

- Loading, editing, and saving a named MCP profile keep the settings editor, active server badge, and workspace in sync. Saving account-scoped MCP edits keeps the shared default on its own profile.
- The Report Library refreshes when a worker completes through a polled status update.
- Dashboard planning uses the visible chat before server conversation history is available. It retries incomplete outlines and gives a specific recovery path for source, panel, provider, and save-status issues when Constellation reports them.

## [2.3.0] - 2026-11-20

Version 2.3.0 remembers the indexes, sourcetypes, and hosts of each Splunk environment, shows what changed on Overview, and gives chat a short summary of what the app already knows about the environment.

### ⬆️ Upgrading from 2.2.3
- Run the installer again from the install folder (`./install.sh --restart` or `.\install.ps1 -Restart`). Settings, keys, and `output/` in the install folder are kept
- The environment record is built the first time Overview, chat, or the API reads it, starting from the last two discovery runs in `output/`. If there are none, run discovery once, and run it again later to see changes
- Scheduled checks are off until an admin turns on **Run Scheduled Checks** in **Settings > Connections > Environment Memory**. Scheduled checks and **Check Now** need the MCP URL and token
- Records are kept in `output/environment_memory/` for the Global scope and in `output/scopes/<scope>/environment_memory/` for each MCP connection scope. Back them up with the rest of `output/`

### Added
- **What changed** on Overview: the app keeps a record of the indexes, sourcetypes, and hosts it has seen in each Splunk environment and lists what changed. **New** is something seen for the first time, **Went quiet** has sent no events for 24 hours (by default), **Back** sends events again, **Volume shift** has 24-hour event counts up or down by more than half, and **Gone** is an index that discovery no longer lists. Filter by type, select **Ask in Chat** to start a focused question about a change, and, as an admin, select **Check Now** to look for changes between discovery runs. The count comparison of two runs is still there under **Compare two runs by counts**
- The record learns from each discovery run, from the rows that chat searches return, and from an optional scheduled check (two light `tstats` searches over the last 24 hours). A new record starts from the last two discovery runs, so changes show at once. Chat keeps only names that are in Splunk's results, never the question, and it can add New items but never mark anything quiet. A kind reports changes only after a discovery run or check has covered it in full, so the first run records what exists without calling all of it new
- Chat instructions get a **Known environment** section: the busiest indexes, sourcetypes, and hosts, what is quiet now, and changes in the last 7 days, with a note to run a search before relying on the counts. In incognito mode, its names are replaced with stand-ins like the rest of the request, and the section is left out when they cannot be
- **Settings > Connections > Environment Memory** (admins): **Learn from Chat Searches** (on), **Run Scheduled Checks** (off; every 6 hours when on), **Quiet After** (24 hours), and **Clear Record**. These settings save on their own
- Everyone who uses a connection shares its record. With sign-in on, each MCP connection scope keeps its own record in its discovery folder, signed-in users read the record of the scope they search, and only admins can check now, clear the record, or change the settings. The record is never added to the Knowledge Base
- API: `GET /api/environment-memory` and `GET /api/environment-memory/changes`, plus the admin routes `POST /api/environment-memory/check`, `POST /api/environment-memory/clear`, and `GET` and `POST /api/environment-memory/settings`
- Regression suites: `tests/test_environment_memory.py` and `tools/test_environment_memory_browser.mjs` (`npm run test:environment-memory-browser`, also run in CI)

### Fixed
- **Ask a focused follow-up**, the suggestion shown when an answer had no other next step, sent its own instruction ("Ask a focused plain-language question about one index, host, or sourcetype for deeper analysis.") to chat as your question. It is gone. When chat has no other suggestion, it now offers **Investigate unusual events** for the index the chat last named or the busiest index the app knows, and otherwise offers nothing
- **Chat answered without running the search it described** when the model wrote "I'll compare event counts by hour" or "I wasn't able to run the Splunk search" instead of the search. Chat now asks the model for the search after replies that promise to compare, chart, or plot data, and after replies that say it could not, was unable to, or wasn't able to run a search

## [2.2.3] - 2026-11-20

Version 2.2.3 has chat run the search after an OpenAI model answers with only a short note about it, and lists failed requests in What the AI saw.

### ⬆️ Upgrading from 2.2.2
- Run the installer again from the install folder (`./install.sh --restart` or `.\install.ps1 -Restart`). Settings, keys, and `output/` in the install folder are kept

### Fixed
- **Chat said "The search described above did not run"** after an OpenAI model such as `gpt-6-luna` answered with only a short note like "I'll check event counts by index." The app asked again for the search, but it sent the note back labeled as `commentary`, which made the model return an empty reply about one time in four. The note now goes back without the label, and the search runs
- **What the AI saw** left out requests that failed, such as those empty replies, even though their masked text had been sent. Failed requests are now listed with their error, with anything shaped like a key or token hidden

## [2.2.2] - 2026-11-20

Version 2.2.2 keeps each user's chat scratchpad private and has chat answer from the discovery reports of the environment the user searches.

### ⬆️ Upgrading from 2.2.1
- Run the installer again from the install folder (`./install.sh --restart` or `.\install.ps1 -Restart`). Settings, keys, and `output/` in the install folder are kept
- The Knowledge Base rebuilds its index at its first search after the upgrade, to remove chat scratchpads that earlier versions indexed. That first search takes longer
- Scratchpads from earlier versions in `output/chat_memory/` have no owner. With sign-in off, each chat picks its scratchpad up again the next time it is used. With sign-in on, they are no longer read, and you can delete the folder

### Fixed
- **Chat scratchpads in the Knowledge Base**: each chat's scratchpad (recent questions and answers, and the indexes and hosts they named) was saved where the Knowledge Base indexed it, so one user's questions could appear as passages in anyone's chat answers and pushed reports out of the index. Scratchpads are now saved privately for each user under `output/chat_data/memory/`, never indexed, and an index that still holds them is rebuilt before its next search
- **Chat in the wrong environment**: with sign-in on and an MCP connection assigned, chat, goal planning, and the hints after each search described the global discovery reports instead of the reports of the connection the user searches. They now read the user's own discovery scope, and Knowledge Base passages from discovery reports come only from that scope
- Each chat answer keeps one copy of the chat settings, so changing settings or another user's question while an answer runs no longer changes its limits halfway through

## [2.2.1] - 2026-11-19

Version 2.2.1 fixes the AI model settings after a switch from another provider, such as Ollama, to OpenAI.

### ⬆️ Upgrading from 2.2.0
- Run the installer again from the install folder (`./install.sh --restart` or `.\install.ps1 -Restart`). Settings, keys, and `output/` in the install folder are kept
- Settings saved with 2.2.0 right after a switch to OpenAI can still point at the old provider's server. If Test Connection for OpenAI still fails after the upgrade, select **Load** on your saved OpenAI credential, or pick another provider and save, then pick OpenAI and save again

### Fixed
- **Test Connection & Auto-Configure** for OpenAI failed with "Unknown error" after the form was switched from another provider, such as Ollama. The test sent the OpenAI key to the other provider's endpoint. It now goes to OpenAI, and a failed test always shows its reason
- Save Settings kept the old provider's endpoint after a provider change, so the app kept calling the old server and Fetch Models listed its models. Changing the provider now clears the old endpoint, and the old key unless you enter a new one
- Test Connection and the max response length check use a saved key for a blank key field only when the provider and endpoint match, like Fetch Models. Fetch Models and Test Connection also remove a pasted `Bearer ` prefix and spaces from a typed key

## [2.2.0] - 2026-11-19

Version 2.2.0 adds incognito mode. When it is on, the AI model sees stand-ins such as `host_0012` instead of your host names, IP addresses, users, custom indexes, apps, and saved searches, and you still see the real names in the app. Admins can require it while a cloud AI model is in use, and anyone can download a chat or report with stand-ins to share.

### ⬆️ Upgrading from 2.1.1
- Run the installer again from the install folder (`./install.sh --restart` or `.\install.ps1 -Restart`). Settings, keys, and `output/` in the install folder are kept
- Incognito mode is off until a user turns it on or an admin changes the defaults on the Settings **Security** tab. Nothing changes for the AI model until then
- Incognito mode learns your names from discovery reports. Run discovery once before you rely on it, and add names discovery cannot find under **Always replace these terms**
- Names that are also ordinary words, such as an index named `web`, are replaced only where they appear as a value (for example `index=web`), not in sentences. Add one to **Always replace these terms** if the word itself is sensitive
- Incognito files are encrypted with a key derived from `.config.key`. Back up `.config.key` together with `output/`
- Summaries and other AI output made before 2.2.0, or while incognito mode was off, keep the real names they were made with

### Added
- **Incognito mode**: an **Incognito** button in the top bar turns it on or off for you, and explains why when it is locked. Each user has their own choice when sign-in is on. Before anything goes to the AI model, the app replaces hosts, IP addresses (keeping subnets together), users, custom indexes, apps that are not Splunk's own, saved searches, knowledge objects, KV store collections, roles, email addresses, domains, MAC addresses, GUIDs, Windows SIDs, and secrets with stand-ins, and puts the real names back in the reply. Splunk's own indexes, sourcetypes, fields, and apps stay visible
- Incognito mode covers chat (including Knowledge Base passages and search results), chat goals, discovery analysis, AI summaries, task verification, remediation steps, the M-26-14 AI Review, and summary infographics. Background jobs keep the state they started with
- **What the AI saw**: answers made in incognito mode have a button that shows how many stand-ins the AI model saw and the exact masked text of each request and reply. Only the person who asked can open it, and the newest 300 records are kept
- Requests stop, and nothing is sent, when a known name would remain after masking or the stand-in files cannot be used. Chat shows the reason in place of an answer
- **Incognito Mode settings** for admins on the Settings **Security** tab: require incognito mode while a cloud AI model is in use (the server enforces the lock), turn it on by default, list terms to always or never replace, preview what the AI model would get, and reset the stand-ins
- **Share with stand-ins**: a button in the chat header downloads the conversation with stand-ins, and **Export with Stand-ins** in the report viewer does the same for a text or JSON report. Copies use the same stand-ins as the AI model, work whether or not incognito mode is on, and are refused when a name would remain
- The stand-in mapping, choices, settings, and records are stored encrypted under `output/incognito/` and never leave the server
- [docs/INCOGNITO_MODE.md](docs/INCOGNITO_MODE.md) explains what is replaced, how requests are protected, and the limits
- The UI contrast browser check now audits the incognito popover, the What the AI saw panel and dialog, and the admin settings and preview in every theme, plus the Settings warning about a server that still runs old code

### Fixed
- The Settings warning that the server is still running the code it had before an update was hard to read in dark themes (dark text on a dark background). Its text is now light in dark themes

## [2.1.1] - 2026-11-19

Version 2.1.1 keeps the Knowledge Base index up to date. Discovery and AI summaries now update it after saving, so chat can search new reports without a manual Reindex.

### ⬆️ Upgrading from 2.1.0
- Run the installer again from the install folder (`./install.sh --restart` or `.\install.ps1 -Restart`). Settings, keys, and `output/` in the install folder are kept
- Reports saved before 2.1.1 are not indexed on their own. If the Knowledge Base shows Reindex needed after the upgrade, select Reindex once
- Automatic updates run only while the Knowledge Base capability is installed and turned on. The upgrade doesn't install or turn on anything

### Fixed
- Discovery didn't add its new reports to the Knowledge Base, so chat couldn't find them and the Knowledge Base showed Reindex needed after every run until someone selected Reindex. When the Knowledge Base is installed and turned on, discovery now updates its index after saving the reports and the report catalog, and the activity log says when the update starts. A saved AI summary updates the index again before the summary is reported complete
- If an automatic update fails, the reports and summary stay saved, and the discovery log, the discovery progress, or the summary shows a warning that says to select Reindex. Details go to the server log
- The Reindex needed notice now says that discovery reports and AI summaries update the index on their own, and that Reindex is for other file changes or to retry an update

## [2.1.0] - 2026-11-17

Version 2.1.0 reworks chat. It opens as a full page with formatted replies and a side column that follows the goal and the conversation, and it adds Copy, Markdown export, and Stop. The Goal Library list now fills its dialog.

### ⬆️ Upgrading from 2.0.2
- Run the installer again from the install folder (`./install.sh --restart` or `.\install.ps1 -Restart`). Settings, keys, and `output/` in the install folder are kept
- Chat now opens as a Chat tab. To use the window layout instead, select the window button in the chat header once; the app remembers your choice
- Saved chats and goals keep working

### Added
- Each chat reply has a Copy button, the chat header has a button that downloads the conversation as a Markdown file, and a Stop button replaces Send while an answer is coming in. Stopping an answer, or closing the page, also stops the work for that answer on the server

### Changed
- Chat opens as a full page in the Chat tab, and the conversation uses the full height of the page. On wide screens, a side column shows the goal, its questions, and a summary of the conversation. The window button still shows chat in a window, and the app remembers your choice
- Replies are formatted as Markdown, with headings, lists, tables, and code. The evidence, search, chart, and other extras under a reply are collapsed into one row of buttons, and only one opens at a time. Next steps appear as small buttons, and the message box grows as you type
- The suggested questions panel is replaced by "In this chat", which lists each question in the conversation. Click a question to jump to its answer, and use the shortcuts beside it to open its search or chart, copy the search, or open it in Splunk. Questions whose search didn't run are marked "Not run". "Data searched" shows the indexes, sourcetypes, and hosts the answers searched; click one to add it to the message box. In the window layout and on narrow screens, "Next questions for your goal" under the message box shows the goal's questions
- The Goal Library list now fills the height of the dialog and scrolls, with a scroll bar that stays visible

### Fixed
- Suggested next questions could be built from statements in the reply, or include Markdown symbols such as `**`
- Follow-up searches no longer filter on fields that hold more than one value, which produced broken SPL
- Charts no longer plot Splunk internal fields such as `_indextime` as numbers
- The time under your own chat messages was hard to read in the Neo theme
- The Discovery status card on the Overview tab repeated the finish time as a raw timestamp, such as `2026-11-16T16:35:18.203890`. It now says how many reports the run produced, and the formatted time stays in the Finished field

## [2.0.2] - 2026-11-17

Version 2.0.2 makes chat run the Splunk searches it says it will run, instead of answering with only a plan. GPT-6 models did this most often, `gpt-6-luna` most of all.

### ⬆️ Upgrading from 2.0.1
- Run the installer again from the install folder (`./install.sh --restart` or `.\install.ps1 -Restart`). Settings, keys, and `output/` in the install folder are kept
- Saved chats keep working. Earlier replies that only described a search are left out of what the AI model sees, so asking the question again runs the search

### Fixed
- Chat often answered with only a plan, such as "I’ll check recent events in `index=ping`...", and never ran the search, most often with GPT-6 models. The app now notices these replies even when they use a typographic apostrophe or verbs such as "inspect" or "look in", and when a reply wrongly says it can't run a live search. It then asks the model for the search, once more if the first reply comes back empty. If the search still doesn't run, the answer says so instead of ending on the plan
- GPT-5.4 and newer models label the note they write before a tool call as `commentary`. A reply that stops after that note now counts as a search that didn't run, and the app sends the note back with its `commentary` label when it asks for the search, as OpenAI recommends
- Earlier chat replies that only promised a search are no longer sent back to the AI model, because they taught it to answer the next question the same way
- Some GPT-6 replies repeated the same message twice, and chat showed both copies. Repeated messages now appear once
- The chat instructions now say that writing a TOOL_CALL runs the search, and that the model should not end on a plan, ask permission for a read-only search, or tell the user to run SPL it can run itself

## [2.0.1] - 2026-11-16

Version 2.0.1 fixes certificate verification errors when the app calls AI providers from networks whose CA is trusted only by the system certificate store, and adds support for OpenAI's GPT-6 models.

### ⬆️ Upgrading from 2.0.0
- Run the installer again from the install folder (`./install.sh --restart` or `.\install.ps1 -Restart`). The new version makes it update the Python packages; settings, keys, and `output/` in the install folder are kept
- Saved AI models keep their settings. GPT-6 models with auto-tune on use their own profiles right away; with auto-tune off, they keep the values you set

### Added
- Built-in profiles for OpenAI's GPT-6 models (Astra, Sol, Terra, and Luna) and GPT-5.6 models (Sol, Terra, and Luna), with their 1.05M-token context window, 128K output limit, and list prices. Fetch Models ranks them by capability, speed, and cost, and auto-tune uses their limits instead of GPT-5 limits. GPT generations newer than the built-in profiles (for example `gpt-7.1-luna`) use the closest GPT-6 tier, then the closest GPT-5 tier

### Fixed
- AI model listing, connection tests, hosted-provider generation, OpenAI image requests, and AI TLS diagnostics now share system and bundled public certificate trust. This fixes certificate verification failures when the required CA is trusted by Python's system store but absent from the bundled list. Explicit `SSL_CERT_FILE` and `SSL_CERT_DIR` settings remain authoritative; TLS verification stays enabled.
- GPT-6 models were sent to OpenAI as older chat models, with `temperature` and `max_tokens`. Every GPT-5 or newer model (including later point releases such as `gpt-6.1-terra`) now tries the Responses API first, runs as a reasoning model (except `-chat` models), leaves out `temperature`, and sends `max_completion_tokens` to Chat Completions
- GPT-5.6 and GPT-6 models don't accept the `minimal` reasoning effort, so the app sends `low` for them instead
- Fetch Models returned "API key required" when the API key field was blank for a saved model. Like Test Connection, it now uses the active model's saved key, but only for the same provider and endpoint
- Fetch Models no longer lists OpenAI's GPT Live models (`gpt-live-*`), and model ranking for every provider marks GPT Live and realtime models as not suitable for chat, since they aren't chat models

## [2.0.0] - 2026-11-13

Version 2.0.0 is the first release since 1.0.0. It turns the single discovery report into a workspace with tabs, grounds chat in live Splunk searches, and adds goals, a knowledge library with documentation for your Splunk versions, and optional sign-in. Version 1.1.0 was never released. The `v1.1.0` tag marks a development checkpoint from May 2026, and everything in it is part of this release.

### ⭐ Highlights
- **Workspace**: Overview, Findings, Discovery, Knowledge Base, and Capabilities tabs, plus tabs that enabled capabilities add (the M-26-14 Readiness Advisor adds an M-26-14 tab). Chat and the discovery summary open from the header and the Discovery tab
- **Chat grounded in Splunk**: the chat agent plans one search at a time against the live MCP tool catalog, shows the SPL and time range that ran, and does not treat empty results as proof
- **Chat goals**: set a goal, and the AI model breaks it into questions, tracks which ones your answers settle, and suggests what to ask next. The Goal Library keeps goals, tracked questions, and saved chats
- **Settings tuned to the model**: model profiles, ranking, and auto-tuning for hosted and local models; chat settings start from the model's tuning and show Auto or Custom
- **Knowledge library**: an environment profile from discovery, Splunk Security Content, Splunkbase records, and help.splunk.com documentation for your versions and installed apps, downloaded and searchable offline, with a coverage scorecard and library packs for servers without internet access
- **Knowledge Base** (optional capability): managed knowledge assets, the SPL Library, hybrid ranking, and a Reindex needed notice
- **Settings**: a Troubleshoot tab that explains why a connection or save fails, reliable saved MCP configurations and AI model credentials, and Light, Dark, Neo, and System themes under Appearance
- **Security**: optional local sign-in and OIDC, per-user MCP assignment, and scoped tokens for the read-only external RAG API and inbound MCP
- **Reliability and accessibility**: worker-backed discovery and summaries that survive restarts, WCAG AA contrast in every theme, and plain-language text, each checked in CI

### ⬆️ Upgrading from 1.0.0
- Python 3.11 or newer is required
- Run the installer again from the install folder (`./install.sh --restart` or `.\install.ps1 -Restart`). The new version makes it update the Python packages; settings, keys, and `output/` in the install folder are kept
- Saved settings load as they are. Settings that no longer exist (such as the removed chat retry and quality settings) are ignored
- Online knowledge library sources are off by default. An admin turns them on in Knowledge Base > Library health
- If the Knowledge Base shows Reindex needed after the upgrade, select Reindex. Report changes are never indexed on their own
- The Chat tab is gone (Chat opens from the header), and the theme picker moved to Settings > Appearance

### 🤖 Grounded Chat Agent, Reliable Discovery & LLM Auto-Tuning

#### Added
- **Model profiles, ranking, and auto-tuning** (`src/llm/model_profiles.py`, `src/llm/runtime_tuning.py`)
  - Builds a capability profile per model from endpoint metadata (Ollama `/api/tags` and `/api/show`; the `/models` extensions of vLLM, LM Studio, llama.cpp, OpenRouter, Groq, Mistral, Together; the Gemini model list), a curated hosted-model catalog, and open-weight size/family heuristics
  - Ranks models by balanced quality (45%), speed (30%), and cost (25%); `/api/llm/list-models` now returns `ranked`, `recommended`, and `recommended_model`
  - Auto-tune (on by default) derives the output budget, temperature, context window, request timeout, reasoning effort, and per-step chat budgets from the profile; newer GPT generations (for example `gpt-6.1-*`) map onto the closest catalog profile
  - `/api/llm/test-connection` probes with the tuned settings and returns recommended runtime settings with a short rationale
  - New LLM settings: `auto_tune`, `context_window`, `request_timeout`, `reasoning_effort` (also stored on saved credentials)
  - Settings UI: auto-tune toggle, recommended model, and optional context/timeout/reasoning overrides
- **Grounded chat agent helpers** (`src/chat_agent.py`): system prompts built from the live MCP tool catalog, normalized tool outcomes (`error` / `no_data` / `data`), evidence rendering within the tuned budget, and tool feedback that always shows the SPL and time range that ran
- **Chat mission**: a mission field in the chat panel (kept when chat history is cleared) is sent with each request, stored in chat memory, shapes the prompts, and adds a "Next step for the mission" follow-on (the chat panel now calls it the goal; see Chat Goals & Model-Tuned Chat Settings)
- **MCP argument adaptation** (`src/mcp_tool_args.py`): maps tool arguments onto each tool's advertised input schema (for example `index_name`, knowledge-object `type` enums) and parses JSON-RPC errors
- **SPL utilities** (`src/spl/spl_utils.py`): read-only safety checks, entity extraction, validation against discovered indexes/sourcetypes/hosts, index scoping, time bounds, and JSON extraction from LLM output
- **Discovery facts in chat**: when the request or mission names an index, sourcetype, source, or host, the plan hints include what discovery recorded about it (event totals, last event time, stale-data findings)
- Unit suites: `tests/test_chat_agent.py`, `tests/test_discovery_pipeline.py`, `tests/test_model_profiles.py`, `tests/test_spl_utils.py`

#### Changed
- **Chat tool loop**: one tool call per step; skips exact repeats and index-by-index sweeps after an empty result; asks once for the missing tool call when a model promises a search; recovers misspelled, unterminated, bare, backticked, or fenced tool-call JSON; stops on fatal MCP errors; returns tool results as user turns so providers keep them attached to the call
- **Unscoped searches**: chat searches that name no index run with `index=*` (Splunk otherwise searches only the role's default indexes), and the model is told that the index was added
- **Answer grounding**: prompts state that zero results are not proof of health or failure, that event totals and index sizes do not show recency, and that more searches should be offered rather than promised
- **Result analysis and follow-on actions**: aggregated results are ranked by their count column, Splunk internal fields (`_cd`, `_bkt`, `date_*`, `punct`, ...) are never used as pivots, index metadata without a latest-event time is flagged as totals-only, and failed searches offer a repair action
- **Discovery engine and v2 pipeline**: schema-aware knowledge-object discovery, per-step status for unsupported or failed steps, de-duplicated MCP calls, readable data-volume formatting, a discovery quality record, freshness computed from metadata timestamps, and one shared JSON-only analysis prompt for all providers that forbids invented entities
- **LLM health monitor**: response-time thresholds and timeouts follow the tuned runtime (local models are slower); slow but successful responses degrade the status instead of marking the endpoint unhealthy
- Chat memory writes are atomic and the latest report knowledge is memoized per report file set

#### Fixed
- Discovery patterns, recommendations, and use cases came back empty or from the wrong list when the model's JSON was truncated or wrapped; truncated arrays are now salvaged
- Source and host freshness read the MCP metadata tool's `*TimeIso` fields, which carry a `Z` suffix but were observed in the Splunk server's local time; epoch fields now take priority (sources in a UTC-5 environment were reported 5 hours staler than they were)
- "Top" values in result summaries and follow-on actions followed the row order instead of the counts
- Follow-on actions suggested filters on Splunk internal fields such as `_cd`
- Local models leaked chat-template tokens and a leading `assistant` role label into answers
- Saved-credential details in Settings are HTML-escaped
- The browser regression harness reports a missing Python interpreter instead of crashing, restores seeded output, and removes the export directory it created

### 🔐 Saved MCP Configurations & Credentials

#### Fixed
- Updating a saved MCP configuration without retyping its token stored the `***` mask as the token, so loading it later failed authentication; updating an LLM credential without retyping its key erased the key. A blank or masked secret now keeps the saved value, and a new configuration for the active server (or a new credential for the active provider and endpoint) reuses the active secret
- Profile names containing `'`, `/`, `#`, `?`, or `%` broke Test, Load, and Delete; the routes accept any name, and the Settings lists pass names through data attributes and encoded URLs
- "Save as New" after loading an MCP configuration opened a dialog with a locked, empty name field
- The save dialog previewed the active settings (old URL, "Token: Not set") instead of the values typed in the form
- Updating the active MCP configuration or LLM credential did not update the live connection, and the first MCP configuration saved on a fresh install was not made active
- Test Connection on the MCP form sent `***` as the bearer token after a configuration was loaded; it now uses the saved token, and testing a saved configuration with no token reports that instead of calling the server
- Save failures now report the reason and the config file path; config writes are atomic, and a config file that cannot be decrypted is kept as `config.encrypted.corrupted-<time>` instead of being overwritten with defaults
- On macOS a second server could bind `0.0.0.0:8003` while another listened on `127.0.0.1:8003`; startup now detects the local listener and moves to the next free port

#### Added
- Saved configurations without a token show a NO TOKEN badge, and saving over an existing name asks for confirmation
- Regression suites: `tests/test_settings_profiles.py` and `tools/test_settings_profiles_browser.mjs` (`npm run test:settings-profiles-browser`, also run in CI)

### 🩺 Settings Troubleshooting

#### Added
- **Troubleshoot tab in Settings** (`src/troubleshooting.py`, `POST /api/troubleshoot/mcp`, `POST /api/troubleshoot/llm`): checks an MCP configuration or AI provider credential without saving it and explains why it can't connect or can't be saved, in five stages: app and server, values entered, saving, network, and the server's response. Reports redact tokens and keys and can be copied as plain text
  - App and server: running code vs. the install folder, missing or outdated packages from `requirements.txt`, the Python environment, other copies of the app on nearby ports, and whether the signed-in account may save
  - Values entered: the save endpoint's own validation, URL mistakes (Splunk Web port, `http` on the management port, missing `/services/mcp`), pasted `Bearer ` prefixes and whitespace, JWT expiry, CA bundle files, and provider-specific key and endpoint checks
  - Saving: settings location vs. the install folder, folder permissions (including root-owned files and macOS protected folders), disk space, key/settings file mismatches, the last save error, and a test save to a temporary copy
  - Network: proxy, DNS, TCP, and TLS trust with certificate details and Splunk self-signed certificate advice
  - Response: MCP `tools/list` (redirects, 401/403/404/405, HTML pages, event streams, JSON-RPC errors, tool count) and AI provider errors classified into plain-language causes
- `GET /api/troubleshoot/server-status`: Settings shows a banner when the server runs older code than the install folder (for example after `git pull` without a restart), or when the server is too old to have the endpoint
  - The banner names the server's port (and, for admins, its folder and restart command), looks for other copies of the app on ports 8003-8023, links to an up-to-date copy, and explains that restarting a copy in another folder doesn't change the one answering
  - The troubleshooter's other-copies check reports each copy's version, process ID, and folder, with the command that stops the older ones
- `install.sh` and `install.ps1` list other copies of the app on its ports (process ID and folder) after starting and with `--status` / `-Status`, with one command to stop them and restart this copy
- Troubleshoot buttons next to Test Connection in the MCP and AI provider forms; failed saves and MCP tests offer to open the troubleshooter with the same values
- **CA Bundle File** field in the MCP form, saved with the configuration and used by Test Connection
- Regression suites: `tests/test_troubleshooting.py` and `tools/test_settings_troubleshoot_browser.mjs` (`npm run test:settings-troubleshoot-browser`, also run in CI); CI also checks `install.sh` and `install.ps1` syntax

#### Changed
- `install.sh` and `install.ps1` start the app from the install folder, reinstall Python packages when `requirements.txt` changes (also on restart), warn when the running service started before the code changed, and print the port the app actually uses
- Save errors that aren't JSON (proxy pages, crashes) show the HTTP status and the start of the response instead of "Unknown error"; a save that worked but couldn't refresh capabilities shows the warning
- Settings tabs keep the Connections forms mounted, so typed values and the saved lists survive switching tabs

#### Fixed
- Tokens and API keys pasted with a `Bearer ` prefix or surrounding whitespace were saved as-is and then rejected by the server
- A capability refresh error after a successful save turned the save into an HTTP 500
- `./install.sh` reported port 8003 even when the app had moved to another port, and launching it from another folder stored settings in that folder
- After installing again in a new folder, the out-of-date banner kept appearing on the old copy's port and told users to restart, which only restarted the new copy on a fallback port
- Saving an MCP configuration from the form dropped its CA bundle path, and Test Connection ignored the CA bundle and sent a request without the JSON-RPC `jsonrpc`/`id` fields that strict MCP servers require

### 🎨 Themes, Contrast & Stylesheet

#### Added
- **Neo theme** in Settings > Appearance, next to Light, Dark, and System, and saved like the others. It replaces the hidden Construct theme, which only lasted for one browser tab
- `tools/test_ui_contrast_browser.mjs` (`npm run test:ui-contrast-browser`, also run in CI): opens each workspace tab, the report viewer, the summary tabs, chat, chat settings, connection details, and each Settings tab in Light, Dark, Neo, and System (light and dark) against seeded discovery output. It fails when text or a placeholder falls below WCAG AA contrast, when text is smaller than 12px, or when a view can't be reached

#### Changed
- The stylesheet is built at `npm run build:frontend` time with Tailwind's JIT engine (`tailwind.config.cjs`) into `src/static/app.css`, which holds only the classes the app uses (75 KB instead of the 2.9 MB full Tailwind file)
- Colors come from per-theme CSS variables in the template, so each theme recolors every utility class. Light darkens gray helper text; Dark keeps the standard grays; Neo maps the palette to greens
- Layouts written with Tailwind arbitrary values (two-column grids, size limits, dialog stacking) now take effect; the full Tailwind file never included them
- Text that was 10-11px is now 12px, and uppercase labels use less letter-spacing
- Google Fonts are no longer loaded; Neo uses the system monospace font
- `build-manifest.json` records the Tailwind config and `app.css` hashes, so `tools/check_frontend_sync.py` reports a stale stylesheet

#### Fixed
- Text below 4.5:1 contrast: gray helper text and placeholders, the dark-theme Export link, translucent header buttons, the discovery log banner, and chat settings hints. A full pass found 36 failures in Light, 14 in Dark, and about 50 in Construct; every theme now has none

### ✍️ Plain Language & Text Fixes

#### Added
- `tests/test_ui_copy.py`: fails when the template contains the old product name, the Construct theme name, "(s)" plurals, doubled words, listed jargon, or dates formatted without `formatMissionDateTime()`
- The contrast browser check also reads the text of each view and fails on the old product name, raw session or ISO timestamps, "(s)" plurals, doubled words, `undefined` or `NaN`, and listed jargon. Report bodies and code blocks are skipped because they show saved data as written

#### Changed
- The app is called Splunk Discovery Tool everywhere: page title, header, welcome screen, sign-in page, troubleshooting report, docs, and installers
- Plain wording across Mission, Intelligence, Discovery, the Knowledge Base, Capabilities, the discovery summary, chat, and Settings. For example: discovery stages are Prepare, Survey the environment, Collect details, and so on; report styles are Direct, Evidence-led, and Executive; the welcome button is Get Started; Settings tabs are Connections, Users, Security, and Troubleshoot; the connection buttons are Add MCP Server and Add AI Model; Abort Summary is Stop Summary
- Capability names: M-26-14 Readiness Advisor, Quick Report Search, Knowledge Base, Splunk Search Links, Charts, and Report Packages, each with a one-line description of what it does
- Dates show as "May 22, 2026, 1:02 AM" instead of raw session IDs or ISO strings, and counts use the right singular or plural
- The AI summary prompt asks for a "Next Check" section instead of "Recursive Next Loop"; summaries saved with the old heading still show it
- With sign-in off, Settings says anyone can use the app instead of calling it demo mode
- Removed filler: the welcome screen's repeated "Welcome" label, a "Fun Facts" line, the capability "Stage" field, the "Available now" badge on every capability card, and unused summary and capability card code

#### Fixed
- The executive summary repeated its first paragraph
- The chat connection popover named a provider when no AI model was configured
- The empty MCP list told users to click "Save Current Config", a button that does not exist
- The Users and Security tabs in Settings both used the heading "Security & Access"
- The summary dialog showed the raw session ID as its subtitle, and category names such as "data quality" were lowercase
- Settings tab icons were read aloud as part of the tab names

### 🧭 Navigation & Page Layout

#### Added
- Capabilities can add their own workspace tab: `CapabilityWorkspace(id, label, description)` on a `CapabilityDefinition`, returned as `workspace` by `GET /api/capabilities`. The tab appears after the core tabs while the capability is installed and enabled, and its label comes from this metadata. The M-26-14 Readiness Advisor adds the M-26-14 tab this way
- A connection status button in the header (Connected, Setup incomplete, Status unavailable, or Not connected) that opens connection details
- The Discovery tab shows the progress of a running discovery, or Failed after a failed run
- Arrow keys, Home, and End move between tabs in the workspace tab bar, the runbook audience tabs, and the summary view tabs
- Settings > Appearance holds the theme choice and the welcome screen options. Changes there apply right away, so it has no Save Settings button

#### Changed
- The workspace tabs are Overview, Findings, Discovery, Knowledge Base, and Capabilities, followed by capability tabs. Mission is now Overview, Intelligence is now Findings, and Context is now Knowledge Base
- The header has two rows: the app name, connection status, Chat, sign-in, and Settings on top, then the tabs. Actions such as Refresh and the wording style sit on the page they affect
- Overview shows the discovery status, one row of six key numbers, the top three next steps, run comparison, the runbook, and report packages
- Findings shows the full next-step lists: coverage gaps for admins (with the matching risk mitigation as the next step), investigations for analysts, and business value for executives. The environment profile and key evidence follow, then patterns
- Overview and Findings read their next steps from the same lists, so the top three on Overview always match the start of the lists on Findings
- The runbook card on Overview shows a short description instead of repeating the next-step lists
- The Capabilities tab has a Refresh button instead of a second row of tabs
- The Runbook and Report Package cards put their buttons under the description, and the buttons wrap on narrow screens
- Abort Discovery is now Stop Discovery
- The README screenshots show the Overview and Findings tabs

#### Removed
- The Chat tab; Chat opens from the header
- The theme picker at the top of the workspace (now in Settings > Appearance)
- The Discovery steps tile in the environment profile, which showed the estimate made before the run
- Cards that repeated the same next steps: Mission's Admin tasks, Investigations, and Executive summary cards, and Intelligence's Top priorities, Coverage gaps, and Suggested investigations cards. Findings now lists each step once

### 📚 Knowledge Library & Coverage Scorecard

#### Added
- **Environment profile from discovery** (`src/discovery/environment_profile.py`): a new "Installed apps and add-ons" step lists apps through the MCP knowledge-object tool, or `| rest /services/apps/local` when that tool cannot. The v2 blueprint gains `environment_profile` with the Splunk version, the matching documentation version, the deployment type (Splunk Cloud Platform or Splunk Enterprise, with the reason), and the installed apps with built-in apps marked. A failed app listing does not lower the discovery reliability score
- **Knowledge library sources** (`src/knowledge_library/`), stored under `output/knowledge_library/` and kept out of the Knowledge Base index:
  - Splunk Security Content data sources (latest release of `splunk/security_content`): the sourcetypes each data source produces and the add-on that supports it
  - Splunkbase records for the installed apps: latest release, archived state, and Splunk Cloud Platform compatibility
  - help.splunk.com sitemaps: an index of documentation pages by product, manual, and version, so links point at the release you run
- **Documentation text for your environment** (`src/knowledge_library/docs.py`): the library downloads the help.splunk.com manuals that match the latest discovery. That is every manual for your platform version first, then the manuals of installed apps that have their own documentation (such as Enterprise Security, at the installed app's version), then the overview pages of installed supported add-ons, up to 8,000 pages. Pages are split into sections by heading and stored in a local SQLite index under `output/knowledge_library/docs/`. Searches use SQLite full-text search (FTS5) when the Python build includes it and a slower built-in search otherwise. Later refreshes download only manuals whose sitemap date changed or that are incomplete. Downloads are deliberately slow (two at a time with a pause between requests), stop after three refusals (HTTP 403 or 429), and keep the pages already saved
- Full add-on manuals live on docs.splunk.com, which blocks automated downloads, so they stay as links
- **Hybrid ranking** (`src/knowledge_library/ranking.py`): documentation results fuse full-text scores, title and heading matches, and hashed-vector similarity (reciprocal rank fusion). A passage that mentions a sourcetype, index, or app that both the question and the latest discovery name ranks higher. Knowledge Base passages fuse the hashed-vector ranking with BM25, so exact names and rare terms count. Scores scale with the share of question terms a passage matches, and each result says why it matched
- **Chat uses the documentation only when Search the Knowledge Base is on** in chat settings. Up to 3 passages that match at least half of the question's terms (the only term, for a one-word question) go into the prompt with their help.splunk.com links, and the chat's capability usage lists them
- Preview Chat Context shows matching documentation next to Knowledge Base passages, and shows documentation alone when the Knowledge Base is not installed
- Library health shows Splunk documentation: pages downloaded out of those planned, each manual group with every manual's download status (Downloaded, Not downloaded, Partly downloaded, Update available) and its help.splunk.com link, a Download documentation button for admins when online sources are on, and a search box for the downloaded pages. The scorecard adds a Searchable documentation dimension and gaps for documentation that is not downloaded, manuals not downloaded yet, and manuals that changed since the download
- Library packs carry the downloaded documentation text (`docs/library_docs.json`), checked page by page on import, so servers without internet access get searchable documentation too
- `POST /api/knowledge-library/search` searches the downloaded documentation the way chat does. `GET /api/knowledge-library/status` adds a `docs` section, and `POST /api/capabilities/rag/context/build` adds `details.library_matches`
- `POST /api/knowledge-library/refresh` accepts an optional `{"sources": [...]}` body. Download documentation sends `["docs"]`, and the server adds the help.splunk.com page list when it is not loaded yet (400 when no named source is valid). The status `docs.coverage.manuals` lists each planned manual with its status (up to 400)
- **Reindex needed notice**: the Knowledge Base Status card and the Capabilities overview show a Reindex needed notice, with Reindex as the main button, when the Knowledge Base was never indexed, when reports or other source files changed after the last index, or when the index uses an older format. The app never reindexes for report changes on its own. The app's runtime state and job files, chat memory, and imports (searches reindex imports first) do not count as changes. `GET /api/capabilities` adds `index_freshness` for `rag_chromadb`
- The Knowledge Base Status card lists Splunk documentation as a source chat searches, with the pages downloaded, and says it has its own index, so it never needs a reindex
- **Online sources are off by default.** An admin turns them on in Knowledge Base > Library health. The server then refreshes in the background when a source is missing or more than a week old, or when discovery finds an app that has not been looked up. Requests go only to `api.github.com`, `raw.githubusercontent.com`, `splunkbase.splunk.com`, and `help.splunk.com` over HTTPS
- **Library packs** for servers without internet access: Export pack downloads the loaded sources as a zip, and Import pack loads one (up to 100 MB; every file is checked before anything is saved)
- **Library health panel and coverage scorecard** on the Knowledge Base tab: an overall score averaged from Environment facts, Data source references, Add-ons for your data, App versions, Documentation for your version, and Knowledge Base coverage. Prioritized gaps come with a next action: add-ons that your sourcetypes need but are missing or turned off, outdated or archived apps, apps not marked Cloud compatible on Splunk Cloud Platform, and busy sourcetypes no public reference describes. The panel also lists the matched references, apps, and documentation links. A dimension whose source is not loaded says what it needs instead of scoring 0
- `GET /api/knowledge-library/status` and `GET /api/knowledge-library/pack/export`, plus admin-only `POST /api/knowledge-library/settings`, `POST /api/knowledge-library/refresh`, and `POST /api/knowledge-library/pack/import`
- Unit suite `tests/test_knowledge_library.py` and installed-apps cases in `tests/test_discovery_pipeline.py`

#### Fixed
- Documentation links for an installed app such as Enterprise Security listed manuals from other versions and related apps (for example 6.4 and AI Toolkit manuals for Enterprise Security 8.1). Only manuals published for the installed app's documentation version are listed now
- Nothing showed that the Knowledge Base needed a reindex. Test reported "Chroma index is empty", and reports added after the last index went unmentioned while chat missed them. The health message now says to select Reindex, and the Reindex needed notice stays until you do

### 📄 Discovery, Capabilities & Knowledge Base Pages

#### Added
- Remove for optional capabilities: `POST /api/capabilities/{name}/uninstall` turns a capability off and marks it not installed. Its packages, settings, and Knowledge Base data are kept, so Install brings it back as it was
- The report viewer formats Markdown reports: headings, lists, tables, quotes, and code blocks. The page builds them as elements, never as HTML, so a report cannot add markup to the page. Export still downloads the original file
- Browser checks: capability cards offer only the actions for their state, Run details starts folded after a finished run, report names have no underscores, Settings > Troubleshoot has no Save Settings, the welcome screen lists three steps, Set Up Connections on a fresh install opens Settings, the newest run's reports show without expanding anything, and Markdown reports show headings and code blocks instead of raw markers. The contrast check also covers a formatted Markdown report

#### Changed
- The Discovery tab has one status card with the run state, key facts, Stop or Run Discovery, and View Summary (Summarize when no summary is saved). The report library comes first; on phones the viewer appears after you pick a report. Stages and the activity log sit under Run details, which opens while discovery runs and after a failed or stopped run
- Reports show plain names such as Insights brief and Operator runbook, with the file name underneath. Other reports get a readable name that keeps acronyms, such as SPL library report. The empty report viewer is one line
- The report library opens on the newest run, so its reports show without expanding the year, day, and run. Each run has a smaller View Summary or Summarize button in the neutral style, says "1 report" instead of "1 reports", and no longer shows an unlabeled clock time
- The SPL buttons (Open in Splunk, Save to Library, Use in Chat, Copy) share one neutral style instead of four colors. Generate Runbook on Overview uses the neutral style, so Download Runbook is the one main action
- Capability cards show only the actions that fit their state: Install when not installed, Turn On and Remove when off, Test and Turn Off when on. Settings sit under Advanced settings, with Save Settings only for installed capabilities. Splunk Search Links shows its link builder only when it is on and ready
- The Capabilities tab shows one line of counts instead of five tiles, and the Knowledge Base card links to its tab only when it is installed
- The Knowledge Base tab has one Status card with the capability actions and Reindex; index counts appear once it is installed. Preview Chat Context says what it needs before it works, Clear Preview appears only after a preview, and the extra Refresh List button is gone (Refresh at the top reloads the library)
- Capability messages say "turn on" instead of "enable" and name the capability instead of its internal ID
- The welcome screen lists three numbered steps (Connect, Run discovery, Review and act) instead of four overlapping panels, offers Set Up Connections until the app is connected, and fits on a phone screen
- Runbooks, persona playbooks, and Findings cards leave out a line when discovery recorded nothing for it, instead of repeating generic text such as "Create implementation task for: ..." or "Schedule this as a recurring task." Executive themes come from the suggested use cases and the 90-day focus from the top recommendations, instead of fixed text
- Compare runs on Overview and the M-26-14 tab appears only after two or more discovery runs

#### Fixed
- The Discovery tab offered Summarize for runs that already had a saved summary
- Disabled buttons in Dark matched the card behind them, and Download Runbook, Build Report Package, and Download package kept their light disabled colors
- Settings > Troubleshoot showed Save Settings, which saved the hidden connection form
- Nine elements used `shrink-0`, which Tailwind 2 does not generate; they now use `flex-shrink-0`
- Advanced settings in Dark sat on a near-black bar that stood out from its card
- Installing the Knowledge Base on a Python version that onnxruntime does not support yet (such as 3.15) quietly fell back to chromadb 0.3.23, which fails on import. The install now requires chromadb 1.x, and when pip cannot install onnxruntime it installs chromadb and its other dependencies without it. The Knowledge Base uses its own embedding function, so it never needs onnxruntime
- A Knowledge Base install whose packages cannot load (such as that chromadb 0.3.23) kept saying "Restart Splunk Discovery Tool to finish installing", and restarting never finished it. At startup, a capability that is still waiting for a restart and whose packages still do not import is shown as not installed, so Install can repair it
- Install guidance quotes package version ranges so the copied pip command works in a shell
- The README and installers asked for Python 3.8 or newer; they now say 3.11 or newer, the oldest version the test suite has been run on

### 🪟 Summary, Chat, Connection Details & M-26-14

#### Added
- The contrast check opens the MCP server and AI model forms in Settings > Connections and both save dialogs, so it now covers 120 surfaces across five themes instead of 105

#### Changed
- **Summary dialog**: the header shows Discovery Summary, a Saved badge, and the run date, without a gradient. Tabs share one underline style and show their counts in plain text; the green New badge is gone
  - Executive Summary opens with "What this run found" and four tiles (Readiness, Open risks, Coverage gaps, Admin tasks), followed by Details, By the Numbers, Priority Actions, and Quick Wins
  - SPL Queries show "High priority" or "Medium priority" and where the search came from (AI-generated, Environment-based, Template-based), with filter buttons that show counts. "From discovery" and "Why it matters" replace "📋 Discovery Finding" and "Business Value", and Show SPL replaces View SPL Code
  - Admin Tasks use plain labels: Checklist, Expected result, Suggest a Fix (was Get Remediation Help), Run Again (was Re-verify), Likely Cause, Chance of success, How to Prevent It, and How to Undo (was Rollback Instructions). Verification history reads "Attempt 2: Passed" instead of "Attempt #2 - SUCCESS"
  - While a summary builds, the dialog says Building Your Summary with a solid progress bar, and Stop Summary is a standard red button
- **Chat**: searches are labeled "Search that ran" or "Suggested search (not run)", the step list reads "Steps taken (3 rounds, 12s)" instead of "Investigation Timeline (3 iterations, 12s)", and View Raw Data is now Show raw data. The typing dots move only when the system allows motion, and screen readers hear "The assistant is working."
- **Chat Settings**: groups settings into Answer Limits, AI Model, and Extras. Max response length is a number field that explains when the AI connection allows fewer tokens (for example "allows up to 8,192 tokens, so answers stop at 8,192"), and the footer says changes apply right away and that Custom values stay until the AI model changes
- **Connection Details**: the header shows the overall status. The Splunk MCP server and AI model sections are each marked Set up or Not set up and list the address, saved name, provider, model, and endpoint, with a hint when something is missing. A load error shows a plain message with Try Again, and Open Settings sits at the bottom (the main action while the app is not connected)
- **M-26-14 tab**: renamed M-26-14 Readiness Advisor to M-26-14 Readiness and rewrote its text in plain language
  - Priority objectives spell out Continuous Event Monitoring (CEM) and Threat Hunting, Investigation, Response, and Forensics (THIRF)
  - Compare Runs has labeled run pickers and shows Readiness change and Maturity floor change instead of "Δ"
  - Maturity elements list Found, Missing, Not yet known, and Next step
  - Live Checks (was Curated Live Validation) has Check, Suggested checks, and From/To fields with a Splunk time hint, shows the "Search that will run", and starts with Run Check
  - Check results show What Discovery Found, Related Context, Searches you can reuse, and AI Review (was Grounded Advisory)
- M-26-14 server messages use plain language: why AI review is unavailable or turned off, unknown checks, a missing MCP server, failed checks, and the check descriptions, evidence, gaps, and next steps. Two checks are renamed: Alert and Detection Coverage (was Alert and Detection Posture) and Timestamp and Data Freshness (was Timestamp and Freshness Sanity)
- **Save dialogs** for MCP configurations and AI model connections are labeled dialogs that close with Escape, with a neutral header, an amber note when saving replaces a saved item, labeled fields, a list of the settings to save, plain confirmation text, and green success messages that screen readers announce. Titles read Save (or Update) MCP Configuration and Save (or Update) AI Model Connection
- Settings panels (MCP server, AI model, troubleshooter, security) use neutral cards, and their buttons use the shared primary and secondary styles. Fetch Models and Auto-Assess use the neutral small button style instead of purple and indigo
- The warning toast is solid amber, toasts no longer bounce, the discovery banner is solid indigo, and saved-list buttons no longer grow on hover

#### Removed
- The last gradient backgrounds, including the `.animated-gradient` style, and the dark-theme overrides that only existed to restyle them

#### Fixed
- Admin Tasks showed "Generating Tasks..." with no end when a summary had no tasks; it now says the run has no admin tasks and suggests asking in Chat
- In Dark, Neo, and system dark, the AI model form's auto-tune box and the Fetch Models and Auto-Assess buttons kept light backgrounds under lightened text (1.3:1 to 1.8:1 contrast), and the recommended-model note used dark green text on its dark background
- Fetch Models and Auto-Assess sat inside the Model and Max Tokens labels, so screen readers announced them as "Model" and "Max Tokens" buttons and clicking either label ran the action. The labels now name their fields
- The required-field asterisk in the save dialogs was dark red on a dark background in dark themes
- Icons in the Settings connection forms were part of the button names that screen readers and browser tests see; they are now hidden from assistive technology

### 🎯 Chat Goals & Model-Tuned Chat Settings

#### Added
- **Chat goals** (`src/chat_goals.py`): the goal field in the chat panel applies only after Set goal. The AI model breaks the goal into 3 to 6 questions that settle it and suggests the first 3 questions to ask. Without a model, the goal itself is tracked and starter questions are offered. Start on this goal sends a first message that asks what to check first and runs the first search
- **Progress after each answer**: chat requests carry the goal's id, the server keeps each question and answer with the goal, and the chat panel then asks the model which tracked questions the answer settled, counting only answers backed by search evidence. The check can add up to 2 new open questions and refreshes the Next questions for your goal suggestions. The goal bar shows progress such as "1 of 4 answered" and opens a checklist you can tick by hand, with Plan again and Check progress now
- **Goal Library**: lists goals with their progress, saved chats, and last update. You can add, rename, rewrite, mark done or active, and delete goals; add, edit, tick, and delete tracked questions; and save, open, rename, and delete chats. A chat is saved under its goal after each recorded answer. Setting or switching to another goal starts a new chat when the chat on screen is saved under a different goal, so two goals never share one conversation. Opening a saved chat asks first when the chat on screen is not saved
- Goals are kept per user when sign-in is on and in one shared library when it is off, under `output/chat_data/goals/`, which the Knowledge Base index skips. Limits: 100 goals, 10 tracked questions per goal, 50 saved chats per goal, and 200 messages per saved chat
- `GET` and `POST /api/chat/goals`; `GET`, `PATCH`, and `DELETE /api/chat/goals/{goal_id}`; `POST /api/chat/goals/{goal_id}/plan` and `/progress`; `POST`, `PATCH`, and `DELETE` for `/items`; and `GET`, `PUT`, `PATCH`, and `DELETE` for `/chats/{chat_id}`
- Unit suites `tests/test_chat_goals.py` and `tests/test_chat_settings.py`. The contrast check seeds a goal and opens the goal bar with its checklist and the Goal Library, so it covers 130 surfaces across five themes

#### Changed
- **Chat Settings start from the AI model's tuning** (`src/chat_settings.py`): each setting shows Auto with its value and where the value came from, or Custom with a button that returns it to Auto. The time limit follows the model's request timeout (120 to 900 seconds). Search rounds are 3 for models with a context window of 16K tokens or less and 5 otherwise. The stall limit, max response length, temperature, messages remembered, and Knowledge Base passages also come from the tuning, and Search the Knowledge Base is on when the Knowledge Base is installed. Reset all to Auto clears every Custom value
- Custom values are saved in `output/chat_data/chat_settings.json` and stay across restarts. They are cleared, with a notice in Chat Settings, when the AI model changes
- The chat panel calls the mission the goal. Internal names such as the `mission` request field and the `advance_mission` follow-on are unchanged. "Next step for the goal" no longer names a specific question, because progress is judged after the answer, and it is hidden once the chat has no goal

#### Removed
- Chat settings that had no effect or are now covered by the model's tuning: max retry delay, max retries, answer quality threshold, and query sample size. The Retries and Sampling and Answer Quality groups are gone

### 🏷️ Versioning & Release Checks

#### Added
- `src/app_version.py` holds the release version. The startup banner, the API description, and the inbound MCP server's `serverInfo` report it, instead of the version saved in the settings file, which kept saying 1.0.0 after upgrades
- `tests/test_version_consistency.py` fails when the installers, the README badge, or the latest release in this changelog name a different version

#### Fixed
- The contrast browser check clicked through before the summary dialog opened on slow runners, so the dialog appeared later on top of the chat and blocked Chat Settings. It now waits for the dialog and its tabs, and for the dialog to close

### 🧩 Workspace & Summarization UX Hardening

#### Added
- **Repo Validation Automation**
  - GitHub Actions workflow at `.github/workflows/repo-validation.yml`
  - Push, pull request, and manual validation for frontend build, frontend sync, Ruff, strict compile, and unittest gates
  - Ubuntu and Windows runner coverage to catch OS-sensitive path and line-ending regressions earlier

- **Frontend Bundle Sync Guardrails**
  - Build manifest generation for shipped frontend assets in `src/static/build-manifest.json`
  - Python sync checker at `tools/check_frontend_sync.py` for source-to-bundle drift detection
  - Unittest coverage that fails when `src/web_app.py` and `src/static/` fall out of sync
  - Installer start warnings when stale frontend assets are detected

- **Workspace Surfaces (UI + API integration)**
  - Unified static top bar with Mission / Intelligence / Artifacts workflow tabs
  - Intelligence workspace bindings to `/api/discovery/dashboard`, `/api/discovery/compare`, `/api/discovery/runbook`, and `/api/v2/intelligence`
  - Artifacts workspace bindings to `/api/v2/artifacts` with current artifact handling

- **Summarization Context Enrichment** (`/summarize-session`)
  - Environment extraction for indexes, sourcetypes, and hosts from the discovery finding ledger
  - Environment-aware SPL query anchoring and evidence tagging
  - Context-engine fallback generation for both SPL queries and admin tasks
  - Expanded intelligence payload surfaces (`trend_signals`, `risk_register`, `recursive_investigations`, `vulnerability_hypotheses`)

#### Changed
- **Header Architecture**
  - Removed legacy “Mission Control” title block
  - Merged tab controls and action buttons into the top static header layout
  - Reworked tab actions to trigger real workspace state transitions and refreshes

- **Generated Reports/Artifacts Sidebar Behavior**
  - Refined session row spacing and indentation
  - Added clipping + min-width protections to prevent content overflow
  - Improved action button stacking for constrained widths

- **Summary Modal Progress Semantics**
  - Normalized stage mapping to include `creating_summary`
  - Added monotonic progress behavior during polling updates

#### Fixed
- **Dark Mode Readability**
  - Corrected compile/progress screen contrast in summary modal
  - Improved dark styling for SPL query and admin task tabs
  - Updated discovery log card rendering for phase/success/error/warning/info/rate-limit/completion states
  - Updated contrast for “Save LLM Credential” and “Save MCP Configuration” modals in dark theme

- **Provider-Agnostic LLM Configuration & Testing**
  - Normalized provider handling for `openai`, `azure`, `anthropic`, `gemini`, and `custom`
  - Updated `/api/llm/list-models` and `/api/llm/test-connection` to provider-aware behavior
  - Added custom endpoint candidate-path fallback for base URLs such as `/v1`

- **Summarization Error Handling**
  - Added missing `Tuple` typing import causing summarize-time runtime failure
  - Hardened client-side summary fetch parsing for non-JSON 500 responses
  - Improved surfaced error messages for failed summary requests

### 🚀 Phase 1: Resilience & Health Monitoring (CRITICAL)

#### Added
- **LLM Health Monitoring System** (`llm/health_monitor.py`)
  - Continuous endpoint health tracking with rolling metrics (last 100 requests)
  - Response time monitoring (average + 95th percentile)
  - Error rate tracking with health status (healthy/degraded/unhealthy)
  - Automatic recommendations for timeout and token limits
  - Consecutive failure detection (10+ failures = refuse requests)
  
- **Adaptive Timeout Management**
  - Dynamic timeout calculation based on endpoint health + payload size
  - Payload-aware timeouts (accounts for token count)
  - Error-rate adaptive buffer (higher errors = more buffer)
  - Range: 10-120 seconds (clamped to reasonable bounds)
  
- **Hung Request Detection**
  - Monitors requests for progress (30s no-progress = hung)
  - Automatic cancellation of stuck requests
  - Request ID tracking with timestamps
  - Clean timeout error messages
  
- **Payload Size Adaptation**
  - Intelligent message truncation based on endpoint health
  - Healthy: Full payload (100%)
  - Degraded: Reduced payload (70%)
  - Unhealthy: Aggressive reduction (50%)
  - System messages always preserved
  - Most recent messages prioritized
  
- **Enhanced CustomLLMClient**
  - Integrated health monitoring into sync request path
  - Pre-request health checks (refuse if 10+ consecutive failures)
  - Adaptive timeout per request
  - Automatic payload adaptation
  - Success/failure recording with metrics
  - Detailed health logging

- **Health Metrics API**
  - New endpoint: `GET /api/llm/health`
  - Returns per-endpoint health metrics

#### Testing
- ✅ **Unit Test Scope**: Core health-monitoring behaviors validated
  - Health status transitions
  - Adaptive timeout calculation
  - Payload size adaptation
  - Hung request detection
  - Consecutive failure handling
  - Retry delay calculation
- ⚠️ **Integration Test Scope**: Partial pass with known mock-environment limits
  - HTTP 503 handling ✅
  - Timeout handling ⚠️ (needs mock server fixes)
  - Slow endpoint handling ⚠️ (needs mock server fixes)
  - Random failures ✅
  - High load ✅
  - Oversized payload ⚠️ (needs mock server fixes)
  - Summary statistics (healthy/degraded/unhealthy counts)
  - Exposed metrics:
    - Status, avg/p95 response time, error rate
    - Success/failure counts, timeout count
    - Last success/failure timestamps
    - Recommended timeout and max_tokens
    - Consecutive failures, uptime percentage

#### Changed
- CustomLLMClient now uses health-aware request handling
- Request timeouts are now adaptive (10-120s) instead of fixed 120s
- Message payloads automatically adapt to endpoint health
- All LLM requests now tracked for health metrics

#### Intelligence Improvements
- **Chat Agent**: 95/100 → 98/100 (+3 points)
  - Resilience: 13 → 15 (+2) - Health monitoring, hung detection
  - Adaptivity: 19 → 20 (+1) - Endpoint-aware behavior
  - Token Efficiency: 14 → 15 (+1) - Payload adaptation

---

## [1.0.0] - 2025-10-31

### 🎉 Initial Release

First production-ready release of the Splunk Discovery Tool with AI-powered admin assistance.

### Added

#### Core Features
- **AI-Powered Admin Chat**: Natural language Splunk administration with intelligent SPL query generation
- **Multi-Turn Reasoning**: Automatic query refinement with quality validation (0-100 scale)
- **Smart Convergence Detection**: Prevents infinite loops while allowing data quality improvements
- **Discovery Engine**: Automated Splunk environment scanning via MCP protocol
- **Real-Time WebSocket**: Live updates for discovery progress and chat interactions

#### Configuration & Security
- **Encrypted Configuration**: Fernet encryption for all credentials (no plaintext storage)
- **Web-Based Settings Panel**: Complete configuration management through intuitive UI
- **Universal Installers**: Cross-platform installation scripts for Windows (`install.ps1`) and Unix/macOS (`install.sh`)
- **Service Management**: Background daemon with `--start`, `--stop`, `--restart`, `--uninstall` commands

#### User Interface
- **Modern Web Interface**: React-based frontend with FastAPI backend
- **Three Main Tabs**: Discovery, Chat, Reports
- **Settings Modal**: Comprehensive configuration for MCP server, LLM provider, and web server
- **Debug Mode**: Optional real-time debug window with WebSocket streaming
- **Dependencies Viewer**: Modal showing installed Python packages and versions

#### Quality & Reliability
- **Quality Assessment**: Intelligent scoring system for SPL query results
  - High (≥70): Immediately usable results
  - Moderate (50-69): Accept if actionable or continue refining
  - Low (<50): Force query refinement with format requirements
- **Timestamp Formatting Detection**: Prevents convergence during post-processing steps
- **Diversity Requirements**: SPL query generation with temperature 0.75 to ensure varied approaches
- **Error Handling**: Comprehensive error messages and debug logging

#### Developer Experience
- **Clean Codebase**: Removed unused modules (CLI, classification, recommendations, output)
- **Type Safety**: Pydantic models for configuration and API requests
- **Async/Await**: Modern async Python for efficient I/O operations
- **Documented Code**: Inline comments and clear function signatures

### Technical Details

#### Dependencies
- FastAPI 0.104.0+ (web framework)
- Uvicorn 0.24.0+ (ASGI server)
- Cryptography 41.0.0+ (encryption)
- PyYAML 6.0+ (configuration)
- HTTPX 0.24.0+ (HTTP client)
- AIOHTTP 3.9.0+ (async HTTP)
- OpenAI 1.0.0+ (LLM integration)
- Python 3.8+ (runtime)

#### Architecture
- **Port**: 8003 (configurable)
- **Protocol**: HTTP + WebSocket
- **Storage**: Encrypted config file (`config.encrypted`)
- **Logs**: `dt4sms.log` (when run as service)
- **PID**: `.dt4sms.pid` (service mode)

### Installation
```bash
# Windows
.\install.ps1

# Unix/macOS
./install.sh
```

### Configuration
Access settings at `http://localhost:8003` → ⚙️ Settings icon

Required configuration:
- MCP Server endpoint and bearer token
- LLM API key and model selection

### Known Limitations
- Discovery mode UI in progress (chat mode fully functional)
- Single LLM provider per session (configurable via settings)
- Debug mode secrets sanitization (filters common patterns but may not catch all)

### Future Roadmap (v1.1+)
- Intent alignment validation using semantic similarity
- Enhanced SPL query generation with multi-pass refinement
- Discovery result caching with differential updates
- Support for multiple LLM providers simultaneously
- Export chat history and SPL queries

---

## Release Notes

**v1.0.0** represents the culmination of extensive development and testing to create a production-ready Splunk admin assistant. The focus was on reliability, security, and user experience.

### Highlights
- ✅ **Zero plaintext secrets**: All credentials encrypted at rest
- ✅ **One-command installation**: Universal installers for all platforms
- ✅ **Intelligent query refinement**: Multi-turn reasoning with quality gates
- ✅ **Debug transparency**: Optional debug mode for troubleshooting
- ✅ **Enterprise-ready**: Service mode with proper daemon management

---

[Unreleased]: https://github.com/LeiterConsulting/splunk-discovery-tool/compare/v3.9.0...HEAD
[4.1.0-p5]: docs/QUALIFICATION_4_1.md
[4.1.0-p4]: docs/QUALIFICATION_4_1.md
[4.1.0-p3]: docs/QUALIFICATION_4_1.md
[4.1.0-p2]: docs/QUALIFICATION_4_1.md
[4.1.0-p1]: docs/QUALIFICATION_4_1.md
[4.0.0]: https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v4.0.0
[4.0.0-RC1]: https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v4.0.0-RC1
[3.9.0]: https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v3.9.0
[3.8.0]: https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v3.8.0
[3.7.0]: https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v3.7.0
[3.6.0]: https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v3.6.0
[3.2.0]: docs/INVESTIGATE.md
[3.3.0]: docs/INVESTIGATE.md
[3.4.0]: docs/INVESTIGATE.md
[3.5.0]: https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v3.5.0
[3.1.0]: https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v3.1.0
[3.0.0]: https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v3.0.0
[2.3.0]: https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v2.3.0
[2.2.3]: https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v2.2.3
[2.2.2]: https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v2.2.2
[2.2.1]: https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v2.2.1
[2.2.0]: https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v2.2.0
[2.1.1]: https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v2.1.1
[2.1.0]: https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v2.1.0
[2.0.2]: https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v2.0.2
[2.0.1]: https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v2.0.1
[2.0.0]: https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v2.0.0
[1.0.0]: https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v1.0.0
