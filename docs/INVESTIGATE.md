# Investigate

These local checkpoints build on 3.1. Open **Investigate** as an analyst or administrator on the selected connection. Discovery uses the latest readable v2 intelligence blueprint and up to eleven earlier snapshots. Reload evidence after running discovery. No MCP or model call is needed to explore a saved report.

See the [investigation timeline](screenshots/investigate-timeline.png) and [Index impact module](screenshots/investigate-modules.png) with synthetic data.

## 3.2 · Environment intelligence

Choose an application to see referenced indexes and their last reported activity. Choose an index to trace potential impact across objects. Clear the application filter to see other consumers. Search names, types or literal sources. History uses each run's 24-hour window and can overlap. The totals count only indexes with recorded evidence. Quiet means previously populated, empty means no historical events were recorded, and unknown covers absent, truncated and failed activity checks. Activity on an index cannot establish that a particular app, sourcetype or dashboard is working.

Dependency extraction runs before ledger sampling on new reports. It follows literal search references, embedded dashboard queries and unambiguous same-app macro, saved search and data model references up to five hops. It never executes a definition. Static matches are leads, including disabled objects. Cross-app sharing, tokens, generated SPL, lookup contents and full SPL semantics cannot be resolved reliably. An unlisted reference does not rule out impact. Older sampled ledgers and unsuccessful steps carry a warning.

Open **Evidence by object type** to compare the rows listed in the entire report with those that carry an app name and those with inspectable search text. These counts can overlap. A successful inventory request alone cannot prove dependency coverage. Missing app names and definitions are flagged in the run summary, Chat evidence and Investigate. For knowledge object lists, Discovery reads the MCP catalog before requesting an overview. It respects the advertised maximum up to 1,000 rows per type. When there is no advertised maximum, the existing 500-row limit applies to searches, views and other knowledge objects. A full page remains a possible truncation.

Limits per report are 6,000 objects, 64 references per object, 12,000 references total, 50,000 traversal operations, 32,768 characters per query and 65,536 characters per view. Investigate skips unreadable reports and files above 24 MiB. Data stays in the existing workspace report directory.

## 3.3 · Intelligent investigations

Suggested checks rank quiet and resumed indexes by potential consumer count. Select one to scope the evidence. Save an investigation to keep an observation with an optional note. Resume it on this connection to compare the original counts with a new report, add observations, close, reopen or delete. A stale tab cannot overwrite a newer revision. Private timelines under `output/workbench` use the configuration key, account and workspace. Standalone mode has one shared local identity. Each identity can keep 100 investigations per workspace, each with 25 observations, until deleted. The original report is referenced by filename and can be removed separately.

Knowledge Base matches use literal application or index tokens in checked-in metadata. Review the match field, date and summary. No embeddings or AI calls are needed. Draft question in Chat adds a reviewable question to the current composer. Chat's normal provider, Knowledge Base and Incognito policies apply on Send. Index Freshness still requires a separate review and an approved index.

## 3.4 · Dashboard review

When Constellation authoring is available, a plotted chat search with at least three distinct labels can offer an unsent request. A text report of up to 6,000 characters with one fenced, grouped SPL search can offer a plan. Both use the normal planner, privacy policy and connection checks. Verify the source and time before inspection. These leads alone do not prove feasibility.

Inspect returns sample metadata through the existing MCP contract. With complete coverage, three or more rows, a scalar measure and a time or grouping field present in at least 80% of rows, Discovery can suggest a four-panel comparison locally. Review the group cardinality, meaning of maxima, units, time window and source grain before replacing the outline. Sample metadata does not prove business semantics or distinct values. An incomplete or empty sample gets remediation advice. The generated `measure [name]` and `dimension [name]` annotations require a matching current inspection before Create. Manually written natural language remains advisory. When every sampled row has `_time`, `service` and numeric `is_error`, the service comparison suggests counts, summed errors, a trend and grouped bars. Confirm that every row is one request and that failures are coded 1 and successes 0. Inspect cannot establish that meaning. Generated findings must match whole sentences from the selected report or conversation. Unsupported claims are omitted with a note. Always review the outline and assumptions before Create.

## 3.5 · Local modules

Open **Investigate → Modules** with a readable intelligence report. Choose **Index impact** for consumer relationships and recent activity, or **Application coverage** for the references an application uses and those it cannot resolve. Select an input or use the current investigation filters. Review the workflow and run it. The result identifies each step, its evidence, the module version and the definition digest. A partial result stays labeled when used to draft a follow-up.

The two bundled definitions are [Index impact](../src/workbench/modules/index-impact.json) and [Application coverage](../src/workbench/modules/app-coverage.json). Any number of analysts on the assigned workspace can run its active definitions. A viewer has no workbench access. When sign-in is disabled, everyone with access to the shared local instance has administration rights.

### Author a local copy

1. Expand **Author and manage local modules**. Copy a selection into the JSON editor. Use a new ID for a bundled copy and a new semantic version for every revision. The editor holds an unsaved draft only while open in the current workspace.
2. Edit the inputs, bindings, blocks, result components, policies and guidance. Choose **Validate and test**. The first test uses the first available values. Select other values and repeat to review representative evidence.
3. Inspect the row counts, warnings, scope, version and results. **Publish reviewed version** activates the definition for this workspace. Publication checks the signed-in administrator, workspace, test inputs, result, definition and catalog revision again. Review expires after 15 minutes. An existing ID and version pair is immutable.
4. Choose **Activate** beside an earlier local version to roll back, or **Disable module** to stop new runs. This leaves prior versions and run receipts intact. An old browser tab must reload before running a changed definition.

### Contract

Canonical UTF-8 JSON uses `discovery.tool/v1`. The [strict schema and runner](../src/workbench/modules.py) reject unknown properties, unsupported versions, duplicate keys, cycles, unused outputs, invalid policy limits and incompatible types. Every step has one typed result, addressed as `$steps.<id>`. Inputs are `$inputs.<id>`. The platform generates required selectors and the Run control. The ordered interface binds `summary`, `activity` and `dependencies` components to matching output types. All six blocks and all three components currently use version 1.

| Block | Input | Result | Behavior |
| --- | --- | --- | --- |
| `coverage` | app | dependencies | Objects in the selected application |
| `impact` | index | dependencies | Objects with direct or inferred references |
| `unresolved` | dependencies | dependencies | Only objects with unresolved references or unavailable definitions |
| `summarize` | dependencies | summary | Counts of objects, unresolved objects and referenced indexes |
| `activity` | index | activity | Observed counts and states by report |
| `quiet_consumers` | activity | dependencies | Enabled saved searches with direct or inferred references to an index that is quiet in the latest window |

A definition can have one application input and one index input, up to eight sequential steps and five components. Limits are 16 KiB of JSON, 100 rows per step and a two-second maximum block execution budget checked between bounded local operations. Report loading has separate limits of 24 MiB per file and 64 MiB combined. Each step consumes only retained upstream rows. The runtime surfaces truncation, unknown activity and unresolved references. Authoring cannot add executable code, remote calls, SPL or HTML. Live Index Freshness stays on its existing reviewed Companion path.

Agent guidance is selected from `activity_limits` or `dependency_scope`. A module may recommend a check when the latest evidence is quiet or references are unresolved. The only optional action prepares a draft for the user to review. The app supplies the guidance and question text. No custom instructions run automatically.

Workspace definitions and activation records are encrypted locally. Updated installations need Pydantic 2 from the project requirements. The catalog holds up to 50 published versions total and tracks the last 50 activation changes per module. **My recent module runs** keeps the last 25 completed or partial receipts per identity and workspace with input values, report filename, version, digest, limits, steps, counts and status. It excludes output rows and note text. Tests do not create run receipts. Keep the configuration key with any backup of these files.

### Try the third workflow

The optional [Quiet index consumers](examples/quiet-index-consumers.json) definition is a local example. Paste it into **Module JSON** as an administrator and select **Validate and test**. Choose an index from a quiet investigation, test again and inspect the results before publishing. Run it with an active index as a control. The latest measured window determines eligibility. Unknown or truncated activity leaves the list empty and the run partial. Older windows stay visible. The module excludes disabled searches and flags any matching searches with unknown enablement. An enabled definition does not prove the search ran or depends exclusively on that index.

## 3.5 qualification · December 17, 2026

See the [qualification results and remaining limits](QUALIFICATION_3_5.md). The following baseline predates the fresh reports, dashboard writes and third workflow.

### Initial baseline

Both bundled workflows used the same runtime. Limited source evidence led to partial results in both labs.

| Check | Lab 52 | Lab 210 |
| --- | --- | --- |
| Read-only catalog using saved MCP credentials and verified TLS | 13 visible tools, including 3 Constellation tools | 9 visible tools, no Constellation tools |
| Live bounded metadata reads, up to 50 of each type | 50 saved searches, 50 views, 8 macros | 50 saved searches, 50 views, 50 macros |
| Application Coverage over that in-memory sample | Partial, 50 retained objects | Partial, 50 retained objects |
| Application Coverage and Index Impact on one saved scoped report per connection | Partial, 29 and 15 retained objects | Partial, 25 and 13 retained objects |

These are example scopes selected independently on each host. Counts are not comparable environment totals. The live metadata check used the existing profile credentials and the trusted DNS name for Lab 210 in the test process only. No connection settings, Companion enablement or Splunk content changed. The saved reports predate capture of dependencies beyond the ledger sample. One saved report per tested profile cannot establish historical change. Multi-snapshot behavior was checked separately on fixtures.

The local run passed 913 Discovery tests and 20 Companion tests. The browser checks covered Settings profiles, environment memory, dashboards and the new investigation workspace. The existing contrast suite passed on 165 surfaces across five theme selections. Environment and Modules passed 270 additional contrast checks across Light, Dark and Neo.

Local checks cover role enforcement, version and graph validation, workspace switching, encrypted storage, browser reload, invalid authoring, publishing, rollback, disabling, mobile layout and the unsent Chat draft. The Constellation browser test uses a simulated MCP server. No live dashboard was created for this review.

For local regression testing, install the Python and npm dependencies, build with `npm run build:frontend`, run `python -m unittest discover -s tests`, and run `npm run test:workbench-browser` and `npm run test:dashboards-browser` with Playwright Chromium available.
