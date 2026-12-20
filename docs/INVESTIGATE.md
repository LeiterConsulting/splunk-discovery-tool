# Investigate

Discovery 3.5.0 includes the workflows introduced in the 3.2 through 3.5 checkpoints. Open **Investigate** as an analyst or administrator on the selected connection. Discovery uses the latest readable v2 intelligence blueprint and up to eleven earlier snapshots. Reload evidence after running discovery. No MCP or model call is needed to explore a saved report.

See the [investigation timeline](screenshots/investigate-timeline.png) and [Index impact module](screenshots/investigate-modules.png) with synthetic data.

## 3.2 · Environment intelligence

Choose an application to see referenced indexes and their last reported activity. Choose an index to trace potential impact across objects. Clear the application filter to see other consumers. Search names, types or literal sources. History uses each run's 24-hour window and can overlap. The totals count only indexes with recorded evidence. Quiet means previously populated, empty means no historical events were recorded, and unknown covers absent, truncated and failed activity checks. Activity on an index cannot establish that a particular app, sourcetype or dashboard is working.

### Index activity and lookup files

Discovery 3.5 measures a fixed 24-hour interval ending ten minutes before collection to allow for ingestion delay. Each new report records both epoch bounds. Repeating a search later can still include data indexed after the report ran.

- Enabled event indexes use `tstats`. A zero in the window requires a known historical event count to distinguish quiet from empty.
- Enabled metric indexes use `mstats count(_value)`. **No points** applies only to the measured window. An incomplete search leaves metric activity unknown. Metrics do not enter the event freshness score or Quiet index consumers.
- Disabled indexes and those without a verified type stay outside both measurements. Run a fresh discovery to replace earlier untyped evidence in Investigate. Historical files retain their original contents.
- Companion 0.4.3 and later supply the complete caller-visible index types and lookup file apps when its verified pages cover the standard inventory. A lookup file belongs to its native ACL app. Files with identical names can appear in different apps. Object comparison covers file identity and app only. Lookup contents and lookup definitions stay unverified. A literal field label such as `eai:appName` cannot assign an app.

Dependency extraction runs before ledger sampling on new reports. It follows literal search references, embedded dashboard queries and unambiguous same-app macro, saved search and data model references up to five hops. It never executes a definition. Static matches are leads, including disabled objects. Cross-app sharing, tokens, generated SPL, lookup contents and full SPL semantics cannot be resolved reliably. An unlisted reference does not rule out impact. Older sampled ledgers and unsuccessful steps carry a warning.

Open **Evidence by object type** to compare the rows listed in the entire report with those that carry an app name and those with inspectable search text. These counts can overlap. A successful inventory request alone cannot prove dependency coverage. Missing app names and definitions are flagged in the run summary, Chat evidence and Investigate. For knowledge object lists, Discovery reads the MCP catalog before requesting an overview. It respects the advertised maximum up to 1,000 rows per type. When there is no advertised maximum, the existing 500-row limit applies to searches, views and other knowledge objects. A full page remains a possible truncation.

For a missing alert app, Discovery can use a unique saved search with the exact same name and search text in a successful, untruncated inventory. Conflicting ownership stays unresolved. Macro references must match the same app, name and argument count. Complex arguments, dynamic searches and ambiguous objects can leave gaps.

With the [optional Companion tool](../discovery-companion/README.md#optional-dependency-evidence), new reports can include more apps and static search references. Investigate shows the original standard count next to each expanded list and separates unsupported or partial definitions, over-limit definitions and objects with no readable query. Earlier reports keep their original inventories. A caller mismatch, timeout, truncated response, duplicate page or inconsistent inventory keeps the standard list for that type and adds a warning.

With Companion 0.4.6, open **Evidence by object type** to see the reason counts for views. Discovery reads inline Studio visualization searches, classic search strings with nested time bounds and unique same-app shared panels. It distinguishes an empty view shell or a definition without a static search from an unreadable definition. Custom views, missing Studio sources, empty queries and unresolved panels remain incomplete.

For Studio SPL2 data sources Discovery recognizes a single quoted `spl1` search and a simple `makeresults` generator with optional count aggregation. Other SPL2 remains partial. A lookup reference can identify a lookup definition or a file. Finding its name does not establish which file it reads.

For each distinct dashboard and saved-search name, Discovery checks visibility as the connected caller in the dashboard’s app. A verified match shows the saved search and its source app. **Not visible in this app** means the caller’s complete app-scoped list did not contain that name. Check sharing and permissions before assuming the search has been deleted. Duplicate matches and incomplete reads stay unresolved. A cross-app match can expose literal indexes in the saved search. Nested app-dependent references remain unverified. Older reports retain their original evidence. Changes in the availability of these checks appear as coverage differences.

Limits per report are 6,000 objects, 64 references per object, 12,000 references total, 50,000 traversal operations, 32,768 characters per query, 512 KiB of UTF-8 per view and 524,288 characters per data model. The extractor also limits each object to 512 search entries and 262,144 characters of search text, with at most 8,192 XML elements per supported dashboard. A label or empty view shell supplies no readable query. Custom modules, external panels and SPL2 can leave the inspection partial. A view with a readable query can still have unresolved dynamic references.

**Run finished** confirms that the module returned. **Partial evidence** means the saved inventory, selected relationships or activity left gaps. Counts beside the result show inspected definitions across the entire report. An empty list cannot establish that an index has no consumers. The readiness score describes the broader discovery run.

### Alert coverage

In **Investigate → Environment → Evidence by object type**, the alert candidate count comes from all saved searches visible to the connected Splunk account. A search qualifies with tracking enabled, a non-default alert type or a configured threshold, including zero. A schedule alone does not qualify. Disabled and unscheduled candidates remain visible. The enabled and scheduled counts overlap. Use **both enabled and scheduled** for their intersection. Verify firing and delivery against execution history in Splunk.

The [Companion 0.4.5 metadata read](../discovery-companion/README.md#optional-dependency-evidence) uses the same criteria on different MCP versions. Discovery verifies the caller, page bounds, keys and consistency with the saved-search inventory. It derives each candidate from a single parent, so the extra row does not inflate the total knowledge-object count. The standard MCP alert listing is shown for comparison and can include ordinary scheduled reports or omit entire app namespaces.

Without a verified projection, Discovery identifies the gateway listing as unverified. A verified empty inventory shows zero. Historical reports keep their original rows. When comparing a normalized report with an older gateway listing, Discovery excludes alert rows from changes and still compares matching saved searches. In Chat, select a saved report and ask “How many alerts were enabled and scheduled?” to see the recorded evidence.

### Compare object evidence

In **Investigate → Environment**, choose an application or index, expand **Compare object evidence**, select an earlier report and choose **Compare with latest**. The object text filter applies to the dependency list only. Comparison uses the application and index filters. Reload evidence if the report changed. Investigate skips unreadable reports and files above 24 MiB. Data stays in the existing workspace report directory.

Comparison requires two reports from the same verified MCP endpoint and caller. Companion supplies distinct keys for views, macros, data models, saved searches and lookup files, including private objects with identical app and name. For consistent alert comparisons, collect two fresh reports with Companion 0.4.5 or later. Normalized alert rows inherit the scoped parent identity. Older gateway listings require complete lists, exact search text and a unique saved search in the verified app. Discovery stores a scoped digest in the dependency graph. Comparison never guesses matches from display names, row positions or totals. Older reports stay readable. Unkeyed objects and unverified inventories are excluded from matching.

**Inspection coverage differed** separates a change in inspection status or the reason for a gap from an enabled-state change. Compare the coverage first when crossing Companion versions. The results describe changes to direct indexes, indirect links, enabled state, other sources and gaps. Matching evidence does not establish identical underlying definitions. **Seen only in earlier** can mean a changed scope, visibility or reference. Confirm the current object in Splunk before acting. Comparison runs locally against retained reports, without a model call or a second inventory.

## 3.3 · Intelligent investigations

Suggested checks rank quiet and resumed indexes by potential consumer count. Each suggestion shows the total number of referencing objects and how many are enabled saved searches. The total includes other kinds of objects and disabled definitions. Both counts include direct and inferred links. Select a suggestion to scope the evidence.

Save an investigation to keep an observation with an optional note. Resume it on this connection to compare the original counts with a new report, add observations, close, reopen or delete. A stale tab cannot overwrite a newer revision. Private timelines under `output/workbench` use the configuration key, account and workspace. Standalone mode has one shared local identity. Each identity can keep 100 investigations per workspace, each with 25 observations, until deleted. The original report is referenced by filename and can be removed separately.

Knowledge Base matches use literal application or index tokens in checked-in metadata. Review the match field, date and summary. No embeddings or AI calls are needed. Draft question in Chat adds a reviewable question to the current composer. Chat's normal provider, Knowledge Base and Incognito policies apply on Send. Index Freshness still requires a separate review and an approved index.

## 3.4 · Dashboard review

When Constellation authoring is available, a plotted chat search with at least three distinct labels can offer an unsent request. A text report of up to 6,000 characters with one fenced, grouped SPL search can offer a plan. Both use the normal planner, privacy policy and connection checks. Verify the source and time before inspection. These leads alone do not prove feasibility.

Inspect returns sample metadata through the existing MCP contract. With complete coverage, three or more rows, a scalar measure and a time or grouping field present in at least 80% of rows, Discovery can suggest a four-panel comparison locally. Review the group cardinality, meaning of maxima, units, time window and source grain before replacing the outline. Sample metadata does not prove business semantics or distinct values. An incomplete or empty sample gets remediation advice. The generated `measure [name]` and `dimension [name]` annotations require a matching current inspection before Create. Manually written natural language remains advisory. When every sampled row has `_time`, `service` and numeric `is_error`, the service comparison suggests counts, summed errors, a trend and grouped bars. Confirm that every row is one request and that failures are coded 1 and successes 0. Inspect cannot establish that meaning. Generated findings must match whole sentences from the selected report or conversation. Unsupported claims are omitted with a note. Always review the outline and assumptions before Create.

## 3.5 · Local modules

Open **Investigate → Modules** with a readable intelligence report. Choose **Index impact** for consumer relationships and recent activity, or **Application coverage** for the references an application uses and those it cannot resolve. Select an input or use the current investigation filters. Review the workflow and run it. The result identifies each step, its evidence, the module version and the definition digest. A partial result stays labeled when used to draft a follow-up.

When there are several indexes, type any part of a name in **Search indexes**. Capitalization doesn’t matter. Choose from the filtered list or press **Enter** to accept an exact or sole match. **Down Arrow** moves to the list. **Esc** clears the search. Filtering leaves the current selection and results intact, even when there are no matches. While a search is pending, actions on that picker are disabled. Choose a match or use **clear search** to continue with the original selection. The Environment, saved module and draft test each have their own search. Index Freshness and the Constellation source picker also filter their available choices locally.

**Review workflow** and the result badges use the author’s titles. A summary names the list it counts across all pages. When that list has no section of its own, the summary uses the block’s title. **Run details** retains step identifiers and versions. Authors can inspect the precise paths in **Review and change bindings**.

The name beside **Run module** is the target that will run. A search with no matches leaves that name unchanged. **Validate and test** shows the draft’s separate target. After a run, the [pinned results bar](screenshots/investigate-pinned-mobile.png) shows the scope that produced the evidence, including while paging or jumping between lists.

**Referenced indexes** counts distinct indexes mentioned by all matched objects, including inferred references. Selecting one index can return objects that also refer to other indexes. The form and expanded receipt show the module’s maximum and default page sizes. For a maximum of 50, each list starts at 25 rows per page. Changing one list to 50 leaves the others and the receipt unchanged.

The two bundled definitions are [Index impact](../src/workbench/modules/index-impact.json) and [Application coverage](../src/workbench/modules/app-coverage.json). Any number of analysts on the assigned workspace can run its active definitions. A viewer has no workbench access. When sign-in is disabled, everyone with access to the shared local instance has administration rights.

### Author a local copy

1. Choose the closest existing module. Expand **Author and manage local modules** and choose **Copy selection into editor**. Under **Module identity**, enter the module name, description, ID and version. A bundled copy requires its own ID. Use a new version when revising a published local module.
2. Use **Add a block** and **Review and change bindings** to extend the workflow. In **Result titles**, name each section. The type and source below each title help distinguish lists. Renaming a section leaves the underlying step and binding intact.
3. In **Agent recommendations**, choose guidance, when to recommend a check, and whether to offer an unsent Chat draft. The form shows the exact guidance and possible recommendation. A quiet check needs an activity result. An unresolved check needs dependency evidence. Choose **Never** for guidance alone and **No Chat action** to omit the Chat button.
4. Under **Test draft**, check the name and version, choose each input and select **Validate and test**. The selectors under **Run a saved module** belong to the saved version. Draft edits keep selections of the same input type and clear the previous review. Test representative inputs, then inspect the row counts, warnings, scope, version and results. **Counted available matches** describes the calculation. Partial evidence can still omit consumers.
5. **Publish reviewed version** activates the definition for this workspace. Publication verifies the administrator, workspace, test inputs, result, definition and catalog revision again. Review expires after 15 minutes. An existing ID and version pair is immutable.
6. Choose **Activate** beside an earlier local version to roll back, or **Disable module** to stop new runs. Prior versions and run receipts remain intact. An old browser tab must reload before running a changed definition.

**Moving a draft between workspaces.** Use **Download module** before switching workspaces or reloading. The file contains the validated definition, including author-provided labels, without test selections, results or publication approval. Keep those labels portable. In the destination workspace choose **Import module**, select the unchanged file, then choose local test inputs and test again. Invalid imports preserve the previous draft. Importing never publishes a module.

**Advanced · Edit module JSON** is optional. Use it for policies or changes to several bindings at once. The form and advanced editor share the same definition. If a manual edit breaks validation, correct the error in Advanced to restore the form.

### Add a manual review list

1. Select **Index impact** and copy it into the editor. Give the draft its own name, ID, description and version under **Module identity**.
2. Search for `manual review` or use **Browse blocks**. Choose **Evidence gaps for manual review** (`unresolved`). The search covers names, descriptions, ports and data types.
3. Check **Connect objects**. The picker selects the sole compatible source, `$steps.objects`. When several sources fit, choose one explicitly. If a required app or index selector is missing, the picker describes the selector it will add. A missing upstream result requires a producing block first.
4. Give the result a title, choose **Before 3. Potential consumers**, then select **Add step and result**. The picker adds a uniquely named step and a matching result to the JSON. It requires room for both. **Undo last change** restores the previous JSON while the draft still matches the picker edit.
5. Open **Review and change bindings** to inspect each step and result. The validator checks each alternative against the whole workflow. It excludes incompatible types, cycles and edits that leave a source unused. A fixed field has only one valid source. To keep the summary counting all consumers, leave `totals` connected to `$steps.objects`. Each summary identifies the source it counts, even if you change the binding and keep the original title.

The picker edits only the current local draft. Each change requires another test before publication. Manual JSON editing remains available for changes that need several connections updated together.

The [completed picker exercise](examples/index-change-consumer-triage.json) shows this layout with a 50-row page ceiling, guidance about overlapping activity windows and no Chat action. Its ID is `index-change-consumer-triage`. It shares the display name **Index change review** with the other examples below.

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

A definition can have one application input and one index input, up to eight sequential steps and five components. The JSON limit is 16 KiB. Names, descriptions and labels accept 1–100 characters without angle brackets or control characters. Set `timeout_ms` to 10–2,000 for the workflow budget, checked between bounded local operations. Report loading has separate limits of 24 MiB per file and 64 MiB combined. The runtime surfaces incomplete coverage, unknown activity and unresolved references. Authoring cannot add executable code, remote calls, SPL or HTML. Live Index Freshness stays on its existing reviewed Companion path.

### Page through evidence

- In previews and analyst runs with multiple results, use **Jump to result** to move between sections. The menu stays below the app header. **Back to top** returns to the module overview. Jumps preserve each list’s page and filter without fetching data or recording another run.
- The runner evaluates the full available input to each block within the saved inventory limits. `max_rows` (1–100) controls the largest **page** of an output. Older definitions use this behavior on their next run. Historical receipts retain the original per-step counts.
- Each list starts at up to 25 rows. Use **Previous**, **Next**, the page selector or **Rows per page** where available. The range shows the current rows, filtered count and total. Each component keeps its own position.
- **Filter matches** applies to the full list. Choose a kind, enabled saved searches, disabled objects or objects with unresolved references when present. Enabled saved searches come first. Within each priority group, unresolved references precede other rows. Disabled objects come last. Display filters leave other lists and summary totals unchanged.
- Page requests recheck the same signed-in user, workspace, definition, inputs and report evidence. They read saved data locally and add no run receipts. If the evidence changes, reload it and run again. The totals cover only the available report evidence.

Set `agent.guidance` to `activity_limits` or `dependency_scope`. Use `agent.recommend` to suggest a check for `quiet` or `unresolved` evidence, or choose `never`. Set `agent.action` to `draft_question` to prepare an unsent draft or `none` to hide the action. The app supplies the guidance and question text. No custom instructions run automatically.

Workspace definitions and activation records are encrypted locally. Updated installations need Pydantic 2 from the project requirements. The catalog holds up to 50 published versions total and tracks the last 50 activation changes per module. **My recent module runs** keeps the last 25 completed or partial receipts per identity and workspace with input values, report filename, version, digest, limits, steps, counts and status. It excludes output rows and note text. Each receipt has a stable ID. An open receipt stays on the same run as new entries arrive. For an active module, **Reuse inputs** fills the form and flags a changed version or report. Review the selections and choose **Run module** to check the current evidence. Tests do not create run receipts. Keep the configuration key with any backup of these files.

### Try the third workflow

1. As an administrator open **Modules → Author and manage local modules → Load quiet index example**. If the example is absent, choose **Import module** and select [Quiet index consumers](examples/quiet-index-consumers.json). Loading it makes no change to the published catalog.
2. Choose an index labeled **Quiet**, select **Validate and test** and review the activity, enabled saved searches, dependencies and warnings. Choose an **Active** control and test again. The empty list should explain why that window is ineligible. Return to the quiet index and retest before publishing the reviewed version in a test workspace.
3. As an analyst, select **Quiet index consumers** and repeat the two runs. Explain which search to check, what app owns it, whether the link is direct or inferred, and what the snapshot cannot establish. If no searches match, distinguish a quiet window with limited evidence from an active or unknown window.

**Read the conclusion above the step counts.** The check distinguishes an active index, no recorded history, unknown activity, quiet with no visible enabled match and quiet with matches. Only a measured quiet window qualifies. An unknown window has no event count. Zero matches in a partial report cannot rule out consumers. Coverage shows how many listed saved searches were inspected and how many views were incomplete. The gap count in the summary applies only to the returned matches.

Check **Direct** or **Inferred** on each result. The app identifies the namespace. Individual ownership is unavailable in these snapshots. Use **Review in Environment** to see the wider set of references, then return to **Modules** to continue with the same result. Switching filters in Environment leaves the module input alone until you choose **Use investigation filters**. Reloading evidence or changing workspaces clears the result.

The latest window determines eligibility. Unknown or truncated activity leaves the list empty and the run partial. Older windows stay visible. The module excludes disabled searches and flags matches with unknown enablement. An enabled definition does not prove the search ran or depends exclusively on that index.

### Review an index before a change

The optional [Index change review 1.1.0](examples/index-change-review-1.1.0.json) example combines four approved blocks. The author chose ten rows per page to keep both lists within easy reach. The [1.0.5 example](examples/index-change-review.json) allows page sizes up to 100. Both versions run on saved evidence and require no changes to Splunk or to Discovery's block catalog.

1. In the intended workspace, an administrator opens **Investigate → Modules → Author and manage local modules → Import module** and selects the example file.
2. Under **Test draft**, choose the index, then **Validate and test**. Test a high-volume input as well. Return to the intended input and test again before choosing **Publish reviewed version**. Repeat in each workspace where the example should be available.
3. An analyst selects **Index change review**, chooses the index and runs the module. Read the coverage warnings first. Review activity across reports, then inspect the unresolved matches and the wider consumer list. The unresolved rows are already counted in that list. A match can be direct for one index and inferred for another, so follow the path for the selected index.

The unresolved list and summary include matches from every page. Use the filters to review other kinds of consumers, including views and macros. Confirm definitions, ownership, schedules and usage in Splunk before making a decision. An empty list or a quiet window cannot establish that a change is safe. See the [two-lab authoring exercise](QUALIFICATION_3_5.md#index-change-review-authoring-exercise).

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
