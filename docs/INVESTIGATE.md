# Investigate

Open **Investigate** as an analyst or administrator on the selected connection. Discovery uses the latest readable v2 intelligence blueprint and up to eleven earlier snapshots. Reload evidence after running discovery. No MCP or model call is needed to explore a saved report.

See the [investigation timeline](screenshots/investigate-timeline.png) and [Index impact module](screenshots/investigate-modules.png) with synthetic data.

## What can this connection do?

Open **Chat** with **Latest + live** selected and choose **What can I do here?** You can also type “Which MCP tools are available?” The answer shows the workspace and check time. Checking leaves a draft in the input box untouched. When you select a saved report, Chat stays with that evidence. Return to Latest + live for a fresh check.

| Question | What to look for |
|---|---|
| Can I search? | A listed search tool means Splunk advertises it to this caller. Access to a specific index still depends on the search. |
| Can I trace dependencies? | Companion can provide static references from dashboards, macros and data models during discovery. Its dependency tool is separate from the five Index Freshness tools. |
| Can I check freshness? | The Index Freshness module must be on in Discovery and the Companion must be available to the caller in Splunk. You can still review saved activity with the module off. |
| Can I make an editable dashboard? | Look for Constellation authoring and whether it can inspect a source. Review the outline before choosing **Create Dashboard**. If the tools are missing, ask for SPL for individual panels. A missing tool alone cannot identify an installation or permissions problem. |

The check reads the active catalog and caller, checks available Companion metadata and, when appropriate, checks Constellation status. It runs no event search, calls no language model and creates no dashboard. If verification fails, check the saved profile and TLS in Settings. **Capabilities** distinguishes local feature counts from dashboard availability on the active connection.

As an administrator, open the saved MCP profiles in **Settings**. On an inactive profile, choose **Compare skills with** the active one. Discovery contacts each server with its own saved connection and shows differences side by side. **Tools listed** describes catalog support. To check authoring for the other caller, select **Load** and ask again. Loading changes the available reports, Knowledge Base and tools together. Each investigation stays in its original workspace.

## Compare index activity

Select **Compare reports** from Overview, Findings, Investigate, Discovery or Chat. Choose any two saved runs on this connection in either order. Discovery shows the earlier run first and reads only those two registered reports. No live search, model call or new report is needed.

- **All checked** uses each run’s own population. A larger set of checked indexes can lower the percentage even if the same indexes reported events.
- **Shared** compares the names present in both activity records. Look at the transition rows first. The same active total can hide two indexes changing in opposite directions. The 24-hour volume is an overall figure, separate from per-index event counts.
- **Index evidence** lets you filter by name or change and move through the results. **Not checked** means the index lacks a measurement in that run. **None reported** means an older ledger listed no recent events but did not establish the index type. Only verified event evidence supports a measured zero. Two snapshots cannot prove a sustained decline or an outage.
- Choose **Largest decrease first** or **Largest increase first** to rank by the difference in event counts. Rows without two numeric counts come last and have no numeric difference.
- Choose **Verify** under an index name to see the two filenames, recorded time windows and saved fields for that index. Open either full report for surrounding context. **Use both reports in Chat** keeps the pair selected. If a saved report is missing, inaccessible or inconsistent, resolve the gap before drawing a conclusion.

## Check a disputed count

Choose **Verify** under the index in **Compare reports**. Opening the records reads saved data. A check starts only when you choose a button under **Check in Splunk**.

- **Replay both windows** asks the current Splunk connection for an aggregate count over the later report's exact 24 hours. If the number agrees, Discovery checks the earlier window. Equal windows share one count within this check. A mismatch or an unconfirmed reply stops the check, and the result tells you which windows were attempted. Overlapping windows can include the same events.
- **Replay earlier window** or **Replay later window** appears when only one side has a measured event count, a known index type and a recorded window. You cannot establish the change by replaying just one side.
- **Check last 24 hours** makes one new observation. Use it to investigate current activity when the old report lacks exact bounds. A current count cannot fill a historical gap.

Discovery confirms that the current caller can select the event index before searching. The server chooses the SPL and bounds. Each search returns a single count. An empty result, warning or timeout cannot establish a zero. The receipt shows the query, UTC bounds, counts and any early stop. Reopen the comparison after a connection change or after 30 minutes. A recheck does not update the reports, call a model or add to the Knowledge Base.

## Run an SPL card

Choose **Latest + live** and ask “List indexes
with events in the last hour.” This shows up to 25 ranked groups. Use **Check
another index** for an internal or lower-ranked index that may be missing.
Open **Search that ran** and check the workspace and time on the card.

1. **Run now** captures a rolling window ending at this click. Review the
   suggested duration or choose your own. **Replay original window** reuses recorded UTC bounds.
   Events indexed later can change even the same search over the same bounds.
   For `earliest=0`, the card suggests **Last 30d** unless the question or
   search description supplies a narrower interval. This limit applies only
   to Run now. The original text is still available for copying.
   For a plain suggested index search ending in `| sort 0 - _time | head 1`,
   **Use Splunk’s newest-first order** previews a shorter query.
   [Splunk returns the most recent events first in historical searches](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/9.3/search-commands/head).
   Clear the checkbox to retain the explicit sort. Both options return the
   newest matching event within the chosen interval.
2. The card turns over to show the result and actual times. One aggregate
   can use a single value, a numeric time series can use a line and categories
   can use bars. Use **Table** to check the values. Suggestions use field
   types, the SPL and any compatible dashboard panel hint, locally.
3. **Expand** becomes more prominent for dense charts, clipped labels or
   tables that need more room. The compact line uses every retained point
   with fewer markers. The larger view lets you inspect individual points
   with the arrow keys. The table supports sorting, filtering and paging.
   Close the dialog or press **Esc** to return with the same view and filters.
   The chart and its time column use UTC. To verify a point, type its minute
   (for example, `20:57`) into the filter, switch to **Table** and compare
   the count. Include the date if the minute occurs on multiple days.
   Expand the timestamp to see the original value and offset. Clearing a
   filter restores the returned rows without running the search again.
4. **Show SPL** and **Show result** switch sides without another search.
   **Stop waiting** stops the client from waiting. Splunk may finish the job.
   **Save to Library** saves the query separately. **Use in Chat** and, when
   available, **Plan in Constellation** prepare an unsent request using the
   search and its time bounds. Review it before sending.

The picker favors a bounded range in the SPL and preserves recorded search
bounds. For suggestions it looks for a rolling duration in the question that
produced this reply, then in the text immediately above the search. In a
comparison each labeled card can use its own duration. **Choose time** means
the card needs a decision. A timechart with no other time information can
suggest a window based on its bucket size. For instance, five-minute buckets
suggest six hours. Plain newest-event searches without a window suggest
24 hours. An inferred duration is editable and never starts a search.

**In this chat** counts recorded searches, manual runs and inventory checks
separately. Select a draft to return to its card. Each card shows the latest
manual outcome and the UTC observation time when a result was received.
**Limited** means coverage may be incomplete. **Unconfirmed** means Discovery
could not confirm the outcome. Check Splunk before retrying.

The result lives in the open card. Closing the search panel, changing workspaces
or reloading can discard it. Reload also clears manual status. A restored
draft by itself cannot tell the next analyst whether anyone ran it.
Try the [two-person shift exercise](SHIFT_CHANGE_EXERCISE.md) to practice
passing on the evidence. Running a card does not add the rows to the
transcript, Knowledge Base or a model prompt. Saved-report Chat stays
report-only. An explicit run from a report viewer or library card is a new
live observation. The standalone examples remain offline.

Analysts and administrators can run supported event searches starting with
`index=`, `search index=` or a scoped `| tstats` through a gateway that accepts
the search, both bounds and a row limit. Replace placeholders first. Macros,
subsearches, unsupported commands and conflicting times are refused. A simple
relative `earliest` with an optional `latest=now`, or a matching pair of fixed
timestamps, is sent as fixed MCP bounds. Limits are 30
days, 45 seconds of waiting, 500 retained rows and 40 columns. Large or
sensitive fields may be withheld. A limit warning stays visible in the expanded
view. Expanding cannot retrieve missing rows. An empty result alone establishes
neither index coverage nor health.

### Which index is largest?

This SPL card offers two different checks.

```spl
| dbinspect index=*
| stats sum(sizeOnDiskMB) as sizeOnDiskMB by index
| sort 0 - sizeOnDiskMB
| head 10
```

- **Check total index sizes** ranks the visible inventory by Splunk's
  [currentDBSizeMB](https://help.splunk.com/en/splunk-enterprise/leverage-rest-apis/rest-api-reference/10.4/introspection-endpoints/introspection-endpoint-descriptions).
  Use this for current stored size. It reads up to 500 inventory entries
  independently of the picker. Check the coverage notice before drawing
  conclusions. Federated entries show the local value only.
- **Run now** runs the displayed SPL over the selected window. With no other
  time context, the card suggests the widest supported window of 30 days.
  [dbinspect](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.4/search-commands/dbinspect)
  reports whole buckets, including possible replicated copies. A bucket
  overlapping the last 15 minutes can hold older events. Its full size
  cannot tell you how much data arrived in those 15 minutes.

Each action sends one separate request. Choose **Show SPL** to return to the
same search and picker. Raw bucket listings and other unsupported pipelines
keep their review and copy controls with a reason on the front of the card.

## 3.2 · Environment intelligence

Choose an application to see referenced indexes and their last reported activity. Choose an index to trace potential impact across objects. Clear the application filter to see other consumers. Search names, types or literal sources. History uses each run's 24-hour window and can overlap. The totals count only indexes with recorded evidence. Quiet means previously populated, empty means no historical events were recorded, and unknown covers absent, truncated and failed activity checks. Activity on an index cannot establish that a particular app, sourcetype or dashboard is working.

### Return to an investigation

Type part of an index name. Select **Use** beside
the match, press **Enter** for a single or exact match, or pick from the full
filtered list. Check **Selected** before proceeding. **Esc** cancels the filter
and keeps your previous choice. Choosing an index never submits a Splunk search.

After a reload, **Overview** checks your account and privacy settings before
showing any resume shortcuts. If a check fails, use **Retry account check**
on Overview or **Incognito unknown · Retry** in the header.

Choose **Resume investigation** in the same browser tab.
Discovery checks the latest readable report for this workspace before applying
the saved application, index, list, reference path, enabled state and evidence
filters. If the report or available choices changed,
choose the scope again. **Clear filters** removes the shortcut. To keep a note
or compare observations across sessions, use **Save investigation** instead.

**Resume chat** reopens the workspace’s retained conversation. Neither shortcut
reruns SPL. Both stay hidden when access is unconfirmed or Incognito is on or
unavailable.

### Review potential impact

Open **Investigate → Environment** and choose an index.
The report date and application filter appear above **Potential impact**.
**Reload evidence** rereads saved reports. To capture changes in Splunk, run
Discovery on the selected connection first.

1. Start with **Consumers**. Each matching saved search or view appears once.
   Filter by **Direct**, **Via macro** or **Other indirect**. A search can both
   name an index and call a macro that references it, so the path counts can overlap.
   The review shows one example path of each applicable type. Follow the labeled
   hops back to the selected index.
2. Filter by **Enabled state** and **Available evidence**. Check enabled objects
   first, then review disabled objects and unknown states separately. A disabled
   intermediate definition can still appear in a static path.
3. Open **Supporting definitions** for macros and data models. **Alert listings**
   can describe the same searches already in Consumers. Adding those lists to
   the consumer count would overstate the evidence.
4. Review **Coverage gaps** even if the consumer list is empty. This list covers
   the selected application and text filter across all indexes. A missing or
   partial definition, a shell without a static query and an unresolved reference
   need different follow-up. An object with a partially readable query can appear
   in both Consumers and Coverage gaps. A gap alone establishes no index link.

All counts cover the full selected list. The review displays ten rows per page.
Changing the application, index, object filter or list starts a new selection.
**Reset list** clears only the filters within that list.

**Owner** refers to the account on the object. The app, report author and viewer
cannot establish that fact. **Run evidence** requires a dated execution on the
same saved search. A schedule, a dashboard reference or activity in the index
cannot establish that the search ran. A recorded run does not establish dashboard
use or business impact. Where evidence is unknown, check permissions and recent
activity in Splunk with the app administrator before a change.

Companion 0.4.6 keeps raw ownership on Splunk and supplies no execution history.
Its reports normally show **Unknown** for both. **Try a synthetic impact review**
opens a [standalone exercise](../examples/fixtures/potential-impact/) with one
dated execution, known and missing owners and an unsent note. No actual index,
object name or connection is passed to the guide.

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
