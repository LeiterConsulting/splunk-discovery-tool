# Investigate

These local checkpoints build on 3.1. Open **Investigate** as an analyst or administrator on the selected connection. Discovery uses the latest readable v2 intelligence blueprint and up to eleven earlier snapshots. Reload evidence after running discovery. No MCP or model call is needed to explore a saved report.

## 3.2 · Environment intelligence

Choose an application to see referenced indexes and their last reported activity. Choose an index to trace potential impact across objects. Clear the application filter to see other consumers. Search names, types or literal sources. History uses each run's 24-hour window and can overlap. The totals count only indexes with recorded evidence. Quiet means previously populated, empty means no historical events were recorded, and unknown covers absent, truncated and failed activity checks. Activity on an index cannot establish that a particular app, sourcetype or dashboard is working.

Dependency extraction runs before ledger sampling on new reports. It follows literal search references, embedded dashboard queries and unambiguous same-app macro, saved search and data model references up to five hops. It never executes a definition. Static matches are leads, including disabled objects. Cross-app sharing, tokens, generated SPL, lookup contents and full SPL semantics cannot be resolved reliably. An unlisted reference does not rule out impact. Older sampled ledgers and unsuccessful steps carry a warning.

Limits per report are 3,000 objects, 64 references per object, 12,000 references total, 50,000 traversal operations, 32 KiB of characters per query and 64 KiB per view. Investigate skips unreadable reports and files above 24 MiB. Data stays in the existing workspace report directory.

## 3.3 · Intelligent investigations

Suggested checks rank quiet and resumed indexes by potential consumer count. Select one to scope the evidence. Save an investigation to keep an observation with an optional note. Resume it on this connection to compare the original counts with a new report, add observations, close, reopen or delete. A stale tab cannot overwrite a newer revision. Private timelines under `output/workbench` use the configuration key, account and workspace. Standalone mode has one shared local identity. Each identity can keep 100 investigations per workspace, each with 25 observations, until deleted. The original report is referenced by filename and can be removed separately.

Knowledge Base matches use literal application or index tokens in checked-in metadata. Review the match field, date and summary. No embeddings or AI calls are needed. Draft question in Chat adds a reviewable question to the current composer. Chat's normal provider, Knowledge Base and Incognito policies apply on Send. Index Freshness still requires a separate review and an approved index.

## 3.4 · Dashboard review

When Constellation authoring is available, a plotted chat search with at least three distinct labels can offer an unsent request. A report with one fenced, grouped SPL search can offer a plan. Both use the normal planner, privacy policy and connection checks. Verify the source and time before inspection. These leads alone do not prove feasibility.

Inspect returns sample metadata through the existing MCP contract. With complete coverage, three or more rows, a scalar measure and a time or grouping field present in at least 80% of rows, Discovery can suggest a four-panel comparison locally. Review the group cardinality, meaning of maxima, units, time window and source grain before replacing the outline. Sample metadata does not prove business semantics or distinct values. An incomplete or empty sample gets remediation advice. The generated `measure [name]` and `dimension [name]` annotations require a matching current inspection before Create. Manually written natural language remains advisory. Existing Create, receipt recovery, Studio and editable Constellation links are unchanged.
