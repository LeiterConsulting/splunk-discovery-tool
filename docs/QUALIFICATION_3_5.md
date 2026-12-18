# Discovery 3.5 qualification

December 17, 2026 · Local review

**Hold at 3.5.** A third investigation needed a way to connect index activity to search dependencies. The existing editor and three result components were enough once that block was available. The primary constraint on trustworthy results is how much evidence the MCP inventory exposes. A visual builder would inherit the same constraint.

## 1. Discovery and dependency evidence

Discovery ran the v2 pipeline against both saved connections over verified management TLS, with Incognito and local Ollama for report analysis. Lab 210 used the trusted DNS name for its saved address in the test process. The saved connection settings did not change. Read-only management REST under the same Splunk identity provided a separate comparison. Discovery has no new REST fallback.

| Verification | Lab 52 | Lab 210 |
| --- | ---: | ---: |
| Visible MCP tools | 13 | 9 |
| Constellation tools | 3 | 0 |
| Saved searches in the initial report | 219 | 500 |
| Saved searches in the corrected overview, detail and native inventory | 219 | 609 |
| Direct index links also found by parsing native definitions | 145/145 | 195/195 |
| Independent check of simple positive index predicates found in native searches | 140/140 | 181/181 |
| Inferred links independently verified through an intermediate saved search | 3/3 | 3/3 |
| Enabled search matches for quiet indexes | 5 | 1 |

Two fresh snapshots per connection were registered in the scoped Report Library. All seven earlier records were preserved. A second process confirmed that the local Knowledge Base on each host contained both of its new snapshots and neither from the other host. All 27 discovery steps and the three local model stages succeeded on each retained run. Early diagnostic runs stayed out of the library, including the truncated Lab 210 sample with a failed use-case enrichment.

These are per-snapshot measurements. The comparison joined unique saved searches by app, kind and name. It checked the disabled flags and both hops of each inferred link in native SPL. The direct-link comparison reused the extractor on independently read definitions. The separate positive-predicate check used a narrower matcher. Neither check establishes the full semantics of arbitrary SPL or runtime use of a search. The report windows overlap and cannot establish a day-over-day trend.

The first Lab 210 run hit a fixed 500-row limit. An intermediate change recovered all 609 searches in detail but left the overview at 500. Discovery now reads the input schema before planning the first request, applies a bounded limit and records the effective limit in the overview and run metrics. Both labs advertised support for 1,000 rows. A gateway error encoded in tool text can no longer pass as an empty successful inventory.

**Coverage remains partial.** The initial inventories listed 65 and 290 views without searchable definitions and 8 and 353 macros without app attribution. Lab 52 also omitted app names for nine alerts. A successful tool response does not imply access to all native definitions. Investigate now distinguishes listed objects, known applications and inspected searches. Run summaries and Chat carry the coverage caveat. Do not infer that an index is safe to retire from a short consumer list.

## 2. Chat and Report to Constellation

Each flow used the signed-in Discovery application routes in an isolated test workspace with the saved Lab 52 MCP connection. Both planners used the scoped Knowledge Base and local Ollama. The Report input was the existing synthetic service-health runbook. The Chat input was the same synthetic exercise in conversation. Only reviewed synthetic briefs went to Constellation authoring. Lab 210 remained the negative control.

The first Chat attempt exposed a routing miss for “one-page dashboard.” An early Report proposal incorrectly attributed a failure to a service with zero failures. Those proposals were never submitted. Discovery now recognizes one-page requests and omits proposed findings that do not match complete sentences in the selected evidence. Both saved briefs retained a verbatim investigation goal among their observations. A subsequent local filter omits common instructions and questions. That final adjustment was regression-tested without creating additional dashboards. The review also exposed an unsuitable maximum for an error flag. The optional service comparison now asks for confirmation of row grain and binary flag meaning before relying on a sum.

Both corrected proposals contained four panels on one page without outline edits. Both Inspect calls returned 12 rows with complete coverage. Exactly two sequential Creates returned `created`. Fresh Status matched each receipt. Each native dashboard and its draft were private to the caller, had identical Studio JSON and retained the draft conversation. All eight data sources started with the exact inspected SPL and used `-1h` through `now`. Native execution returned the following for both dashboards.

| Panel | Expected and observed |
| --- | --- |
| Request count | 12 |
| Failure count | 3 |
| Ten-minute failure trend | 3 failures in total |
| Requests and failures by service | 4 requests per service, with 2 checkout, 1 catalog and 0 search failures |

The live browser check remains open. Splunk Web on port 8000 presented a certificate outside the trusted management chain. No trust exception was added. Both actual draft snapshots and native results were replayed locally through Constellation's built UI and embedded Splunk renderer. The four panels rendered and the request tile could be selected for editing in each. The Chat version left more vertical room for the charts. The Report version used larger totals. This verifies the saved content and local rendering. It does not certify Splunk Web navigation, a live editor save or native browser layout.

## 3. Third module

[Quiet index consumers](examples/quiet-index-consumers.json) asks which enabled saved searches to review when a previously populated index goes quiet. It uses `activity`, the new `quiet_consumers` block and `summarize`. It runs over local evidence only. There is no new UI component, generic expression language or automatic Chat send.

The browser editor loaded, validated, published and ran the example on a fixture. In isolated workspaces with fresh reports, an administrator tested and published it, then an analyst ran it across quiet indexes and an active control. Stale workspace requests and analyst publication were rejected. Disabled or unknown searches and incomplete activity have regression tests. The example remains optional. It was not published to shared operator workspaces.

## Local checks

The final runs passed 920 Discovery tests, 20 Companion tests, both the Dashboards and Workbench browser suites, the frontend synchronization check and Ruff. The Workbench suite exercised the editor, an unsent Chat draft, mobile layout and 288 contrast checks across three themes. Its fixture assertions are separate from the live report and MCP checks above.

## Before revisiting 4.0

1. Verify the two saved links through a trusted Splunk Web origin. Check Studio and the private drafts in the signed-in editor.
2. Prioritize a caller-scoped source of app and definition metadata. Retain the explicit coverage warnings when unavailable.
3. Repeat the workflow with an analyst using the documented [module authoring steps](INVESTIGATE.md#try-the-third-workflow). Record whether the remaining difficulty is discovering the right blocks, composing them or missing evidence.

Live reports, native definitions, receipts, links and screenshots stay out of version control.
