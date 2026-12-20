# Discovery 3.5 qualification

December 17–19, 2026 · Local and live lab review

See the [3.5 publication review](PUBLICATION_REVIEW_3_5.md) for the latest Companion 0.4.6 results and analyst evaluation. Earlier sections describe the builds tested at the time.

**Hold at 3.5. Defer the visual workflow builder.** The [first walkthrough](#quiet-index-consumers-walkthrough) found five usability problems and the [analyst retest](#analyst-retest-on-port-8003) covers the fixes. The [first authoring exercise](#index-change-review-authoring-exercise) exposed an early row limit that hid unresolved references. The [authoring retest](#authoring-retest-with-pagination) recovered all 79 omitted index–object matches in the saved evidence. A [third author](#block-picker-and-result-navigation-exercise) used the picker to connect a new block and place its results without manually editing bindings.

## Dashboard coverage and object pairing

December 19, 2026 · Discovery 3.5.0 on port 8003 · Companion 0.4.4 build 15

**Use these results for dashboard inspection and comparison.** Two fresh reports per lab paired all 3,751 inventory rows. They represent 3,701 distinct objects and 50 additional alert listings for saved searches. All matched on visible evidence. This test does not establish identical definition text or exhaustive detection coverage.

| Check | Lab 52 | Lab 210 |
| --- | ---: | ---: |
| Report pair | `20261219_164244` and `20261219_164437` | `20261219_164728` and `20261219_165004` |
| Views with a readable search before → after | 190 → 191 of 442 | 493 → 521 of 874 |
| No static query, including view shells | 243 including 201 shells | 347 including 221 shells |
| Remaining partial views | 8 | 6 |
| Macros / data models | 222 / 3 | 735 / 31 |
| Saved searches / lookup files / MCP alert rows | 219 / 147 / 9 | 609 / 419 / 41 |
| Paired rows / distinct objects | 1,042 / 1,033 | 2,709 / 2,668 |
| Unpaired per report before → after | 375 → 0 | 1,069 → 0 |
| Report Library files / indexed files / passages | 52 / 52 / 177 | 49 / 49 / 169 |

**What the extra 29 inspections cover.** One classic view on each host uses a search string with nested time bounds. Lab 210 also has 26 older Studio definitions with 76 visualization searches, plus one form referencing two same-app shared panels. Both panel references resolved uniquely, with two query nodes across the pair. The 76 inline searches include 12 direct searches and 64 saved-search references. All 64 references have candidates in other apps. Of these, 60 point to app-shared candidates and four to global candidates. Discovery leaves those links unresolved pending evidence of effective scope. It never dispatches saved SPL for this inspection.

**What remains unknown.** Lab 52 has four views with SPL2, two custom views and two Studio definitions without a source map. Lab 210 has two views with SPL2, two custom views and two with empty queries. The six SPL2 views contain 328 SPL2 sources. The 590 views with no static search include 422 shells, 160 classic views and eight Studio definitions with test or empty sources. Neither a shell nor an incomplete definition establishes absence of runtime dependencies.

**Alert coverage differs by gateway.** The installed MCP templates use different endpoints and filters. Lab 52 lists nine saved searches from the default namespace. All have the default `always` condition and no actions. None of the 22 caller-visible searches with a non-default condition appears in that list. Lab 210 checks across namespaces and all 41 listings match a non-default condition. Every alert row matched its native saved search by exact search text, name, verified app, enabled state, alert type, actions and schedule. These are inventory aliases. Use native saved-search settings and execution history to assess alert behavior. The built-in registrations were left intact.

**How to verify**

1. Compare the caller and verified TLS endpoint, then compare every gateway page with the direct Companion response and an independent native collection. All 14 pages on Lab 52 and 30 on Lab 210 matched. Verify app, name and owner for each scoped identity, retaining duplicate names. Check the query nodes and unsupported structures separately from the shared extractor. Lookup evidence covers file metadata only.
2. Run two new Incognito reports through the signed-in app per lab with local Ollama. Each completed 28 collection steps and three model stages. Check the [comparison](INVESTIGATE.md#compare-object-evidence), application and index filters, and both citations in the local Chat comparison. Verify that prior file and passage hashes remain present and that the other workspace stays unchanged. Earlier reports retain their original evidence.
3. Compare against the last report before this update. The 252 and 381 differences in view inspection are coverage changes. The earlier 375 and 1,069 rows lack scoped comparison keys. Never pair them retroactively. In the browser, expand all nine and thirteen pages of coverage differences respectively.

The [Companion upgrade](../discovery-companion/README.md#optional-dependency-evidence) preserved startup, roles, request ledgers, local configuration, caller access, catalog definitions and enablement. Neither installation requested a restart. Lab 210 retained its prior restart notice. The archive SHA-256 was `b55cae9ea1d0c64682f81834303f04b7b0705aa2f5d4c4ed3b0f0a3837f80750`. AppInspect returned zero failures or errors and the same four warnings as build 14.

## Verified index activity and lookup file apps

December 19, 2026 · Discovery 3.5.0 on port 8003 · Companion 0.4.3 build 14

**Use this review for activity and lookup attribution.** Earlier exercises below recorded the behavior of previous builds. In particular, the earlier Lab 210 result of eight quiet indexes and one enabled saved search included four metric indexes. The matching search referenced an active metric index.

| Final saved evidence | Lab 52 | Lab 210 |
| --- | ---: | ---: |
| Report timestamp | `20261219_162417` | `20261219_162651` |
| Standard inventory → verified inventory | 178 → 265 | 248 → 248 |
| Event / metric / unspecified types | 178 / 76 / 11 | 180 / 68 / 0 |
| Disabled across all types | 86 | 79 |
| Event counts matched / enabled · total events | 115/115 · 998,850 | 124/124 · 5,476,849 |
| Active / quiet / empty event indexes | 6 / 16 / 93 | 15 / 4 / 105 |
| Point counts matched / enabled · total points | 53/53 · 4,607,713 | 45/45 · 7,217,669 |
| Metrics with points / without points | 1 / 52 | 3 / 42 |
| Enabled search matches for quiet indexes | 5 | 0 |
| Standard lookup list → verified file and app pairs | 22 → 147 | 317 → 419 |
| Distinct lookup file apps | 12 | 24 |
| Comparable views, macros and data models unchanged | 667 | 1,640 |
| Report Library files / indexed files / passages | 44 / 44 / 149 | 41 / 41 / 141 |

The saved gateway and independent management requests used verified TLS and the same principal on each host. Discovery ran two fresh reports per lab through authenticated sessions on 8003 with Incognito enabled and local Ollama. The normal provider was restored. Prior report files and Knowledge Base passages retained their hashes. Companion upgrades preserved verified caller access, tool registrations and enablement, roles, local policy, ledger and startup time. The existing restart notice on Lab 210 predated the upgrade.

**How to reproduce the checks**

1. Read the native index collection with `datatype=all` and compare names, types and disabled flags. Unspecified types stay outside the event and metric populations.
2. Read the exact epoch bounds from the saved blueprint. Repeat the grouped event and metric searches using native oneshot. Check every eligible name and count, including zero counts. The fixed 24-hour window ends ten minutes before collection. The first five-minute trial showed late data on Lab 210. Native index times confirmed three events arrived after dispatch. A two-hour sample of the affected index showed a maximum ingestion delay of 483 seconds. The delay reduces drift. Late and backfilled data can still change a later replay.
3. Run Quiet index consumers over every index choice. Verify positive matches against enabled native searches. Check that no metric receives a quiet recommendation, including the active metric with static consumers on each host.
4. Compare the full multiset of app and filename pairs against the caller's native lookup table files collection. Verify the app filter for both copies of each of the five duplicate filenames on Lab 210. File scope alone cannot resolve a lookup definition. During testing, inferring resolution from filenames produced seven apparent object changes on Lab 52 and 55 on Lab 210. Keeping these references unresolved removed all 62 false changes when comparing the final reports to the last pre-fix reports. Reports from that build lack lookup file comparison keys.
5. Verify the active and zero-point states in the browser, including the displayed window cutoff. Compare saved points with the scoped environment memory and verify report comparison still uses the event population for event transitions.

The [operator guide](INVESTIGATE.md#index-activity-and-lookup-files) describes interpretation and fallback behavior. The [Companion contract](../discovery-companion/README.md#optional-dependency-evidence) lists the projected fields. These checks cover the two labs and their existing callers. They do not establish completeness for distributed search, other roles or unsupported dashboard definitions.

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

### December 19 follow-up on app and search coverage

Both fresh standard MCP reports completed 27 discovery steps and three local Ollama stages with Incognito active. The test reports stayed in isolated directories. The nine Lab 52 alerts without an app each matched exactly one saved search by name and SPL. All 41 Lab 210 alerts kept their reported app. Missing, conflicting and ambiguous matches remain unassigned. Neither lab returned inspectable views through its standard inventory. Joining on a view name alone would be unsafe. Five view names on Lab 52 and fifteen on Lab 210 occurred more than once in native inventory.

**Initial comparison before deployment.** Both labs still ran 0.4.0. The test used verified native GETs as the same principal as the saved gateway. Only the new tool's advertisement and MCP response were simulated. Discovery collected the other evidence through its normal gateway. The [live verification](#live-companion-041-verification) subsequently reproduced the counts below through both real gateways.

| Evidence | Lab 52 | Lab 210 |
| --- | ---: | ---: |
| Standard views with an app / listed | 0 / 65 | 0 / 290 |
| Candidate views with an app / caller-visible native views | 442 / 442 | 874 / 874 |
| Views with inspected queries | 189 | 481 |
| Views with partial or unsupported definitions | 209 | 253 |
| Views with no readable query | 42 | 126 |
| Views over the inspection limit | 2 | 14 |
| Views with a direct or inferred index link | 72 | 192 |
| Standard macros listed without an app | 8 | 353 |
| Candidate macros scoped and inspected / native | 222 / 222 | 735 / 735 |
| Standard data models listed without search definitions | 2 | 29 |
| Candidate data models scoped and inspected / native | 3 / 3 | 31 / 31 |

The candidate's paged app and name counts matched separate native inventories including duplicates. A second pass through discovery and blueprint assembly returned the same graph across 9 and 18 pages respectively. All four Studio originals and saved copies from the previous exercise were inspectable on Lab 52. A separate literal predicate check confirmed 18 and 78 direct index references in uniquely identified native macros. It did not verify all inferred paths. The candidate follows only unique same-app links and distinguishes simple macro calls by argument count. More complex calls remain unresolved.

Both results remain **partial**. Most unsupported views use custom view markup. Some dashboards contain no recognizable search, reference external panels or exceed inspection limits. An inspected definition can still contain dynamic scope. No search execution, exhaustive dependency coverage or safe index retirement follows from these counts.

### Live Companion 0.4.1 verification

On December 19 both labs upgraded from 0.4.0 build 11 to **0.4.1 build 12**. The installed app and running operator handler agreed on build 12. The same archive was used on each lab, SHA-256 `392f75c116825924c38f4aa658aaeb626f4c4714355b8565b9e8082f96d84200`. Neither install requested a restart. Startup times did not change. Lab 210 had a pre-existing restart notice that remained present.

The new GET handler denied access with an empty allowlist on both labs. Each authenticated MCP gateway returned `dependencies_disabled` and no rows before its caller was allowed. Only the verified token user for that connection was added to the dependency allowlist. Both calls then succeeded. Each lab gained one enabled tool, `discovery_companion_lab_get_object_dependencies`. All previous definitions, enabled IDs, caller roles and capabilities, pilot and transport settings matched the pre-upgrade state. Index Freshness stayed off with its five registrations disabled.

| Live readback | Lab 52 | Lab 210 |
| --- | ---: | ---: |
| Tools visible to the saved caller, before → after | 13 → 14 | 9 → 10 |
| Catalog definitions, before → after | 22 → 23 | 30 → 31 |
| Retained freshness requests, before → after | 6 → 6 | 2 → 2 |
| Real gateway pages equal to the direct handler | 9 / 9 | 18 / 18 |
| Views, macros and models matched to native objects | 667 / 667 | 1,640 / 1,640 |
| Views with search definitions fully inspected by the extractor | 189 / 442 | 481 / 874 |
| Views with incomplete inspection | 253 | 393 |
| All scoped objects in the graph, including standard types | 917 | 2,607 |

Each independent inventory read used the native views, macros or data model endpoint under the same authenticated caller. The comparison matched native app, name and owner identity, preserving the three extra view rows and two extra macro rows with duplicate app/name pairs on Lab 210. Reapplying the shared extractor to the native definitions yielded identical inspection states and references. A separate literal matcher verified 18 and 82 macro index predicates including duplicates. All four previously reviewed Studio dashboards on Lab 52 were inspectable.

The live servers returned one REST reply per MCP result, with `truncated=false` and `total_rows=1`. The original local fixture omitted those fields. The first Lab 52 call exposed a parser rejection. Discovery 3.5 now checks that wrapper separately from the inner 100-object pages. Truncation, mixed content and contradictory counts remain errors.

The first checks used an isolated 3.5 process and the saved gateway tokens. For Lab 210 the process supplied the certificate's DNS name and lab CA because the original IP was absent from the certificate and the old profile disabled TLS verification. The optional tool requires verified TLS. The shared profile and its workspace were subsequently migrated together as described below.

Fresh Incognito reports on each gateway completed all 27 discovery steps and three local Ollama stages without pipeline errors. Reopening the saved blueprints reproduced the native comparison counts and retained each coverage warning in Investigate, the run quality summary and compact Chat context. Both gateways rejected an unsupported object kind. A separate local check with verification disabled made no dependency requests and retained the standard lists with warnings for all three types.

The automated analyst exercise on the new reports returned five matching enabled searches across 16 quiet indexes on Lab 52 and one across eight on Lab 210. The two active controls returned no matches and explained why. Final catalog readback still showed the three Constellation tools on Lab 52 and none on Lab 210.

### Running Discovery on port 8003

Discovery 3.5.0 now uses the corrected MCP parser. Lab 210's existing profile uses the trusted DNS hostname and lab CA with its original encrypted token. The host contributes to the workspace key. Changing the URL alone would have selected an empty Report Library and Knowledge Base. The offline migration backed up the encrypted configuration, report registry, runtime state and both workspaces, checked the destination was unused, then moved the Lab 210 directory and updated the session bindings, runtime and summary keys, and index paths. No persistent alias joins workspaces.

The service ran one new discovery per lab through the authenticated application on port 8003 with Incognito and local Ollama. Each run completed 27 discovery steps and three model stages. Investigate reproduced the native comparison above, including the incomplete definition warnings. Report Chat retrieved three passages per lab. Each citation and its text matched that lab's index.

| Running app check | Lab 52 | Lab 210 |
| --- | ---: | ---: |
| Original report files with matching SHA-256 | 15 / 15 | 13 / 13 |
| Original passages preserved by source and content | 50 / 50 | 43 / 43 |
| Report sessions after the new run | 4 | 4 |
| Report files reopened after restart | 19 / 19 | 17 / 17 |
| Indexed passages after the new run | 64 | 57 |

Worker status had lost its connection label during reload. It now retains the label and profile, and recovers legacy labels only from a saved connection with the exact workspace key. After restoring the saved OpenAI configuration and Lab 52 selection, both status labels matched their connections. The authenticated app rejected stale workspace requests and denied access to the other lab's reports. Constellation remained available on Lab 52 and its tools remained absent on Lab 210. The temporary analyst logins were removed. This automated check leaves the human usability exercise open.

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

The initial browser check stopped because Splunk Web on port 8000 presented a certificate outside the trusted management chain. No trust exception was added. Both draft snapshots and native results were replayed locally through Constellation's built UI and embedded Splunk renderer. The four panels rendered and the request tile could be selected for editing in each. The Chat version left more vertical room for the charts. The Report version used larger totals. The [signed-in browser check](#signed-in-splunk-web-verification) below covers the subsequent deployment.

### Follow-up on editing and link recovery (local review)

Discovery and Constellation replayed both synthetic briefs locally. The test used the saved four-panel Studio definitions in place of new model responses and simulated Splunk storage and MCP transport. It exercised the brief parser, draft creation, editing and Status checks in both projects. Each new draft contained one short editing guide. Both drafts retained the reviewed purpose and requirements, along with all eight panel searches across the pair. Renaming a selected chart changed only that chart's title. The original private Studio definition stayed intact. A repeated submission with the same request ID produced one Studio write per example. After a simulated Web address change, one Status call per example returned both links with their original IDs.

The Discovery browser test separately checked losing and recovering a draft link after reload. The [handoff instructions](SPLUNK_DASHBOARDS.md#reopen-a-dashboard-or-recover-a-link) explain the two destinations. Existing drafts retain their saved conversation. The new guide applies to future drafts once the Constellation change ships.

Before the certificate change, a separate read-only check using Discovery's configured CA verified Lab 52 management on port 8089. Splunk Web on port 8000 failed issuer verification.

### Lab 52 deployment and live draft edits

Discovery 3.5.0 started on port 8003 using the normal signed-in workspace. Lab 52 upgraded from Constellation 1.1.3 build 74 to the handoff test package based on 1.1.5 build 76. This package differs from the published 1.1.5 release. The handler revision is `1f8921675fb5`. Splunk requested no restart. All 30 owner-scoped draft records, 27 private views, two retained creation receipts, roles, pilot and provider settings, 22 catalog definitions and 17 enabled entries matched immediately after installation.

Both first-pass plans used the signed-in Discovery routes in an isolated workspace with the saved Lab 52 gateway, two scoped reports, the local Knowledge Base and local Ollama planning. The normal listener kept its configured provider. Only the reviewed synthetic briefs went to Constellation. Both inspections returned 12 rows with complete coverage. Exactly two Creates succeeded. Native execution of all eight saved searches reproduced the panel values above and preserved the inspected base SPL and time range.

The editor test ran the packaged browser bundle locally and routed its requests to the live Constellation and Splunk services over verified management TLS. It selected **Total Requests** from the conversation focus list, sent a title change, used **Save to Splunk** and **Save private copy**, and reopened each draft.

| Entry point | Edited title | Independent readback |
| --- | --- | --- |
| Chat | Requests in the last hour | Four panels, private copy matching the edit, original unchanged |
| Report | Total service requests | Four panels, private copy matching the edit, original unchanged |

The native view count increased by four, the draft count by two. Both reopened drafts kept the guide, conversation, source, purpose and requirements. Fresh gateway Status still returned each original receipt. The previous active draft was restored. Both editors briefly labeled new previews stale before reporting four complete results at the next 30-second check.

### Signed-in Splunk Web verification

On December 19, Lab 52 began serving its new Web certificate and intermediate on 8000. The hostname and chain verified against the lab root. Management on 8089 retained its previous certificate. After the restart, KV Store was ready and the MCP catalog and enabled set matched the earlier snapshot. Discovery's gateway returned the original receipts for both requests.

Using an isolated Firefox profile with the lab root and an explicit `en-US` locale, the same Splunk user opened all six existing links directly in Splunk Web. The two Studio originals still showed **Total Requests**. Both private copies and both Constellation drafts showed their respective edited titles. All six pages rendered the two totals, the failure trend and the service comparison with the expected values above. Both drafts restored the guide, conversation and selection and reached four complete snapshots.

In each live editor the tester toggled selection mode, composed and cleared an unsent change, opened **Save to Splunk**, verified **Save private copy** was enabled and cancelled. The copies from the earlier live saves were reused. No additional dashboard or draft was created. A final readback confirmed the original definitions, edited copies, draft histories, private permissions and previous active draft.

The initial Firefox check used a browser-specific trust store because macOS did not yet trust the lab root. An automated profile reported the invalid language tag `undefined`. The draft preview failed even though four searches completed. Setting the browser locale to `en-US` allowed the same deployed app to render both drafts.

### Safari and macOS trust

On the same day, the operator approved adding the verified lab root to the test user's login keychain for SSL server authentication. The four existing user trust records were unchanged. Native validation accepted the Web hostname and rejected an unrelated hostname. No certificate warning was bypassed. Use the DNS name in the receipt links. The certificate does not cover the server's raw IP address.

Safari 27.3 opened both original dashboards, both private copies and both drafts with a secure connection and no certificate warnings. Each page matched its saved ID and displayed 12 requests, 3 failures, the trend and the service comparison. Both drafts displayed the editing controls and the prior conversation. Each reached four complete snapshots after its initial stale indication. The previous active draft was restored and both gateway receipts still matched. The saved copies kept their edited titles, and the originals retained **Total Requests**.

## 3. Third module

[Quiet index consumers](examples/quiet-index-consumers.json) asks which enabled saved searches to review when a previously populated index goes quiet. It uses `activity`, the new `quiet_consumers` block and `summarize`. It runs over local evidence only. There is no new UI component, generic expression language or automatic Chat send.

The browser editor loaded, validated, published and ran the example on a fixture. In isolated workspaces with fresh reports, an administrator tested and published it, then an analyst ran it across quiet indexes and an active control. Stale workspace requests and analyst publication were rejected. Disabled or unknown searches and incomplete activity have regression tests. The example remains optional. Both shared catalogs returned to their original state after the walkthrough.

### December 19 analyst-role exercise

In isolated workspaces, the administrator loaded the sample, tested an active control, changed to a quiet index, retested and published locally. Publishing the old review after changing inputs returned 409. Analyst publication returned 403 and requests with stale workspace identity returned 409. Run histories remained separate. These checks used authenticated test accounts and automation.

Across 16 quiet indexes on Lab 52 and eight on Lab 210, both standard and expanded evidence yielded five and one matching enabled saved searches respectively. Each host's active control correctly returned no matches. Every run retained the incomplete coverage warning. The expanded view inventory adds investigation leads without broadening this module beyond enabled saved searches.

Two points of friction were reproducible. The administrator had to find and paste the JSON example, and an empty list did not explain whether the scope was eligible. The editor now offers **Load quiet index example**, labels index activity and requires a new review when test inputs change. Empty results explain active, empty, unknown and quiet windows separately. A human analyst has yet to assess whether the blocks and their bindings are easy to understand.

### Quiet index consumers walkthrough

December 19, 2026 · Discovery 3.5.0 on port 8003 · Quiet index consumers 1.0.0

One independent AI agent acted as a Splunk analyst new to Discovery. This exercise provides a usability assessment from a proxy. No human participant was observed. The agent knew the task and workflow name. It received no navigation hints, expected counts or candidate names. It used screenshots, visible text and controls in separate signed-in analyst browser sessions, first Lab 52 and then Lab 210. The second lab benefited from practice. The exercise tested using a published workflow. It did not test authoring a new one.

The facilitator validated the optional example against each workspace's saved reports, published it temporarily through the local publication service and checked the browser results against the report data. Each lab had four snapshots. No new discovery, Chat submission, case edit or Splunk write was needed.

| First-pass task | Lab 52 | Lab 210 |
| --- | --- | --- |
| Identify a potential consumer | First suggestion, one enabled saved search | Second suggestion, one enabled saved search |
| Explain a quiet index with no match | No enabled search found in the available evidence | First suggestion, eight disabled searches, ten views and eight macros. Correctly predicted zero eligible searches before running |
| Exclude an active control | 69,755 events, ineligible | 74,970 events, ineligible |

**Six of six without hints.** Both active controls had direct references from enabled searches. Activity correctly excluded them. Both positives showed the application. The analyst checked **Environment** to verify direct references. Neither view established an individual owner. The analyst proposed checking expected feed cadence, responsibility, scheduling and actual execution before escalating. These are potential dependencies. Neither execution nor an outage follows from a saved reference.

On a second pass the analyst distinguished unknown activity on Lab 52 from a measured quiet zero. The same index name produced a positive result on Lab 210. The analyst manually repeated the Lab 52 positive. Its report, module digest, evidence, warnings and result matched. **My recent module runs** retained the inputs and step counts, with no saved result rows or replay control.

#### Independent checks

The facilitator compared the eight analyst runs and one additional browser control with their saved receipts. A separate local check exercised every picker choice against the same reports. Expected states came from the recorded activity measurements. Expected matches came from enabled saved search definitions with direct index references in the report. This checks consistency with the snapshots. It cannot establish full Splunk coverage or verify an inferred positive because all six observed positive links were direct.

| Local check | Lab 52 | Lab 210 |
| --- | ---: | ---: |
| Picker choices checked | 184 | 271 |
| Quiet with an enabled match | 5 | 1 |
| Quiet with no visible enabled match | 11 | 7 |
| Active | 6 | 15 |
| Empty | 93 | 146 |
| Unknown | 69 | 102 |
| Saved search definitions inspected | 219 / 219 | 609 / 609 |
| Views with incomplete or unavailable inspection | 253 | 393 |

All 455 local results agreed with the report checks and retained partial status. The latest evidence recorded historical events for all 24 quiet indexes and zero in their measured 24-hour windows. None of the six positive indexes showed an active window in the three earlier snapshots. **Quiet** describes the measured window. A recent transition from active to quiet requires additional evidence.

#### Findings before the fixes

1. **High priority · Prevent false reassurance.** Active, unknown and quiet without a match each displayed `0 objects · 0 unresolved · 0 indexes`. The explanations below the activity history rescued the task. Put eligibility and the reason above totals. Show “Activity unknown”, “Active, outside this check”, “No recorded history” or “Quiet, no enabled matches in available evidence” as appropriate. Scope unresolved counts to returned matches. Distinguish the 24-hour measurement, search coverage and broader view gaps. Retest all four states and a positive with the explanation visible before scrolling.
2. **High priority · Keep the right run expanded.** The facilitator left the third history entry open on a quiet zero, then ran an empty index. The third position stayed open but changed from run 3 to run 4, which had unknown activity. The list uses position as its key. Use stable receipt identity, or explicitly close the entry. Retest with two runs in the same minute and confirm that expansion cannot silently move to another receipt.
3. **Medium priority · Keep evidence in context.** The analyst lost the selection and result when returning from **Environment** to **Modules**. Label the link as direct or inferred next to the saved search, label its app, and state when ownership is unavailable. Preserve the result while reviewing the same report and workspace. Invalidate it on a scope change. For repeat runs, offer to reuse inputs and identify any change to report or module version.
4. **Medium priority · Explain what the suggestion counts.** Lab 210's top suggestion counted 26 references across all object types. A separate enabled-search count would explain why the second suggestion was the stronger lead for this module. Keep the broader count for general investigations.

The analyst found **Investigate → Modules** and traced activity through the quiet consumer filter to the summary using **Review workflow**. The technical binding syntax needed interpretation, but it did not block the task. The strongest evidence supports improving how the app explains and preserves results. The exercise provides little evidence about the need for a visual authoring tool.

After the walkthrough the facilitator removed the temporary analyst accounts and test receipts from the running instance. Authenticated readback confirmed both original two-module catalogs and four snapshots per lab. Local checks confirmed unchanged Knowledge Base passage counts. Discovery continued on the same process and port.

### Analyst retest on port 8003

December 19, 2026 · Discovery 3.5.0 · Quiet index consumers 1.0.0

| Finding | Change in 3.5 |
| --- | --- |
| Ambiguous zeros | Show eligibility, the 24-hour measurement and coverage before the counts. Suppress generic empty totals. Only measured quiet windows get a match count. |
| History changed under the reader | Use the existing unique receipt ID and show its short form. **Reuse inputs** prepares a manual run against the current report and flags changed versions or reports. |
| Result lost during review | **Review in Environment** scopes the wider references. Returning to **Modules** retains the selection, inputs and result. Reloading evidence or changing workspace clears the view. |
| Unclear dependency | Show the app, enablement, direct references and inferred paths beside each search. Mark the individual owner as unavailable. |
| Misleading suggestion counts | Retain the ranking by all visible references and show the enabled saved search count separately. Exclude disabled and unknown enablement from that count. |

An independently briefed AI analyst used separate signed-in browsers against the updated application. The facilitator supplied the question and workflow name and withheld candidate names and expected results. The analyst worked from Lab 52 first. The first Lab 210 browser stopped responding after opening Investigate, before any module run. The facilitator reopened the same screen in a separate browser. The analyst completed both labs without task hints.

| Browser exercise | Lab 52 | Lab 210 |
| --- | --- | --- |
| Positive | First suggestion, 1 enabled search in 3 references | Second suggestion, 1 enabled search in 1 reference |
| Active control with a visible enabled consumer | 69,755 events, excluded | 74,970 events, excluded |
| Measured quiet, no enabled match | 1 disabled search, 1 view and 1 macro | 8 disabled searches, 10 views and 8 macros |
| Unknown and empty controls | Distinguished no measurement from no recorded history | Distinguished no measurement from no recorded history |
| Repeat of the positive | Same evidence, new receipt | Same evidence, new receipt |

The analyst explained both direct links, the application and the limits of the evidence. On Lab 210 the analyst used the enabled count to skip the top suggestion with 26 references and find the positive on the first try. The initial receipt stayed expanded on the correct run after three more entries arrived on each lab. The quiet-zero result and the repeated positive both survived the round trip through **Environment**.

All 12 browser results agreed with the respective saved reports. The receipt history matched the responses after every run. Rechecking all 455 index choices locally produced the same classifications as the original walkthrough. No live positive used an inferred link. All results remained partial. Inspecting every listed saved search cannot establish complete dependency coverage or prove a search ran.

Three more browser loads per lab reached the module and the expected picker size. The initial Lab 210 stall remained unexplained. The facilitator restored both original catalogs and removed temporary accounts and receipts. The report registry, eight blueprint files and both sets of indexed passage content matched the baseline. Capability health checks refreshed all eight timestamps and the encrypted configuration bytes changed. Separate readback confirmed the expected endpoints, TLS verification, workspace identities, provider and Lab 52 selection.

The analyst still had to transfer an Environment filter explicitly or choose from a long index list. Technical step names and the reasons for partial status were harder to interpret from a receipt alone. These observations concern the analyst workflow. The exercise did not test authoring a new module.

### Index change review authoring exercise

December 19, 2026 · Discovery 3.5.0 on port 8003 · [Index change review 1.0.5](examples/index-change-review.json)

A fresh AI agent experienced with Splunk and JSON was asked to identify potential consumers, prioritize uncertain references and review activity before a team changes an index. The author had the browser UI and a local text file for editing. The author worked without source code or project documentation. The facilitator supplied no suggested blocks, binding hints or expected counts. This is one technical author's experience. It does not measure how approachable JSON would be for a person unfamiliar with it.

The author copied **Index impact**, inspected **Application coverage**, and used the approved block list to combine four operations. The selected index feeds `activity` and `impact`. Both `summarize` and `unresolved` consume the retained impact rows. The same objects can appear in the full list and in the manual review subset. The definition introduces no new code, components or remote calls.

**Authoring.** Across six drafts the author used **Validate and test** 15 times, including 13 successful previews. The first rejection displayed a regular expression for a description over 100 characters. The other rejection clearly explained the maximum when the author deliberately tried 200 rows. There were no block or binding rejections. After initial unaided tests, the facilitator provided high-volume inputs. The author increased the example's limit from 50 to 100 rows, moved activity above the longer lists and clarified the scope of the summary. Replacing the JSON reset the test selection and the first preview used the first index automatically.

**Analyst verification.** The facilitator temporarily published the same reviewed version through the running app on each workspace. The same agent then used fresh analyst sessions without publication controls. These six prescribed browser runs used the latest saved reports. Each included four activity snapshots and remained partial.

| Lab and case | Visible references before cap | Returned | Unresolved returned | Unresolved beyond cap |
| --- | ---: | ---: | ---: | ---: |
| 52 · active | 25 | 25 | 10 | 0 |
| 52 · quiet | 0 | 0 | 0 | 0 |
| 52 · high volume | 124 | 100 | 64 | 15 |
| 210 · active | 13 | 13 | 2 | 0 |
| 210 · quiet | 0 | 0 | 0 | 0 |
| 210 · high volume | 205 | 100 | 72 | 63 |

The active cases included 10 and 2 inferred links respectively. Both high-volume runs matched the final previews exactly. Independent checks traced references in the saved dependency graphs and checked activity from the reports. Local execution matched the expected retained rows, summary, unresolved subset and warnings across all 184 and 271 index choices. Three choices exceeded 100 references. Across those three scopes 79 unresolved matches fell outside the retained rows. This counts index–object pairs, which can include the same object on more than one index. Even the pre-cap counts describe only the available report evidence.

On Lab 210 the first 100 of 205 references were all saved searches. The remaining 105 included 52 views, 31 macros, 11 alerts, seven more saved searches and four data models. A correct warning still leaves an analyst without that part of the review. The enabled-search priority is a label. The first unresolved result in Lab 52's high-volume case was disabled.

**Decision.** Keep the JSON contract and improve the existing editor first. Show field limits and validation beside the relevant control, preserve an explicitly chosen test input through edits and explain the order of truncation, filtering and totals. For review quality, evaluate counting and prioritizing matches before limiting displayed rows while keeping execution bounded. Show retained counts and remaining rows for each list. A visual canvas cannot recover omitted evidence. Revisit it if authors repeatedly fail to connect available blocks after these changes.

The temporary catalogs and test accounts were removed. Authenticated readback confirmed both original module lists, the same running process, the same report registry, eight unchanged report snapshots and unchanged indexed passages on both workspaces. The example remains available for [optional installation](INVESTIGATE.md#review-an-index-before-a-change).

### Authoring retest with pagination

December 19, 2026 · Discovery 3.5.0 on port 8003 · [Index change review 1.1.0](examples/index-change-review-1.1.0.json)

A second AI author received the same pre-change review question with fresh browser sessions and no prior results, source code or project documentation. The author first tried Capabilities, found Investigate → Modules, copied Index impact, compared the other examples and built a five-block draft. Its first tests worked on both workspaces. The author independently chose the two highest-volume indexes.

The author found a mixed-module defect. A quiet-index message at the top of the module could say consumers were unassessed even while a matching view appeared below. The final four-block module uses impact, summarize, activity and unresolved. It sets ten rows per page to shorten the distance between the two lists. The original five-block draft also informed a separate fix that scopes the quiet message to its own check whenever other consumer lists are present.

The facilitator then supplied smaller cases and asked for an invalid edit. Setting `max_rows` to 101 showed a field-specific error before submission, disabled testing and removed publication approval. Restoring valid JSON retained the selected index. Publication required a fresh test. The author verified last pages separately for the full list, unresolved subset and views. The first pass also caught a saved-search sorting cue that remained on a views-only list. It now appears only on the unfiltered list. Warnings identify the output and distinguish unknown activity from unresolved references.

**Saved evidence comparison.** An independent traversal of the saved dependency graphs checked direct and inferred references, unresolved paths and four activity windows. The original module and the new one were evaluated locally across all 184 index choices on Lab 52 and 271 on Lab 210. Three choices exceeded 100 matches.

| Lab and scope | All matches | Unresolved before | Unresolved now | Views | Pages of 10, all / unresolved |
| --- | ---: | ---: | ---: | ---: | ---: |
| 52 · largest | 124 | 64 | 79 | 35 | 13 / 8 |
| 210 · largest | 205 | 72 | 135 | 52 | 21 / 14 |
| 210 · second largest | 104 | 64 | 65 | 34 | 11 / 7 |

All 79 formerly omitted unresolved index–object pairs are now included. One object can reference several indexes. The figures describe only the available saved inventory. The latest reports left 253 of 442 views uninspected on Lab 52 and 393 of 874 on Lab 210. A quiet result with zero matches does not establish that an index is safe to change.

**Running app.** The author confirmed that the mixed draft retained a matching view when activity was unknown, retained 25 consumers for an active index, and distinguished one enabled quiet search from three possible consumers for a quiet index. Replacing the JSON kept the chosen input. The final draft passed the active, quiet and largest-scope previews on both labs. The views filter removed the saved-search sorting cue only from the filtered list.

The facilitator temporarily published the reviewed 1.1.0 definition in both workspaces. Automated checks used separate signed-in analyst accounts to verify **259 page responses** through the running app, 75 on Lab 52 and 184 on Lab 210. For all three large scopes the checks compared every page of both dependency lists against the independent ordering, including enabled, disabled, unresolved and every available object-kind filter. Concatenated pages matched the expected rows exactly. Changing users invalidated a page request, analysts could not submit draft definitions, and navigation created no extra receipts.

**Analyst exercise.** The same agent used fresh analyst sessions without authoring controls. All six runs matched the author previews, including the four activity windows and partial coverage warnings. On Lab 52 the three runs returned 25, zero and 124 matches with 10, zero and 79 unresolved. On Lab 210 they returned 13, zero and 205 matches with two, zero and 135 unresolved. Filtering one list to views preserved the other list’s last page and the overall count. Each history still contained exactly three receipts.

Authenticated readback after cleanup confirmed the two original catalogs, unchanged report registry, eight unchanged snapshots and unchanged indexed content across 64 and 57 Knowledge Base passages. The temporary accounts were removed. No new Splunk discovery or live searches were required for this exercise.

**Decision.** Keep the editor in 3.5. Both AI authors wired the blocks successfully. The second author highlighted finding Modules, choosing compatible bindings and scrolling between lists. A pointer from Capabilities to Investigate → Modules and searchable, type-aware block suggestions are smaller experiments for a future human walkthrough. A practitioner who rarely edits JSON should try the workflow before making a decision about a visual builder.

### Block picker and result navigation exercise

December 19, 2026 · Discovery 3.5.0 on port 8003 · [Index change consumer triage](examples/index-change-consumer-triage.json)

A fresh AI author received the index-change review question, access to the signed-in browser interface and a text editor for the portable draft. The author had no access to prior results or implementation details. The exercise used the existing saved reports on Lab 52 and Lab 210. This is a technical proxy exercise. It does not measure human authoring time.

The author copied Index impact, browsed the approved blocks and chose **Evidence gaps for manual review**. The picker offered the full consumer list as its sole compatible source. In one addition the author placed the new list before the full list. The author made one manual JSON pass for identity, wording, recommendation and action. All workflow connections and result ordering came from the UI. The same definition passed its first preview in both workspaces.

The author independently picked both high-volume scopes. On Lab 52 the preview showed 124 possible consumers and 79 unresolved. Filtering the gaps list to enabled saved searches yielded 38 matches across two pages. On Lab 210 the author navigated to page six of the 135 gaps and page nine of the 205 consumers. Each preview showed four saved activity windows and partial coverage.

The follow-up search for `count` returned **Dependency summary**. The picker required a choice between the full list and gaps. Rebinding the existing total cleared the previous review, kept the selected index and allowed an exact undo. This exposed two usability issues. The binding section closed on change, and a custom title could suggest the old scope. The editor now keeps the section open and each summary identifies the actual source and reports partial evidence.

After the fix the author reproduced the change on Lab 52. The summary went from 124 consumers to 79 gaps and back to 124 after Undo. The two underlying lists held steady. The section remained open and the summary identified the correct source each time. On Lab 210 the author confirmed the full-list caption and moved between counts and consumers with both headings visible below the sticky menu.

Independent checks matched the saved graphs and activity windows for 455 index choices. A separate signed-in check compared 93 page responses across all three scopes exceeding 100 consumers, including every available filter. This exercise used 25 rows initially and up to 50 per filtered page. The earlier 259-response check used a ten-row limit. Both traversals covered all the expected matches. The checks also confirmed that another user could not reuse the page snapshot and that an analyst could not request a draft page.

The facilitator temporarily published the reviewed definition in each workspace. In fresh analyst sessions the same agent saw no authoring controls. All six runs matched the previews. Lab 52 returned 25/10, 0/0 and 124/79 consumers/gaps. Lab 210 returned 13/2, 0/0 and 205/135. Both large cases retained the last gaps page while filtering consumers to 35 and 52 views respectively. Across 16 recorded jumps in the author and analyst sessions, focus reached a visible heading, selections remained stable and no run, test or page request fired. Two browser helper actions timed out when pagination changed the control numbers. Refreshing the control list resolved both. Each workspace retained exactly three analyst receipts.

After removing the temporary publications and test accounts, authenticated readback verified the original catalogs and unchanged report registry, eight saved reports and 121 indexed passages. The module remains available as an optional example. Keep the picker in 3.5 and defer a visual builder. The author suggested editable fields for identity, existing result titles and agent options as the next usability experiment.

### Form-only authoring exercise

December 19, 2026 · Discovery 3.5.0 on port 8003 · Index change review, ID `index-change-review-k47`, version 1.0.1

A fresh AI author familiar with Splunk used the signed-in browser on Lab 52. The browser helper allowed ordinary form fields, the picker, and transfer of an unchanged download through the file chooser. It blocked Advanced and provided no commands to read or write the definition. The author received no prior results or block suggestions. This was a proxy exercise on saved evidence.

The author copied Index impact, edited the name, ID, version and description, retitled all three initial results, and inserted the evidence-gap list ahead of all consumers. They chose dependency guidance, a recommendation for unresolved references and no Chat action. Both first previews succeeded. Lab 210 imported the unmodified Lab 52 download. Both preview requests contained exactly the downloaded definition. The report scope was selected separately in each workspace.

Choosing **Never** on Lab 52 removed the recommendation despite 79 gaps and preserved the guidance. Version `1.0` produced a field error and disabled testing and download. Restoring `1.0.1` preserved the chosen index. The unmodified draft recommended review for 10 gaps among 25 consumers on Lab 52 and 2 among 13 on Lab 210. Both quiet controls had four zero-event windows, no matching consumers, guidance and no recommendation. All previews indicated partial coverage.

The author flagged the distinction between the saved selectors and the draft inputs, and the meaning of a completed count in a partial run. The form now distinguishes **Run a saved module**, **Test draft** with its own name and version, and **Draft preview**. The summary step says **Counted available matches**. On the revised build the author imported the original file again in both workspaces. The Lab 52 saved index selector remained unselected through the draft test. Lab 210 kept its separate saved application selection.

An independent traversal of the saved evidence agreed with the module across 184 index choices on Lab 52 and 271 on Lab 210. Separate analyst accounts checked 93 page responses across the three largest scopes against the expected order and filters. Another user's snapshot and analyst requests for draft pages were rejected.

The facilitator temporarily published the exact download in both workspaces. All six runs in fresh analyst sessions matched their previews. The module offered no Chat action or authoring controls to the analyst. The application’s global Chat remained available.

| Workspace | Smaller case, consumers / gaps | Quiet case | Largest case | Last pages, gaps / consumers |
| --- | ---: | ---: | ---: | ---: |
| Lab 52 | 25 / 10 | 0 / 0 | 124 / 79 | 4 / 5 |
| Lab 210 | 13 / 2 | 0 / 0 | 205 / 135 | 6 / 9 |

Six result jumps retained page state and focused the requested heading without new requests. A browser helper timeout after controls changed was resolved by refreshing the control list. Each analyst retained three distinct receipts. Cleanup restored the original catalogs and removed the test accounts. Authenticated readback confirmed the unchanged report registry, eight saved reports and 121 indexed Knowledge Base passages.

**Decision.** Keep the 3.5 form and defer a visual builder. The author completed the exercise without opening Advanced. The next usability candidates are search within the long index selector and moving technical binding paths out of the analyst summary.

### Index search and analyst summaries

December 19, 2026 · Discovery 3.5.0 on port 8003

A fresh AI analyst used separate signed-in browser sessions and the unchanged Index change review 1.0.1 download from the form exercise. The analyst received three target names per workspace without expected counts. The facilitator temporarily published the reviewed module for the exercise. All inputs came from the saved reports on the selected connection. This exercise did not refresh Splunk data.

| Workspace | Index choices | Smaller case, consumers / gaps | Quiet case | Largest case |
| --- | ---: | ---: | ---: | ---: |
| Lab 52 | 184 | 25 / 10 | 0 / 0 | 124 / 79 |
| Lab 210 | 271 | 13 / 2 | 0 / 0 | 205 / 135 |

Mixed-case fragments narrowed the choices. On each lab a miss preserved the selected index and its result. Run remained available for that selection. Choosing a different index cleared the previous result. Each summary named **All identified potential consumers** as the source of the total. The rendered summaries and workflow reviews showed no binding paths.

All six results covered four saved activity windows and showed partial coverage. The four cases with gaps recommended further review. Neither quiet case triggered a gap recommendation. Zero visible consumers cannot establish that changing the index is safe.

Independent checks compared all 455 choices and 1,179 index–object relationships with the saved evidence, then checked 93 page responses across the three largest scopes. Separate 390-pixel browser checks on both workspaces selected the last index in Environment, transferred the choice into Modules and cleared an unsuccessful search without running a module.

The analyst reached the last gap and consumer pages in both workspaces (4 and 5 on Lab 52, 6 and 9 on Lab 210). Six jumps kept the correct page state and moved focus to the destination without a new request. All six receipts agreed with the reviewed previews and the saved evidence. Cleanup restored both original catalogs and removed the temporary accounts. The report registry, eight reports and 121 indexed Knowledge Base passages compared equal afterward.

**Remaining friction.** The selected index scrolls out of view while paging. After a search miss, Run still applies to the previous selection. Keep the target visible in long results and near Run. Expanded receipts should say “up to 50” for this module since the default list shows 25. The analyst also wanted a definition of the referenced-index total and less repetition of report filenames. The [guide](INVESTIGATE.md#35--local-modules) explains the distinction between scope and references. Keep the 4.0 decision on hold.

### Analyst retest of scope and page limits

December 19, 2026 · Discovery 3.5.0 on port 8003 · Index change review 1.0.1

A fresh AI analyst received three target names per lab and no expected counts. They used separate signed-in sessions and the unchanged module from the form exercise. Both workspaces used their four saved reports. The test did not dispatch new Splunk searches.

| Check | Lab 52 | Lab 210 |
| --- | --- | --- |
| Target beside Run after an unsuccessful search | Retained the selected index | Retained the selected index |
| Target while paging and jumping | Matched the run | Matched the run |
| Page size in the form and receipt | 25 default, 50 maximum | 25 default, 50 maximum |
| Largest case, consumers / gaps | 124 / 79 | 205 / 135 |
| Last pages at 25 rows, gaps / consumers | 4 / 5 | 6 / 9 |
| Last pages at 50 rows, gaps / consumers | 2 / 3 | 3 / 5 |

The smaller cases returned 25 consumers with 10 gaps and 13 consumers with two gaps respectively. Both quiet cases returned zero visible consumers for four zero-event windows. All six runs reported partial evidence. A miss left the previous selection in place. Choosing another index cleared the old result. The action reads the selected inputs and the pinned bar reads the run’s inputs. See [the run and its receipt](screenshots/investigate-modules.png) and [a mobile list](screenshots/investigate-pinned-mobile.png) using synthetic data.

The analyst completed all six reviews and inspected all six distinct receipts. The three fixes passed on both labs. The two sets of three run results matched their previews, including warnings and recommendations. All ten jumps preserved the page state and focused the destination without a new request. An independent traversal covered all 455 index choices and 1,179 index–object references. A separate paging check validated 93 responses, including filters and caller isolation. Cleanup restored the original catalogs and removed the test accounts. The report registry, eight reports and 121 indexed Knowledge Base passages were unchanged.

## Local checks

The initial qualification passed 920 Discovery tests, 20 Companion tests, both the Dashboards and Workbench browser suites, the frontend synchronization check and Ruff. The Workbench suite exercised the editor, an unsent Chat draft, mobile layout and 288 contrast checks across three themes. Its fixture assertions are separate from the live report and MCP checks above.

The handoff follow-up passed 922 Discovery tests, the Dashboards browser suite, the frontend synchronization check and Ruff. Constellation reported 713 Python and 153 frontend tests passing along with its build, packaging and local AppInspect checks.

The pre-deployment coverage follow-up passed 933 Discovery tests, 26 Companion tests, Workbench and Dashboards browser regressions, frontend synchronization and Ruff. The Workbench check included the new coverage breakdown at mobile width. The reproducible 0.4.1 archive and two separate catalog payloads passed checksum verification. Local AppInspect precert reported zero errors and failures after correcting the setup flag and write permissions. Four warnings covered SplunkJS, Python compatibility, cluster replication and Cloud role access. The package ID check skipped the absent optional `app.manifest`.

After the live gateway parser correction, 934 Discovery tests and 26 Companion tests passed, along with frontend synchronization and Ruff. The new regression covers the real single-reply wrapper across multiple pages and rejects malformed counts, truncation and conflicting metadata.

The running-app follow-up passed 935 Discovery tests, including a regression for restoring workspace labels across worker reloads, plus Ruff and frontend synchronization.

The usability update passed 937 Discovery tests in a fixed build directory, Ruff, frontend synchronization and the Workbench browser suite. The first suite run detected a concurrent rebuild in its own directory. The repeat used unchanged files. The browser suite checked mobile and desktop layouts, 333 contrast checks across three themes, a controlled inferred search through a macro, stable expansion across repeated runs, manual reuse and invalidation on report reload. The inferred example used synthetic data.

The authoring exercise passed all 939 Discovery tests, including new checks for inferred links, the unresolved subset and an unresolved reference just beyond the retained rows.

The pagination update passed 942 Discovery tests, Ruff, frontend synchronization and the browser suite. Checks cover explicit scope selection, invalid definitions, changes beyond the first page, role and identity boundaries, stable run history, filtering, last-page navigation, mixed quiet and impact outputs, and a 390-pixel mobile layout.

The picker update passed 943 Discovery tests, Ruff, frontend synchronization and the browser suite. Tests reject cyclic and disconnected binding alternatives, exercise insertion and undo, and change the source of a summary. A delayed page response completed after a jump without pulling focus back to the previous list. The browser run included mobile layout and 339 contrast checks across three themes.

The form update passed 945 Discovery tests, Ruff, frontend synchronization and the browser suite. Tests cover partial edits, invalid labels and versions, separation of saved and draft scopes, stale reviews after changes to titles and agent options, definition-only downloads, invalid imports and reimport with no selected index. The browser checked a 390-pixel layout and 342 contrast checks across three themes.

The index search update passed 945 Discovery tests, Ruff, frontend synchronization and the Workbench, Settings profiles and Dashboards browser suites. Workbench ran 348 contrast checks across three themes. Synthetic tests cover ambiguous fragments, exact matches, keyboard selection, separate draft inputs, hidden count sources, quiet checks outside their scope and preservation of author bindings. The Settings fixture verified that pressing Enter to choose an index did not submit a freshness job.

The scope and limit update passed 945 Discovery tests, 26 Companion tests, the Workbench, Settings profiles and Dashboards browser suites, 360 contrast checks across three themes, Ruff and frontend synchronization. Additional synthetic receipts verified a ten-row maximum, a single row and a legacy per-step limit.

## Decision on continued 4.x work

**When 4.x planning resumes, revisit [two-report Chat](#two-report-chat).** Have an analyst explain an apparent drop caused by wider collection, identify a real change on a shared index, and follow both citations without coaching. Reassess whether the supported comparison questions cover the analyst's needs before broadening the workflow. This review stays deferred with 4.x.

**Zero demonstrated technical blockers to starting a scoped 4.x change on the tested 3.5 base.** All three qualification exercises have working examples. The earlier [gateway comparison](#live-companion-041-verification) and [Safari walkthrough](#safari-and-macos-trust) complement this retest of module authoring and operation. The current exercise used saved evidence. No new gateway inventory or live dashboard creation was needed. This assessment covers the tested paths and makes no claim about an unspecified 4.x release.

**One decision remains.** The project is on hold at 3.5 by request. Decide which user problem warrants a 4.x change before starting implementation. The form-only exercise succeeded, so the evidence does not establish a need for a visual workflow builder.

| Finding | Measured extent | What it affects |
| --- | --- | --- |
| Definition coverage | 646 of 1,316 views (49.1%) lacked full inspection. Of those, 462 were partial, 168 unavailable and 16 over the inspection limit. All 828 saved searches, 957 macros and 34 models in the two inventories were inspected. | Exhaustive dependency claims. A zero count alone cannot clear an index for removal. |
| Activity evidence | 171 of 455 index choices (37.6%) had unknown activity. Of these, 63 on Lab 52 and 79 on Lab 210 also had no visible consumers. | Automated retirement advice. Verify activity and ownership before a disruptive change. The dependency traversal limit also applies. |
| Human validation | Two walkthroughs below remain unobserved with human participants. The recent results come from AI participants. | Confidence in usability and the business case for a visual builder. |
| Mobile layout | In both signed-in emulations the shared header reached 433 pixels in a 390-pixel viewport. The module itself fit. Touching the visible position opened Review workflow in both sessions after the automated locator missed the vertical viewport offset. | A separate narrow-screen layout issue. Verify on a physical device before claiming mobile readiness. |

**Recommendation.** If further development is authorized, start with the largest measurable loss of evidence. Separate unsupported view constructs from missing access and use native comparisons to measure how many of the 462 partial definitions become fully inspectable. Retain uncertainty labels for the remainder. Defer a visual builder until an observed authoring task shows a limitation of the existing controls.

## Stage 1 on Discovery 3.5

On December 19, 2026, Discovery stayed at **3.5.0** on port 8003. Both lab search heads were updated from Companion 0.4.1 build 12 to **0.4.2 build 13**. The operator handlers reported build 13. The installed archive had SHA-256 `8f914c2046b693e0928676529f20ace2bd8df809b89ba3e8319f6511e2cfc21d`. Neither update requested a restart. Lab 210 had a restart notice before installation and retained it. Both startup times, roles, configuration, caller allowlists, request ledgers, catalog definitions and enablement matched the pre-install snapshots. Index Freshness stayed off.

### Native comparison

Each connection used its saved TLS-verified profile. We compared two fresh Discovery collections per lab against native Splunk under the same Splunk identity. Each run finished all 27 discovery steps. We used temporary reports to test comparison without modifying the Report Library or sending the reports to a model. Both runs per lab produced the same counts.

| Measure | Lab 52 | Lab 210 |
| --- | ---: | ---: |
| MCP pages matching the direct handler per run | 9/9 | 18/18 |
| Views, macros and models matched to native app, name and owner | 667/667 | 1,640/1,640 |
| Extra rows sharing an app and name, preserved separately | 0 | 5 |
| Views fully inspected before → after | 189 → 190 of 442 | 481 → 493 of 874 |
| Partial views / views with no readable query / over limit | 9 / 243 / 0 | 34 / 347 / 0 |
| Macro definitions inspected | 222/222 | 735/735 |
| Model definitions inspected | 3/3 | 31/31 |
| Standard saved searches matching native app, name and exact search text | 219/219 | 609/609 |
| Identities paired across the two new reports | 667 | 1,640 |
| Rows excluded per report without comparable identities | 250 | 967 |

Every Companion page matched the direct route. The projection was recomputed against native definitions with the shared extractor. Independent checks found all five literal index references from the newly readable larger views in their native query nodes and confirmed 18 and 82 macro index predicates. The standard saved-search comparison was a separate native read. The five extra rows on Lab 210 comprised three views and two macros. No lookup by display name was used to pair them.

**How much coverage improved.** Full inspection rose from 670 to 683 of 1,316 views. Thirteen of 16 over-limit definitions became fully inspectable and three became partial. Of the original 462 partial entries, 422 were empty or label-only shells. Reclassifying them as having no readable query added zero inspected views. The other 40 remained partial. The remaining 633 views include 590 without readable queries and 43 partial definitions. A matching inventory, a quiet window or a zero count cannot establish absence of consumers.

### Running app and regression checks

- The signed-in 8003 app served the tested frontend and current Python fingerprint. Both assignments retained four reports each, with unchanged report bytes, session registry and Knowledge Base passages. Existing evidence still shows 189 and 481 inspected views. New collections carry the new counts and identities. Comparison rejected legacy pairs and mismatched workspaces. Constellation remained available on Lab 52 only.
- The signed-in analyst checks covered 184 and 271 index choices. On each host a pending search blocked Run. Clearing it allowed one Index impact run. The result showed **Run finished**, **Partial evidence** and report-wide definition counts. A subsequent search miss and Enter preserved the result, with exactly one local receipt. The temporary analyst accounts and their test receipts were removed from active use.
- Each signed-in Chromium emulation tested 320, 360, 390, 640, 768 and 1,024 CSS pixels. All five header buttons had unobstructed touch targets. Document width matched the viewport at every size, including the long index names on Lab 52. Review workflow opened on a direct tap. These are emulated viewport tests. Physical mobile and human usability checks remain open.
- 947 Discovery tests and 27 Companion tests passed. Workbench, settings profiles and dashboard browser regressions passed, including comparison of changed evidence and pending searches. The Index Freshness repeat-submit test used a fixture. No live pilot or dashboard writes were enabled. AppInspect precert reported zero errors, zero failures, four existing warnings and one skipped check. The warnings concern custom configuration replication, knowledge object access, Python scripts and SplunkJS.

This is a local 3.5 qualification update. No 4.0 implementation or release was started.

### Knowledge Base growth on 3.5

The signed-in app on port 8003 rebuilt both indexes from the six saved discovery sessions on each connection. Each gateway responded to a fresh catalog check. The Report Library, Knowledge Base, capability health and chat checks used the assigned connection.

| Check | Lab 52 | Lab 210 |
| --- | ---: | ---: |
| Eligible report files indexed and reopened | 27/27 | 25/25 |
| Original passages matched by filename and content hash | 92/92 | 85/85 |
| Report-backed chat citations matched to local passages | 3/3 | 3/3 |
| Isolated growth test, files indexed | 47/47 | 45/45 |
| Isolated growth test, passages | 192 | 185 |

For the growth test, disposable copies of each workspace used one file and one passage as the limits for other sources. Adding 20 temporary reports with five passages each exceeded the former live ceilings of 32 files and 128 passages. All original passages remained. The live settings, reports and session catalog were preserved. Rebuild failures and backdated files were tested separately.

Both live connections rejected requests carrying the other workspace's scope. The browser opened the eight files from the latest two runs per connection and checked the Knowledge Base at 390 and 1,440 CSS pixels. The readiness message now follows the selected workspace even if the global index is older. All 955 Discovery tests and the Workbench and settings profile browser regressions passed. The existing session retention policy, per-file extraction budgets and chat context limits still apply.

## Historical report selection in Chat

On December 19, signed-in analyst sessions on port 8003 selected each of the eight saved runs on each connection. The check compared the readiness score, index count, cited filename and displayed fields with the corresponding registered intelligence blueprint. All 16 matched. The same chat session ID was reused for the API checks, including a deliberately conflicting history message.

| Connection | November 23 run | Readiness | Indexes | December 19 run | Readiness | Indexes |
| --- | --- | ---: | ---: | --- | ---: | ---: |
| Lab 52 | 12:48:10 | 78/100 | 25 | 14:28:16 | 72/100 | 178 |
| Lab 210 | 12:30:44 | 78/100 | 64 | 14:33:36 | 73/100 | 248 |

These are counts saved by the respective discoveries. Differences in collection coverage can affect the counts. This comparison does not establish live inventory growth.

The browser selected the oldest run, reloaded, opened its original file, used **Ask in Chat** on the latest run, then returned to the oldest and finally **Latest + live**. The expanded evidence matched each selection. The API checks also compared three risks, three recommendations and the score breakdown against each oldest blueprint. A foreign timestamp, a changed workspace and malformed input could not trigger a latest-report answer. A test with identical timestamps in two workspaces checked connection isolation.

The live checks used Incognito and direct recorded facts. A separate local Ollama check used the saved-report prompt on each of the four runs in the table. It verified that the generated interpretation included the recorded score and index count and cited the overview. Citation checks validate excerpt references. They cannot guarantee every model inference. No fresh discovery or Splunk write was needed.

### Follow-up advice and historical citations

In the December 19 retest, the same inventory question ended with either “Recommend one bounded follow-up” or “Suggest one bounded follow-up.” Before the fix, the first wording restricted retrieval to saved recommendations. The second could match unrelated saved searches named “Inventory.” Chat now treats both verbs as requests for advice. An explicit request to list the report's recommendations still reads that section directly.

Signed-in Chromium sessions used the November 23 runs on port 8003 with Incognito and local Ollama. Lab 52 received “recommend” first and Lab 210 received “suggest” first. Both turns in each session showed identical numbered evidence and opened the selected blueprint. The first citation covered readiness and inventory. The second used the saved 24-hour measurement for enabled event indexes.

| Connection | Readiness | Total indexes | Active / checked | Activity |
| --- | ---: | ---: | ---: | ---: |
| Lab 52 | 78/100 | 25 | 6 / 24 | 25% |
| Lab 210 | 78/100 | 64 | 16 / 62 | 25.81% |

The percentages describe the saved window. The model can vary its follow-up advice. The recorded values and their citations remain visible even when the advice cannot be verified. All 967 tests passed. After restoring the saved OpenAI configuration, authenticated checks confirmed the same application build and unchanged report and Knowledge Base evidence in both workspaces. No additional OpenAI request was made for this fix.

### Two-report Chat

On December 19, authenticated browser sessions on port 8003 paired the November 23 report with the penultimate December 19 report on each connection. Neither selection was the latest report. Lab 52 started with the earlier run and Lab 210 with the later run. The two citations stayed chronological after reload and a follow-up question. Each link opened the registered file. The selectors and action remained available at 390 CSS pixels.

| Connection | Reports | Overall active / checked | Active on the shared set | Later-only checks |
| --- | --- | --- | --- | ---: |
| Lab 52 | Nov 23 12:48:10 and Dec 19 14:26:43 | 6/24 → 6/115 | 6/24 → 6/24 | 91 |
| Lab 210 | Nov 23 12:30:44 and Dec 19 14:31:01 | 16/62 → 15/169 | 16/62 → 15/62 | 107 |

On Lab 52 the same six indexes were active. The overall rate fell from 25% to 5.22% because the later run checked 91 additional indexes. Five shared indexes recorded different event volumes. On Lab 210 one shared index went from active to quiet, while wider coverage accounted for most of the overall rate difference. A quiet window cannot establish a current outage.

The API test compared four pairs per connection in both orders against the saved activity ledger. The two most recent reports on each connection also had comparable Companion identities. The comparison matched 667 objects on Lab 52 and 1,640 on Lab 210. The November reports lacked those identities, so object changes for the large date gap stayed unknown. The checks covered missing or duplicate selections, mismatched workspaces, incomplete ledgers, and equal counts hiding opposite activity transitions.

These comparisons run directly against two registered blueprints. The implementation uses exact index names and verified Companion identities. It does not infer an object's creation or deletion from one-sided visibility. No fresh discovery, live search, model call or Splunk write was needed. All 973 Python tests and the Workbench, settings profile and dashboard browser regressions passed.

## Upgrading and rolling back

3.5.0 remains a local review build. Use the tested 3.5 revision or a later verified 3.5 commit. The initial consolidation at `49db65a` lacks the rollback fix in `c7fff4a`.

1. Finish active jobs, stop Discovery and record the current Git revision and Python environment. Keep a private backup of `.config.key`, `config.encrypted`, `security.db` (including any SQLite sidecars) and the entire `output/` directory together. Include custom storage paths and referenced CA files. Protect this copy like the running installation.
2. Switch the application code in the same install folder. Keep the data paths, saved profile names and endpoints unchanged. Run `bash install.sh --restart` on macOS or Linux, or `.\install.ps1 -Restart` on Windows. Check which version and install folder are serving the intended port.
3. Sign in and check each profile, report history and a known Knowledge Base match. The first search upgrades a previously indexed 3.1 collection. **Reindex** also performs the upgrade. Wait for it to finish. If an earlier review build used the alternate collection name, or a rebuild was interrupted, complete a successful reindex in 3.5 for that workspace before switching back.
4. For a code rollback, stop Discovery and preserve the current 3.5 state separately, including anything added since the upgrade. Switch a clean install back to `v3.1.0` and restart with the same data and Chroma environment. Recheck sign-in, scope, files and retrieval before running new indexing jobs. **A reindex on 3.1 reapplies its file and passage limits.** It can reduce searchable coverage even though all report files remain. A subsequent 3.5 rebuild restores full eligible coverage.
5. If recovery from backup is necessary, restore the matching key, vault, database and output together into a separate stopped installation at the corresponding version. Check it before switching over. Restoring a pre-upgrade snapshot alone omits later additions.

### Qualification evidence

On December 19, clean macOS clones used Python 3.13.14 and Chroma 1.5.9. The frontend rebuilt without a tracked diff. Ruff, strict compilation, shell syntax, 976 Discovery tests, 27 Companion tests and Companion archive and registration checksums passed. Browser checks covered visualization, connection settings, troubleshooting, environment memory, dashboards, Workbench, authentication, account functions and 165 contrast surfaces across five themes. These were local checks. Windows and Linux installers were outside this run.

The original rollback test reopened all reports but returned **zero of six** expected Knowledge Base matches on 3.1.0. Its reader always opens the original collection name. A 3.5 rebuild could leave only the alternate collection. Discovery now records the published collection ID during the rename, so an interrupted rename can be recovered on either side. The repeat returned **six of six**. Fault tests cover interrupted rename, interrupted final summary write and an unrecognized collection ID.

The saved lab data was already on a 3.5 review build. In an isolated copy, the released 3.1.0 code rebuilt its own indexes from those sources. Separate processes then opened 3.5, 3.1.0 and 3.5 again. The test compared passage IDs, source paths and text hashes, verified actual retrieval on each connection and opened the registered files. No Splunk or model calls were made.

| Copied workspace | Sessions | Report files | 3.1.0 rebuild | 3.5 upgrade | 3.1.0 rollback | 3.5 reopen |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Lab 52 | 8 | 35 | 109 passages | 120 | 120 | 120 |
| Lab 210 | 8 | 33 | 112 passages | 113 | 113 | 113 |

All 221 passages indexed by 3.1.0 survived. All 233 restored passages matched the starting 3.5 copy. The two MCP profiles, model profile and account assignment matched throughout. Across the installation, the catalog retained 21 sessions. Hashes matched for all 90 report artifacts, the five offline library files, catalog, encrypted settings and key. The temporary copies were removed.

Separately, the macOS installer restarted a loopback-only synthetic installation through 3.1.0 → 3.5.0 → 3.1.0. Both users signed in, opened their own same-named report and retrieved their own managed asset at every step. A separate pre-upgrade backup restored all 25 files byte-for-byte and passed six retrieval checks on 3.1.0.

### Repeat the version check

Use a clone with the original `v3.1.0` tag and committed 3.5 code. In a disposable virtual environment, run the following from the repository root.

```bash
python -m pip install -r requirements.txt chromadb==1.5.9
python tools/check_upgrade_35.py
```

The check creates a temporary Git clone and switches it between the tag and the current commit. It seeds two assigned accounts and matching report filenames on 3.1.0. After migration it adds a third connection, new reports and managed assets on 3.5. It checks both generations after rollback and reopening, with a fresh Python process at every step. The test uses synthetic data and the in-process app. It never starts the installer or reads the running service's settings.

## Remaining 3.5 checks

The five findings passed the proxy retest. A human walkthrough remains useful before generalizing from AI participants. Ask an analyst to explain a positive, an active control, a quiet zero and an unknown result, then relocate the original evidence after a second run. Include a controlled inferred-link example. A pass requires correct explanations without coaching and no change of receipt identity.

For a separate authoring comparison, observe a Splunk practitioner who rarely edits JSON adapting a bundled example to a new question. Record help requests and failed connections separately from missing evidence. Keep 4.0 on hold.

Live reports, native definitions, receipts, links and screenshots stay out of version control.
