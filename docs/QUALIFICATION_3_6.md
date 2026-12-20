# Show How It Works · 3.6 qualification

December 20, 2026 · [Discovery 3.6.0](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v3.6.0) · Rollback target 3.5.0

See the [release verification results](PUBLICATION_REVIEW_3_6.md).
The earlier lab exercises used development builds on port 8003. M6 used
isolated installations. Earlier sections record decisions at each checkpoint.

## Initial isolation check

The walkthrough ran in two isolated browser sessions against the updated
Discovery application. Each temporary analyst had one saved, TLS-verified
connection. The shared default stayed on Lab 52. The application reported
current code after a graceful restart. The served guide, frontend files and
build manifest matched the checkout.

## Synthetic walkthrough

Both analysts opened [Show How It Works](../examples/README.md) from Overview,
Discovery and Investigate. The guide used the same bundled data on both hosts.

| Step | Expected and observed in both sessions |
| --- | --- |
| Discover | Two searches reference `web_demo`. The Web health dashboard references Error watch. |
| Investigate | Three service rows account for 120 requests and nine failures. The overall failure rate is 7.5%. Checkout has six failures. |
| Create | Both totals and both bar series match the four-panel answer key. The preview saves nothing. |

The guide opened with only a step name in the URL fragment. After loading its
HTML it made no resource or API requests. Checks detected no access to cookies,
local storage or session storage. The original tab retained its workspace and
index selection. The offline browser suite separately checks the Chat and Report
dashboard-plan links with simulated backend responses.

## Live evidence before the fresh reports

The following measurements came from separate read-only checks. No example
query or generated traffic was submitted to either gateway.

| Check | Lab 52 | Lab 210 |
| --- | ---: | ---: |
| Report Library files also indexed in the Knowledge Base | 64 of 64 | 61 of 61 |
| Indexed passages | 219 | 211 |
| Saved search references matched against Companion | 219 of 219 | 609 of 609 |
| Dashboard references matched against Companion | 442 of 442 | 874 of 874 |
| Live grouped search rows | 5 | 5 |
| Constellation tools advertised | 3 | 0 |

Discovery's report reader reproduced the latest workbench objects. The live
comparison used application, name, disabled state, inspection status and the
set of extracted references for each object. It does not establish that a saved
search ran or that anyone viewed a dashboard.

Discovery's MCP client ran a 15-minute aggregate of internal log messages and
warnings for the five busiest components, with a ten-row limit. On Lab 52,
Constellation Inspect reported a complete five-row sample. A local four-panel
brief retained the exact inspected query. On Lab 210, Discovery correctly
reported live authoring unavailable. Neither check submitted Create, used an AI
provider or saved a dashboard or draft.

## Initial isolation results

- Compared the contents of all report files and indexed passages before and
  after testing. The two libraries had no overlapping filenames. Neither
  contained the example index, example request ID, bundle location or format marker.
- Compared two real reports per workspace in Chat. The citations matched both
  selected files, with zero model iterations and zero tool calls.
- Tested stale workspace headers on reports, Investigate, Knowledge Base assets
  and context, dashboard operations and chat goals. Each returned HTTP 409.
  A direct request for a report owned by the other workspace also failed.
- Confirmed the Discovery session catalog, scoped chat data, workbench results,
  managed assets, chat goals and dashboard operation lists stayed unchanged.
  Capability reads refresh the health check timestamp. A repeated settings
  comparison found only that timestamp changed.

## M3 · Four new reports

Two consecutive runs per lab completed through the signed-in app with Incognito
and local Ollama. All four completed 28 discovery steps and three local model
stages. The normal provider and original default connection were restored.
Each run added four files and 14 indexed passages automatically. Earlier passages
remained present, and the other workspace's index did not change during each run.

| Check | Lab 52 | Lab 210 |
| --- | ---: | ---: |
| Files in Report Library and Knowledge Base | 72 of 72 | 69 of 69 |
| Indexed passages | 247 | 239 |
| Indexes in native inventory, including disabled | 265 | 248 |
| Disabled indexes | 86 | 79 |
| Enabled indexes without a verified native type | 11 | 0 |
| Event counts matched per run | 115 of 115 | 124 of 124 |
| Metric point counts matched per run | 53 of 53 | 45 of 45 |
| Object rows paired between reports | 1,055 | 2,709 |
| Unpaired or changed object rows | 0 | 0 |
| Direct index references per report | 205 | 429 |
| Inferred index references per report | 118 | 456 |

Native REST and MCP reported the same effective caller on each lab. Replaying
`tstats` and `mstats` with each report's exact 24-hour epoch bounds matched
674 measurements. Each run covers 337 typed indexes across both labs. The
11 untyped indexes stayed outside activity classification.

| Caller-visible object evidence per report | Lab 52 | Lab 210 |
| --- | ---: | ---: |
| Saved searches | 219 | 609 |
| Alert candidates derived from those searches | 22 | 41 |
| Dashboard views | 442 | 874 |
| Macros | 222 | 735 |
| Lookup files | 147 | 419 |
| Data models | 3 | 31 |
| Views inspected / partial / unavailable | 195 / 4 / 243 | 523 / 4 / 347 |
| Dashboard links resolved / invisible in the view's app | 6 / 0 | 14 / 43 |

We matched application, object identity and available definition fields against
native inventory. We reapplied the shared extractor to native definitions and
checked each inferred relationship through its intermediate objects, including
caller-visible saved search bindings in the dashboard's app. This verifies
agreement with the available definitions. An unavailable definition can still
hide dependencies. Matching pairs do not establish identical unseen content.

Workbench and Chat reproduced the new pairs. A second Chat comparison selected
the first new report and its predecessor, leaving the latest report out. Both
citations matched the selected files in each workspace with zero model calls
and zero tool calls. The scoped Chroma provider also retrieved five pre-existing
files among six distinct sources on each lab. No sources crossed workspaces.

## M4 · Investigate interface

The [offline lesson](../examples/README.md#try-a-different-question) combines four
search variations with three time windows. Chromium checked all twelve selections,
the displayed SPL and copied text, matching MCP pairs, event counts, incomplete
results, keyboard controls and the fixed full-hour Create preview. The browser
suite checks six application links with simulated responses, storage and network
isolation, light and dark themes at 320, 390, 768 and 1280 pixels.

Separately, disposable signed-in analysts on port 8003 opened the example from
Overview, Discovery, Investigate and the live Chat search panel. They compared
the new reports in Workbench. The first 30 visible `_internal` references agreed
with the saved evidence on both labs. The deterministic `top indexes` route
returned one grouped row on Lab 52 and 11 on Lab 210. Both Chat panels showed
the correct connection, `splunk_run_query`, `earliest_time=-7d` and
`latest_time=now`. The query itself used `head 25`. The interface did not
invent a separate row limit. No guide request carried a workspace or search.

### Independent SPL checks

These checks used a separate read-only test client, outside the browser and
the report pipeline. We replaced the sample index with 120 temporary
`makeresults` events using the [fixture recipe](../examples/README.md#reproduce-the-inputs).
We assigned the fixed event times, applied the inclusive start and exclusive
end explicitly and passed the same bounds to MCP and native Splunk. Neither lab
needed a test index, an upload or a dashboard write.

| Result checked on both gateways against native Splunk | Full hour | First half | Second half |
| --- | ---: | ---: | ---: |
| Requests / failures | 120 / 9 | 60 / 5 | 60 / 4 |
| Checkout failure rate | 10% | 13.33% | 6.67% |
| Failures per 15-minute bucket | 4, 1, 1, 3 | 4, 1 | 1, 3 |
| Requests / failures in the two returned rows after capping | 60 / 3 | 30 / 1 | 30 / 2 |

All 24 gateway results matched the fixture and the corresponding native rows.
For each capped case native Splunk produced three services. MCP returned the
first two in alphabetical order and reported `truncated=true` and `total_rows=3`.
An empty control returned zero rows on both paths. Repeating the latest live
activity searches also matched native Splunk, including 16 quiet event indexes
on Lab 52 and four on Lab 210. A mocked transport verified that a blocked write
does not dispatch. No write was attempted on the labs.

After the interface and SPL checks, the Report Library files, indexed passages
and discovery session catalog matched their post-M3 fingerprints. The live Chat
checks used authenticated workspaces. Switching a single user's active connection
mid-turn and interactive Safari testing were outside this exercise.

Run the portable checks with `npm run test:examples-browser` and
`python -m unittest tests.test_offline_examples tests.test_chat_search`.


## M4.1 · Reproducing a Chat investigation

The test used the working build on port 8003, with the published version label
unchanged. Disposable analyst accounts used each lab’s existing authenticated MCP
profile. Only deterministic read-only searches were requested. The browser
intercepted the destination before Splunk Web could dispatch another job.

| Check | Lab 52 | Lab 210 |
| --- | --- | --- |
| Top indexes last hour | 1 grouped row | 10 grouped rows |
| Top indexes over the default seven days | 1 grouped row | 11 grouped rows |
| Baseline on `_internal` | Separate daily and weekly counts | Separate daily and weekly counts |
| Matching destination, query and bounds | 4 of 4 | 5 of 5 including a chart point |
| Other workspace supplied to link builder | HTTP 409 | HTTP 409 |
| Report files and indexed passages unchanged | 72 files, 247 passages | 69 files, 239 passages |

These row counts describe the observed run. They can change with activity.
The hourly link came from the response and the weekly link from the sidebar.
After reload, each baseline action reopened its own search. The destination
matched the connection’s Web mapping on Lab 52 and the MCP hostname on Lab 210.
The default profile, configuration excluding health timestamps, report and
passage fingerprints, and discovery session catalog were unchanged.

### Independent analyst exercise

Two fresh AI reviewers worked independently through numbered controls in
isolated Chromium sessions with synthetic Chat replies. Both rejected the
claim that an incomplete daily count proved a feed outage. Both identified
the limited ranking and distinguished aggregate rows from events. They could
recover the searches after reload and draft the weekly handoff. These trials
assess reasoning and control discovery through a text adapter. A human visual
usability study remains separate.

Selecting a chart point exposed a rendering failure during the first pass.
Both reviewers reopened point details after the fix. Intercepted links retained
the full grouped source query and hourly range. The interface identifies that
scope explicitly. The unsent dashboard request carries the weekly window and
the coverage caution. Chat preserves the evidence across reloads. Unsent
composer text must be regenerated.

### Regression checks

- `npm run test:examples-browser` exercises partial, capped, empty, unconfirmed,
  legacy and multiple-search answers before and after reload. It checks the
  eligible dashboard draft, limited chart point, reuse prompt and library payloads.
- `npm run test:dashboards-browser` uses a temporary app and fake MCP server for
  the Chat and Report authoring paths. No dashboard or draft was written to the labs.
- The Python tests cover schema aliases, dropped bounds, out-of-order results,
  empty and malformed counts, a measured zero, partial replies and separate
  persisted library entries for identical SPL over different time windows.
  Library writes use temporary storage. The live Knowledge Bases are left intact.
- A relative range ending at `now` advances with the clock. Opening the SPL in
  Splunk Web carries the time picker and the SPL. A gateway-only row limit stays
  with the original evidence.

## M4.3 · Replaying an investigation in Splunk Web

20 December 2026 · Development build on 8003 · Published version unchanged

Five independent first-use agent profiles used rendered Chromium sessions with the
two authenticated lab connections. Each received the same ranking and baseline
questions. The task was to assess a claim of day-long silence, find potential
consumers, distinguish training fixtures from live data, restore the investigation
and prepare an unsent dashboard outline. All five rejected the unsupported claim
on both labs. Each found an enabled reference and explained why it did not
establish an actual downstream failure. Both Chat and the committed Investigate
filters survived all ten same-tab reloads.

The study captured outbound URLs before dispatch. The facilitator opened every
distinct destination in signed-in Safari. The check required the correct HTTPS
origin, a single locale, identical SPL, the selected time picker, the displayed
interval and completed statistics. An authentication redirect alone was insufficient.

| Check | Lab 52 | Lab 210 |
| --- | --- | --- |
| Distinct recorded links completed with correct intervals | 15/15 | 15/15 |
| Separate rolling ranking opened with Last 1 hour | Yes | Yes |
| Hourly result groups | 1 | 10, with 8 in the chart |
| Dashboard authoring | Available | Tools unavailable |
| Report files and indexed passages preserved | 72 and 247 | 69 and 239 |

The Lab 52 Web base includes a locale. Lab 210 uses an explicit Web address
covered by its certificate while keeping the trusted MCP hostname. A disposable
account switched from 52 to 210 and back on one page. Dashboard availability
followed the connection and the first workspace's filters stayed in that workspace.

After the study, two reviewers' feedback prompted a wording correction in the
capability card and detail view. The final build regenerated all 32 distinct
participant URLs byte for byte. Six fresh fixed-window links also completed in
Safari. Native Splunk and MCP agreed on all six rechecks, including the two
rankings. The later totals agreed with Safari. The counts below illustrate why
repeating the same interval can produce a different answer.

| Fixed interval ending 20 December UTC | Initial Chat | Safari replay | Subsequent native and MCP checks |
| --- | ---: | ---: | ---: |
| Lab 52, 24 hours ending 15:14:13 | 698,272 | 698,417 | 698,417 |
| Lab 52, 7 days ending 15:14:13 | 4,190,326 | 4,190,471 | 4,190,471 |
| Lab 210, 24 hours ending 15:14:34 | 4,544,851 | 4,544,856 | 4,544,856 |
| Lab 210, 7 days ending 15:14:34 | 30,967,040 | 30,967,040 | 30,967,040 |

These were simulations using supplied prompts and the facilitator's signed-in
Splunk Web sessions. They did not test human training time, arbitrary model
prompts or a different user's access to the links. Plan generation and writes
were blocked during the live exercise. The separate dashboard browser regression
used an isolated fixture server. No live dashboard or draft was created.

## M4.4 · Checking an index in the original window

On December 20, two temporary analysts used the running app on 8003, each
assigned to one saved connection. In **Latest + live**, each asked for
**top indexes last hour**, reloaded Chat and selected **Check another index**.
Each searched for `_internal`, reviewed the SPL and ran **Count in original
window**. Each repeated the check with an index present in the ranking.
Splunk's native one-shot searches ran over verified TLS under the same Splunk
identity as each MCP connection, using the exact SPL and epoch bounds.

| Lab | Original UTC interval | Groups ranked | Eligible event indexes | Direct and native count for `_internal` | Direct and native count for a ranked index |
| --- | --- | ---: | ---: | ---: | ---: |
| 52 | 15:06:38–16:06:38 | 1 | 115 | 42,721 | 120 |
| 210 | 15:06:25–16:06:25 | 10 | 124 | 198,096 | 10,348 |

Both rankings omitted `_internal`. On Lab 210, the selected ranked index
initially had 10,344 events. The direct check and native search both returned
10,348. A later replay of the original ranking through MCP and native Splunk
agreed on all ten groups, with 10,349 events for that index. The other nine
counts stayed unchanged. Fixed timestamps preserve the interval while the
data visible in that interval can change.

All four results survived a browser reload. Selecting a historical report
kept the count visible and hid the live actions. Returning to **Latest + live**
restored them. Both connections rejected requests with the other workspace's
header. The browser checked each generated Splunk Web destination, SPL and
time bounds before navigation. Native verification used the management API.
This exercise did not repeat the M4.3 signed-in Safari walkthrough.

The final build passed 308 targeted Python tests and the offline browser
exercise. Fixtures cover incomplete, empty and measured-zero counts, stale
credentials, changed timestamps and a gateway unable to preserve both bounds.
An independent summary job completed before the final restart. Lab 52 gained
one summary and one indexed passage. All earlier report files and indexed
passages matched on both labs. The configured connections and dashboard
operation histories stayed unchanged.

## M4.5 · Shift handoff

On December 20, 2026, temporary analysts on the two saved connections opened
**Copy for handoff** from live Chat on port 8003. Each reviewed a ranking,
a direct count for the omitted `_internal` index, a repeat of that count,
a count for a ranked index and a daily and weekly baseline. Each direct result
was reopened after a reload. Switching indexes cleared the previous comparison.

The browser captured clipboard writes in an isolated test buffer. All ten
named copies and both masked copies with an operator note matched the text
shown for review. Each named link targeted the correct HTTPS Splunk Web
destination with the exact original SPL and epoch bounds. The check covered
20 link occurrences across ten distinct searches. Each distinct search was
replayed through the saved MCP gateway and native Splunk's management API
under the same Splunk identity. The two replays agreed on every result.

| Lab | Search | Window end, UTC | Recorded in Chat | Later native and MCP replay |
| --- | --- | --- | ---: | ---: |
| 52 | Ranking | 17:35:43 | 1 group | 1 group |
| 52 | Repeated direct count | 17:35:43 | 38,557 | 38,557 |
| 52 | Ranked index count | 17:35:43 | 120 | 120 |
| 52 | 24-hour count | 17:36:43 | 729,533 | 729,538 |
| 52 | 7-day count | 17:36:43 | 4,232,673 | 4,232,673 |
| 210 | Ranking | 17:35:54 | 10 groups | 10 groups |
| 210 | Repeated direct count | 17:35:54 | 196,489 | 196,489 |
| 210 | Ranked index count | 17:35:54 | 9,996 | 9,996 |
| 210 | 24-hour count | 17:37:10 | 4,566,997 | 4,566,998 |
| 210 | 7-day count | 17:37:10 | 31,004,862 | 31,004,862 |

For the repeat rows the recorded value is the latest direct count. An absent
ranking entry carries no numeric value. The first three rows per lab share
one fixed hour. The two daily totals increased by five events on Lab 52 and one on Lab 210.
These observations alone do not establish why the totals changed.
A copied observation is never overwritten by replay results.

Both workspaces supplied a dated potential consumer from a direct reference
in a saved report. These references establish neither execution nor impact.
The preview omitted live links by default. A different account and connection,
a stale workspace header and a change to Incognito after preview all blocked
unmasked disclosure. An observation made under Incognito stayed masked after
the temporary analyst's preference was restored. Operator notes stayed out
of browser storage. The browser checked desktop and phone-width previews.

The final targeted suite passed 399 Python tests. Offline browser tests
also exercised changed previews, failed policy checks, report-only mode,
partial counts and closing a draft. Dashboard, Investigate and settings
browser regressions passed. Configuration, session records, dashboard
operation history, all 142 report files and 487 indexed passages compared
equal before and after. This exercise did not send a message to another
person, change the system clipboard or test signed-in Safari navigation.

## M4.6 · Explain the difference

On December 20, 2026, a temporary analyst on each saved connection opened
**Investigate → Show How It Works** in Discovery on port 8003. Both workspaces
reported a connected MCP endpoint, the expected lab address, current Knowledge
Base indexing and a current application build. Lab 52 used light mode at 1,360
pixels. Lab 210 used dark mode at 390 pixels. Both runs used Chromium.

| Synthetic exercise | Evidence verified in both workspaces |
| --- | --- |
| The missing index | Two rows from the ranked search, three without the SPL cutoff, 240 events in the explicitly named internal index |
| The changing count | The same UTC hour at two observation times, 118 then 120 events, with two matching late arrivals and an excluded end-boundary event |
| The hidden outage | A daily total of 1,380, six of 23 groups returned, all 23 groups with 14:00 missing, then an explicit zero for the missing hour |

The [browser checks](../tools/check_investigation_examples.mjs) compared each
of the ten displayed queries, simulated request and response pairs, observation
times and copied SPL against the portable examples. They exercised early
answers, incorrect choices, the supported interpretation, next check and reset.
They also verified the sample batches, full example JSON, license and return
to the web traffic example. The original four-panel preview remained available.
Clipboard writes went to a test buffer. The desktop and phone layouts were
also reviewed visually.

Each guide opened as a separate document with no opener or referrer. Both
copies matched the generated HTML byte for byte. The guide made no further
requests and accessed no browser storage or cookies. The examples ran locally.
The checks used the actual signed-in Discovery workspaces for navigation
and isolation. No example SPL was submitted to a live gateway. These results
do not establish either lab's index activity or the cause of a real count change.

The default connection stayed on Lab 52. Configuration, session records,
dashboard operation histories, all 142 report files and 487 indexed passages
matched the pre-update snapshot. The targeted Python suite passed 404 tests.
The offline browser suite also exercised all three challenges, all twelve web
traffic variations, four widths, both themes and all six app entry points.

## M4.7 · Understand potential impact

On December 20, 2026, temporary analysts on both assigned connections used
**Investigate → Environment** on port 8003. The application served the current
build after a graceful restart. Each overview matched the projection of the
latest saved blueprint, including all 1,055 rows on Lab 52 and 2,709 on Lab 210.
Each session rejected a workbench request bearing the other workspace's header.

### Results in the running app

| Saved evidence for `_internal` | Lab 52 | Lab 210 |
| --- | ---: | ---: |
| Potential consumers | 104 | 160 |
| Enabled | 103 | 159 |
| Disabled | 1 | 1 |
| Direct | 73 | 92 |
| Via macro | 29 | 66 |
| Other indirect | 2 | 3 |
| Both direct and via macro | 0 | 1 |
| Supporting definitions | 17 | 35 |
| Alert listings | 10 | 11 |

The browser checked every page of consumers, the direct and macro subsets,
disabled rows, alert listings and supporting definitions. Each object appeared
once in the total. The application and text filters narrowed the list, and
switching indexes cleared the previous list filters. The saved `_audit` results
contained 17 and 50 potential consumers. The saved `main` results contained
zero and 12 respectively. Zero matches cannot rule out an unobserved dependency.

Coverage is a separate list across the current application and text filters.
Both reports had four partially inspected views. The reports also contained
243 and 347 views without a static search, and 199 and 816 inspected objects
with unresolved references. The browser verified partial definitions, the
empty uninspected filter and the absence of an assigned path for view shells.
A synthetic test covered a genuinely missing definition.

### Independent point-in-time check

Read-only collection used the saved MCP gateways and Companion 0.4.6. The
native management API confirmed the same principal over verified TLS. The
fresh inventory stayed in memory. Object identities, disabled states, literal
references, view inspection reasons, saved-search bindings and normalized
alert flags agreed with the native definitions for all 1,059 and 2,710 rows,
including supporting objects and alert aliases. The check validated every
displayed path against its underlying references, including 111 and 449
macro paths across all indexes in the fresh projections.

| Comparison to the saved report | Lab 52 | Lab 210 |
| --- | --- | --- |
| Same evidence | 1,055 | 2,708 |
| Only in the fresh inventory | Two views, a saved search and its alert listing | Two views |
| Only in the saved report | None | One view |
| Fresh `_internal` consumers | 105 | 160 |

One saved search and its alert listing explain the extra two reference rows
on Lab 52. They add one consumer. The views that appeared in only one
inventory did not change the selected index results. Both labs agreed across
snapshots for `_audit` and `main`. These are visibility differences between
captures. They cannot establish when an object was created or deleted.

### What remains unknown

The two saved reports contain no object owners or dated runs. Both remained
unknown in the live interface. Neither opaque object keys nor schedule flags
were used as substitutes. The [synthetic exercise](../examples/fixtures/potential-impact/)
tested positive owner and execution evidence, plus a macro path, a disabled
search, a missing owner and a missing view definition. Its HTML matched the
build and opened without workspace data, referrer, opener or follow-up requests.
No message was sent.

The existing Companion tool covers the dependency and configuration checks.
No new tool was registered. If users need current ownership or run history,
evaluate an explicit caller-scoped read for a selected object. Require verified
identity, a bounded interval for executions and a clear distinction between
missing access, incomplete history and a completed check. Keep raw owners and
run records out of shared snapshots unless a separate design changes that policy.

The targeted Python suite passed 449 tests. The workbench and offline guide
browser suites passed. Live Chromium checks included desktop and phone-width
views, pagination, contrast for active controls and horizontal overflow.
Configuration, session records, dashboard operation histories, all 142 report
files and 487 indexed passages matched the pre-update snapshot. No discovery
run, report rewrite, Splunk configuration change or Companion update was needed.

## M4.8 · First use and returning to work

On December 20, 2026, fresh Chromium contexts opened the served development
build on port 8003 as temporary analysts assigned to each lab. Neither context
had a welcome preference. Both reached Overview directly. Browser regression
tests also exercised first-time setup, a configured MCP connection without a
model, persistent dismissal and the one-time request in Settings → Appearance.

| Check on the final build | Lab 52 | Lab 210 |
| --- | ---: | ---: |
| Saved indexes available in Investigate | 269 | 271 |
| Potential consumers after resuming `_internal` | 104 | 160 |
| Groups returned by “top indexes last hour” | 1 | 10 |
| Collapsed ranking chart | No preview for one group | 8 of 10 |
| Direct `_internal` count in the ranking’s exact hour | 30,396 | 193,593 |
| One-minute trend preview for a separate last-hour search | 8 of 61 | 8 of 61 |
| Synthetic evidence checks exercised | 10 | 10 |

The event counts are observations from those particular windows. The chart
denominator describes the groups or buckets returned to Discovery. A search
can still be incomplete. The reply and sidebar matched the preview before and
after reload. A separate fixture retained a 12-point preview and a sampled
bar chart with an unknown total used **3 shown**.

- Search, cancel with Escape, then choose **Use _internal**. The selection was
  visible before **Count in original window**. Each explicit count used the
  ranking’s original UTC bounds. No selection or resume action reran SPL.
- Each **Resume investigation** loaded the same saved report and refreshed
  the local Knowledge Base references. **Resume chat** retained the direct
  count. The other workspace’s header was rejected on each connection.
  Isolated browser tests covered switched workspaces, stale report filters,
  clearing the shortcut and hiding resume controls during Incognito.
- The guide matched the built HTML and made no further requests. Arrow keys
  produced five failures in the first half, four in the last and nine over the
  full synthetic hour. Offline checks also covered the map, dashboard panels,
  12 search variations, four screen widths and both color schemes.

The 449 targeted Python tests passed twice on rerun. An initial Incognito
test matched a synthetic username inside a random ledger ID. The model payload
checks passed and the test was left unchanged. Browser suites for the guide,
workbench, visualizations, welcome screen, authentication and profiles passed.
Live checks included desktop and 390-pixel layouts and contrast checks on the
new controls. These were automated walkthroughs. No new analyst study was run.

Configuration, existing sessions, scoped workbench data, dashboard operation
histories, all 142 report files and 487 Knowledge Base passages matched the
pre-update snapshot. No Companion or Splunk configuration change was needed.

## M4.9 · First-use reliability

The updated development checkout ran on port 8003 with each lab’s saved
connection in an isolated analyst session. These browser checks repeated the
three failures from the first-use exercise. They did not measure how often
new analysts choose a shortcut.

| Live check | Lab 52 | Lab 210 |
| --- | ---: | ---: |
| Initial Chat center stayed on Chat throughout startup | 6 of 6 | 6 of 6 |
| Previous wait from header to resume card | 3,493 ms | 4,001 ms |
| Updated wait from header to resume card | 198 ms | 193 ms |
| Potential consumers after restoring `_internal` | 104 | 160 |
| Masked warning and reviewed copy matched | Yes | Yes |
| Named Splunk Web links with exact query and UTC bounds | 2 of 2 | 2 of 2 |

**Header.** Each lab had two loads at 1,280 pixels and one each at 320, 390,
1,024 and 1,536. The browser checked the button at the initial Chat center
on every sampled frame through account and privacy resolution. At 1,280 pixels
all four previous loads had put Sign Out under that point. On the updated
build Chat stayed at x=1,118–1,202 and Sign Out appeared at x=1,010–1,110.
An isolated test held back each response in turn with a long account name.

**Recovery.** Each timing is one same-tab reload per lab and build. The neutral
status appeared with the header. The shortcuts appeared when both checks
finished. Selecting **Resume investigation** restored the committed filter
without a search. **Resume chat** restored a direct count and, on a later
reload, a one-minute trend. Separate tests covered a viewer, account and
privacy failures, retry, Incognito, changed reports and switched workspaces.

**Handoff.** Both masked previews retained “Internal or lower-ranked indexes
may be absent.” Both withheld the actual index, workspace, links, address and
the matching name in the operator note. **Copy handoff** repeated the server
check and wrote the exact preview to an isolated browser clipboard. The named
link checks compared the generated destinations without launching Splunk Web.
Regression tests also covered unavailable masking, malformed measurements,
the fixed SPL, placeholder and original time window.

All 450 targeted Python tests and the authentication, profile, workbench,
examples and general browser suites passed. Both live workflows passed all
ten synthetic guide checks separately from the saved and live evidence.
Configuration, existing sessions, scoped data, dashboard operation histories,
142 reports and 487 Knowledge Base passages matched the pre-update snapshot.
The shared default stayed on Lab 52. M5 remains on hold.

### Constellation chat and the M4.9 first-use retest

On December 20 the running app on 8003 recognized a dashboard availability
question on both connections. Lab 52 offered a reviewable Constellation plan.
Lab 210 lacked the required MCP tools. Its reply offered setup links followed
by individual panel searches. A short acceptance returned four drafts without
executing them. Independent read-only searches on Lab 210 verified a single
total, 61 time buckets, two host rows and 28 source type rows. The browser
suite covered the authoring path with a stand-in MCP server. No dashboard was
created in either lab. The 516 targeted Python tests passed.

Five fresh agent profiles used isolated signed-in Chromium sessions for the
same unguided investigation on each lab. All five distinguished live activity,
potential dependencies and synthetic practice data. All 18 direct counts
matched native replay across nine distinct combinations of lab and hour.
All 17 intercepted links preserved the expected target, query and time bounds.
Navigation was intercepted before dispatch. A separate check covered the
four named handoff links.

| Observed outcome | Previous round | M4.9 retest |
| --- | ---: | ---: |
| Unintended sign-out attempts | 2 | 0 |
| Sessions that used a resume shortcut | 1 of 10 | 4 of 10 |
| Sessions that reopened the direct result | 10 of 10 | 10 of 10 |
| Altered scope warning in the masked control | 2 of 2 | 0 of 2 |

The 11 reloads showed shortcuts 173–210 ms after the header, with a median of
183 ms. All waited for account and privacy checks. Two profiles used the
shortcuts on both labs. Nine reloads included another action before a new
screenshot. The sample cannot establish human adoption or faster overall
investigation. The study guard blocked 13 potentially model-dependent
requests. The facilitator tested the dashboard conversation separately.

Three follow-ups remain. A time-qualified request to list indexes can return
inventory instead of event counts. Three profiles reported that **Via macro**
reset on reload. Masking also replaced “Verify owner” in an optional note
with a numbered user alias on both labs. Flag substitutions for review and
preserve masking. The fixed warning and measured counts remained intact.

The evidence supports proceeding to developer reuse review when approved.
M5 has not started. All temporary analyst accounts were removed. Configuration,
existing sessions, operation histories, reports and Knowledge Base data matched
the initial snapshot.

## M4.10 · Run now on SPL cards

The three M4.9 follow-ups passed through port 8003 on both connections.
“List indexes with events in the last hour” ran the ranking with a 3,600-second
window. One lab returned one group, the other ten. The direct index check
remained available. **Via macro**, enabled state and evidence filters survived
same-tab reload and resume against the same report. Masking still changed
“Verify owner” on each lab. Both previews flagged the substitution before
copy and cleared the warning for “Check who is responsible.” Clipboard tests
used a browser-local substitute and checked the copy against the latest preview.

### Browser checks

Each lab used a separate temporary analyst on its assigned MCP connection.
A recorded one-hour trend opened after a reload. One **Replay original window**
and one **Run now** produced two card requests per connection. The first reused
the exact start and end. The second used a new one-hour interval. Neither
changing views nor expanding, sorting, paging, filtering, closing and flipping
the card added requests. A separate mocked gateway test counted one tool
dispatch and no retry on an unconfirmed reply.

Each trend had 61 points. The final compact line plotted all 61 with eight
markers. The expanded view allowed keyboard inspection of all 61. Visual
inspection caught a missing Tailwind source that left bars with zero height.
The corrected build passed geometry checks on both connections. The exercise
also covered Escape, focus restoration and a 390-pixel viewport. Offline
tests covered overflow from a single long value, a workspace change while
waiting and isolation from browser storage. The guide ran its synthetic
exercises without issuing a live search.

Lab 52 offered an unsent Constellation request. Lab 210 offered **Use in Chat**
and, in a separate dashboard conversation, four individually runnable SPL
cards. The controls suggested a single value, line, bar and table. Both
draft actions kept the effective SPL and UTC bounds. No dashboard was submitted.

### Native verification

Discovery and native Splunk used matching caller identities, the same SPL
and identical fixed one-hour windows ending ten minutes before the control
run. The four panel checks on Lab 52 used the signed-in card endpoint.
Lab 210 also ran all four from Chat. The final build matched native results
for all 14 controls. Counts below describe returned rows.

| Check | Lab 52 | Lab 210 |
| --- | ---: | ---: |
| Event count | 1 | 1 |
| Automatic time buckets | 61 | 61 |
| Ranked hosts | 1 | 2 |
| Sourcetypes | 22 | 28 |
| Empty filter | 0 | 0 |
| Five-second buckets | 500 of 721 | 500 of 721 |
| One-minute buckets | 61 | 61 |

The five-second controls retained exactly the first 500 native rows and
reported partial results on both connections. Expansion operates on that
retained set. In a separate comparison of searches ending at the current
second, newer native totals increased and the last trend bucket changed.
Native checks found events indexed at or after the original end. Replaying
those same bounds after ingestion settled matched all ten native comparisons.

The targeted Python suite passed 524 tests. Browser regression checks covered
the walkthrough, SPL cards, workspace, Workbench, dashboards, accounts and
settings. This was a scripted qualification. M5 remains on hold.

The final comparison preserved the saved configuration, existing sessions,
dashboard operation histories, 142 reports and 487 Knowledge Base passages.
Lab 52 remained the default. Temporary test accounts were removed.

### M4.10 follow-up · All-time suggestions

A restored Chat example used `search index=_introspection earliest=0`
followed by `| sort 0 - _time | head 1`. Previously the picker offered a
bounded run but the server rejected the unpaired time modifier. The card now
prefills a bounded duration and previews the simpler newest-first search.
The original text survives both paths. Duplicate ranges are flagged on the
front of the card. The server independently enforces the 30-day ceiling.

On Lab 210 and Lab 52, prefilling **Last 30d** sent zero requests. **Run now**
sent one bounded search per connection. Each returned one timestamp within
the chosen interval. On the final pass the initial timestamp on Lab 210
matched native Splunk. The subsequent native check on Lab 52 found an
event 255 ms newer within the same window. Replaying both exact UTC windows
through Discovery matched native Splunk over the same 30 days and an explicit
native sort over the final 15 minutes. The browser
also ran the original sort with the checkbox cleared over 15 minutes on
each lab. An isolated test exercised the full sort over simulated 30-day
bounds. The live 30-day path used `head 1` directly. Raw event text was
withheld. The browser used a local copy of the suggested text and the live
signed-in gateway. No model generation was needed.

The browser regression also covered a 90-minute question, a conflicting
one-hour inline range, two labeled comparison cards with different windows,
an unlabeled comparison, a five-minute timechart span and manual overrides.
The test left the ambiguous comparison unselected and verified that changing
one card kept the other selections intact. The final targeted suite passed
526 Python tests and the examples browser regression.

### M4.10 follow-up · Index storage cards

Restored the two suggested searches from the reported Chat interaction in
isolated analyst browsers on port 8003. The original response text was
supplied locally. Search and inventory requests used each workspace's
live MCP gateway. No model was involved. The card suggested 30 days for
the bucket summary. Selecting 15 minutes left the neighboring newest-event
card unchanged. No requests ran until the analyst clicked an action.

**Run now** submitted the [four-line storage query](INVESTIGATE.md#which-index-is-largest)
unchanged with 900 seconds between its UTC bounds. The same authenticated
Splunk identity ran the exact SPL over the same bounds through native
oneshot. All 10 rows on Lab 210 and all 7 on Lab 52 matched in rank.
Bucket sizes moved between reads by at most 0.344 MB and 0.047 MB respectively
on the final passes. Fixed event times do not freeze bucket storage.

**Check total index sizes** sent one inventory request without a search
or time arguments. Native verification used `/services/data/indexes`
with `datatype=all` and `count=0`. The default event-only listing misses
metric and federated entries. Lab 210 returned 180 event and 68 metric
indexes. Lab 52 returned 178 event, 76 metric and 11 federated entries.
All names and sizes matched on the final passes. One Lab 52 size differed
on an earlier pass. Both inventories ranked the same internal index first.

Checked light and dark cards, suggested bars, expanded tables, filtering,
paging, returning to SPL and reopening a result. These controls made no
further calls. The offline browser test also rejected raw bucket listings
and an unrelated unsupported command before dispatch. The targeted suite
passed 531 Python tests and the browser regression. Frontend assets were
current. Configuration, sessions, report and Knowledge Base fingerprints
and dashboard operations matched the pre-update snapshot.

### M4.10 · Unguided analyst retest

**Initial decision · hold M5 for two corrections.** On December 20, 2026, all five fresh agent
profiles met the four-profile threshold in the running app on port 8003.
The dashboard reader, junior SOC analyst, Splunk administrator, integration
engineer and program owner each worked independently on both connections.
These are paired simulations. They do not measure customer adoption.

Each challenged a claim of total-hour loss, used the ranking's original
window for a named count, identified potential consumers, distinguished
saved definitions from execution and kept the teaching example separate.
All ten named counts matched native Splunk. All ten sessions recovered the
direct check after reload. Six used a resume shortcut, up from four in the
previous round. No sign-out attempts occurred. All ten produced masked
handoff previews, with eight confirmed local copies. Separate facilitator
checks verified all four named handoff URLs without navigating to Splunk Web.

All ten sessions used both a fixed replay and a new rolling hour without
instructions naming the controls. A separate assignment supplied two draft
searches per lab with no results. Every analyst distinguished bucket storage
from the current visible inventory and reported an accurate interior minute
on both labs. Eight sessions used expanded charts and two used the table.
The 50 confirmed card requests included 20 rankings, ten trends, ten bucket
summaries and ten inventories. One more attempt had an unconfirmed response
in the driver. The analyst recovered with a fresh run after reload.

The ranking order and inventory leaders agreed with native checks. Eight
rankings and six trends had counts that changed between observations. The
six trend differences were confined to the final partial minute. All 14
matched when compared again at the same bounds. Bucket sizes moved over
time. All ten bucket leaders matched, with six unchanged full orderings.

Both of the following issues reproduced on both labs.

1. Chat showed “0 searches” and “Not run” beside a completed manual run of
   the same suggested query. Distinguish recorded assistant searches from
   temporary manual runs per card. Explain which results clear on reload
   without saving result rows or automatically repeating the search.
2. A chart minute shown as 20:38 UTC matched zero rows in the table filter.
   The same row was searchable as 15:38 at UTC−05:00. Make the displayed
   minute searchable and identify the time zone.

Before M5, repeat those two checks with a fresh analyst on both labs. All
temporary accounts were removed. The prior settings, sessions, operation
histories, reports and Knowledge Base data matched the initial snapshot.
M5 has not started.

### M4.10 · Focused retest of card status and time

**Both corrections passed on December 20, 2026. M5 remains on hold.**
One fresh simulated shift analyst worked independently in the running
interface on port 8003, starting on .210. Each isolated analyst session
started with two supplied drafts and no results. The analyst received
claims to challenge, with no directions to specific controls. The six
observations came from the live connections. Free-form model requests,
outbound navigation and changes to lab data were excluded.

| Lab | First completed draft | Second completed draft | Chart and filtered table, UTC | Source clock, UTC−05:00 |
| --- | --- | --- | --- | --- |
| .210 | Storage at 21:27:45 | Trend at 21:28:07 | 21:05 · 6,452 events | 16:05 |
| .52 | Trend at 21:28:54 | Storage at 21:29:28 | 21:04 · 3,715 events | 16:04 |

The analyst identified the pending draft after the first run in each lab,
despite reversing the order. Each sidebar ended with two manual runs and
one inventory check. The analyst distinguished overlapping bucket sizes
from current inventory, predicted what reload would clear and recovered
both drafts without implying they had never run. Flips, view changes,
filters and reloads generated zero additional requests for card data.
A separate .210 run used four panel searches generated by Discovery. One
manual run was attributed to its own card and cleared on reload.

Both full UTC timestamps and the original source strings found the correct
rows. Separate checks with just `20:57` found one row out of 61 on each lab.
Offline coverage included identical draft text, interruption and missing
responses, positive and negative offsets, midnight and epoch milliseconds.

Native Splunk under the same identities confirmed both selected minutes.
All 61 groups matched on .52. On .210 the final five-second interval gained
ten events. A separate arrival check found ten events indexed at or after
the cutoff. A fixed replay then agreed across all 61 groups. The inventory
index sets and leaders and the order of both bucket rankings matched.
Some sizes changed between reads. No conclusion requires exact storage
equality over time.

Two points of friction remain. The analyst returned to **Show SPL** to
find the inventory action and expanded a chart to reach a minute between
preview markers. Both were recoverable without assistance. One simulation
cannot establish how often customers would struggle. The proposed
[two-person exercise](SHIFT_CHANGE_EXERCISE.md) tests whether another
person can challenge a handoff. Its arithmetic was checked offline. A
paired customer trial is still open.

Temporary users were removed. Settings, prior sessions, dashboard operation
history, reports and Knowledge Base data matched the pre-update snapshot.

### M4.10 · Two-person shift exercise

**Six fresh agent profiles, three pairs, two handoffs per pair.** On
December 20, 2026 each pair ran the [shift exercise](SHIFT_CHANGE_EXERCISE.md)
and reversed roles for the second claim. Each sender received an observation
and a proposed interpretation. Each recipient received the sender's note
verbatim and committed to a check before seeing Discovery's explanations.
The six isolated browser sessions began at Investigate in the standalone
guide. They used only synthetic examples.

All three first recipients predicted the correct fixed and rolling windows.
Given the batches, each calculated 118 initially, 120 on replay and 3 for
the fresh hour before opening the guide. Each verified the two simulated
counts and identified the fresh hour as a separate calculation. One note
deliberately omitted the observation time. That recipient asked for job
details first, then identified the missing time after examining the batches.
They requested and received the timestamp and verified it in Discovery.

All three reverse recipients challenged the inference of silence before
seeing the checks. Two proposed removing the ranking limit. One proposed
naming both indexes together, then used the available separate checks.
All reproduced the two-row result and distinguished the ranking cutoff
(`jobs_demo`, 12 events) from the example's wildcard scope
(`_internal`, 240 events). The MCP row limit was 100.

All six found the relevant example on their first click from Investigate,
examined all three checks and inspected the sample batches without navigation
help. Five reported friction comparing checks one at a time. Each opened
six or seven evidence views. Try a side-by-side comparison on paper with
human pairs before adding interface features. Include the example and
starting check in practice notes. The live handoff already records the
UTC window and observation time separately.

These results support teaching with prepared evidence. Live handoff delivery,
unprompted incident discovery and human performance remain untested by this
exercise. M5 remains on hold.

### M4 · Shift retest with linked comparisons

**The shift retest cleared M4.** On December 20,
2026 three new pairs of agent profiles reversed roles across the same two
claims. Each sender found the starting check and used **Copy handoff**.
The facilitator relayed the synthetic note and opened its link in an
isolated recipient browser on port 8003. No live SPL, external messaging
or actual system clipboard was used for the exercise.

All six handoffs opened the intended observation. All six recipients
challenged the claim before seeing answer choices, inspected all three
checks and correctly explained the outcome without navigation help.
The first three calculated 118, 120 and 3 and distinguished the hand
calculation from the two simulated searches. One note had its observation
time deliberately withheld by the facilitator. The recipient requested
job timing before seeing the batches. All three reverse recipients
proposed removing the ranking limit, found 12 events below it and confirmed
240 events with the named internal index check.

| Recipient activity | Earlier pairs | Fresh pairs |
| --- | ---: | ---: |
| Separate file views | 41 | 19 |
| Inline raw comparisons opened | 0 | 9 |
| Scroll commands | 3 | 44 |
| All browser input commands | 113 | 172 |

Fewer file views did not establish a reduction in effort. The groups used
different profiles and the new recipients began at a direct link. Three
recipients tried changing the baseline with the keyboard without success.
The dropdown failed the same way in a separate browser check. One analyst
lost the column labels when comparing long JSON responses.

The final build uses visible, keyboard-accessible baseline buttons and
keeps the column names visible inside the scrollable raw comparison.
In a separate focused follow-up, three returning analysts switched
baselines with Tab and Right Arrow and one used the pointer. All four
identified both columns and read the correct values after scrolling.
Both themes passed browser checks at 320, 390,
768 and 1280 pixels. All ten check links reopened the expected results on
8003. Configuration, sessions, operation history, reports and Knowledge
Base data matched the initial snapshot.

Two analysts wanted UTC times alongside Unix seconds in the sample batches.
Human adoption, external delivery and live investigation performance
remain unmeasured by the paired exercise.

### M4 follow-up · Readable timestamps

The **Sample batches** viewer shows UTC and the original Unix seconds for
both event and index time. On port 8003, all 30 batches across three
investigations matched the original CSV in New York, Kolkata and Auckland
browser time zones. The changing-count example shows two events with
event time 10:59:40 UTC indexed at 11:04:00 UTC. A batch at precisely
11:00:00 UTC falls outside the half-open event window.

The offline suite covered light and dark mode at 320, 390, 768 and 1280
pixels. Copying the raw CSV and selecting it when clipboard access was
denied both preserved the final newline. All ten check links reopened the
intended observation. The served assets matched the checkout. The two
saved lab workspaces retained 73 and 69 reports and 248 and 239 Knowledge
Base passages respectively. Settings, original sessions, report and Knowledge
Base fingerprints and dashboard operations compared equal before and after.

## M5 · Developer reuse

**Passed with synthetic inputs on December 20, 2026.** The [portable kit](../examples/README.md#export-a-portable-kit)
includes the MIT license, walkthrough, five data bundles, twelve
[recipes](../examples/recipes/README.md) and a worked follow-up investigation.
It carries no Discovery runtime, saved connections or live reports.

| Check | Result |
| --- | --- |
| Export | Two builds in the same environment matched byte for byte. The packaged page and license matched their sources. All relative links in the packaged instructions resolved. |
| Isolation | An isolated Python process with site packages disabled and a hook rejecting network and child process calls ran each numbered command, rebuilt the walkthrough and ran the portable tests. |
| Minimum version | All 16 portable tests passed from the final extraction on Python 3.11.16. The rendered chart, evidence card and guide opened offline at 320 and 1280 pixels. |
| Discovery integration | The argument adapter accepted the three listed tool contracts. The real module engine reported three consumers with zero unresolved references. The Constellation validators accepted the simulated three-row profile, original SPL and four-panel brief. |
| Failure handling | Tests reject mismatched or repeating catalog pages, incomplete service results, duplicate identities, truncated inventories and invalid count types. |
| Regression | All 1,083 Python tests passed in the development checkout. Frontend synchronization and the standalone browser suite passed. |

### Independent reuse exercise

A fresh simulated developer familiar with Python and basic Splunk received
only an extracted first edition of the kit. The assignment was to ask a new
question about web traffic, test a change to the evidence and retain the
license. The developer chose alert timing without a suggested threshold or
algorithm. They built a separate script and four passing tests without
editing Discovery or the kit. The main point of confusion was the fixed
answer key. The instructions now distinguish verifying the complete example
from checking just one exchange.

We independently grouped the original CSV by five-minute interval and
reproduced the developer's result. The 10:10–10:15 UTC interval recorded
three failures in ten requests. Starting two minutes later split those
failures two and one. The shifted schedule had 11 complete intervals
covering 110 requests and all nine failures. Its peak was 20%, below the
illustrative 30% threshold. Swapping two timestamps preserved all hourly
subtotals while eliminating the original alert. The hourly MCP response
cannot establish the timing of the burst.

The [adapted exercise](../examples/recipes/burst.py) and [four checks](../examples/recipes/test_burst.py)
are part of the final kit. The exercise measures independent reuse by one
agent profile. It cannot establish human adoption, production alert quality
or live tool availability. No tool was registered, no dashboard was created
and no model request was needed for the recipes.

## M6 · Clean installation and data preservation

See the [release verification results](PUBLICATION_REVIEW_3_6.md) for the
tested platforms and limitations. The upgrade baseline is
[v3.5.0](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v3.5.0)
at `808636af151e25cae74bd2f5c306987fa022147d`. Discovery 3.6.0 retains
Knowledge Base index schema 3. A routine version switch between these builds
does not require deleting or rebuilding a current index.

## Upgrading and rolling back

1. **Record the starting point.** Note the install directory, code revision,
   Python and Chroma versions, port, active connection and user assignments.
   For each connection, record the oldest and newest readable reports and an
   excerpt you can find again in the Knowledge Base.
2. **Stop and back up.** Finish jobs, stop Discovery and verify that the
   intended process has exited. Copy `.config.key`, `config.encrypted`,
   `security.db` with any SQLite sidecars and the entire `output/` directory
   together. Include any external storage locations and referenced CA files.
   Keep the backup private, outside the installation. Record file hashes and
   verify that you can read the copy. Never commit it to Git.
3. **Change only the application files.** Use a clean checkout of the reviewed
   revision, retaining the data in the same install path. For ZIP installs,
   extract into an empty directory, check the contents and move the new code
   into place while stopped. Do not merge old and new source directories.
   Keep the same profile names, endpoints and data paths. Preserve your old
   environment or record enough information to recreate it. Run
   `bash install.sh --start` on macOS or Linux or `.\install.ps1 -Start` on
   Windows. Check the startup version, directory and actual port.
4. **Verify each profile.** Sign in, confirm the connection and TLS settings,
   open the two recorded reports and retrieve their excerpts from the correct
   Knowledge Base. Compare library counts and the saved SPL time windows.
   Stop if a workspace appears empty or a profile points at different data.
   Check the directory, key and profile mapping before saving or reindexing.
5. **Roll back in place.** Stop the service and take a second backup including
   anything added under 3.6. Run the [SPL window check](#before-downgrading-saved-spl)
   against that copy. Restore only the 3.5.0 application and compatible
   Python environment, keeping the current data. Restart and repeat the checks,
   including the additions. The older interface does not expose all 3.6 actions.
   Avoid editing same-query, different-window entries under 3.5.0, which uses
   the older query identity rules.
6. **Recover from backup only when necessary.** If in-place rollback fails,
   restore the complete matching pre-upgrade set into a separate stopped
   3.5.0 installation. Verify hashes before starting it. That snapshot predates
   newer reports and assets. Keep the second backup until any newer work is
   reconciled.

### Before downgrading saved SPL

**Keep the SPL Library read-only while on 3.5.0 if it contains multiple time
windows for the same query.** This is an operator precaution. Discovery
3.5.0 does not enforce it. Rolling back and reading the entries preserved
both windows. Re-saving one under 3.5.0 changed the other in our test.
Returning to 3.6 did not undo the change.

While the 3.6 tools are available, run this from the checkout against the
stopped installation or a copy. Substitute the actual backup directory.

```sh
python -B tools/check_rollback_windows.py /path/to/backup/output
```

The [checker](../tools/check_rollback_windows.py) reads global and scoped
`knowledge_assets_manifest.json` files and prints counts. For custom storage,
pass the specific manifest as another argument. It groups repeated SPL within
each library after normalizing whitespace. It does not load credentials, open
Chroma, modify assets or print queries.

| Exit | Interpretation |
| --- | --- |
| 0 | No repeated queries among the inspected entries. |
| 1 | Repeated queries found. Keep saves on 3.6 or defer the downgrade. |
| 2 | Coverage incomplete. Check custom paths, unclassified entries and any reported conflicts before proceeding. No manifest can also mean no managed assets have been saved. |

This check is limited to saved query metadata. Inspect any legacy queries
stored only in document text separately. If you need to keep editing distinct
windows, stay on 3.6 or run the older version against a disposable copy.

### Repeat the isolated upgrade test

Use a disposable, full Git clone with the original `v3.5.0` tag and the
3.6.0 release checked out at HEAD. The runner clones that local repository. It
cannot see edits that exist only in the working tree. Use a separate virtual
environment. The review used Python 3.13 and Chroma 1.5.9.

```sh
python -m pip install -r requirements.txt chromadb==1.5.9
python tools/check_upgrade_36.py
```

The [runner](../tools/check_upgrade_36.py) uses synthetic users and
non-routable example profiles. It seeds 3.5.0, opens 3.6, adds a third MCP
connection and new evidence, rolls back and opens 3.6 again. Each phase
starts a new process. Success requires all five phases to pass. The separate
[legacy test](../tools/check_upgrade_35.py) uses the original 3.1.0 and 3.5.0
releases. Neither test requires live credentials, Splunk or a model.
