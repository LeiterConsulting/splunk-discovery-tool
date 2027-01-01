# Show How It Works

Choose a question to demonstrate, then inspect the code that answers it.
This MIT kit uses synthetic files and runs independently of your signed-in
Discovery workspace.

| Audience | Start in the offline guide | Reuse the code |
| --- | --- | --- |
| App owner | **Discover** · Which dashboard calls the search I plan to change? | Follow the saved definitions with [EX-04](web_traffic.py). |
| On-call analyst | **Investigate** · Did the result omit the busiest service? | Check the raw events against the bounded query with [EX-02](web_traffic.py). |
| Shift lead | **Create** · Can I trace every panel to its source? | Reproduce the fixed preview with [create](web_traffic.py), then inspect a separate rolling-hour proposal with [EX-10](recipes/tools.py). |

The instructions below cover the 4.1A development preview. The [published
4.0.0 kit](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/download/v4.0.0/discovery-examples-4.0.0.zip)
contains an earlier walkthrough.

In Discovery 4.0.0, open **How it works** or **Investigate → Try a sample investigation**.
**Test the cause** compares event time and index time. **Share evidence** links each
claim to a simulated exchange. The download contains the sample note and records.
Your investigation, reports and Knowledge Base stay separate.

The frontend build runs `python -m examples.challenges changing-count --json`
and packages the verified batches and three exchanges in `src/discovery_four/sample.json`.
Edit the [fixture](fixtures/changing-count/), then run `npm run build:frontend` and
`python tools/check_frontend_sync.py`. The signed-in browser needs no live request
to replay it. The full developer kit below also works outside Discovery.

To build your own investigation, start with the [12 runnable recipes](recipes/README.md).
See [where each example fits in Discovery](#from-examples-to-discovery) or
[export the standalone kit](#export-a-portable-kit).

## Explore in a browser

Open [show-how-it-works.html](../src/static/show-how-it-works.html) from your checkout.
You can copy that one file to another machine and open it offline. It contains the
guide, verified inputs, results and MIT license. JavaScript runs locally. No server,
Python installation, sign-in, network connection or model is required.
See the [two-lab qualification](../docs/QUALIFICATION_3_6.md) for the checks that keep
the walkthrough separate from real reports, chat and Knowledge Base entries.

In the classic layout, **Show How It Works** opens a separate tab. Overview and Discovery
start at Discover. Investigate and the Chat search details open Investigate.
Dashboard plans in Chat and Report open Create. The guide receives only a step name. Your connection,
report, chat history and dashboard draft stay in Discovery.

1. **Discover** · Select **Web health**, then **Error watch**. Compare the dashboard
   reference with the search that names the index. Below the map, try the separate
   [impact review](fixtures/potential-impact/). Trace the macro to its index,
   find the enabled search with an unknown owner and check which object has a
   dated run. Expand the answer to compare your reasoning and read the unsent note.
   Use `#discover/impact` to open this exercise directly.
2. **Investigate** · Select **checkout** to find six failures among 60 requests.
   Choose **Try a two-row limit**. Checkout disappears and the subtotal covers
   only half the traffic. Inspect **MCP response** for the truncation flag, then
   **Restore all service rows**. Switch examples to [challenge a conclusion](#challenge-a-conclusion).
3. **Create** · Check each panel against the original full-hour rows and choose
   **Mark panel reviewed**. After four reviews, **View shift brief** shows a
   copyable summary with the query and its bounds. **Undo panel review** hides
   the brief again. Reloading clears all marks. No panel searches run and
   nothing goes to Constellation.

For these three steps, **Use the Python code** opens a runnable example.
Copy it to a Python file beside the `examples/` directory and run it with
Python 3.11+. The investigation snippet reproduces the original full hour
regardless of the variation on screen. The HTML file alone suffices for the
demo. Running the code requires the kit or checkout.

For keyboard navigation, press **Tab** to reach the time window, then use the
arrow keys to compare the first and last half hours. The sample contains five
failures in the first half and four in the second. On a map node, evidence check
or dashboard panel, arrow keys move between choices. **Home** and **End** select
the first and last choices. **Esc** closes the file viewer.

Use **Example files** to inspect or copy the original files, including the answer
key and license. Escape closes the viewer. If clipboard access is unavailable,
the viewer selects the text for manual copying.

## Verify from the command line

With Python 3.11+ and its standard library, run either command from the directory
containing `examples/`.


```sh
python3 -B -S -m examples.web_traffic
python3 -B -S -m examples.web_traffic --json
```

The first command prints a walkthrough. The second prints the computed results for
use in another project. Both verify all three workflows before printing results. A
mismatch returns a nonzero exit code and a diagnostic on standard error.

The [runner](web_traffic.py) reads local files only. It has no server address, credentials,
model, clock dependency or save step. The JSON-RPC messages are teaching examples.
Python reproduces one specific aggregation without dispatching SPL or contacting MCP.

## 1. Discover · What does the dashboard depend on?

Start with the [synthetic report](fixtures/web-traffic/report.json).
Its `finding_ledger` contains the definitions and `object_dependencies` records the
references extracted from them. Follow the arrows from each consumer to its source.

```text
Web health (dashboard) ──▶ Error watch (saved search) ──▶ web_demo
                        Request volume (saved search) ──▶ web_demo
```

Both saved searches name the index directly. The dashboard references **Error watch**
in the same app, so its dependency is inferred. None of this establishes execution
frequency, readership or whether the index can be retired.

The standalone example reads the extracted references. It requires complete discovery,
enabled and inspected objects, and a unique saved search in the dashboard's app.
The repository tests also regenerate the graph from the definitions with
[Discovery's report reader](../src/workbench/environment.py) and check both paths.

## 2. Investigate · Which services returned errors?

Read the [sample request](fixtures/web-traffic/sample-request.json). It pairs the
following query with a 100-row limit and a fixed UTC window on January 1, 2026.
The window includes 10:00:00 and excludes 11:00:00.

```spl
index=web_demo | stats count AS requests sum(is_error) AS failures BY service
```

Each [CSV event](fixtures/web-traffic/events.csv) represents one request.
`_time` is UTC epoch seconds. An `is_error` of 1 counts as one failure and 0 counts
as success. The verifier rejects events outside the declared scope. It groups the
events by service and checks the [sample reply](fixtures/web-traffic/sample-response.json)
including the request ID, success status and every row in service order.

| Service | Requests | Failures | Failure rate |
| --- | ---: | ---: | ---: |
| cart | 40 | 2 | 5% |
| catalog | 20 | 1 | 5% |
| checkout | 60 | 6 | 10% |
| **All** | **120** | **9** | **7.5%** |

The sample reply contains counts. The page calculates each rate locally.
Three rows represent 120 requests. Divide the **nine total failures by 120 total
requests** to get 7.5%. Averaging the three percentages would give each service
equal weight despite their different volumes.

The original fixture has a known complete input. Empty results, a row count at or above the
limit, or any difference from the computed reply fail verification. A small result
set alone would give no guarantee of completeness on a live server.

### Try a different question

Change **Search variation** and **Time window**. Each choice updates the SPL,
the request and response, the table and the explanation. Select a row to see
the underlying events. The green and orange bars show the share of requests
and failures respectively.

| Variation | What to check |
| --- | --- |
| Group by service | Checkout accounts for half the traffic and two thirds of all failures in the full hour. |
| Calculate failure rate | Compare the locally calculated rates with `failure_pct` in this sample response. In the last half hour, catalog has the highest rate (10%) while checkout has the most failures (two). |
| Group by 15 minutes | The four buckets contain 30 requests each and 4, 1, 1 and 3 failures in time order. |
| Limit to two rows | The first two services in alphabetical order account for only 60 of the 120 requests. Their 5% subtotal misses checkout. |

The first half hour has five failures in 60 requests. The second has four.
**Copy SPL** leaves the time window and row limit in the MCP request. **All events**
always shows the original CSV. The example files viewer lists the original files
and the selected exchange separately. Create uses the complete service results
for the full hour. Going back to Investigate keeps your selection until reload.

The [variation generator](investigation.py) groups the CSV records locally.
It accepts no free-form searches. The [tests](../tests/test_offline_examples.py)
check all twelve combinations against known answers. To reuse the calculations
in a Python project, copy the `examples` package with the repository's MIT license.

```python
from examples.fixture import load_example
from examples.investigation import investigations
from examples.web_traffic import BUNDLE, run

example = load_example(BUNDLE)
run(example)  # Verify the base fixture and the answer key first.
case = investigations(example)["rate-last"]
print(case["request"]["params"]["arguments"])
print(case["response"]["result"]["structuredContent"]["results"])
```

### Challenge a conclusion

In **Investigate**, choose an example next to **Web traffic**. Read the claim,
visit the numbered checks and choose the conclusion that the evidence supports.
An early answer points to an unseen check. An incorrect answer gives a hint.
**Start over** resets the exercise. Returning to **Web traffic** restores your
search variation. The Create preview always uses the original web traffic data.

| Investigation | How to test the claim |
| --- | --- |
| [The missing index](fixtures/missing-index/) | Remove `head 2` to find 12 events in third-place `jobs_demo`. The example wildcard still excludes internal indexes. Name `_internal` directly to find 240 events. |
| [The changing count](fixtures/changing-count/) | Compare the two identical search arguments. At 11:01 UTC the count is 118. At 11:06 it is 120. Check the two late arrivals against the excluded event at exactly 11:00. |
| [Was the feed down?](fixtures/hidden-outage/) | Start with 1,380 events in one day. Compare six returned rows with the complete 23 hourly groups. Check the missing 14:00–15:00 UTC hour directly. A measured zero leaves the cause open. |

Select a check to see it alongside the first one. **Compare with** changes
the baseline or turns comparison off. **Changed** marks differences in results,
UTC bounds, observation time, SPL, row limit and coverage. Expand **Compare
raw MCP requests and responses** to inspect the original exchanges together.
The buttons above the results always refer to the selected check.

**Copy link** opens the selected check directly. **Copy handoff** adds its
question, time bounds, observation time, SPL, limit and returned values.
The recipient gets one synthetic observation and can choose how to test it.
Hosted links need access to the same Discovery address. When working from
a file, share the portable page separately. Copied links are relative so
the local file path stays private.

| Example | Direct links to checks |
| --- | --- |
| [The missing index](../src/static/show-how-it-works.html#investigate/missing-index) | [Top two](../src/static/show-how-it-works.html#investigate/missing-index/rank) · [Remove head](../src/static/show-how-it-works.html#investigate/missing-index/scope) · [Name _internal](../src/static/show-how-it-works.html#investigate/missing-index/direct) |
| [The changing count](../src/static/show-how-it-works.html#investigate/changing-count) | [First count](../src/static/show-how-it-works.html#investigate/changing-count/first) · [Repeat count](../src/static/show-how-it-works.html#investigate/changing-count/repeat) · [Check arrivals](../src/static/show-how-it-works.html#investigate/changing-count/arrivals) |
| [Was the feed down?](../src/static/show-how-it-works.html#investigate/hidden-outage) | [Daily total](../src/static/show-how-it-works.html#investigate/hidden-outage/day) · [First six rows](../src/static/show-how-it-works.html#investigate/hidden-outage/limited) · [All rows](../src/static/show-how-it-works.html#investigate/hidden-outage/hourly) · [Check 14:00](../src/static/show-how-it-works.html#investigate/hidden-outage/gap) |

Try a [two-person shift handoff](../docs/SHIFT_CHANGE_EXERCISE.md).
**Sample batches** shows the event time (`_time`) and index time
(`_indextime`) in UTC, with the original Unix seconds below each value.
Each row represents `events` events with the same index and timestamps.
**Show original CSV** and **Copy CSV** use the unmodified `activity.csv`.
The simulator assumes a batch becomes visible at its index time. Count events
whose `_time` falls within the window (start included, end excluded) and whose
`_indextime` is at or before `observed_at`. That observation time belongs to
the simulation and sits outside the MCP exchange. Live search visibility can lag.

To reuse a case, open **Example files → Full example JSON** and copy it together
with the MIT license. The same bundle is available from the standard-library
[replay utility](challenges.py). Run these commands from the checkout.

```sh
python3 -B -S -m examples.challenges
python3 -B -S -m examples.challenges changing-count --json
```

The first command verifies all ten checks. The second outputs one case keyed by
its slug, with the manifest, input batches, exercise, exchanges and answer key.
Use just the value under that key to match **Full example JSON**. The simulator
uses fixed calculations and compares their output to each bundle's
`expected-results.json`. It never executes SPL. The wildcard scope, arrival
visibility and truncation fields illustrate these fixtures. Check the actual
gateway, user permissions and completion evidence when adapting a search.

### Inspect a live Chat search

For a new live search, open **Search that ran** and expand **How did Discovery
handle this search?**. When the displayed SPL matches the recorded attempt,
Discovery shows the gateway tool, recognized time and limit arguments after
schema adaptation, and the number of returned rows when available. A gateway
may omit a setting. A limit in the SPL itself remains in the query.

An explicit truncation warning takes priority over the row count. Reaching a
limit without a truncation signal leaves coverage uncertain. An empty result
does not establish health. The details apply to the current turn. A suggested
search, a historical report and a different search cannot inherit those details.
**Show How It Works** always opens the offline example.

### Reproduce the inputs

Start at epoch `1767261600`, advance 30 seconds per request and repeat
`checkout, cart, checkout, catalog, checkout, cart` twenty times. Count requests
separately for each service starting at one. Mark checkout requests 3, 11, 14, 30,
48 and 57, cart requests 8 and 34, and catalog request 15 as failures. All other
requests succeed. The [offline tests](../tests/test_offline_examples.py) check every row
against this recipe.

## 3. Create · What would the dashboard show?

The preview uses the verified grouped rows as its only data source. Copy the
`create.panels` array from the JSON output to experiment with another renderer.

| Panel | Calculation |
| --- | --- |
| Requests | Sum the three request counts |
| Failures | Sum the three failure counts |
| Failures by service | One bar per service using its failure count |
| Failure rate (%) | One bar per service using 100 × failures ÷ requests |

The [answer key](fixtures/web-traffic/expected-results.json) lists all four panel
values or series. **Sample request** shows the shared query that groups events
by service. **Panel JSON** contains calculated values. Neither file defines an
individual panel search or a Dashboard Studio dashboard.

In [signed-in Discovery](../docs/SPLUNK_DASHBOARDS.md), planning a dashboard
requires Constellation authoring access on the selected connection. The Inspect
tool is optional. Review the source, time range and panels before choosing
**Create Dashboard**. Check the resulting status. Discovery shows links to the
Studio dashboard or editable draft only when it can validate them.

## Compare two Splunk connections offline

Run `python3 -B -S src/connection_skills.py` from the repository or `python3 -B -S -m examples.connection_skills` inside the extracted kit. Two synthetic profiles share search and freshness. Only the second lists the required Constellation tools. Change its inspection flag to false to see how planning and inspection differ.

The [standalone example](../src/connection_skills.py) is the same decision logic the app uses. It accepts normalized checks and returns five task labels. The caller supplies verified checks and enforces access. The example needs no server, credentials or model. See the [portable guide](PORTABLE.md) and [tests](../tests/test_connection_skills.py).

## Export a portable kit

For the published version, download [discovery-examples-4.0.0.zip](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/download/v4.0.0/discovery-examples-4.0.0.zip)
and compare its SHA-256 digest with the matching entry in the [4.0.0 checksums](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/download/v4.0.0/SHA256SUMS).
To build the preview kit locally, run both commands from the repository
root with Python 3.11 or newer. Use a fresh destination.

```sh
python3 -B -S -m tools.package_examples --output dist/discovery-examples-dev.zip
python3 -B -S -m tools.package_examples --output dist/discovery-examples-dev.zip --check
```

The first command creates `dist/discovery-examples-dev.zip` and prints its
SHA-256 digest. The second checks that the archive matches the same build on
your machine. Use `--output path/to/new.zip` for a different destination.
The [packager](../tools/package_examples.py) includes only the named sources,
fixtures, tests, guide and MIT license. It refuses a stale walkthrough or an
existing destination. Extract the ZIP into an empty directory and start with
its [README](PORTABLE.md). No other part of the checkout is needed.

## From examples to Discovery

The examples demonstrate one decision at a time. Refer to these implementations
before adapting a lesson for real accounts, reports or searches.

| Recipe | Application code | What changes with live data |
| --- | --- | --- |
| EX-01 | [Gateway](../src/web_app.py) · `discover_mcp_tools` and [arguments](../src/mcp_tool_args.py) | Initialize the authenticated connection and use its available schemas. |
| EX-02 | [SPL cards](../src/spl_cards.py) · `prepare` and `result_data` | Validate the query, time window, connection and execution receipt. |
| EX-03 | [Discovery engine](../src/discovery/engine.py) | Keep collection status and coverage for each object type. |
| EX-04 | [Environment](../src/workbench/environment.py) · `capture` and `inspect_report` | Handle missing definitions, unresolved calls and app scope. |
| EX-05 | [Chat search](../src/chat_search.py) and [direct check](../src/web_app.py) · `check_chat_index` | Reuse the original connection and absolute bounds. Check index visibility. |
| EX-06 | [Report comparison](../src/workbench/comparison.py) · `compare_graphs` | Verify matching collection identities before classifying changes. |
| EX-07 | [Visualization](../src/capabilities/tools/visualization.py) | Choose a display from the returned shape and retain the table. |
| EX-08 | [Module engine](../src/workbench/modules.py) · `parse` and `execute` | Compile bindings and enforce saved-report scope, policy and limits. |
| EX-09 | [Discovery Companion](../discovery-companion/README.md) | Inspect an actual Splunk app, handler contracts, registration and caller controls. |
| EX-10 | [Dashboard contract](../src/capabilities/tools/dashboards.py) and [service](../src/capabilities/tools/dashboard_service.py) | Require user review, manage a request ID and reconcile uncertain outcomes through Status. |
| EX-11 | [Incognito](../src/incognito/session.py) | Review provider, retention and masking rules for the entire interaction. |
| EX-12 | [Interactive SPL card](../src/spl_cards.jsx) | Keep the received result tied to the search and its connection when switching views. |

The [integration tests](../tests/test_example_reuse.py) exercise the actual
argument adapter, module engine and Constellation validators, then run the kit
in an isolated interpreter with network and subprocess calls blocked.

## Reuse the format

Copy `examples/` with the repository's [MIT license](../LICENSE) to run the walkthrough
independently. For a different language, take just the
[web traffic bundle](fixtures/web-traffic/) and the license. Read the manifest, compute
the results from the inputs and compare them with the separate answer key.

[Format v1](fixtures/web-traffic/manifest.json) uses a UTF-8 `manifest.json` with the
following required fields. The [loader](fixture.py) rejects unknown fields.

| Field | Contract |
| --- | --- |
| `apiVersion` | `discovery.example/v1` identifies the file format |
| `id`, `version`, `title` | Stable lowercase slug, three-part numeric bundle version and human-readable title |
| `mode`, `synthetic` | Always `"offline"` and `true` |
| `workflows` | One or more of `discover`, `investigate` and `create`, each with a question |
| `inputs` | Map from role names to separate adjacent JSON or CSV files |
| `expected` | Separate JSON object keyed by exactly the declared workflows |

Use unique JSON keys and rectangular CSV files with unique, nonempty headers.
CSV fields load as strings. File names use lowercase letters, digits, underscores
and hyphens plus a `.csv` or `.json` extension. Paths, URLs and symlinks are rejected.
The manifest cannot select executable code.

To add a different example, put its data in a sibling directory and write the
calculation separately. `load_example(folder)` returns the manifest, inputs and
answers. Give the calculation only the inputs, then call `example.verify(actual)`.
Object key order is ignored. Array order and JSON value types matter. The
[single-workflow test](../tests/test_offline_examples.py) shows how to use other input
roles independently of Splunk.

To see a failure, change one error flag in a **copy** of the CSV and rerun the
walkthrough. The computed counts will disagree with the sample reply. Changing only
the answer key will instead fail the corresponding workflow comparison.

From the repository root, run the focused regression suite with
`python3 -B -S -m unittest tests.test_offline_examples`. It includes a standalone run
in an isolated copy with a guard against network and subprocess calls.

## Rebuild the guide

Edit the [HTML, CSS and JavaScript](guide/) and the [page generator](walkthrough.py).
Keep every input synthetic. The build includes the full example files in a publicly
served static page. It checks the fixture against the answer key before replacing
the shipped frontend assets.

With the frontend dependencies and Playwright Chromium installed, run these checks
from the repository root.

```sh
npm run build:frontend
python tools/check_frontend_sync.py
npm run test:examples-browser
```

The browser test uses offline Chromium, checks both themes at four widths, and
opens the guide from the compiled app with local stand-ins for backend replies.
