# Twelve ways to reuse Discovery

Run from the folder containing `examples/` with standard-library Python 3.11+.
Pick a number from 1 to 12. Each example is independent. All use synthetic data.
You need read access to the files. Redirect HTML into a new file you can write.

```sh
python3 -B -S -m examples.recipes 2
python3 -B -S -m examples.recipes 7 > chart.html
python3 -B -S -m examples.recipes 12 > evidence.html
python3 -B -S -m unittest examples.recipes.test_recipes -v
```

Expect JSON except for the two standalone HTML documents. The [catalog](catalog.py)
connects the inputs to each function. [Tests](test_recipes.py) check each result
and show examples of inputs to reject. The [MIT license](../../LICENSE) permits
reuse and modification. Include its copyright and permission notice in copies
or substantial portions. You can also copy the whole `examples/` directory and
`LICENSE` into an empty folder.

## Pick a starting point

| ID | Open the implementation | Check the answer | Limits and permissions for real use |
| --- | --- | --- | --- |
| EX-01 | [List MCP tools](tools.py) · `list_tools` | The custom tool appears only on page two, after query and knowledge objects. | Starts after initialization. The sample exchange is local and rejects an incomplete catalog after ten pages. On a real connection enumerate under the current user. Listing cannot prove search permission. |
| EX-02 | [Check a bounded search](../web_traffic.py) · `investigate` | 120 requests, nine failures, 7.5% over one hour. Checkout accounts for six. | Requires readable events on the named index. Only the fixed SPL is modeled here. A row count below a cap alone cannot prove live completeness. |
| EX-03 | [Normalize saved searches](tools.py) · `saved_searches` | Two enabled searches in app `demo`. | Reconstructs one page from a synthetic ledger. Real identity can also depend on owner and sharing. Check visibility and pagination. |
| EX-04 | [Follow dependencies](../web_traffic.py) · `discover` | Two direct references, plus Web health through Error watch. | Requires readable definitions. A reference cannot establish that a search ran. |
| EX-05 | [Check index activity](../challenges.py) · `challenges` | Removing the ranking reveals 12 events in jobs_demo. Naming _internal finds 240. | Three [bounded comparisons](../fixtures/missing-index/lesson.json) under one identity. Verify index access and job completion before claiming zero activity. |
| EX-06 | [Compare reports](evidence.py) · `compare` | Error watch has different SPL. Request volume appears only in the earlier inventory. | Assumes one user, host and scope. Matches app and name. Unpaired objects need a visibility check before inferring deletion. |
| EX-07 | [Chart the result](evidence.py) · `failure_chart` | Three labeled bars with values 2, 1 and 6 on a common scale. | Use verified grouped counts. The bars show counts. No external chart service. |
| EX-08 | [Read-only module](consumer-review.json) | One index input feeds impact, then summarize. Two views bind to their outputs. | Prints the manifest. Execution needs Discovery's approved blocks and a readable report. The full repository checks it against the real compiler. |
| EX-09 | [Handle a custom tool](tools.py) · `handle_failures` | A local tools/call for checkout returns six failures with both bounds. | This is a pure handler using verified data. A deployed tool also needs server registration, authorization and bounded execution under the authenticated user. |
| EX-10 | [Preview Constellation](tools.py) · `prepare_dashboard` | The simulated Inspect profile has three rows. One proposed page retains the SPL and lists four panels. | Models a new rolling hour with identical sample totals. Real Inspect requires a fresh check under the current user. Offer the SPL if unavailable. No Create call is emitted. |
| EX-11 | [Minimize AI context](evidence.py) · `aggregate_context` | Only requests and failures survive. | No model call. Aggregate counts can still be sensitive. Check consent and policy before sharing anything. |
| EX-12 | [Embed an evidence card](evidence.py) · `evidence_html` | The standalone document includes totals, event bounds, a chart and request ID. | Pass a verified measurement. Text is escaped. Preserve the synthetic label and scope when sharing. |

## Adapt the investigation

Start with the [manifest](../fixtures/web-traffic/manifest.json), [events](../fixtures/web-traffic/events.csv),
[request](../fixtures/web-traffic/sample-request.json) and [response](../fixtures/web-traffic/sample-response.json).
The [loader](../fixture.py) parses the bundle. The verifier recalculates each service's counts
and checks the paired JSON-RPC response before comparing the [answer key](../fixtures/web-traffic/expected-results.json).
It does not interpret arbitrary SPL. CSV cells are strings. Both bounds are Unix seconds in UTC.
The lower bound is inclusive and the upper bound is exclusive.

Put this in a new file alongside the `examples/` directory, then run it with Python.

```python
from examples.fixture import load_example
from examples.web_traffic import BUNDLE, run

sample = load_example(BUNDLE)
measured = run(sample)["investigate"]
for row in measured["rows"]:
    share = row["failures"] / measured["failures"] if measured["failures"] else None
    print(row["service"], share)
```

Checkout accounts for two thirds of failures. Its own failure rate uses a different
denominator, six failures divided by 60 requests. Try removing a service from
the in-memory reply in `sample.inputs["response"]["result"]["structuredContent"]["results"]`
before calling `run`. Verification must fail. For a different query, supply its
own calculation and tests. Preserve the original raw data and time bounds.
`run()` checks the original three workflows against their fixed answer key.
Use `investigate()` directly if you only need to check the EX-02 exchange.

For a second dataset, inspect [changing count](../fixtures/changing-count/activity.csv)
and [the replay logic](../challenges.py). Each CSV row represents a batch. Sum its
event count and distinguish event time from the time it became visible. A later
observation can change the answer for exactly the same search window.

## Would a five-minute alert catch the burst?

A developer working with just this kit asked whether shifting a hypothetical
alert by two minutes would change its result. Try predicting the answer
from the hour's service totals, then run the [investigation](burst.py).

```sh
python3 -B -S -m examples.recipes.burst
python3 -B -S -m unittest examples.recipes.test_burst -v
```

The sample covers January 1, 2026 from 10:00 inclusive to 11:00 exclusive UTC.
The hypothetical threshold is at least 30% failures across all services in a
complete five-minute interval. Only 10:10–10:15 triggers it. Two checkout
failures and one cart failure among ten requests give 30%.

Moving the schedule two minutes later splits that burst between 10:07–10:12
(2/10) and 10:12–10:17 (1/10). The peak falls to 20%. Eleven full windows
cover 110 requests, including all nine failures. The two partial intervals at
the edges contain ten successful requests. This sample cannot establish
a cause, an outage or a suitable production threshold.

The [four checks](test_burst.py) also swap the timestamps of a successful
checkout and a failed one. Hourly service totals still match the reply, yet
the original alert disappears. You need evidence at the right time resolution
to verify a timing claim.
