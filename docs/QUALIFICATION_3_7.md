# Historical report comparisons in Discovery 3.7

An operator saw a much smaller percentage of active indexes in two newer reports. Did ingestion actually deteriorate? Use [Compare reports](INVESTIGATE.md#compare-index-activity) to check the population behind each percentage before drawing a conclusion.

## What the reports supported

| Saved pair | Overall activity | Same names in both runs | Additional names checked later |
|---|---|---|---|
| A | 6/24 → 6/115 | The same six reported activity in both checks of 24 names | 91 |
| B | 16/62 → 15/169 | 16/62 → 15/62 across the shared set | 107 |

In B, one index previously reported events and later appeared in both the stale list and the list without recent events. The old reports lack index types and exact check boundaries. A missing positive count in these reports cannot establish a measured zero. Neither pair establishes a sustained trend or a current outage. An index may also contain more than one feed.

We checked both pairs independently against the saved activity ledger and freshness summary. The exercise used pre-existing reports on separate, authenticated connections. Repeating a live search today would cover a different window.

## Analyst exercise

Five fresh agent profiles simulated a dashboard reader, a Splunk administrator, a newer Splunk analyst, a program owner and a data engineer. Each got a question, two pairs of run times and browser access. No navigation instructions, source code, direct API access, live search or model calls were available to the analysts. This is a task observation with simulated users. Human usability remains unmeasured.

- On 3.6, all five opened all four reports. Four recognized the coverage problem, but none established both the unchanged membership in A and the specific transition in B.
- On 3.7, five new profiles all located the requested pairs, distinguished coverage from changes in reported activity and identified the transition in B. Four reported difficulty tracing a row through Full findings. A fifth called out an important drop on a later page.
- After adding inline records and sorting, three more fresh profiles opened source fields in both environments. All three challenged the broad decline claim and distinguished an unconfirmed zero. Two needed another scroll to see the records. One manually tallied changes across pages.

The final view scrolls the expanded records into view. Its subtotal includes only names with positive counts on both sides. Numeric sorting uses the later count minus the earlier count, including measured zeros. Unchecked names and unknown counts have no signed change.

## Reproduce and challenge

1. Use two saved runs on the same connection. Select them in either order. Confirm both dates and the earlier-first presentation.
2. Check the individual and shared denominators. Verify a changing count, an unchanged row and a name checked only once if available. Compare the displayed fields with the corresponding activity record and freshness summary in each full report.
3. Sort by largest decrease. A missing measurement must never rank as a loss of all earlier events. Check both directions even when the total number of active indexes stays constant.
4. Continue with both reports in Chat. Check that the citations point back to the selected pair. Incomplete or contradictory evidence should prevent a per-index conclusion.

Run `python -m unittest tests.test_chat_comparison tests.test_index_activity` and `npm run test:dashboards-browser` for regression checks. The browser suite combines an incomplete server fixture with a synthetic positive-count comparison. It does not require the original reports.

## Upgrading and rolling back

Stop the app and back up the installation, vault and key, users, reports and Knowledge Base together. Use the [upgrade procedure](QUALIFICATION_3_6.md#upgrading-and-rolling-back) with the intended release. The comparison reads existing reports and adds no persistent record format. Keep a separate pre-upgrade backup even when returning to 3.6.0.

**If you return to 3.5.0**, keep the SPL Library read-only when identical queries have different saved time windows. Re-saving one can overwrite another. Upgrading again cannot recover an overwritten window. See the [preflight check](QUALIFICATION_3_6.md#before-downgrading-saved-spl).
