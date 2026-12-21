# Targeted activity checks in Discovery 3.8

[Check a disputed count](INVESTIGATE.md#check-a-disputed-count) from a saved pair. Discovery starts with what the reports can prove, checks whether the caller can select the event index now and issues only the count searches needed. Saved evidence and new observations remain separate.

## Decision rules

| Evidence | Next action after the analyst requests a check |
|---|---|
| Neither side has a typed count and exact window | Offer a new 24-hour observation. Historical replay is unavailable. |
| Just one side qualifies | Replay that side alone. |
| Both qualify | Check the later count first. Continue only on agreement. |
| Both cover the same window | Use the same observation for both checks within that request. |
| Evidence or connection changed | Reopen the comparison. |
| Index unavailable or disabled | Stop before the count search. |
| Empty, incomplete, malformed or timed-out response | Leave the count unconfirmed. No automatic retry. |
| One complete aggregate row explicitly reports zero | Show the measured zero for that window. |

The search is a single-index aggregate through the existing MCP gateway. Discovery constructs the query, verifies the time and row constraints at dispatch, and presents only the count and its provenance. Replaying a search uses current access and retained data. A change can reflect late arrival, retention, or permissions. Matching a saved count establishes reproducibility under the current caller. It cannot prove why a count changed.

## Verification

Two isolated workspaces on the running app were checked against native Splunk using the same caller and exact UTC bounds. Each workspace included two recent typed reports plus an older pair without precise windows.

| Live browser path | Native checks | Result |
|---|---:|---|
| Replay an index with positive counts on both sides | 4 | All four counts matched the saved evidence and native Splunk |
| Replay a measured zero on both sides | 4 | All four explicit zeros agreed |
| Check current activity from a legacy pair | 2 | Both new observations agreed for the identical bounds and stayed separate from history |

Two new simulated analyst profiles each used the browser to replay a different index on both connections. Both reproduced their four counts and recognized that highly overlapping 24-hour windows could not establish a day-over-day trend. Feedback led to clearer live-action labels, exact name matching and an explanation of the difference between run labels and search times. The exercise used agents. It supplies no human success rate or performance benchmark.

The phone-width run initially exceeded a short page-load wait before submitting a check. The same case passed with a longer browser wait. Analyst accounts cannot read administrative configuration. This restriction remained in effect during testing.

The automated fixtures cover incomplete results, altered reports, changed workspaces, early stopping, a reused interval and a single-sided replay. Full discovery also skips both event analytics searches when the complete enabled inventory contains only metric indexes. A seven-day event trend now requires seven valid daily buckets. These last two branches were checked with controlled fixtures.

Run `python -m unittest tests.test_activity_followup tests.test_index_activity tests.test_security_access` and `npm run test:dashboards-browser` to repeat the relevant checks without lab data.

## Upgrading and rolling back

Stop Discovery and back up the full installation, encrypted vault and key, user records, reports and Knowledge Base together. Follow the [upgrade procedure](QUALIFICATION_3_6.md#upgrading-and-rolling-back) with the desired version. The on-demand check keeps no new result store. Returning to 3.7.0 removes the live replay action. If going back to 3.5.0, [check the saved SPL windows](QUALIFICATION_3_6.md#before-downgrading-saved-spl) first. Re-saving identical SPL with different saved windows in 3.5.0 can overwrite one of them.
