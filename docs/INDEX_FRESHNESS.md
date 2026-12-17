# Index Freshness

Index Freshness is an optional capability in Discovery 3.1. It answers two questions about one approved local event index. How many events fell inside the selected window? How old was the latest event when the window closed?

The check uses Splunk event time (`_time`). Delayed ingestion, clock skew and the caller's search restrictions can affect this measurement. A successful check alone cannot establish that ingestion is healthy.

## Enable the pilot

1. A Splunk operator installs the [Discovery Companion](../discovery-companion/README.md), registers and enables its five MCP tools, and approves the caller and local indexes. Use `probe` to check access or `enabled` to allow runs. The package defaults to `off`. Check the operator status page for the current settings.
2. A Discovery administrator installs and enables **Index Freshness** in **Capabilities**. The module is bundled with Discovery and starts disabled.
3. With Discovery sign-in enabled, assign a saved MCP connection to the analyst or administrator. The connection must use verified HTTPS and expose `splunk_get_user_info`. Splunk applies the token user's permissions. Discovery checks that the Companion caller and native job owner match that user.

Open **Index Freshness** and check the displayed connection and Splunk user. Loading a different connection in **Settings** clears the previous view and checks the new catalog immediately. Use **Check availability** after an operator changes the current server. A missing tool, incompatible contract, inaccessible server, unverified identity, disabled pilot or empty list of approved indexes prevents a run.

## Check a saved connection

In **Settings → Connections**, an administrator can choose **Check capabilities** on any saved MCP server without selecting it. This fetches a fresh catalog and verifies the Splunk user when possible. With a compatible Companion it also checks the contract, pilot policy and eligible index count. The check shows the local enablement of optional features separately from the tools available on Splunk. Unverified HTTPS profiles and profiles without tokens are skipped. A failed catalog refresh cannot count as success.

A listed Constellation tool indicates catalog support. The check never creates a dashboard, issues a search or changes settings. The Constellation app, Incognito policy and user permissions can still block creation. Recheck after changing the server, token, roles or app configuration.

## Run and interpret a check

Select an index and a permitted window of 1, 6 or 24 hours. Optionally enter a whole-minute age threshold from 1 minute up to the window length. Choose **Run check**.

| Result | Meaning |
| --- | --- |
| Events observed | At least one event was visible. No threshold was requested. |
| Within the age threshold | The latest event was at most the requested age at the end of the window. |
| Older than the age threshold | The latest event was older than the requested age. |
| No events in this window | Splunk confirmed a complete search with zero events. Freshness is unknown. |
| Incomplete or unverifiable | Discovery withholds the count and age assessment. Check the reported issue before starting a new run. |

Expand **Verified search evidence** to review the owner, index, template, absolute UTC bounds, job and request. Discovery accepts one final aggregate from a completed historical search with matching scope, runtime limit and job identity. The window includes its start and excludes its end. Sampled, partial, finalized and limit-hit results cannot support a finding.

## If the reply is lost

Discovery prepares an encrypted ticket before submitting the search. The ticket fixes the request ID, caller, connection, parameters and window. Start is valid for the first minute. The Companion claims that ID before dispatching one job. **Discovery checks Status with the original ID after a lost reply. It never automatically resubmits Start.**

The UI polls for up to a minute, allowing an outstanding network call to finish. Use **Check original request** to continue checking with the same ticket for up to ten minutes from preparation. **Cancel search** asks Splunk to stop the job. An unconfirmed cancellation leaves the outcome unknown.

Reload the page while the request is pending to check its original ID automatically. If you closed the tab, restarted Discovery or chose **Leave this run**, reopen **Index Freshness → Recent requests → Check status**. **Check availability** refreshes the list. Leaving the view does not cancel a native job. A new run gets a new ID. If the original job is gone or its outcome is uncertain, have an operator check the request ID before deciding to run again.

The server saves an encrypted recovery handle before sending Start. It stores no search rows, aggregate or Splunk token in `output/index_freshness/recovery.sqlite3`. Access expires ten minutes after preparation and expired entries are pruned during subsequent store access. The server displays up to 32 recent attempts bound to the Discovery user, profile, endpoint and credential settings. Recovery verifies the Splunk identity again and the Companion checks index access. The native job can expire sooner. A changed credential or endpoint prevents recovery. With sign-in disabled the local Discovery identity is shared. The tab stores only the navigation flag and opaque ID for this feature.

## Scope and privacy

The [bundled manifest and verifier](../src/capabilities/tools/index_freshness.py) define the v1 pilot. The only search is the Companion's fixed `index-event-activity@1` template with a server limit of at most 45 seconds. The module accepts no free-form SPL and returns no raw events. Its five tools are reserved for this workflow.

[Incognito](INCOGNITO_MODE.md#phase-4-review) can stay on. The actual index and bounds go to the selected Splunk connection. The module calls no AI model and does not add the result to chat, reports or the Knowledge Base.

## Lab verification

On December 17, 2026 the signed-in browser tests ran the same Companion 0.4.0 build 11 archive on two hosts with verified TLS. The tests used temporary pilot access, Incognito on, and no model requests.

| Splunk Enterprise | Splunk MCP Server | One-hour result | Recovery |
| --- | --- | --- | --- |
| 10.4.4 | 1.2.1 | 120 events | Dropped the accepted MCP reply, withheld the browser reply, reloaded and recovered through Status |
| 10.2.8 | 2.0.0 | 300 events | Withheld the browser reply, reloaded and recovered through Status |

Native readback confirmed the job owner, exact bounds, 45-second server limit, completion, aggregate and one submission and execution per request. Rechecking Status returned the same evidence. The first server offered Constellation, the second did not. Checking the second profile kept the first active. Loading the second profile and switching back changed the recent request list without a page reload. The operators' search policies and tool enablement were restored. The prior test on December 16 also verified a complete empty window with no age judgment.

The [Discovery regression tests](../tests/test_index_freshness.py) cover identity and workspace changes, limits, evidence validation and recovery. The [Companion lab checks](../discovery-companion/tests/lab52.py) include independent native job and audit readback.
