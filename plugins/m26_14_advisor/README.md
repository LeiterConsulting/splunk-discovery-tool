# M-26-14 Evidence Advisor

Discovery installs **plugin.json** as a reviewed, data-only package. It contains five report areas and eight investigations. Each investigation pairs a fixed measurement with a second calculation, a suggested owner and a guide to the records needed for review. The host checks the version and exact bytes before using the package. A local edit requires a new review and host pin.

This advisor describes what the selected report and connection can show. It does not assess compliance.

## Work an investigation

Choose an investigation from **Investigate → Open M-26-14** or **Modules**. Read the requested records and limitations before running the live check. The interface starts with one hour for events. If the feed has a documented cadence, enter its interval in minutes. Choose a long enough search window to observe it. Settings always use the present inventory.

| Investigation | What the second calculation adds | Independent evidence to obtain |
|---|---|---|
| Retention | Distribution of configured intervals, summarized by the number of different values and the extremes | Dated source record and a timed retrieval from each required tier |
| Audit activity | Configuration actions separated from other matching actions | Approved change and sign-in records reconciled to individual audit events |
| Network telemetry | Source types and presence of both endpoints | Expected feed roster and a sender record traced into Splunk |
| Privileged changes | Candidates with both a user and an object | Approval, identity-provider change and resulting entitlement |
| Host activity | Event volume alongside distinct host names | Dated asset roster with aliases and expected reporting intervals |
| Enabled alerts | Tracking on and off among candidates | Execution record, trigger and receiver acknowledgement |
| Indicator and anomaly signals | Matches in the search body versus matches involving title text | Expected positive and negative results for the same rule version |
| Event freshness | Latest event of the least current reporting index, plus latest indexing time | Sender and ingestion times for the same event, compared with the feed target |

1. Inspect the separate SPL and open it in Splunk Web. If links are disabled, copy it and set the exact event bounds shown. Check the environment, caller, scope and job messages. Never confirm a partial or failed job.
2. Copy only the final row's `review_code` back into the check. Confirm the job conditions. A different run tag, mismatched event bounds or inconsistent subtotals prevent agreement. A changed count can reflect late indexing, changed access or settings drift. Reconcile the difference before acting.
3. If the readings differ, compare the newest event times as well as the counts. Choose **Recheck exact window** after reviewing the original bounds. This issues a new search without AI review. Run the independent calculation again using the new tag. Check for events indexed between the observations, changes of access and warnings. A later match alone does not explain a difference. Settings can only be sampled again at the current time.
4. For each requirement, choose **Supported** with a reference, **Unavailable** when you lack the record, **Confirmed absent** when you verified absence at the responsible source, or **Conflicts**. Enter short record IDs, the accountable team and a reason or request for the next shift. Leave sensitive details, event text and queries out of the notes.
5. **Ready for owner review** requires a complete positive observation, a matching operator-confirmed native row and references for every requirement. A stale result or a window shorter than the selected cadence keeps the investigation open. Only mark **Close this sample** after reviewing the records and documenting the scope and outcome. A reviewer can reopen a sample. A pasted row and the references are reviewer statements. Discovery cannot authenticate them or certify the control.
6. Choose **Copy action summary** for a short list of decisions, owners and next steps, with conflicts first. Use **Copy shift handoff** for the complete record. It starts with that summary and adds every question, including unstarted ones, measurements, named scope, UTC bounds, earlier readings, references and the reviewed searches. You can also copy one investigation. Share these only with an authorized recipient.

### Continue after a shift

Checks stay together while you move between them in the workspace. A new reading starts a fresh assessment and keeps the earlier decision. Each investigation holds up to 16 readings including revised comparisons. Copy your work before clearing the set.

If signed in as an analyst or administrator outside Incognito, choose **Save private cases** to keep your set across reloads. Unsaved changes disappear when you leave. A restored measurement is historical. Run a fresh check before a new closure decision. If another tab saved first, copy your work and reload before reconciling. **Clear cases** requires a second confirmation and clears the current connection's whole set.

Incognito keeps the worksheet in memory and blocks both reading and writing saved cases. Copying still sends the text to your device clipboard. Case notes never enter reports, Chat, the Knowledge Base or the optional model review.

## Read a saved report

Each count names its field in the saved blueprint. Check the collection step alongside it. A limited or unconfirmed count is marked partial. Missing counts and unverified zeros remain unknown. The activity question additionally requires a typed event inventory and a matching record in the finding ledger for the same 24-hour interval.

Comparison shows differences only for measurements complete on both sides under the same rule version. Check the account, scope and observation periods before interpreting a difference. Recommendations, model output and live checks never change a saved observation.

## Interpret a live check

Review the exact SPL and connection before confirming. Each search returns at most one numeric aggregate. Discovery requires a positive completion receipt. An HTTP success or a nonempty result alone leaves coverage unverified.

| Result | Interpretation |
| --- | --- |
| Observed | The selected filter matched. Read the age and target together before interpreting timing. |
| Stale | The newest match is inside the verified window but older than the selected cadence at its end. |
| Gap | A complete, scoped check found no matches for this filter. This can be normal during a quiet interval. |
| Partial | The response lacks completion evidence, the settings input limit was reached, or some settings were unreadable. |
| Out of scope | The returned interval conflicts with the request or the event is outside it. |
| Unknown | The expected measurement is missing or inconsistent. Check access and the returned fields. |

Tool failures are reported separately. They establish no finding.

**Events** use one interval supplied by Discovery. Splunk [addinfo](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/9.0/search-commands/addinfo) supplies the returned start, end and search time. The newest event must fall at or after the start and strictly before the end. A zero-match aggregate must still carry the bounds. A one-hour window cannot establish what happened earlier. With no target, the check reports measured age only. Even a recent match cannot establish that each expected feed arrived.

**Settings** use a current [local REST snapshot](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/9.3/search-commands/rest) of up to 5,000 entries visible to the caller. With Companion 0.5.0, the host verifies two stable passes in 200-entry pages. A larger inventory requires a narrower review. Without Companion, a snapshot at the limit remains partial. Compare the inspected, readable and matching counts. A freeze interval is a configured value in seconds. Verify actual retrieval and recovery separately.
