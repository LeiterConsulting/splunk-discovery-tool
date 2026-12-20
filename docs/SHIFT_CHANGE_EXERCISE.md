# Can the next shift challenge the count?

**Ten-minute paired exercise · offline · synthetic data only**

Does a colleague have enough information to reproduce your question and
disagree with your conclusion? Try this with two people, a note and the
existing **Show How It Works → Investigate** examples. No shared account,
live search, AI request or new application feature is needed.

## 1. Hand over one claim (two minutes)

The outgoing analyst reads the following note to their partner, then stays
silent. Give the partner only the note. Keep the worked answers closed.

Alternatively, use **Copy handoff** on **The changing count → First count**
and ask what a higher count would prove. Leave the link unopened until
the recipient has written their predictions. When using the portable
guide, provide a copy of the HTML file with the relative link.

> Practice workspace A · synthetic · 1 January 2026 · all times UTC.
> At 11:01 I observed 118 events for 10:00 up to, but excluding, 11:00.
> I used `| tstats count as event_count where index=edge_demo`.
> I think a higher count on the next check would prove the window moved.
> Please confirm or challenge this before we brief the team.

For a second pair, leave out the observation time. Record whether the
recipient asks for it before drawing a conclusion. Supply it on request.

## 2. Predict before looking (two minutes)

The incoming analyst writes down the start and end of each check at 11:06.
Which numbers **must** stay fixed? Which **could** change? What information
would distinguish a change in event time from a change in what was indexed?

| Check | Event window in UTC | Predicted outcome and reason |
| --- | --- | --- |
| Replay the original query and bounds | | |
| Run the same query over the last hour | | |

## 3. Challenge the claim (four minutes)

Open **The changing count**. Compare the first and repeated requests,
including the absolute times and the observation times. Find the evidence
that explains the difference. Then calculate the rolling hour by hand using
the three batches below. This last comparison is an extension on paper.
The example itself only replays the fixed hour and checks arrivals.

| Event time | Indexed at | Events |
| --- | --- | ---: |
| 10:00:00 | 10:00:20 | 118 |
| 10:59:40 | 11:04:00 | 2 |
| 11:00:00 | 11:00:10 | 1 |

Each row in the [sample](../examples/fixtures/changing-count/activity.csv)
represents a batch. Count it if the event falls inside the window and the
batch was indexed by the time of observation.

<details>
<summary>Reveal after the incoming analyst gives their answer</summary>

At 11:06 the same 10:00–11:00 request returns **120**. Two events arrived
after the original observation. The event at 11:00 is outside both fixed
searches. The last hour at 11:06 spans 10:06–11:06 and contains **3**
events. It excludes the first batch and includes the event at 11:00.

The original 118 remains a valid observation. An identical request can
return a different answer. On a live system the difference alone cannot
prove late arrival. Here the arrival records supply that evidence.

</details>

## 4. Reverse roles (two minutes)

Try **The missing index** with a new claim. “The two returned rows prove
that both `jobs_demo` and `_internal` were silent.” Before revealing the
checks, ask the new recipient to choose one change to the search and say
which part of the claim it could test.

For the link variant, give the recipient the **Top two** handoff. After
they commit to a check, let them follow the link and review the evidence
on their own. Record any requests for assistance and whether they can
explain which fields changed and which stayed the same.

<details>
<summary>Reveal after the second handoff</summary>

Removing `head 2` reveals 12 events in third-place `jobs_demo`.
In this example the wildcard excludes internal indexes. The direct
same-window check finds 240 events in `_internal`. Neither check alone
answers both questions. See the [fixture](../examples/fixtures/missing-index/).

</details>

## What to learn before building anything

For each pair, record whether the recipient independently recovered the
scope and UTC bounds, separated observation time from event time, used
evidence to challenge the claim and named a remaining uncertainty. Count
requests for missing evidence separately from requests for navigation help.
Asking for a missing timestamp is good judgment. Guessing it is a failure.

Try three independent pairs. If two or more stumble on the same missing
detail, test adding that detail to the existing handoff preview first.
If the note works unaided, keep this as a teaching example. The threshold
is a proposed design decision, not a measure of customer adoption.

For real work, review the masked **Copy for handoff** preview before sharing.
Keep credentials, private hostnames, raw rows and sensitive SPL out of
training notes. A recipient must verify the intended workspace and access
under their own account. A restored draft cannot prove a manual run.
Use the [card guide](INVESTIGATE.md#run-an-spl-card) for live checks.
