# Discovery reports, from collection to a decision

Start with [Briefing](QUALIFICATION_4_1.md#explore-a-saved-environment) to understand one environment. Before changing a saved search, check its [dependencies](QUALIFICATION_4_1.md#trace-dependencies). To explain a version change, [compare two reports](QUALIFICATION_4_1.md#compare-two-environments-over-time) and open both records. The same approach applies to activity.

A colleague asks whether a fall in the share of active indexes means event volume dropped. Start in **Report Library**. Find the run, choose **Read findings** and read **Activity**. Open **Freshness** and inspect the counts and window. Use **Ask about this run** to challenge the interpretation. Under **Compare with**, choose an earlier run with comparable coverage. Check event counts for the same indexes before concluding that volume changed.

An example with four indexes in the inventory, two checked and one reporting events gives **50% of checked indexes**. Seven events or seven million events on that one index produce the same percentage. A single measurement cannot prove a drop. Metric indexes require their own units and checks.

## Read the sources together

In **Report Library**, expand the files for one saved run. Start with **What did Discovery measure?** to open the structured findings. The **Evidence reader** stays beside your record as you open the brief, runbook or another source. On smaller screens, use **Review sources**. Use **Browse archive** to look at other runs and **All saved runs** to go back to the original list.

The questions come from filenames. They suggest where to look and never certify a source. **More sources** includes files that did not fit a question and material such as previews. **All files** shows the original filenames and catalog order. A run date identifies a collection, which may differ from the time window, installation or caller inside a record. Verify those details before combining observations. Undated files may come from different runs.

**Read together** requests every listed member of a question. Use **Compare findings and summary** to put the recorded facts next to the saved interpretation. Both controls work with two or three text, CSV, Markdown or JSON files from one dated run, each up to 3 MiB in the directory. They use the normal scoped reader. Each file opens independently, so a denied read leaves the other results available. **Open separately** gives you the full report controls, including export and Chat when available.

**Opened** means the file was displayed in this workspace. A limit badge points to warnings in that file. For example, a timeout before the next inventory page leaves any unseen object unresolved. Look for a continuation from the same snapshot and caller. A later inventory alone cannot fill that gap. The warning stays with the original source even when another record resolves the question. A file without a badge can still have gaps.

**Historical baseline unopened** means a dated group contains an inventory comparison and a possible earlier record you have yet to open. Choose the earlier file in the warning or read the records together. Filenames are hints. Check that the earlier record covers the same object and caller, and cite what it actually captured. A dashboard listed without a readable definition can establish earlier visibility while leaving the original filters unknown.

In **Compare reports** and Chat, **Inspect baseline** opens the earlier run's exact findings file even if you selected the newer run first. The warning clears when that file revision opens successfully in the reader. A comparison, a summary or a failed read cannot clear it. The warning returns for a different unopened baseline. Opening a file does not verify its claims or remove its collection limits.

The reader fetches a file only when selected, including on a revisit. It keeps inspection markers in memory for this tab, scoped to the signed-in account, connection and privacy context. A reload clears those markers. To share a decision, cite the original file, time window, scope and field. A marker alone carries no evidence.

### Reuse the reader

[Question grouping](../src/discovery_four/reader.js) accepts a catalog of file names. [Coverage checks](../src/discovery_four/reader_gaps.js) accept an opened report response and return short warnings and next checks. Neither helper fetches data or uses a model. The [React components](../src/discovery_four/reader.jsx) use the application's existing authenticated open action. Run the contract checks offline with `node --test tools/test_reader.cjs tools/test_reader_gaps.cjs`.

## Which product answers which question?

| Product | Question | How to challenge it |
| --- | --- | --- |
| Discovery run | What could the signed-in user collect from this connection? | Inspect collection steps for skipped, failed, limited or incomplete results. Record the caller and scope. |
| Findings file | What did this run record? | Open the structured blueprint. Inspect its inventory, measurement definitions, ledger and dependencies. File modification time is separate from the run time and search window. |
| Evidence brief | Which headline numbers are supported? | The reader calculates inventory, activity and coverage using only this file. Follow each field link to the saved record. No model or live search is needed. |
| Insights brief | What deserves attention from an owner? | Separate the recommendation from its premise. Check the premise in the findings file before assigning an owner or urgency. |
| Operator runbook | What could an operator check next? | Review proposed steps, scope and generated SPL. Collect a fresh result separately when a current answer matters. |
| Developer handoff | Which definitions or dependencies should an engineer inspect? | Match app, owner, object and version. A static reference alone cannot show execution. |
| AI summary | What interpretation or next action does the configured model suggest? | Compare the narrative, proposed queries and tasks with the underlying report. A separate summary can contain different coverage entries. |
| Chat | Does the evidence support this claim? | Check **Next question**, the cited run and **How Discovery answered**. A single saved run and a comparison use separate contexts. Live tools and Knowledge Base retrieval belong to a different source mode. |
| Shift handoff | Which decision can another analyst reproduce? | Confirm the briefing index and pair. Reopen each supporting record, verify scope and window, then judge the action separately from its explanation. |

Only files present in the caller's catalog appear. Older runs can lack products, index types, definition coverage or search bounds. An empty list describes the entries in that file. Missing data cannot justify a zero or a finding of good health. A reconstructed legacy readiness score requires the underlying counts and recommendation lists. The score is a heuristic.

## Define a summary for a reader

From **Report Library**, choose **Tailor summary** on one run. The same editor is available in the report reader, Summaries and single-report Chat. Try loading the [shift handoff template](../examples/shift-handoff.summary.json). Ask whether the saved activity justifies escalating a suspected loss of traffic. Put the colleague's preliminary explanation in **Owner context**. That statement is a hypothesis to challenge.

1. Choose **Decision brief**, **Shift handoff** or **Engineering review**. Edit the audience and the question or decision. Give the reader enough detail to understand what could change the decision.
2. Select inventory and readiness, index activity, alert configuration, coverage gaps, recorded risks or suggested actions. The first selected topic guides the next check. Coverage limitations always remain. An example from a list is selected by matching words in the purpose and context against the first 100 entries. It does not represent the full list or a severity ranking.
3. **Build from evidence** uses the selected saved report locally. Check the scope, time window and source fields using the inspection links. **Interpret with AI** asks the configured model to reason about those selected records. The model can challenge the premise. Its interpretation is separate from the numbered records. Discovery checks citation IDs and a small set of detectable conflicts, such as a claim that a recorded inventory count is missing. These checks cannot establish the truth of every claim.
4. **Download brief** includes the run, owner context, sources and next check in plain text. Review it before sharing. **Download template** includes the format, audience, purpose and topic order. It excludes owner context, selected run, connection details and collected data. Keep sensitive information out of template wording. Loading a template clears optional context.
5. With a configured model, **Use in Chat** carries those choices and the interpretation into single-report Chat. Ask “What would disprove that explanation?” or “Show the evidence”. The latter uses no model. A follow-up can challenge the latest interpretation, which remains an unverified claim. **Clear purpose** returns to the entire saved report. Changing reports or starting a comparison clears the design.

The workspace remembers up to twelve recent designs in memory. Download your template or brief before a reload, account, privacy or connection change. Each recipient selects a report they can access. A template cannot grant access, change a provider or launch a job.

## Challenge a retirement or escalation decision

Try **Should I retire indexes with no events?** with Index activity selected. For an on-call reader, try **Should I page the ingestion team?** with Index activity and Alert configuration. For these decisions the application writes the findings from the selected records. The model can prioritize a proposed check only when its choice and references match an allowed pair. If that fails, Discovery selects the check locally. The activity calculation is independent of this choice.

- **Check the denominator.** Confirm the time bounds, the activity step and its ledger, index types and enabled scope. The event indexes with positive counts, prior data but no events in the window, and an empty classification must reconcile. Ask Chat which quiet indexes were involved. The local list shows up to 25 complete identifiers in name order. Inspect the original array for the remainder.
- **Challenge an empty classification.** Individual ledger entries can be sampled. If 60 of 90 empty classifications have records showing zero historical events, the other 30 remain unconfirmed. Search and macro coverage describes inspected definitions. It cannot settle actual usage, owner approval or retention policy. Clear those separately for each proposed change.
- **Test the urgency.** A scheduled alert need never have fired. Verify its search, execution and trigger history. Confirm expected deliveries, access and tolerance. In a separate live investigation, include older event times when looking for late arrivals. Compare the expected batch’s ingestion time with the agreed deadline. A saved report cannot run this check or authorize a page.

Each finding carries its own record numbers. The brief and Chat show the full findings. A follow-up carries up to 1,600 characters of complete statements as untrusted context. Discovery reads the selected report again. **Show the evidence** returns the selected records locally. Previously displayed advice cannot establish new facts.

These checks apply to recognized decision language. Other model interpretations still require independent review.

## Summary behavior

**View saved summary** requests only a compatible cached artifact for the selected run. Missing or incompatible cached data returns a conflict. The read path does not create a worker, update progress, backfill a file on disk or reindex the library. The interactive preview has its own synthetic handler.

**Review generation options** identifies the run and configured route before creation. A worker can derive findings, draft queries, generate a narrative, propose tasks, save the result and update the Knowledge Base. These are separate operations. An indexing warning can follow a successful save. A saved answer proves neither that the proposed SPL ran nor that an action succeeded. Existing summaries keep their original content.

For a run without a saved summary, **Review shared generation** opens a separate confirmation. Creating the summary saves the author's wording with the run for its readers. It can also enter the Knowledge Base. Incognito omits optional owner context from the model and shared summary. Audience and purpose still pass through normal masking. Free text may contain unrecognized names. Avoid secrets.

Review the provider and model in the confirmation. Discovery checks the selection against the server configuration and the background worker checks again before reading the report. If either value changes, refresh the page and review the new selection. The request cannot switch the configured provider. Newly generated summaries retain the provider and model used. Older files may have no model label. A saved model label identifies the configured route. Read the **Next Check** note to see whether Discovery accepted the model’s suggestion or chose a check locally.

The standard narrative uses bounded report excerpts and the local evidence brief. A tailored narrative uses the selected records and preserves them in the saved file. The operational panels still cover the full run. Tasks and proposed SPL no longer have a minimum quota. An empty task response leaves the task list empty. Template searches remain separately labeled. Saved summaries are preserved. Tailor another brief from the same findings without replacing the original.

For a tailored retirement or paging decision, Discovery computes the claims and their citations from the selected records. The model gets one request to choose a supported next check. The summary identifies a local fallback if the check and references do not match. The owner review is manual. When the run supports a replay, Discovery proposes a separate count by index for up to 25 quiet indexes in name order, using the original event window. A missing row cannot prove a delivery was due. Confirm producer schedules, access and late arrivals before acting.

Open **Check the evidence used for this interpretation**. Match the statement's number to the saved record and follow a field link to the findings file. **Back** returns to the summary. A missing source leaves the stored reference visible.

### Recover a shared summary

- **Reconnect** can join existing work or read a saved result. It cannot submit another generation. If no work or readable result remains, review the run before retrying. A workspace change requires reopening the run in the intended connection.
- Publication stages a complete file in the report directory and creates its final name once. The volume must support same-directory hard links. An existing or unreadable result is preserved for inspection.
- A saved summary can still need indexing. An administrator can select **Reindex** in the same workspace. A complete, current report index that includes JSON clears the warning. A Markdown-only index can show full coverage of its eligible files while excluding every summary. Search for a distinctive phrase under **Connections → Find indexed reports**, open the matching file, then use **Report Library → View summary** on the same run. Reading a summary alone never clears the warning. An interruption before publication leaves the run incomplete.
- Incognito learns names from the selected findings file, including older runs. It masks report text before shortening excerpts. Review the saved content before sharing. Incognito protects outbound model requests and does not make the saved report anonymous.

## Reuse in another Splunk application

- [Decision review](../src/discovery/decision_review.py) computes cited statements and allowed next checks without storage, model or network access. [Contract tests](../tests/test_decision_review.py) show how the caller validates a model selection and handles a challenge.
- [Evidence brief](../src/discovery/report_brief.py) and [activity validation](../src/discovery/index_activity.py) operate on an already authorized blueprint. Each row includes display text, a limitation flag and existing field paths. Pass in the right document under your application's own access policy.
- [Summary design](../src/discovery/summary_design.py) validates a versioned selection and computes its records. [The editor](../src/discovery_four/summary.jsx) receives the run and callbacks from its host. [Contract tests](../tests/test_summary_design.py) cover selection, citations, privacy and preservation of existing artifacts.
- [Report reader](../src/discovery_four/surfaces.jsx) navigates nested objects and arrays. The host owns fetching, permissions, exporting and routing. [Report finder](../src/discovery_four/workspace.jsx) takes the caller's grouped files, available Chat selections and actions.
- [Saved-report Chat](../src/chat_reports.py) resolves the registered artifact, handles factual requests locally and bounds excerpts for interpretation. [Comparison](../src/chat_comparison.py) separates membership and counting units. No model chooses a file path.
- [Tests](../tests/test_report_brief.py) exercise missing versus zero, matching and conflicting ledgers, claim links, a terse model reply and a read-only cache miss. [Browser tests](../tools/test_four_browser.mjs) cover the actual controls.

## 4.0 assessment

**Upgrading from 3.x to 4.x is not fully reversible.** In the [synthetic 3.9.0 rehearsal](QUALIFICATION_4_0.md#what-survived-the-version-switch), 3.9 could still read the tested reports but could neither display nor edit 4.0 decisions. Restoring a pre-upgrade backup leaves out later reports, summaries and decisions. [Back up both versions separately](QUALIFICATION_4_0.md#preserve-the-runtime) and retain the newer data and key.

The most useful difference from 3.9 is that the analyst can take a statement from the run into a question, inspect its supporting fields and challenge it with a colleague. Surface coverage alone cannot establish continuity or release readiness. Keep the [parity register](DISCOVERY_4.md#39-parity-register) open until each row has qualifying evidence.

| 3.9 capability area | Evidence this pass | Still to qualify |
| --- | --- | --- |
| Briefing and overview | Missing and zero cases, change labels, investigation scope | Independent first-use timing against 3.9 |
| Collection, reports and packages | Existing runs in both labs, fixture package and browser navigation | Fresh paired collection through package export, cancellation and reconnect |
| Investigate and decisions | Scoped review, independent records and protected handoff choice | Blind incoming review of unseen evidence and conflicting claims |
| Chat | Dated source boundaries, local evidence and live challenges to owner and shift briefs on both providers | Unseen multi-turn cases and cost per successful investigation |
| SPL cards | Browser chart, table, report and library controls | Native execution, expansion, bounded time windows and timezone parity |
| Summaries and task verification | [Four live shared summaries and recovered citations](QUALIFICATION_4_0.md#shared-publication-and-recovery-on-8004--28-december-2026), saved-only readback after upgrade | Task validation and infographic on the candidate |
| Knowledge Base and libraries | Source-first navigation, restored scoped retrieval, saved windows and live index recovery | Candidate import, opt-in, reindex and deletion across connections |
| Modules and Companion | Disposable build, test, publish, reuse and rollback | Live freshness recovery, optional module states and removal |
| Constellation | Both plan origins, draft restoration, reinspection and disposable creation | Live create, interrupted reply, Studio and editable copy |
| Settings and administration | Local and simulated OIDC sign-in, role changes, profile reassignment and session revocation | Confirm the access matrix and external API behavior on the candidate |
| Privacy and accessibility | [Scoped exports and tab isolation](QUALIFICATION_4_0.md#access-changes-and-sharing), narrow layouts, selected keyboard paths, Light, Dark, Neo and System contrast | Independent screen-reader and full keyboard journeys, review remaining export formats |
| Installation and rollback | [Source checkout recovery](QUALIFICATION_4_0.md#what-survived-the-version-switch), installer and frontend sync | Hosted Windows and Ubuntu validation and installation, upgrade and restore from exact candidate archives |
