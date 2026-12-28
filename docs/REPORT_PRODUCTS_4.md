# Discovery reports, from collection to a decision

A colleague asks whether a fall in the share of active indexes means event volume dropped. Start in **Report Library**. Find the run, choose **Read findings** and read **Activity**. Open **Freshness** and inspect the counts and window. Use **Ask about this run** to challenge the interpretation. Under **Compare with**, choose an earlier run with comparable coverage. Check event counts for the same indexes before concluding that volume changed.

An example with four indexes in the inventory, two checked and one reporting events gives **50% of checked indexes**. Seven events or seven million events on that one index produce the same percentage. A single measurement cannot prove a drop. Metric indexes require their own units and checks.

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

## Summary behavior

**View saved summary** requests only a compatible cached artifact for the selected run. Missing or incompatible cached data returns a conflict. The read path does not create a worker, update progress, backfill a file on disk or reindex the library. The interactive preview has its own synthetic handler.

**Review generation options** identifies the run and configured route before creation. A worker can derive findings, draft queries, generate a narrative, propose tasks, save the result and update the Knowledge Base. These are separate operations. An indexing warning can follow a successful save. A saved answer proves neither that the proposed SPL ran nor that an action succeeded. Existing summaries keep their original content.

For a run without a saved summary, **Review shared generation** opens a separate confirmation. Creating the summary saves the author's wording with the run for its readers. It can also enter the Knowledge Base. Incognito omits optional owner context from the model and shared summary. Audience and purpose still pass through normal masking. Free text may contain unrecognized names. Avoid secrets.

The standard narrative uses bounded report excerpts and the local evidence brief. A tailored narrative uses the selected records and preserves them in the saved file. The operational panels still cover the full run. Tasks and proposed SPL no longer have a minimum quota. An empty task response leaves the task list empty. Template searches remain separately labeled. Saved summaries are preserved. Tailor another brief from the same findings without replacing the original.

## Reuse in another Splunk application

- [Evidence brief](../src/discovery/report_brief.py) and [activity validation](../src/discovery/index_activity.py) operate on an already authorized blueprint. Each row includes display text, a limitation flag and existing field paths. Pass in the right document under your application's own access policy.
- [Summary design](../src/discovery/summary_design.py) validates a versioned selection and computes its records. [The editor](../src/discovery_four/summary.jsx) receives the run and callbacks from its host. [Contract tests](../tests/test_summary_design.py) cover selection, citations, privacy and preservation of existing artifacts.
- [Report reader](../src/discovery_four/surfaces.jsx) navigates nested objects and arrays. The host owns fetching, permissions, exporting and routing. [Report finder](../src/discovery_four/workspace.jsx) takes the caller's grouped files, available Chat selections and actions.
- [Saved-report Chat](../src/chat_reports.py) resolves the registered artifact, handles factual requests locally and bounds excerpts for interpretation. [Comparison](../src/chat_comparison.py) separates membership and counting units. No model chooses a file path.
- [Tests](../tests/test_report_brief.py) exercise missing versus zero, matching and conflicting ledgers, claim links, a terse model reply and a read-only cache miss. [Browser tests](../tools/test_four_browser.mjs) cover the actual controls.

## 4.0 assessment

The most useful difference from 3.9 is that the analyst can take a statement from the run into a question, inspect its supporting fields and challenge it with a colleague. Surface coverage alone cannot establish continuity or release readiness. Keep the [parity register](DISCOVERY_4.md#39-parity-register) open until each row has qualifying evidence.

| 3.9 capability area | Evidence this pass | Still to qualify |
| --- | --- | --- |
| Briefing and overview | Missing and zero cases, change labels, investigation scope | Independent first-use timing against 3.9 |
| Collection, reports and packages | Existing runs in both labs, fixture package and browser navigation | Fresh paired collection through package export, cancellation and reconnect |
| Investigate and decisions | Scoped review, independent records and protected handoff choice | Blind incoming review of unseen evidence and conflicting claims |
| Chat | Dated source boundaries, local cited answers, one synthetic provider pair | Multi-turn accuracy, unsupported advice and cost per successful unseen case |
| SPL cards | Browser chart, table, report and library controls | Native execution, expansion, bounded time windows and timezone parity |
| Summaries and task verification | Saved-only reads, synthetic worker resumption and abort, shared evidence | New generation through both models, grounding audit, task validation and infographic |
| Knowledge Base and libraries | Source-first navigation, management separation and report isolation | Import, opt-in, reindex, retrieval and deletion across connections |
| Modules and Companion | Disposable build, test, publish, reuse and rollback | Live freshness recovery, optional module states and removal |
| Constellation | Both plan origins, draft restoration, reinspection and disposable creation | Live create, interrupted reply, Studio and editable copy |
| Settings and administration | Profile regression, separate access review and account-discard protection | External API, OIDC and access matrix in an isolated installation |
| Privacy and accessibility | Automated privacy tests, narrow browser checks and keyboard interactions | Independent screen-reader, all themes and export review |
| Installation and rollback | Frontend build and synchronization | Clean Windows and Unix installation, upgrade and restore from the candidate archives |
