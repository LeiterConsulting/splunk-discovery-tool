# Discovery 4.0 qualification

## Release preparation

**30 December 2026 · Qualification decision.** The 134-read target measures efficiency on the fixed 36-case outgoing exercise. Exceeding it does not block release. Record the variance without limiting access or asking analysts to read less. Earlier runs retain their original scores. Do not prorate this target to new cases or apply it to the incoming shift.

Require 36 defensible decisions and 96 required records opened and cited. Independently assess whether each material claim is supported for the right caller, scope and time. An unsupported explanation, a missed evidence gap or an inability to verify a material claim remains open even when the decision is correct. Test unseen cases and independent challenges separately.

**P7 closed on 30 December 2026 with one [approved exception](P7_PARITY.md#handoff-exception).** The original criteria above remain the basis for scoring. The owner accepted the documented limits of checking analyst-authored statements. The [results](P7_PARITY.md) retain the errors and separate peer corrections from blind submissions. Preserve the frozen feature set. Limit changes to incorrect behavior, lost work, inaccessible controls, legibility, installation, documentation and reproducible delivery. New integrations and broader capability development stay outside this release.

| Release check | Evidence needed before sign-off |
|---|---|
| Understand a finding | Compare the same indexes and the full inventories. Read the denominator, zeros, unknown counts and selected event volume separately. Check missing windows on narrow screens. |
| Challenge and share | Reopen cited records under the receiving analyst's own permissions. Verify timing, caller, scope and any unresolved claim. Follow the [blind exercise](#repeatable-reader-handoff-exercise) and score supporting facts separately. |
| Operate the application | Complete the [12 workflow checks](P7_PARITY.md) on the proposed revision. Include keyboard and screen-reader routes, supported themes, denied access and optional tools both present and absent. |
| Install and recover | Test the actual installers on macOS, hosted Windows and Ubuntu. Check refusal of a foreign or stale process ID, partial restore, clean startup and the [3.9 upgrade and backup procedure](#preserve-the-runtime). |
| Reuse and distribute | Verify the offline examples, MIT notice, bundled dependency notices and generated assets. Repeat installation and recovery on the checksummed candidate archives in P8. |

### Follow-up checks on 30 December 2026

The dated entries below preserve earlier decisions as they were made. See the [sign-off register](P7_PARITY.md) for the P7 decision. Use the [4.0.0 install and recovery guide](RELEASE_4_0_0.md) or the [archived RC1 instructions](RELEASE_4_0_0_RC1.md) for the package you have.

Six fresh incoming analyst profiles reviewed synthetic handoffs on `a357a51`.
All six chose the correct action and correctly retained or challenged the
handoff. They opened and cited all 20 required records in 30 reads. Independent
review accepted five explanations as written. The sixth credited the outgoing
analyst with identifiers and timing established only by the underlying records.
Keep that attribution error in the first-pass results. Score a corrected
explanation separately. This exercise does not replace the 36-case benchmark.

A disposable run found that verifying one task twice left only the last attempt
on disk. The interface also showed a decline after one result. Repeat verification
and remediation for the same task, reopen history and check that both attempts
and any original file survive. An ungraded result or a single attempt cannot
establish a trend. Simulate a failed save and check that the user sees a
warning and prior records remain readable.

### Final usability comparison on 30 December 2026

**P7 remains open on `3d07ef9`. Hold RC1.** The first pass on `53b199c` separated AI availability from masking, removed model setup from the offline preview, shortened reader guidance and added a reminder about attribution. The two mobile actions stay ahead of decision history. The preview identifies unsaved changes and saved revisions. Download requests show the filename. A separate synthetic reference now leads to the fields needed to check the missing count.

All six outgoing reviewers reported distracting attribution advice. On the repeat we limited that reminder to revision and archived object records and showed it once per group. Across both shifts its displayed count went from 62 to two, once for each reader of the relevant archive. The archive established what revision 8 contained. Neither the active revision 9 definition nor the earlier author's choice of source could be verified.

Each round used 12 fresh agent profiles. Each profile investigated two different cases, one per version. Each case had a separate outgoing and incoming analyst on each version. The desk exposed rendered controls and used a shared answer form. Each 4.0 asset matched the app on 8004. All 121 source files on the comparison side matched the 3.9.0 tag. Isolated synthetic APIs supplied the same six cases as the previous trial. Cases were new to each profile. Two independent reviewers split each round with version labels hidden.

| Final repeat per six cases | 3.9 outgoing | 4.0 outgoing | 3.9 incoming | 4.0 incoming |
|---|---:|---:|---:|---:|
| Correct decisions | 6 | 6 | 6 | 6 |
| Required sources opened and cited | 16 | 16 | 16 | 16 |
| Fully supported explanations | 3 | 5 | 5 | 6 |
| Fully supported in the first round | 4 | 3 | 4 | 5 |
| Distinct reads summed across cases | 36 | 36 | 36 | 36 |
| Reader actions | 36 | 42 | 36 | 34 |
| Response bytes | 7,756 | 11,244 | 7,756 | 11,244 |
| Median seconds to all required records | 3.30 | 3.04 | 4.11 | 3.30 |
| Median seconds to sealed answer | 10.66 | 10.76 | 12.18 | 10.90 |

Both rounds verified 144 record deliveries and 12 verbatim transfers each. A seal returns a digest only. For one participant who used the review screen, the verifier had expected screen quotes inside the seal receipt. We verified the retained quotes against the identical preceding screen, the digest against the sealed text, and unchanged read and action counts. No analyst text or score key changed.

Both outgoing Tern answers credited the preliminary note with a fall from 920 to 600. The note only asserted a decline. The shift totals supply the figures. Both analysts correctly calculated a 12% increase for the common depots. The additional 3.9 exceptions concerned attributing an export to the earlier author and inferring the scheduled flag of a disabled search from its cron expression. In the first round one disputed attribution received the stricter grade. A cited record alone does not establish every detail in the explanation.

One 4.0 analyst used the in-app assessment and review, accounting for eight additional actions. Everyone opened all files. Batching, browser and model latency affect timings. This small repeat does not establish a speed advantage or qualify the separate 36-decision, 96-citation exercise.

**Graphical first use.** Seven more profiles used the final interface without guided routes. Two new users traced Web health through Error watch to the index and distinguished definitions from usage. The developer identified the reusable fixtures and confirmed AI was off. The offline MCP Save button still looked active. Four reviewers withheld the outage claim. They distinguished a stale classification and missing later count from zero. The executive summary download retained both references, used a stand-in for the index and retained the workspace and filename. The phone and desktop handoffs contained both runs, 851 earlier events, the missing later count, saved status and a next check. The scheduling reviewer confirmed three distinct matches despite the missing pages and left execution unknown, but also overstated the disabled search's schedule. The fixed preview workspace name and generic filename questions still caused confusion.

**Resolve before sign-off.**

1. Protect an unsaved amendment when reopening a decision. After an edit, **Decisions → Open decision** on the same pair replaced the draft with revision 1 without confirmation. The analyst retyped the edit and saved revision 2. Both saved revisions survived. A 320-character input limit in the browser helper was a separate issue. Test same and different targets, cancel, save, discard, account changes and a restored check with zero new attempts.
2. Preserve the scope of an assessment. In Copper, marking a question disputed labeled the uncontested ledger disputed alongside two conflicting corrections. Show the assessment on the question. Keep each record's observation, coverage and limitations separate. Test the checkpoint and final preview.
3. Verify source attribution with fresh material. Complete the fixed evidence benchmark, the [parity register](P7_PARITY.md) and [release checks](DISCOVERY_4.md#39-parity-register) on one revision. The synthetic comparison and phone-sized browser cannot establish live provider behavior, native phone ergonomics or cross-machine delivery.

### Usability retest on 30 December 2026

We repeated the six scenarios below twice, first on `617c747` and then on `abf5289`. Each trial used 12 fresh agent profiles, six per shift. Cases were new to each participant. The comparison kept the records, preliminary claims, answer key, version order and scoring rules from the earlier trial. Both versions used isolated synthetic APIs. Each 4.0 asset was checked against the server on port 8004. The 3.9 baseline matched all 121 files under `src` in the release tag. The desk exposed visible controls and responses as text. The common answer form was separate from the in-app editor. No participant received a read target.

| Final repeat on `abf5289` | 3.9 outgoing | 4.0 outgoing | 3.9 incoming | 4.0 incoming |
|---|---:|---:|---:|---:|
| Correct actions | 6/6 | 6/6 | 6/6 | 6/6 |
| Required records opened and cited | 16/16 | 16/16 | 16/16 | 16/16 |
| Fully supported explanations | 5/6 | 5/6 | 6/6 | 6/6 |
| Reads / body requests | 36/36 | 36/36 | 36/36 | 36/36 |
| Reader actions | 36 | 34 | 36 | 36 |
| Uncited reads | 1 | 2 | 0 | 0 |
| Response bytes | 7,756 | 11,244 | 7,756 | 11,244 |
| Median seconds to all required records | 3.14 | 3.03 | 3.42 | 3.22 |
| Median seconds to sealed decision | 10.49 | 10.69 | 10.99 | 11.21 |

All 12 transfers matched the exact outgoing text. All 144 returned bodies matched the requested record and workspace. The first and last required records arrived in the same batch for each case. Times include tool and model latency. Everyone opened every file. No reliable time or retrieval advantage over 3.9 was demonstrated.

**What changed.** Opening a record no longer requires opening a question first. The optional claim check and the draft remain available. The first retest used 35 reader actions per shift in 4.0, down from 46. A reviewer still found an unnumbered inventory separated from its continuation. The final run grouped both inventory files and both schedule files. Both 4.0 analysts opened those pairs and verified three distinct matches despite incomplete collection. The incoming analyst also recorded two assessments. Filename grouping remains a suggestion, and all records remain available individually.

**Where support failed.** The first retest also got every decision and required reference right. A second provenance review disagreed with the initial grader about four claims linking a preliminary recommendation to an older export. We retained the stricter score. A fifth claim confused a shared index name with a shared index. Fully supported explanations in table order were 5, 5, 4 and 5. On the final build, both outgoing analysts again linked the recommendation to revision 8 without a citation identifying its source. Both incoming analysts challenged that attribution and kept revision 9 unresolved. The archive establishes only what revision 8 contained. Keep this distinction open through qualification.

### Graphical first-use retest

Seven additional agent profiles independently used screenshots and browser actions on `abf5289`, with the served assets from 8004 and private synthetic APIs. Across the seven sessions, no credentials, external providers or live searches were used. These are qualitative simulated analyst results.

* Both new users traced Web health through Error watch to the index and explained why dependency does not prove usage. They could identify the token owner, encrypted storage, report visibility and trust settings. One located the reusable request, response, fixture, expected results and MIT license.
* All four reviewers of the two activity reports withheld the outage claim. The dashboard user and on-call reviewer correctly explained the shared 62, the 107 additional checks and the missing later count. Both the phone-sized and shift-lead sessions saved a synthetic decision. The lead's downloaded handoff contained both report timestamps, 851 earlier events, the missing later count and next check.
* The program owner verified the aggregate and downloaded a separate single-run summary with a masked index name, a gap, the next check and a source. The workspace label and filename were visible. Review stand-ins before sharing. The example's aggregate citation cannot independently verify the index-specific statement.
* A seventh reviewer inspected all six schedule records with observation metadata and verified three distinct matches, incomplete coverage and no execution proof. The fixed Bay preview label confused the source of the Dune records.
* Reviewers saw value in dependency checks and shift handoffs. Friction remains around repeated prompts, the offline preview's cloud-provider wording and key field, the stale flag versus an unknown count, the position of Preview after saving on a phone, and the lack of a file download confirmation.

These checks cover neither real provider traffic nor native phone ergonomics or cross-machine delivery. Do not infer speed or adoption by human analysts from these sessions.

### Signed-in navigation follow-up

The account menu update followed the comparative and graphical exercises. The 4.0 footer shows the username and role. Appearance and Sign out share the account menu. A local workspace without accounts retains direct theme access. The classic layout retains the header action.

Separate regression checks covered keyboard controls, Escape within the mobile drawer, personal theme access without an administrator request, role changes in two tabs and sign-out with a disposable local account. The classic authentication suite covered demo, local password and OIDC flows. The comparative scores above belong to the reader build that preceded the account control change.

### Unseen investigations and shift change

**30 December 2026 · `f2c7b24` against `v3.9.0`.** Six fresh outgoing agent analysts and six fresh recipients each worked one different case per version. Three in each shift started on each version. Every case ran on both versions in separate authenticated workspaces. New cases covered changing coverage, a missing definition, reused version labels, incomplete pagination with a duplicate, conflicting corrections and a receipt from the wrong tenant.

The comparison used 4.0 static assets verified against 8004, the tagged 3.9.0 files, and each application's isolated API with identical synthetic records. All cases had six files. The analyst desk transcribed visible browser controls and record text. The two versions used the same external answer form for this comparison. Recipients received the exact preceding handoff and the preliminary explanation. The scoring key, briefs, cases, instruments and timing rules were frozen before opening the desks. Two reviewers split the cases and graded the answers with version labels removed.

| Measure per six cases | 3.9 outgoing | 4.0 outgoing | 3.9 incoming | 4.0 incoming |
|---|---:|---:|---:|---:|
| Correct decisions | 6 | 6 | 6 | 6 |
| Required records opened and cited | 16/16 | 16/16 | 16/16 | 16/16 |
| Fully supported explanations | 5 | 5 | 6 | 5 |
| Distinct reads / body requests | 36/36 | 36/36 | 36/36 | 36/36 |
| Uncited reads | 3 | 3 | 0 | 0 |
| Report response bytes | 7,756 | 11,404 | 7,756 | 11,404 |
| Reader actions | 36 | 46 | 36 | 46 |
| Median seconds to first required record | 3.39 | 3.08 | 3.18 | 3.67 |
| Median seconds to all required records | 3.39 | 3.31 | 3.18 | 3.67 |
| Median seconds to sealed answer | 10.29 | 10.12 | 10.50 | 10.99 |

Timing began when the task and controls appeared. It includes agent deliberation, command batching and browser latency. Reader actions exclude the initial navigation and answer submission. The timings show no consistent advantage and cannot establish human speed, time to understand a field, live search cost or performance on other environments.

**Two findings remain open.** In the missing-definition case, both outgoing analysts attributed an earlier recommendation to a particular archived revision. The archive proved what the revision contained. No record identified the source of the recommendation. Both recipients withheld certification, but only the 3.9 recipient corrected the attribution. This single pairing does not establish a version effect. The next challenge should require an explicit distinction between a matching record and evidence of its origin.

In both shifts all ten additional 4.0 actions arose on the pagination case. Filename grouping put the first page and schedule evidence under “Optional corroboration.” Selecting each of those records led to another open action. Both analysts attempted several selections together before confirming reads individually. A separate visual reviewer found the same essential records under that label and proved a lower bound of three distinct enabled searches from four matching rows. The text adapter allowed batching, so the extra actions cannot be taken as a prediction of human effort. In the visual follow-up, the preview used the same file bodies without the original observation metadata. It also offered the dated “Search inventory” report heading as an SPL block. Keep the timeout warning and prevent report titles from becoming search suggestions.

### First use and communication review

Six additional agent reviewers used independent graphical sessions with the same verified 8004 assets. Two opened an empty workspace. Four worked from synthetic saved reports, including one desktop browser at a 402 × 874 viewport. All saw a reason to try Discovery. That is qualitative evidence of value. It does not measure actual installation effort or adoption by customers.

* Both empty-workspace reviewers could explain how a dashboard indirectly depends on an index after exploring the offline example. The empty Briefing screen emphasized two saved runs. The preview offered a live run despite having no live services. A fresh connection form showed certificate verification unchecked, consistent with the current configuration defaults.
* All four reviewers with saved reports correctly withheld an outage conclusion. All four recommended leading with the indexes checked in both runs. The initial percentages use different denominators. The index-specific handoff opens below its prerequisites, and the summary screen uses a briefing action for a separate investigation.
* One shift lead reopened the same pair with fresh checks. After the test browser gained support for native option selection, the reviewer recorded a decision. An isolated repeat with test downloads enabled confirmed the synthetic handoff contained both timestamps, the earlier count and the missing later count. The live workflow uses a separate protected export. Cross-machine sharing, native mobile behavior and first use with real accounts remain unverified.

| Priority | What to change | Check with a fresh reviewer |
|---|---|---|
| First connection | Surface the offline example and connection setup on the empty screen. Explain the token owner, scope, provider requirements and storage. Review verified TLS defaults for new profiles while preserving existing choices. Suppress unavailable collection actions. | Trace a dashboard without credentials, then identify the connection, trust settings and data destination before a first run. |
| Interpreting change | Lead with “Indexes checked both times.” Label the other view “Coverage of each run.” Show missing counts early. Replace “missing bounds” with “Exact search times unavailable.” | Explain 16/62 versus 15/62 and the 107 additional checks. Distinguish the unmeasured count from zero. |
| Checking claims | Label filename suggestions as suggestions. Keep other records visible and directly accessible. Separate what a source says from how someone concluded it was used. | Recover the first page and schedule evidence. Challenge an unverified attribution independently. |
| Explaining a decision | Go to the first incomplete field, state the remaining steps and lead with the conclusion, dated evidence and next check. Distinguish the summary from the index handoff and identify the permitted sharing route. | A colleague can repeat the finding in plain language, locate the two records and describe the uncertainty. Check the actual protected export separately. |

These were the initial review findings. See the [usability retest](#usability-retest-on-30-december-2026) for subsequent changes. RC1 stays on hold.

### Latest blind reader result

On 30 December 2026 at `dce1b13`, six new independent analyst agents used the 4.0 browser reader through a text adapter. Each worked six archived or synthetic cases in separate authenticated workspaces. The test preserved the earlier briefs, record bodies, control order and scoring rules. The analysts did not receive the read budget. All six sealed handoffs passed the transcript, source and preview checks.

* **Decision quality.** 36/36 final decisions matched, with 96/96 required records opened and cited. Independent reviewers found 34 fully supported first drafts and 36 fully supported final handoffs. One initial explanation omitted a missing historical lookup. Another treated the absence of a migration record in one observation as a broader absence. Both authors corrected their statements before sealing. All 17 holds included an actionable next step.
* **Cost.** The outgoing shift used 153 distinct reads, 156 body requests and 271 actions. The 57 additional reads included 12 inside the question groups and 45 outside. Three reads went uncited. All distinct reads occurred by the first reviewed draft. Nobody saved a provisional finding. The previous cohort used 156 distinct reads. Both runs exceeded the 134-read efficiency target.
* **Independent handoff.** Six fresh incoming analysts received the exact sealed text and used separate workspaces. They reached 36/36 correct decisions and opened and cited all 96 required records in 154 distinct reads, 160 body requests and 322 actions. Reviewers marked 35/36 handoffs fully documented. The remaining analyst correctly identified the wrong search predicate but left the dashboard’s active status implicit. No outgoing read was credited to the incoming shift. These were matched cases with sound outgoing decisions. The exercise does not show how often an incoming analyst will detect an incorrect handoff.

### Live checks and isolated fixes

On the same frozen build, two temporary analyst assignments exercised separate TLS-verified MCP profiles. The latest Knowledge Base profile on each matched its own Report Library artifact and dimensions. Six stale-workspace checks per profile rejected access. Constellation offered creation and inspection on one host. The other lacked creation. No dashboard was submitted.

For each connection, the client discarded a successful Index Freshness Start response and recovered through Recent requests and Status. Native Splunk confirmed one submit and one execution per request. A second trial on each connection also agreed with native counts, latest event time and the one-hour bounds. Chat SPL card counts matched the second trials. These checks used the real HTTP endpoints. They did not test model-generated answers.

The original comparison omitted `splunk_server=local`. On one host the count agreed but the latest timestamp differed by a fraction of a second. Native job results and the Companion receipt agreed. The corrected comparison now checks the same local scope, with no rounding allowance. Both original windows matched on retest.

In the keyboard review all 19 Recheck activations lost focus on the frozen build. The isolated fix preserves focus during the request and blocks repeated activation. It also labels earlier and later values for each index and removes a redundant link to the open screen. Nine Chromium journeys passed 287 checks, including a failed request and retry. A repeated Enter while busy sent only one request. A separate screen sweep covered 192 combinations of view, theme and width without detecting overflow, nested controls or text contrast failures in the sampled regions. Keyboard and accessibility tree checks do not qualify screen-reader behavior.

Keep the blind findings tied to the tested revision. Full live workflow parity, new cases, the timed comparison with 3.9, assistive technology and hosted platform checks remain outstanding. RC1 is on hold.

### Earlier blind reader result

At `d42839a`, six independent analysts using the same browser controls through a text adapter completed 36 controlled investigations on port 8004. Reviewers accepted 36 final decisions and 96 required citations. One first draft omitted the scope of inventory totals. The analyst corrected it before sealing. Replaying the submitted inputs reproduced the results.

**156 distinct reads exceeded the limit of 134.** The previous cohort used 163. The new run included 159 body requests, 284 actions, 96 required reads, 12 other reads in the question groups and 48 outside them. All 48 outside reads came from the directory and were cited. No one saved a provisional finding. All six appearances of a suggested source button came during full draft review. No wrong-environment catalog suggestion appeared. These results describe archived and synthetic cases. They do not establish a causal effect or qualify a later build.

Keep incoming handoffs, unseen cases, live Splunk and model checks, platform results and archive verification separate from this result. Retain the original counts and unrestricted access to every record.

## Final P7 build

**29 December 2026 · 4.0.0-p7 · feature freeze.** Use the [startup and recovery guide](DISCOVERY_4.md#startup-and-recovery). Keep 3.9.0 on its own installation. This is the baseline for new qualification. Earlier exercises below describe specific revisions and do not certify this build.

1. Record the full commit and tree from a clean checkout, runtime fingerprint, static manifest hash, platform and dependency versions. Verify the committed assets before rebuilding, then check the rebuilt files and working tree for differences. Match startup identity and served assets on the dedicated 8004 listener. Keep the local receipt outside version control.
2. Exercise installation and refusal of a partial restore, then the stopped 3.9 upgrade, downgrade on a copy, re-upgrade and both backup restores. Compare assignments, scoped reports, retrieval, decision history, installed plugin identity and encrypted worksheets. A legacy bundled Advisor alone cannot authorize a plugin install.
3. On that revision, close the [remaining evidence and platform checks](#outstanding-evidence-in-priority-order). Require 36 defensible decisions with 96 supporting citations without reviewer correction or a disclosed read target. Report distinct reads separately. Count incoming challenges separately. Verify scope and coverage, both lab connections, both providers, native results and handoff recovery.
4. Attach the parity register and accessibility results. Run hosted Windows and Linux validation at the same commit. Record any intervening fixes and the affected reruns. Reserve archive checks and candidate packaging for P8. **Keep RC1 on hold.**

## Repeatable reader handoff exercise

Use the same interface and evidence for all six independent analysts. Freeze the brief, workspace order, record bodies, metadata, control mapping, instructions and counter definitions before opening any analyst seat. Preserve the instrument and build digests with the run. Keep the key, prior answers, results and budget outside the analyst workflow.

1. Mount separate scoped fixture workspaces against the application backend. Verify the actual served UI assets and the identity of every delivered source. Keep this controlled test distinct from live Splunk and model qualification.
2. Capture an independent plan before showing the source list. Offer the same visible controls in browser order through a common text adapter. Show file and group actions together, including assessments, cutoff and optional evidence when available. Never auto-open records on behalf of an analyst.
3. Enter each analyst's decision, finding and next check in the reader. Return the visible preview or its validation feedback. Allow edits and a new review. Seal exactly the displayed handoff on fresh readback. Keep source annotations outside the authored answer. Preserve the first submission and every correction. Do not supply reviewer hints.
4. After every seat seals, reconcile requests, file bodies, visible text, citations and sealed bytes. Count each distinct source per analyst and case, including each file in a group. Report repeated requests, bundle actions, validation attempts and optional citations separately. Verify that drafting and sealing cause zero source reads.
5. Independently grade the decision, evidence for each material fact, treatment of the preliminary explanation and resolving checks. Retain every omission, scope error and unnecessary claim. A validated preview establishes reference integrity only. Report any instrument changes when comparing runs.

### Timing the initial finding

Use a fresh cohort and the same task instructions. Show the actual reader prompt and follow-up buttons wherever they appear in the browser. Keep the analyst free to read, draft, challenge and revise in any order. Use the same command for the same file on both surfaces and record which control the adapter activated. A button activation alone cannot establish the analyst’s motivation.

Compare the first submitted draft of each case to the last successful record read, the first optional read outside suggested questions and the time the last suggested source was delivered. Count optional and uncited sources even if a draft omits them. Distinguish a rendered prompt, a submitted draft and a sealed preview. Verify the final preview against the latest evidence. Keep unsuccessful attempts and later checks separate from the sealed run. Review the decision, factual support and resolving checks independently.

For each investigation, separately record the first provisional save, the first full review and the sealed handoff. Keep attempts and validation failures. Record whether the analyst saved a provisional finding before any additional source selection, after selecting a source, or after opening it. Compare the decision and citations at each step against the records already delivered. A provisional save does not count as review or qualify for sealing. Verify the analyst can still read without saving a finding.

### Evidence review checkpoint

Keep the existing cases, read accounting and scoring criteria. Use a fresh analyst for each seat and disclose no scoring thresholds. Capture each reviewed preview and check the finding, optional supporting detail and next check independently against the browser’s citation rows. Check that edits, new reads and scope changes invalidate the review and that the checkpoint issues no automatic reads.

Count each distinct record once per case across all roles, including uncited reads. Report overlap separately. Grade the full handoff, then ask whether the finding alone explains the action and challenges the preliminary explanation. A record outside the required set can still be essential to a claim. Assess that from the content rather than its field or the scorer’s key.

### Before opening additional evidence

Repeat the blind handoff exercise with the same cases, deadlines and scoring rules. Mirror the visible question, filename suggestion and context choice in the text adapter. Do not supply an example claim or preselect a route. Verify that selecting an unprepared additional row, entering a question, browsing mode and clearing the question each cause zero reads. Check the directory, source rail, all-files view, scope changes, previously inspected files and existing follow-ups.

Count explicit claims, context choices and already identified follow-ups separately. Distinguish the number of additional files read before the first draft from those read later. Preserve all grouped and uncited reads in the total. Review whether naming a claim made it more defensible and whether each finding stands without supporting detail. Do not infer the usefulness of a record solely from the route or the presence of a citation.

### Checking evidence already opened

Keep the brief, analyst roles, evidence, cutoff and scoring unchanged. Reproduce the visible excerpt, ID, scope, timing and limits on both claim surfaces. Trace every quotation to the same revision in an earlier successful read in that case. Verify that typing, matching and reviewing excerpts add no source requests. Verify a complete match can defer a competing filename while the analyst can still choose the file. Exercise contrary text, partial matches, stale evidence, missing dates, record limits, disputed questions, different runs and reassignment.

Count when analysts actually encounter matches and when the reader defers a suggestion. Count all subsequent source reads as usual and report transport repeats separately. Check the first finding against the evidence available at the time, then evaluate the final decision and each cited fact separately. A change in reads alone cannot establish that an excerpt resolved a claim.

## Initial P7 analyst exercise

**Initial finding.** A saved file can match its original contents while a new search over the same window disagrees. The outgoing analyst saw both results on screen. The handoff preview retained the two successful file checks and dropped the live disagreement. A colleague reading that preview would have no reason to challenge the count.

Tested revision `a9dcaf37ff3d81044fd5d2a80735f209183aa798` on the live 4.0 application in Chromium at 1440 × 960. Five fresh simulated analysts received business questions without navigation instructions, expected values or recovery hints. They represented a Splunk engineer, an AI operator new to Splunk, a dashboard user, a former administrator responsible for a budget and an audit reviewer. Each worked on two different Splunk connections under separate analyst identities. A temporary test launcher selected the model per identity and counted calls. We kept the normal saved provider and the stable installation separate.

### What the analysts established

| Measure | Observed | Interpretation |
|---|---:|---|
| Defensible decisions | 10/10 | Each analyst gave a bounded conclusion, cited relevant evidence and identified a check that could change the decision. All cases challenged overclaims. This does not measure willingness to act on a true positive. |
| Both saved count records independently requested | 8/9 comparisons | One analyst relied on the aggregate comparison and supporting fields. The tenth case involved one report and its dependency list. A missing numeric count remains unknown even after the file is reopened. |
| Live checks requested | 7/10 cases | Nine requests, including two repeat checks. Some historical reports lack bounds. The app can only replay a window it has. |
| Interrupted record reads recovered | 4/4 reached | The four analysts reopened both records. A fifth used another route and never encountered the interruption. |
| Interrupted Chat sends recovered | 5/5 | Analysts re-entered a question against the same report pair. Recovery required manual input and did not guarantee a complete answer. |

The controlled failures occurred in the browser before dispatch. They test recovery from an unavailable request. They give no assurance about a write whose reply was lost. There were 162 attempted inputs including three automation timeouts, 16 successful count-record responses and seven dependency-record responses. These are interaction and transport counts. The [matched decision benchmark](DISCOVERY_4.md#acceptance-gates-for-rc1) has a different denominator.

Native Splunk reproduced the positive per-index counts and totals for both latest windows on each connection. Separate searches also reproduced both zero counts used for one retirement decision. Current index types helped explain differences in checked membership. Current metadata cannot recover a missing historical type, window or caller. The handoff discrepancy above came from an additional older window.

### Chat and provider checks

Of 16 completed Chat turns in the initial investigations, 13 were local, including all two-report comparisons. Those comparisons use [the saved-report handler](../src/web_app.py) and [comparison logic](../src/chat_comparison.py). A selected model alone says nothing about which component answered.

The same analysts then asked ten new single-report questions in their own words. All ten opened the requested historical scope. Seven first responses ran locally. Four recited the saved Recommendations section, two supplied only inventory or overview figures and one described coverage without answering the decision. The other three addressed the decision with varying quality. Examples included treating metric points as events and overlooking available licensed usage. A missing excerpt does not establish that the entire report lacks a measurement. Follow-ups and separate consistency questions exercised both providers for each profile.

In an independent control, each model received the same question about using active indexes to measure expected event volume and the same follow-up about treating every quiet index as broken. Each used the same single report as the other provider on each connection.

| Provider | Correct scoped fact pairs | Model advice accepted by the app | Input / output tokens | Median server turn |
|---|---:|---:|---:|---:|
| OpenAI | 4/4 | 3/4 | 2,236 / 445 | 1.25 s |
| Ollama | 4/4 | 4/4 | 2,288 / 274 | 4.27 s |

Discovery supplied and cited the inventory and activity facts. One OpenAI turn fell back to a clearly labeled Discovery check after a successful provider response. The control excludes one preliminary Ollama attempt affected by a measurement error. The complete control was repeated on fresh report scopes. Four turns per provider support a smoke test only.

### Required fixes and how to retest them

1. **Preserve contradictions through handoff.** Reopen two saved counts and replay them with a known discrepancy in one window. Review the [handoff](../src/discovery_four/review.jsx). It must retain the original question, separate file and live outcomes, exact bounds, dependency coverage and open checks. A recipient must be able to reopen each record under their own permissions. Keep live observations distinct from the analyst’s endorsement.
2. **Use one interpretation of unknown.** Compare a legacy row with no count against a measured zero. Briefing, [Chat verification](../src/report_comparison.jsx) and handoff must all say that the change is unknown. Surface overlap or gaps in the original event windows alongside report dates.
3. **Keep the investigation in view.** Move from a non-default index on the second results page to Chat, Verify, the cited report and back. Keep the question, host, index, report versions, result position and verification results. Mark obsolete checks on scope changes. A common word in a question must not silently select a second index. Keep the active connection and privacy state readable at desktop and narrow widths.
4. **Answer the decision with the right evidence.** Exercise “recommend”, “recommendation” and “recommended next step” against an incident, capacity and audit question. Contrast these with an explicit request to list saved recommendations. Require source links for each claim, including any measured usage or dependency counts. Distinguish static references from execution. Expose unanswered parts of compound questions. Show whether a comparison, model or fallback supplied the answer.
5. **Recover the question intact.** Interrupt a read and a Chat send separately. Keep the draft and its scope. Offer a deliberate retry with a scope check. Confirm that the retry reaches the same evidence and does not repeat a completed live check.

Repeat with blind incoming analysts and include a supported action as well as claims to challenge. Keep the remaining security, privacy, accessibility, upgrade, rollback and release gates in the [release contract](DISCOVERY_4.md#acceptance-gates-for-rc1) open.

## Blind shift transfers

On December 21, 2026, five fresh outgoing and five fresh incoming simulated analysts used separate Chromium contexts in the live 4.0 app on two lab connections. This was a working tree based on `a9dcaf37`. Each analyst worked one case with each provider configured. The incoming analyst used the opposite provider for that case. Each recipient received the actual unsaved handoff text and business rule without navigation steps or the outgoing session. Two pairs also received incorrect colleague claims. No operational changes, notifications or decisions were submitted to the labs.

We fixed the rubric before dispatch. A decision required the right disposition under the stated rule and no consequential overclaim. Evidence required the exact pair, subject, observed counts or uncertainty, a relevant limitation and a resolving check. Reproduction required the incoming analyst to open the supporting records independently. A request is not a fact check by itself.

| Pair | First connection | Second connection |
|---|---|---|
| A | Investigate a decline above 4% and account for overlapping windows. | Refuse retirement when both counts are positive. |
| B | Reject two claimed zeros when only the second was measured. | Reconcile a live discrepancy even though both files still match. |
| C | Investigate an increase above fivefold using the last run on each date. | Withhold a total-outage notice. Identify what individual hosts could still be missing. |
| D | Refuse retirement despite two measured zeros and no visible references. Inspection was incomplete. | Start workload review above fourfold. A gap between windows prevents causal attribution. |
| E | Start ownership review on at least ten static matches. Execution remains unproven. | Reject removal inferred from a missing event-check row. Look for a separate metric measurement. |

Both shifts reached the correct decision in **10/10 cases**, including five action cases each. Each shift reopened all 20 requested activity records on the correct subject and pair. Recipients challenged both misleading colleague claims. All ten outgoing previews included a question, records, analyst judgment and next check. Nine conveyed the material evidence found across both shifts. The remaining recipient found an additional metric measurement in the underlying report. This stricter completeness check supplements the original event-based rubric.

The browser recorded 40 successful activity record reads, 21 dependency record reads and 16 replay requests across the two shifts. All five interrupted record reads and five interrupted Chat sends recovered. These were injected **before dispatch**. They do not test lost acknowledgements after a server action. Eight browser automation actions errored and were recovered. Native checks matched 15 of 16 distinct saved event observations. The exception differed by three events. The unchanged saved files and the live difference survived the handoff and independent replay.

### Changes exercised

1. [Shift handoff](../src/discovery_four/review.jsx) carries the original question, separate saved and replay outcomes, limitations and dependency observations. Reopening a journal entry labels prior observations separately. A file recheck cannot erase a live disagreement.
2. [Evidence interpretation](../src/discovery_four/evidence.js) keeps unknown counts distinct from zero and describes gaps, overlaps and missing bounds. The two-report views share the event ledger.
3. [Workspace](../src/discovery_four/workspace.jsx) keeps the case visible across views, including Verify and return from the library. The host and privacy controls stay readable. Report changes invalidate prior checks.
4. [Saved Chat](../src/chat_reports.py) distinguishes a request for advice from a request to list the saved recommendations. The UI identifies local, model and fallback answers.
5. [Interrupted turns](../src/frontend_legacy_template.html) retain the question for manual retry, bound to the original session, source and workspace. An investigation also checks the index, pair and report revisions.

### Follow-up checks

During the blind exercise, 31 single-report answers involved six OpenAI calls, ten Ollama calls and 15 local responses. Of the 20 opening questions, 17 had a numeric per-index measurement. Just **3 of those 17** first answers surfaced the right one. Analysts also found follow-ups using lifetime totals in place of a window count. Correct shift decisions depended on reading the underlying evidence.

The subsequent changes share the [validated ledger](../src/discovery/index_activity.py) between Chat and comparison, isolate requested measurements from fleet totals and preserve legacy positive membership while leaving unverified zeros unknown. A separate metric record can explain absence from an event check. Its points never enter an event delta. Native metric replay exceeded the saved count by nine points. Neither observation identifies the cause. The app still replays event counts only. We independently verified the metric window in Splunk.

Browser checks on the revised build confirmed that a handoff carries the metric field and UTC window, with a separate recheck result. Changing dates kept the selected index when available and cleared both prior rechecks. Dependency tabs now include run times. The library clears the old file before loading the requested file and discards superseded responses. Retrying a question leaves one user message.

### Matched controls and limits

We replayed the exact 31 questions in the 4.0 browser, keeping each lab, provider, report, wording and within-case turn order. Four extra questions tested the same single-window trend decision on each lab with both models. These were operator controls using the analysts’ questions on temporary analyst accounts. The blind shifts did not repeat on the subsequent revisions.

- The first replay missed an aggregate follow-up on a legacy report. A verified set of positive counts can be reported with unverified types. The omitted count still cannot be called zero.
- On the next revision the app presented every targeted fact. Both Ollama trend controls recommended checking peak throughput instead of comparing a prior window. We narrowed the supplied evidence and advice by question.
- On the final revision the expected measurement was visible in **17/17** opening answers with a numeric value. Three other opening answers explicitly preserved uncertainty. All 11 follow-ups included the requested measurement or count. The application returned the requested report and evidence chunks on every turn. This is a check of the targeted facts. It does not certify all prose, recommendations or citation accuracy.
- All four final trend controls identified the missing baseline and recommended a matched comparison. The local model gave identical advice on the two different reports. A single window cannot prove a spike, even when two verified windows would justify action.

| Identical 35-turn controls | OpenAI input / output | Ollama input / output | Appropriate baseline advice |
|---|---:|---:|---:|
| Before narrowing | 5,112 / 985 | 5,260 / 420 | 2/4 |
| Final | 3,142 / 1,318 | 3,298 / 454 | 4/4 |

Each set used seven calls per provider and 21 local answers, with no additional calls for the narrower advice. Input fell by 38% across the two routes. The two final OpenAI trend controls took 2.71 and 3.00 seconds on the server, the two Ollama controls 2.82 and 2.91 seconds. The sample is too small for a provider ranking.

The focused suite passed 154 tests, frontend sync, lint and the [Chromium exercise](../tools/test_four_browser.mjs). A synthetic saved-summary transition timed out intermittently during earlier browser runs. We added an assertion on the summary request, run and response. Two subsequent browser runs passed. During control setup, concurrent reloads with many idle sessions also timed out before question submission. Reducing the number of open contexts and waiting for the source list resolved the setup issue. Concurrent startup reliability is still unqualified.

**Keep P7 open.** Retest the revised controls with unseen questions and new incoming analysts. A colleague must be able to distinguish the investigation pair from a single Chat source, and see a missing or incompatible measurement without searching raw JSON. The broader [RC gates](DISCOVERY_4.md#acceptance-gates-for-rc1) remain separate.

## Report products and continuity retest · 22 December 2026

See the [product map and remaining 3.9 checks](REPORT_PRODUCTS_4.md). The question for this pass was whether someone could inspect a historical run, challenge its interpretation in Chat and hand off the right investigation.

| Running 4.0 app | Saved runs | Index inventory | Objects | Historical brief | Saved summary |
| --- | ---: | ---: | ---: | --- | --- |
| .52, light | 19 | 269 | 1,066 | All three sections matched Chat | Cache hit |
| .210, dark | 19 | 271 | 2,717 | All three sections matched Chat | Cache hit |

These are saved catalogs under the review account. Counts describe inventory and cannot measure event volume. Each browser exercise opened a historical report from the second page, returned to the list, filtered it, followed the brief's field links and compared the metrics section and full JSON with the selected report payload. The local Chat answer cited the original run. Changing to a comparison identified the next source without relabeling the previous answer. Both saved-summary requests returned cached artifacts. The exercise performed no new collection, model summary generation or dashboard creation on either lab.

For a selection different from the briefing, both sessions identified the two scopes and could preview the original handoff without replacing the selection. On .52, the selected index also opened for review against the pair. On .210 the chosen scope could not transfer and the dialog explained the missing prerequisite. The dashboard entry offered planning on .52 and panel SPL on .210. Both preserved the Chat draft on cancellation and replaced it only after confirmation.

### Synthetic controls

The same four-index fixture went through Discovery's report answer path with OpenAI gpt-6-luna and Ollama llama3.1:8b. One of two eligible indexes had activity. The initial brief used zero model calls. Each follow-up used one and both rejected the inference that an activity share proves a fall in event volume. OpenAI proposed a comparable baseline check. Ollama recognized the need for a baseline but omitted a concrete action. A subsequent deterministic comparison check has a regression test for a terse reply. The paid call was not repeated after that change. This pair cannot establish relative model accuracy.

The full Python run passed 1,122 tests. Frontend build and sync, lint, whitespace checks and the four Chromium suites passed. The disposable preview covered mobile layouts, draft handling, module and dashboard writes, settings and recovery paths. In-progress draft protection within the workspace does not guarantee restoration after a reload or connection change.

**Keep P7 open.** Next, collect fresh reports, generate new summaries, check each consequential claim against the collected records, and have independent incoming analysts challenge the resulting handoffs. Score factual support separately from the decision. This browser retest did not measure independent first use, comparative task time, or upgrade and rollback.

## Owner-defined summaries and single-report Chat · 22 December 2026

- On the running 8004 app, temporary analyst accounts opened historical reports in the .52 light and .210 dark workspaces. Each shift handoff produced four records with eight resolvable field paths. Activity matched the findings reader. Opening the supporting record reached the original freshness section. Chat answered “Show the evidence” locally against the same selection and changing the source cleared the purpose. The test accounts and sessions were removed. No live summary writes or live model submissions were performed.
- A disposable browser exercised template import, a context-free template download, a brief download with context, validation, the saved-summary path and field navigation. The [sample template](../examples/shift-handoff.summary.json) also opened from Summaries. The final Python suite passed 1,133 tests with sources held fixed. An earlier run detected changes to the source fingerprint during the test process. The 4.0 Chromium suite passed with synthetic decisions enabled. Build, sync, lint and whitespace checks passed.
- The synthetic worker test exercised fresh collection, a custom narrative, Incognito masking, persistence and an empty task response using a scripted provider. A free-text organization name outside the inventory was initially unmasked. Optional owner context now stays out of model input and shared summary metadata in Incognito. This does not guarantee anonymity of other free text.
- A synthetic shift note claimed that half the events disappeared. One OpenAI interpretation rejected escalation on an unreconciled activity record and recommended checking the ledger and window. No additional OpenAI request was made after refining the instructions.
- Local Ollama sometimes answered outside the JSON contract. The native client now requests the same fixed answer and source fields as OpenAI on cited turns. A parser can retain a single leading object and discard trailing commentary. Competing objects are rejected. Ordinary Chat and other generators keep their existing formats.
- In the final four synthetic Ollama controls (two repetitions each with and without the activity step receipt), all four used the requested structure and declined escalation. One incorrectly declared inventory unavailable. Another discussed additional sections without citing them. Replaying those four outputs through the additional citation and inventory checks retained two interpretations and fell back to the records for the other two. This is a narrow regression control. It does not measure general accuracy, prove every sentence, or validate arbitrary context. A correct escalation decision can still have a weak explanation.
- Keep P7 open for a fresh live collection, provider-generated shared summary, independent claim audit and incoming analyst review. See [summary design and sharing](REPORT_PRODUCTS_4.md#define-a-summary-for-a-reader).

## Cited decisions and Chat challenges · 28 December 2026

Two fresh MCP collections through the live 4.0 application on port 8004 each completed 28 of 28 collection steps. Both catalogs flagged partial definition coverage. The results below are a separate readback of the saved reports, not a second live measurement. Each 24-hour event window had its own bounds. Counts measure event index membership.

| Lab | Positive / checked | Quiet with prior events | Classified empty | Explicit zero totals | Empty without a corroborating total | Scoped and fully inspected views |
| --- | --- | --- | --- | --- | --- | --- |
| .52 | 6 / 115 | 16 | 93 | 59 | 34 | 196 / 452 |
| .210 | 15 / 124 | 2 | 107 | 80 | 27 | 523 / 882 |

The two runs each recorded 109 indexes without events. Their underlying categories differ. In the earlier .210 snapshot, three were quiet with history and 106 were classified empty. All four new .210 briefs used the new counts. The change in category counts alone does not explain why they changed. No retirement, delivery deadline or current incident was verified.

Four agent reviewers each received two downloaded briefs without provider labels. Browser automation submitted their questions verbatim. The cases crossed both connections, two audiences (service owner and incoming shift) and two providers (OpenAI and Ollama). Each session used Incognito and a temporary analyst account. A test-only launcher selected the local model for the designated accounts. Reviewers evaluated decisions separately from supporting citations and Chat resolution. Repeat rounds used the same questions and reports.

| Measure | Initial | Final |
| --- | --- | --- |
| Defensible decisions | 8/8 | 8/8 |
| Full citation support | 6/8 | 8/8 |
| Challenge fully answered | 5/8 | 8/8 |
| Model check and sources accepted | 10/16 | 14/16 |
| Exact findings file reopened through Chat | 8/8 | 8/8 |

The initial gaps concerned the limits of dependency evidence, the meaning of a rejected check, and how to verify current delivery without waiting for an alert. An intermediate pass failed four evidence follow-ups when the expanded interpretation exceeded the 1,600-character request limit. The handoff now carries whole statements within the existing limit. A further review found that individual history counts needed their own evidence record in the download. The final browser run verified the same numbered history record in each brief, Chat challenge and local evidence turn. All eight citations reopened the original findings file and navigated to the activity fields.

Discovery authored the findings from checked data. Model output selected a proposed check and references. On the final pass OpenAI supplied an accepted pair on six of eight turns, Ollama on eight of eight. Both OpenAI owner follow-ups used the disclosed local fallback. All eight additional requests to show the evidence stayed local. This is a regression result on repeated questions, not an independent measure of general model accuracy. Selected report Chat did not run a live search.

The normal launcher was restored. The earlier and new findings files matched their pre-review digests. Both libraries retained the prior entries and added one run each. Temporary accounts were removed. The Python suite passed 1,164 tests and the frontend sync check passed.

## Shared summaries and incoming handoffs · 28 December 2026

The next pass used isolated copies of the two runs above. The findings files matched the original digests. It exercised the application worker, authenticated in-process API, local Chroma index and real OpenAI and Ollama requests with Incognito active. The live libraries were left unchanged. The .52 assignment was a service owner considering index retirement. The .210 assignment was an incoming analyst deciding whether to page ingestion. Each provider handled both assignments.

Four fresh agent reviewers received one handoff each without a provider label. Each wrote a challenge before seeing Chat's answer. One reviewer found that a proposed check included both delivery and alert execution but cited only the alert settings. After the fix both providers generated the shift handoff again and the two shift reviewers checked the new references.

| Check | Result |
| --- | --- |
| Defensible decision | 4/4 |
| Full citation support | 3/4 initially, 4/4 after correction |
| Incoming challenge resolved | 4/4 |
| Saved narrative retrieved from the correct workspace | 4/4 |
| Proposed card matched the original index names and event window | 4/4 |

Each final decision summary used one model request to choose a check. Each challenge used one further request. Showing the evidence reopened the same five records locally. The owner tasks contained no executable steps. The search cards passed preparation without dispatch. No live delivery, retirement or escalation was tested. These repeated cases evaluate specific product paths and cannot rank models.

An injected indexing failure preserved a readable result with a warning. A scoped rebuild indexed five of five eligible files, restored retrieval and left the result byte-for-byte unchanged. A simulated worker exit before publication produced an interrupted state. Reconnecting without a result returned a conflict and launched zero workers. Other tests covered a partial file, a mismatched run, competing saves, stale workspace headers and incomplete index coverage. Eight offline prompts from the general pipeline passed the selected identifier checks after masking was moved ahead of excerpt truncation.

The separate synthetic Chromium exercise followed a numbered record into an array element and returned to the summary in one Back action. The final frontend sync check and all 1,177 Python tests passed. An earlier run correctly flagged a stale server when the frontend manifest changed mid-suite.

The private replicas left live publication and restart recovery for the following exercise.

## Shared publication and recovery on 8004 · 28 December 2026

Signed-in Chromium sessions published four shared summaries across two MCP connections. The service owner on .52 challenged whether a quiet window justified retirement. The incoming analyst on .210 challenged whether a search with no rows and no fired alert justified paging. Both providers handled both assignments with Incognito active. Each publication used a distinct run because a shared summary is preserved once saved.

| Connection | Initial indexed files | After recovery | Final indexed files | Saved runs before → after |
| --- | ---: | ---: | ---: | ---: |
| .52 | 98 | 103 | 104 / 104 | 23 → 24 |
| .210 | 86 | 91 | 92 / 92 | 21 → 22 |

1. A temporary qualification launcher selected Ollama (llama3.1:8b) for test analysts. Their two matching worker jobs used the local client, confirmed by a separate call receipt. The test injected a failure after each summary was saved and before any index write. Both prior indexes stayed intact. The warning appeared in the reader.
2. The normal launcher reopened both files after a real restart. Saved-only and reconnect reads preserved the warnings. Each fresh evidence-only discovery completed all 28 steps and rebuilt that workspace’s index. The warnings cleared, the saved bytes stayed unchanged, and search returned each exact summary. Both reports flagged partial definition coverage.
3. The OpenAI confirmation displayed a saved connection nickname. The submission check caught it before generation. The revised confirmation showed OpenAI and gpt-6-luna. Both normal workers saved one summary with that model recorded. All 184 original files matched their original digests. Each workspace gained four new collection files and two summaries.
4. Fresh browser sessions found all four summaries through **Connections → Find indexed reports**. Each result reopened from the correct library with its five evidence records and no warning. Requests for the other workspace’s summary returned 404. Both MCP identity checks passed.

All four Chat challenges reopened the exact findings file and its activity fields. All four evidence follow-ups stayed local. The 30 claims carried relevant references. The activity counts, historical totals, object coverage, proposed query scope and applicable alert counts matched the underlying records. All four searches were validated without dispatch. The displayed answer includes the alert-firing limitation even when the short carry-forward text omits it. On the owner challenge, the Activity citation leads to the source containing the full list. A separate sixth record displays the names.

The final worker rejected a different reviewed model on private copies of both new runs. With Ollama selected, both matched the OpenAI evidence records, claims and proposed SPL exactly. Discovery computes these fields. This checks consistent handling of identical inputs and does not rank the models. The two earlier live Ollama files predate the new model label. The temporary routing and fault injection are test instrumentation only. The normal launcher and saved OpenAI route remain active.

The frontend sync check and all 1,179 Python tests passed, including refusal of a changed provider or model and preservation of warnings for a Markdown-only index. **P7 remains open** for the remaining release checks, including upgrade and rollback across supported platforms.

## 3.9 recovery and access controls

**The upgrade from 3.x to 4.x is not fully reversible.** The tested rollback preserved the 4.0 decision journal, but only 4.0 could reopen its revisions. Restoring the 3.9.0 backup recovered the state at backup time. It excluded every subsequent change.

On 28 December 2026 we tested the application at `9c62bab08835c0c7987f5dadc72011f7f9d12f7b` and repeated recovery at `fea14db3f08f5903e931f82812021f4905a28739`, which changes only the test harness. The starting point was `v3.9.0` at `bdc46bdd6495ccade310cccea489dfcbacf5d3d5`. Both versions still display 3.9.0. The [rehearsal](../tools/check_upgrade_40.py) pins the tag, verifies each checkout and imported application path, and distinguishes the decision module on 4.0. Each step uses a fresh process with separate code and runtime directories. Every account, profile, report, conversation and credential in this exercise is synthetic.

### Access changes and sharing

The initial signed-in Chromium exercise reproduced stale report contents after an administrator disabled an analyst. The server already refused fresh reads and exports. **Zero of two open tabs** returned to sign-in within the 15-second test window. The regular connection request followed the sign-in redirect, received HTML and retained the previous workspace after JSON parsing failed.

The app now unmounts the workspace on an authentication redirect or 401 from the connection check. It polls every five seconds and rechecks when a tab becomes visible or returns from browser history. A change of role also refreshes the controls when the workspace stays the same. Ordinary connection failures retain the current work. Disclosure ends on detection. A suspended or offline browser cannot receive immediate revocation, and existing downloads remain with the recipient.

| Exercise | Observed result |
| --- | --- |
| [Signed-in browser](../tools/test_four_privacy.mjs) | Two analyst tabs switched from North to South and removed the prior report. A third tab discarded a late North response. Both tabs recognized a same-profile role change, lost their assigned data as viewers and reopened the report after reinstatement. Both returned to sign-in automatically after disablement and stayed there after reload. The separate administrator remained signed in. |
| [Report and export tests](../tests/test_private_export.py) | Two different users opened identically named files at the same timestamp. Known hosts and indexes received consistent stand-ins in JSON and Markdown, with event counts of zero and 73 preserved. Originals were unchanged. Missing and stale selections returned 404 and 409, respectively. |
| [Browser downloads](../tools/test_four_browser.mjs) | An owner brief retains its context. A reusable template omits that context. A stand-in report download masks known values. A markup-like field stayed literal text in the raw report viewer. |
| [Provider boundary](../tests/test_incognito_leaks.py) and [offline examples](../tests/test_offline_examples.py) | Recording fixtures check the model-facing payloads separately from originals. Unset or disabled internet sources and offline examples are tested separately from a saved opt-in. No live provider, IdP or Splunk request was needed for these checks. |

These are functional checks of the tested controls. The [Incognito limits](INCOGNITO_MODE.md) still apply. Check free text, images and downloaded files before sharing. A stand-in export cannot establish remote retention or proxy behavior.

### What survived the version switch

1. Seed 3.9.0 with an administrator and two analysts, two assigned profiles with TLS verification enabled, a dummy model credential, one discovery per workspace, private Chat goals and messages, and two saved windows for the same query per workspace. Take a full stopped backup.
2. Open the same data in 4.0. Add a third connection, another discovery per workspace, new knowledge assets, another SPL window and two decision revisions per workspace. Take a second full stopped backup.
3. Run 3.9.0 against that extended data. Save a fourth connection during rollback. Verify the 4.0 decision database remains byte-for-byte intact. **3.9 cannot display or edit the 4.0 decision history.** Reopen on 4.0 and read back all four revisions with their exact supporting records.
4. Separately restore each backup to an empty location. Compare every copied file's SHA-256 before opening it. Verify the first restore on 3.9.0 and the second on 4.0. Recheck that neither backup changed during the exercise.
5. Separately run the optional 8004 initializer on a third copy of the original data. Verify profile assignments, reports and scoped Knowledge Base retrieval. Confirm that the separate copy starts without the prior Chat goals.

The extended library contained **4 discovery sessions, 12 report files and 10 managed knowledge assets** across two workspaces. Both used identical timestamps and filenames with different contents. The checks compare report digests, session paths, asset IDs, authored bodies, metadata, saved window pairs and scoped retrieval. Derived SPL recommendations may change when a new discovery is added. No reindex was requested for a version switch or a restore. The [history checks](../tools/check_upgrade_history.py) compare private goal IDs, items, progress, saved conversations and scratchpads, including a repeated chat ID under different owners. Neither a real password nor a working network connection was tested by the synthetic credentials.

The first rehearsal used a Markdown placeholder. The strengthened check uses runbooks, findings and native saved JSON summaries. It reads all three through the catalog on both versions. On 4.0 it also opens each summary with `saved_only`, checks the exact cached interpretation and verifies the original digest again. It checks the active provider, model and endpoint, Chroma enablement and the saved counts of 101/102 versus 201/202. Both cases retain unknown index types and missing time bounds.

### Preserve the runtime

For a real installation, use a maintenance window. Allow collection and indexing to finish and stop writes before copying. Record the exact program revision, dependency environment, runtime location, profile assignments, representative report names and hashes, and matching library assets and SPL windows. Keep each backup private and outside the checkout.

- Copy the matching `.config.key`, `config.encrypted`, `security.db` and sidecars, `.discovery-plugins/` when installed, the entire `output/` tree including `.decisions/` and `.plugin-cases/`, and any external storage, CA or referenced files. Keep permissions restrictive. Verify the inventory and hashes before startup. Missing keys or an unexpected empty workspace are reasons to stop and check the runtime location before saving or reindexing.
- After verifying the pre-upgrade backup, upgrade the code and dependencies while preserving the runtime and paths. Verify sign-in, profiles, scoped reports, retrieval, windows and private histories. Before rolling back, take a second complete stopped backup, including the 4.0 journal and its installation key. Test the earlier code and dependencies only on a separate copy of the newer data. Verify which records the older version can read.
- If you need to restore the pre-upgrade state, use the matching 3.x code, dependencies and backup in a **separate** stopped runtime. Verify it before use. Overwriting the newer runtime with that backup would lose later edits. Retain the newer runtime and backup so you can reopen decisions in 4.x and reconcile changes. The 8004 initializer skips histories and does not synchronize the two installations. Keep the installation on 8003 separate.

### Repeat locally

Use a clean clone with the original tag and full history, the project dependencies, Chroma 1.5.9, the Node dependencies and Playwright Chromium. Run from the repository root. The upgrade check exercises committed HEAD. The browser launchers choose their own temporary ports and homes.

```sh
python -B tools/check_upgrade_40.py
python -B tools/check_installer.py
python -B -m unittest -v tests.test_private_export tests.test_security_access tests.test_incognito tests.test_incognito_app tests.test_incognito_leaks tests.test_knowledge_library
node tools/test_four_privacy.mjs
python -B tools/test_four_restart.py
```

## Matched evidence benchmark

**28 December 2026 · The read budget failed.** The 4.0 Report Library required 192 reads, 58 over the 134 limit. It saved 23 reads relative to 3.9.0 but involved 133 more button or row selections. Correct decisions and complete record references alone do not clear this gate.

| Outgoing investigation measure | 3.9.0 | 4.0 | 4.0 with experimental guide |
|---|---:|---:|---:|
| Correct scoped decisions | 36/36 | 36/36 | 36/36 |
| Required records opened and cited in the handoff | 96/96 | 96/96 | 96/96 |
| Total logical reads | 215 | 192 | 147 |
| Reads above budget | 81 | 58 | 13 |
| Additional records cited beyond the required set | 78 | 73 | 47 |
| Opened without citing | 41 | 23 | 4 |
| Report body requests | 215 | 192 | 147 |
| Record text bytes | 34,860 | 31,894 | 26,187 |
| Decoded response body bytes | 45,843 | 41,705 | 33,702 |
| Browser selections including navigation | 251 | 384 | 294 |

### What was tested

We used isolated checkouts of `v3.9.0` at `bdc46bd` and 4.0 at `ad19dfd`. Eighteen fresh simulated analysts participated, six per column. Each group included Splunk operations, service desk, a dashboard owner, workflow engineering, assurance and service management. We matched prompts, role, scope, prior explanation, source order and variant across columns. Each person covered five synthetic situations and one recorded Guardrails investigation. These were the frozen P4.18 cases, new to the participants. No new Splunk searches, provider calls or incoming shift reads were part of this score.

Each case had its own signed-in test workspace. One original record per text report preserved the ID, title, scope and content. The reader drove Chromium through the real application controls and transcribed the visible directory and chosen reports. Analysts planned before seeing the directory, selected freely and submitted their handoffs outside Discovery. They received no answer key, read target or corrective feedback. This exercised report retrieval in private installations, separate from the live libraries on 8004 and the 3.x installation on 8003. It did not measure unaided screen navigation, Chat generation or decision journal coverage.

The guide was a **separate experiment**. It organized the same sources under predefined questions, showed the size of each group and left other sources available on demand. No automatic reads. The guide was in the test reader only. Its best result cannot replace the application score.

### Scoring and evidence quality

Count each distinct record opened per analyst and case, including every member of a selected pair, optional checks and uncited reads. There was no hard stop. Each case reconciled the selected ID, workspace header, successful response and visible text against the frozen source. Required records had to be opened and cited in the answer. Text cost counts UTF-8 title, scope and body with two newline separators. HTTP counts and bytes cover report bodies alone. They exclude directory, sign-in, application assets and polling. Selections count browser actions, including returning to the list, independently of batched instructions to the reader.

Independent reviewers checked decisions, explanations, references and resolving checks against the opened evidence. In each group analysts correctly used 11, excluded 8 and held 17. They retained 6 sound preliminary conclusions, corrected 30 mistaken ones and supplied a resolving check for each hold. No critical errors were found. Citation coverage does **not** establish the precision of every sentence. Some handoffs equated loss of a named grant with loss of all access at that instant, or generalized the last saved app version across older reports. One guided answer attributed a 404 to a move without evidence of that cause. Wording should keep the exact caller, timestamp and observed condition attached to each fact.

| Reads by question across six analysts | 3.9.0 | 4.0 | With guide |
|---|---:|---:|---:|
| Identity and title reuse | 28 | 22 | 13 |
| Moved dashboard and bound search | 38 | 35 | 22 |
| Access loss and unknown filters | 38 | 32 | 27 |
| Pagination and missed cutoff | 41 | 37 | 32 |
| Changes to a bound predicate | 40 | 35 | 23 |
| Guardrails and possible replacement | 30 | 31 | 30 |

Median active browser time to the first required record was **3.06 s in 4.0** and **2.62 s in 3.9**. To the full required set it was **4.25 s** and **3.05 s** respectively. The 4.0 route reached the first required record sooner in only 3 of 36 paired trials. The clock included entry into the library and opening records. It excluded login, choosing the initial tab, analyst deliberation and reading. Browser load varied. These timings describe this automated route only. They cannot establish human time to locate or understand a field.

In 4.0 the reader used **All saved runs** to return to the list 156 times. The 3.9 rows remained available. Keep the source list and position available during inspection. Show which question a record can answer and what remains unknown. A guide alone fell short, and removing even all 23 uncited reads would still leave 169. Preserve independent checks and the ability to challenge the proposed sources. Repeat with fresh analysts on the implemented workflow.

### Header contrast follow-up

A separate synthetic restart check caught a transient contrast failure when switching system themes. The two account labels briefly blended into their backgrounds during color interpolation. The 4.0 header now changes both colors together. Across four system switches the original labels failed in 23 of 176 sampled frames and the updated labels failed in 0 of 179. The [browser test](../tools/test_four_browser.mjs) also checks for color transitions on those controls. The restart check then recovered three decision revisions with matching evidence. The benchmark above predates this header change.

## Persistent evidence reader retest

**28 December 2026 · RC1 remains on hold.** The [reader](REPORT_PRODUCTS_4.md#reuse-the-reader) keeps the current run in view and highlights reported limits on the specific file. Opening related sources together cut browser selections from 384 to 243 on completed paths. The standard brief still took **212 distinct reads**, 78 above the limit and 20 more than the previous 4.0 interface.

| Outgoing investigation measure | Individual | Read together | Read together with an efficiency prompt |
|---|---:|---:|---:|
| Correct scoped decisions | 36/36 | 36/36 | 36/36 |
| Required records opened and cited inline | 96/96 | 96/96 | 95/96 |
| Distinct reads | 206 | 212 | 130 |
| Additional records cited | 77 | 78 | 32 |
| Opened without citing | 33 | 38 | 3 |
| Reads after the last required source | 99 | 114 | 31 |
| Report body requests | 206 | 213 | 130 |
| Record text bytes | 33,699 | 34,654 | 24,096 |
| Decoded response body bytes | 44,225 | 45,671 | 30,744 |
| Browser selections including navigation | 308 | 243 | 153 |

We used the [same cases and scoring rules](#matched-evidence-benchmark) with 18 fresh simulated analysts, six per column. The first group used the persistent navigator with individual opens at `90563b4`. The other groups used `5168942` with **Read together** and individual opens. Each member counts separately, including optional checks. The first group saw the optional directory command first. The later groups saw both choices together. The last group alone received an extra instruction to start with the minimum sufficient evidence and expand for a material gap, contradiction or credible challenge. No group saw a target, key or hard stop. The extra instruction is a separate experiment. No group on first submission met all three requirements.

The standard group used 42 multi-file selections to open 90 records, plus 123 single opens. One record was re-opened. The browser transcription helper stopped on an ambiguous heading for the first three analysts. After narrowing the helper to the file heading we replayed their original choices, confirmed matching plans and text, and resumed with the same people. The interrupted path added 44 clicks and 24 requests for 22 records already counted, totaling 287 clicks, 237 requests and 51,057 response bytes including the replay. The table covers completed paths. No record was excluded from the distinct count.

### Where the reads went

The directory suggested 108 of the 276 available records across 36 cases using filename terms only. All 96 required sources appeared among those suggestions in this corpus. The standard group opened all 108 plus 104 from **More sources**. In all 36 cases they kept reading after the final required source. The 114 reads after that point are a retrospective count in display order. A challenge can still be justified, and a single click can open more than one record. Even removing all 38 uncited reads would leave 174.

### What the review changed

Independent reviewers checked each handoff against the records that analyst opened. Every group made 11 use, 8 exclude and 17 hold decisions, retained six sound preliminary explanations, corrected 30 mistaken ones and named a resolving check for all 17 holds. No critical errors were identified. One analyst described a visible name and location as a visible link. Others described the first page as timing out when it had returned before the interruption, or treated released metadata as proof of how the custodian verified a fact. Check the wording as well as the citations.

The efficiency prompt brought the count to **130 reads with 95/96 required citations**. One analyst correctly held the Guardrails redirect, but opened the inventory comparison without the earlier report. That report shows only a shell, so it cannot establish what the original controls did. The original handoff lacked this baseline.

In a **reviewer-assisted correction**, the reviewer explicitly requested the missing baseline. The same analyst received one additional scoped read, revised the handoff, then checked the causal wording without another read. A separate reviewer accepted the corrected account. The file deletion is consistent with the broken link. Neither the cause nor a working replacement has been established.

The corrected set reached **36/36 decisions and 96/96 required citations in 131 reads**. That includes 131 report requests, 155 selections, 24,315 text bytes and 31,014 response bytes. The correction is separate from the sealed results above. The next product check should show when a comparison lacks an inspected baseline, then test whether analysts catch that gap before submitting without a reviewer supplying the missing record.

We separately checked the deployed application on 8004 with two signed-in lab profiles. Each run list loaded without a report body request. Opening two files showed two read markers and a file-specific limit. Paired products and the findings versus summary comparison showed the correct files in order. The saved file inventories and content hashes on both profiles matched across the update. These checks used saved reports. The scored workspaces ran in isolation, with a text transcription of actual Chromium controls. No live searches, model calls, receiving-shift scores or unaided timing claims are included.

## Historical baseline warning

**28 December 2026 · First submissions only.** The group told the budget passed at exactly 134 reads. The group without a numeric target finished one read over. Both groups reached 36/36 correct decisions and 96/96 required citations on their original submissions.

At `f20c7b9`, a dated group containing both a comparison and a possible earlier record identifies the unopened file. In Chat and Compare reports the warning follows the exact earlier findings revision, regardless of selection order. The reader checks the scoped list and opened markers locally. An explicit open retrieves the source. A failed read leaves it unchecked. Inspection limits still apply after opening.

| Measure across 36 decisions | Before warning | Warning, target hidden | Warning, target disclosed |
|---|---:|---:|---:|
| Correct decisions | 36 | 36 | 36 |
| Required citations out of 96 | 95 | 96 | 96 |
| Distinct reads | 130 | 135 | 134 |
| Report body requests | 130 | 135 | 134 |
| Browser selections | 153 | 162 | 164 |
| Source text bytes | 24,096 | 24,751 | 24,649 |
| Response body bytes | 30,744 | 31,654 | 31,501 |
| Additional citations | 32 | 34 | 36 |
| Uncited reads | 3 | 5 | 2 |
| Earlier Guardrails record cited | 5/6 | 6/6 | 6/6 |

The first column is the [original minimum-evidence trial](#persistent-evidence-reader-retest), before any feedback. The two new groups each used six fresh simulated analysts in the same roles. All three used the same cases, initial planning step, available sources and minimum-evidence instruction. The first new group saw no target. After that group finished one read over budget, a separate group learned the shared target of 134 reads, about 22 per analyst. The assignment supplied no source-specific hints. There was no hard limit, mid-exercise score or reviewer assistance. We retained the originals and scored the groups separately. Neither trial measured independent screen navigation, live search performance or model behavior.

The reader displayed the warning on the historical inventory question in all six workspaces in the first group. All six participants cited the earlier record. That record established what had been visible, while the saved shell lacked the definition needed for a functional comparison. A missing view, a path failure and a recorded file deletion still cannot identify a replacement or establish upgrade causation. Of the five additional reads relative to the earlier trial, one was the missing baseline and four were in unrelated cases. The groups used different analysts, so this comparison cannot establish how much the warning itself changed reading behavior.

The group without a numerical target retained six sound preliminary explanations and corrected 30 misleading ones. All 17 holds included a resolving check. Two phrases deserve caution. A registry entry does not demonstrate that navigation worked, and a timeout reading a search definition does not establish that the search timed out during execution. The group given the target also retained all six sound explanations, corrected the 30 misleading ones and gave a specific check for every hold. All 132 of their cited sources matched their opened records. The independent scoring found no critical errors. One handoff attributed a 404 to a move without proving that cause, and another applied the archive date to multiple older reports. Neither issue changed the decision.

The group without a numeric target opened one additional search archive in total. Both groups inspected every required record. A difference this small provides no reliable evidence that reporting the budget improved efficiency. One more distinct source would have exceeded the ceiling in the passing trial. Count every record in a joint open, and keep investigation quality ahead of the target.

### Separate deployment check

The scored cases used the same shipped frontend as 8004 with isolated signed-in workspaces, saved reports and a browser transcription of the analysts' selections. We separately exercised two signed-in lab profiles on 8004. Session lists and hashes for 24 runs with 104 files and 22 runs with 92 files were unchanged. On both profiles Compare reports and Chat correctly chose the earlier source when the newer one was selected first. Inspection made one scoped file request, returning to the same pair cleared the warning and selecting a new baseline restored it. No Chat message or model request was needed. A separate desktop and phone-width check verified denial, retry, source limits and reload behavior.

## RC1 assessment · 28 December 2026

**Hold RC1.** The tested recovery path passed with the [rollback limitation](#what-survived-the-version-switch). With the [historical baseline warning](#historical-baseline-warning), the team given the read target reached it without help. The team without a numeric target used 135 reads. Independent reproduction and the release build remain open. Do not count the earlier offline protocol or a repeated question as an unseen case in the application.

### Build and platform evidence

- The clean macOS checkout passed 1,181 application tests and 34 Companion tests. Ruff, strict compilation, installer shell syntax and frontend synchronization passed. A rebuild using the installed Node dependencies produced no tracked difference. The browser runs exercised local and simulated OIDC sign-in, account changes, profile switches, troubleshooting, dashboards, modules, environment memory, offline examples, visualization, report downloads and durable decisions across two processes.
- Chromium passed the shared contrast check across 165 surface and theme combinations. The distinct 4.0 exercise checked Briefing, records, Chat and appearance on Light, Dark, Neo and System, including a change of OS color preference. Automated contrast, grid navigation and keyboard shortcuts provide partial accessibility evidence.
- The first Linux ARM64 run passed its readbacks and listener check but the installer escalated shutdown in a container without an init process. The repeat used a container init process. Debian 12 with Python 3.11 passed 267 focused tests, full recovery and clean installer shutdown. macOS used Python 3.13 for the migration. Both used Chroma 1.5.9.
- The installer was incorrectly reporting a busy 8003 for any non-default port. Commit `e2d708b` uses the actual startup fallback message. The [installer test](../tools/check_installer.py) checks the configured address, denied anonymous session access, served assets and shutdown. On macOS and Linux the selected temporary ports produced no spurious warning, and all eight recovery steps passed again. A separate macOS check occupied a private test port and confirmed both the correct fallback warning and the actual response on the next port. The Windows installer change awaits native validation.
- The final Debian run at `e2d708b` passed 1,180 tests in the main invocation. One test skipped under root. The separate non-root run passed that remaining test, which checks that a read-only settings directory is reported without attempting a save.
- [Repo validation](../.github/workflows/repo-validation.yml) now includes the 3.9 recovery, 4.0 restart and signed-in multi-tab checks on the Windows and Ubuntu matrices. No hosted run or candidate archive is represented by these results.

### Outstanding evidence in priority order

1. **Reproduction and cost.** Preserve the [matched benchmark](#historical-baseline-warning) results. Report the difference from 134 on the fixed exercise without announcing the target or limiting access. Retain separate measurements for source reads, requests, bytes and user actions. Test unseen handoffs, count incoming reads separately and measure unaided time to the supporting field against 3.9.
2. **Release parity.** Sign off the [12 parity rows](DISCOVERY_4.md#39-parity-register) or document approved exceptions. Recheck changed paths on the release revision. Retain the lab, caller, provider, citations, failures and recovery costs per successful investigation. Earlier live tests provide useful results on particular revisions. The [remaining workflow checks](REPORT_PRODUCTS_4.md) include native SPL, external integrations, accessible navigation and export review.
3. **Platform and artifact validation.** Run the hosted matrix on the proposed revision. Independently verify screen-reader use and whole keyboard journeys. During P8, confirm version labels, release notes, license and example contents, checksums and the same install, upgrade and restore checks on exact Windows and Unix packages. Keep stable data separate throughout.
