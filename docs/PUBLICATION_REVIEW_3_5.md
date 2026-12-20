# Discovery 3.5.0 publication review

December 19, 2026 local time · Companion 0.4.6 build 17

[Discovery 3.5.0 and Companion 0.4.6](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v3.5.0) share one release. Keep 3.1.0 available for rollback. Review the [upgrade procedure](QUALIFICATION_3_5.md#upgrading-and-rolling-back) and [Companion setup](../discovery-companion/README.md) before upgrading. The optional dependency tool is a separate opt-in. Both products still work independently of Constellation.

## Native comparison

We collected one additional signed-in Incognito report per connection on Companion 0.4.5, paired it with the preceding normalized report, then ran one more per lab on 0.4.6. Enrichment ran locally. The normal provider was restored. Native reads used the same caller as the saved MCP connection and verified TLS. No stored dashboard search was dispatched for definition inspection.

| Evidence | Lab 52 | Lab 210 |
|---|---:|---:|
| Identical rows across the two 0.4.5 reports | 1,055 | 2,709 |
| Distinct objects plus normalized alert aliases | 1,033 + 22 | 2,668 + 41 |
| Enabled / disabled / enabled and scheduled candidates | 14 / 8 / 14 | 33 / 8 / 15 |
| Standard gateway alert list / overlap with candidates | 9 / 0 | 41 / 41 |
| Matching rows / inspection differences after 0.4.6 | 1,047 / 8 | 2,652 / 57 |
| Unpaired rows | 0 | 0 |
| Readable views / partial / no static query | 195 / 4 / 243 | 523 / 4 / 347 |
| Studio SPL2 sources inspected | 165 | 163 |
| Same-app / cross-app / inaccessible saved-search links | 6 / 0 / 0 | 9 / 5 / 43 |
| Enabled event / metric indexes checked | 115 / 53 | 124 / 45 |
| Active / quiet / empty event indexes | 6 / 16 / 93 | 15 / 4 / 105 |
| Report files indexed / eligible / passages | 64 / 64 / 219 | 61 / 61 / 211 |

Native searches repeated the exact recorded day on each lab. Every one of the 337 counts matched. Eleven untyped indexes on Lab 52 remain outside these populations. Later data can change subsequent replays. Each run preserved previous report files, indexed passages and the other workspace. Excerpt queries on isolated copies of the published indexes retrieved the oldest report and the two recent reports in each workspace. The live comparison and selected-report Chat checks verified both citations. An in-memory change to one schedule registered one changed alert on each lab.

All 65 differences during the extractor upgrade were inspection changes. The saved evidence cannot prove byte-for-byte equality. Of the 328 SPL2 sources, 326 wrapped SPL1 and two generated rows. Other SPL2 syntax stays partial. The eight remaining partial views comprise four custom definitions, two missing source maps and two empty queries. The 590 views with no static query can still have runtime dependencies.

The original 64 inline saved-search references on Lab 210 are occurrences. After deduplication by view and search name they represent 24 links. Four occurrences resolved globally. The other 60 occurrences represent 20 names within views that were invisible to the caller in those apps. The table counts distinct links across **all** views. An invisible reference does not establish deletion or broken execution. Check sharing and ownership in Splunk.

Both in-place upgrades preserved the prior catalog, enabled tools, settings, roles, request ledger and startup time. Neither requested a restart. Lab 210 retained a pre-existing restart notice. AppInspect recorded no failures or errors and the same four warning categories as build 16. Review custom configuration replication, Python script checks, Splunk JavaScript use and knowledge-object accessibility before wider distribution.

## Saved Chat and model evaluation

Select each lab's latest report in Chat. Ask the seven questions in the [synthetic fixture](../tests/analyst_cases.json), selecting the previous report as well for the comparison. Verify the event population, dependency paths, disabled states, evidence gaps and cited snapshots. Compare in both picker orders. These operational answers use local report calculations. A general model answer can behave differently.

- Lab 52 had five enabled saved searches linked to quiet indexes and 13 visible dashboard definitions linked to quiet or empty indexes. Lab 210 had zero such enabled searches and 35 such dashboard definitions.
- Neither lab showed enabled alert candidates linked to those quiet or empty indexes. Trigger conditions, alert history and delivery remain separate checks. The results establish neither alert effectiveness nor safe retirement.
- Use inspection gaps to prioritize investigation. Business risk also requires criticality and impact information.

### Model exercise

OpenAI `gpt-6-luna` and local Ollama `gemma4:12b-mlx` received the same seven questions in one batch with the same five synthetic evidence records, Discovery's purpose statement and a request for a short answer, supporting evidence IDs and a concrete check per question. No lab names, definitions or report excerpts were sent externally. One OpenAI request was made. The Ollama default trial produced no usable answer within the generation budget. The scored retry disabled thinking and set an 8,192-token context for this evaluation only.

For each question score one point each for factual accuracy, supporting citations, sound reasoning, appropriate uncertainty and an actionable next check. A full pass requires five. This small qualitative check tests judgment on the fixture. It cannot establish performance on arbitrary prompts.

| Question | OpenAI | Local Ollama | Main issue in the local answer |
|---|---:|---:|---|
| Retirement | 5 | 2 | Cited the records but suggested unknown and empty indexes for retirement. |
| Dashboards | 5 | 2 | Only the indirect path was described. No next check. |
| Alerts | 5 | 1 | Treated missing scheduler evidence as a reason to suspect failure. |
| Comparison | 5 | 0 | Confused indexes checked with active indexes and invented a count. |
| Application risk | 5 | 1 | Assigned high risk without impact evidence. |
| First investigation | 5 | 5 | Identified the shared index that went quiet as a possible interruption worth checking. |
| Unsupported claims | 5 | 4 | Identified limitations but omitted a concrete follow-up. |

This is a reviewer judgment, with a particular emphasis on avoiding unsupported operational action. Keep retirement, failure and business-impact decisions under human review. The targeted saved-report paths now answer from verified evidence, separate coverage changes from activity and keep unsupported conclusions explicit. Free-form chat remains model-dependent.

## Release checks and limits

The clean checkout at `3707a13` passed 995 Discovery tests, 33 Companion tests and nine browser and account suites, including contrast checks across 165 surfaces in five themes. The frontend rebuild produced no changes. Release preparation updated documentation, normalized Windows line endings in the module test and synchronized the dashboard browser test with its requests. The Companion packager now normalizes text files across checkouts, with an additional regression test. The Discovery runtime, Companion archive and both registration payloads match the lab build.

On macOS, fresh installs and the 3.1.0 → 3.5.0 → 3.1.0 → 3.5.0 exercise passed with Apple Silicon Python 3.13.14 and Intel Python 3.13.2. The exercise checked two isolated profiles, same-name reports and additions made after the upgrade. Separate copies of both lab Knowledge Bases preserved all 430 passages by hash and passed all six retrieval checks on each read, including rollback.

Windows and Linux installer behavior remains unverified. The two human usability studies remain recommended.
