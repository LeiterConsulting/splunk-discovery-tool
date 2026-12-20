# Discovery 3.6.0 · Release verification

December 20, 2026 · [Download Discovery 3.6.0 and the offline examples](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v3.6.0)

Switching versions preserved connections, reports and Knowledge Base data.
**Re-saving identical SPL with different windows under 3.5.0 can overwrite
one window.** Returning to 3.6.0 does not restore an overwritten window.
Run the [read-only check](QUALIFICATION_3_6.md#before-downgrading-saved-spl)
before downgrading. Keep affected entries read-only on
[3.5.0](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v3.5.0).
Companion 0.4.6 and Constellation remain optional.

## What changes for users

- **Show How It Works** teaches Discover, Investigate and Create offline.
  Try an [investigation](../examples/README.md#challenge-a-conclusion), compare two
  observations and give a colleague the [shift handoff](SHIFT_CHANGE_EXERCISE.md).
  The sample batches show UTC and Unix time together.
- **Chat and Investigate** keep the relevant search window and connection
  visible. [SPL cards](INVESTIGATE.md#run-an-spl-card) can run a bounded query,
  display results in place and expand to a larger view. Users can check a
  named index that a ranking omitted.
- **Dashboard requests** follow the selected connection. A user can review
  the panel outline before creating a dashboard or take the SPL into Splunk.
- **Developers** can extract [twelve MIT examples](../examples/recipes/README.md)
  and a five-minute alert investigation without installing Discovery. An
  independent developer profile built the latter from the example kit.

The [qualification record](QUALIFICATION_3_6.md) distinguishes the earlier
live lab exercises, simulated analyst studies and offline tests. The [changelog](../CHANGELOG.md)
lists the individual fixes.

## Upgrade and rollback evidence

Use the [backup and rollback procedure](QUALIFICATION_3_6.md#upgrading-and-rolling-back)
before changing a deployment. Tests used the original 3.5.0 tag and a local
review snapshot. The original 3.5.0 source ZIP matched the saved release checksum.

**Two isolated lab copies.** Both readers opened the same data without
reindexing. At every stage the application resolved the saved profiles to the
expected report directories. A search using an excerpt from each indexed
session had to return the corresponding report among the first six results.
Every result had to belong to that workspace.

| Copied workspace | Report files | Indexed passages | 3.5.0 before | 3.6.0 upgrade | 3.5.0 rollback | 3.6.0 reopen |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Lab 52 | 73 | 248 | 17/17 | 17/17 | 17/17 | 17/17 |
| Lab 210 | 69 | 239 | 17/17 | 17/17 | 17/17 | 17/17 |

The table counts successful session retrievals. Passage IDs, source names,
paths and text matched across all four reads. The complete catalog retained
39 sessions and 164 files, including 22 files in five older sessions outside
the two current indexes. All 164 files opened and matched by hash. The five
offline library files, catalog, encrypted configuration and key also matched.
The two MCP profiles, active selection, model profile and account assignment
remained intact. The check used private local copies, blocked outbound Python
connections, compared the live inputs before and after and removed the copies.

**New work after upgrade.** Two synthetic users had different connections but
identical report filenames and timestamps. Each could sign in and retrieve
only their own evidence. The 3.6 step added a third saved connection, a new
report and a new managed asset per user, and two copies of each user's SPL
with different time windows. All four reports and eight assets survived
rollback and reopening, including both time windows. The same five phases
passed on Apple Silicon Python 3.13.14 and Intel Python 3.13.2 on macOS.

**Separate edit test.** After rollback, re-saving the 24-hour query in 3.5.0
left two 24-hour entries. The seven-day window was still missing after
reopening on 3.6. The same edit on 3.6 preserved both windows. The new
preflight check flagged each synthetic pair without changing either manifest.
The lab installation had no managed SPL manifests in the configured global
or two scoped storage locations. The indexed report tests and synthetic
saved-query test cover different sources.

**Independent restore.** The ZIP exercise switched application files while
preserving data, then restored the original 27 synthetic data files into
another clean 3.5.0 installation. All hashes matched before startup. Both
users signed in and retrieved their original reports and assets. Restoring
a pre-upgrade backup is a point-in-time recovery and excludes later additions.

## Clean checkout checks

The first inventory found that Git ignored both portable test modules.
An explicit exception includes them now. The clean checkout was cloned from
a local Git snapshot with no dependency directories, configuration or live
output inherited from the working copy.

- macOS with Python 3.13.14 on Apple Silicon passed dependency checks, shell
  syntax, strict Python compilation and Ruff. A fresh npm install and frontend
  rebuild produced no tracked change. All 1,086 Discovery and 34 Companion
  tests passed.
- All ten browser and account suites passed. They covered visualization,
  connection settings, troubleshooting, environment memory, dashboards,
  Workbench, sign-in, account functions, offline examples and contrast.
  Contrast checks covered 165 surfaces across five themes.
- The macOS installer with both Python architectures started and stopped the candidate and completed
  3.5.0 → 3.6.0 → 3.5.0 → 3.6.0 on a separate loopback port. Each start
  served its own JavaScript bundle and rejected anonymous report access.
- A separate checkout with CRLF line endings passed 79 focused checks.
  Its portable ZIP matched the LF export. The Companion package and both
  registration files matched the 0.4.6 release. The separate 3.1.0 to 3.5.0
  legacy exercise passed in both directions.

## Hosted qualification

[All four jobs passed on the same candidate](https://github.com/LeiterConsulting/splunk-discovery-tool/actions/runs/50690951574).
Ubuntu passed all 1,086 Discovery tests. Windows passed 1,084 and skipped
two POSIX permission checks. Both passed 34 Companion tests, the sign-in
flows and the contrast checks on 165 surfaces across five themes.

The [Windows](https://github.com/LeiterConsulting/splunk-discovery-tool/actions/runs/50690951574/job/156417854798)
and [Ubuntu](https://github.com/LeiterConsulting/splunk-discovery-tool/actions/runs/50690951574/job/156417854440)
installer jobs passed on the candidate. Each ran the native installer in
a clean loopback installation, checked the version, anonymous access boundary
and static files, then verified shutdown. The separate five-phase data test
in each job passed upgrade, new work, rollback and reopening.

The first Ubuntu browser run exposed a race between the test replacing
browser storage and the app saving a selection. The revised check waits for
the selected filters, changes the underlying report fixture, then requires a
visible warning and removal of the stale scope.

Windows also exposed a JSON encoding issue in the standalone investigation
examples. Redirected output now escapes Unicode. A test using Windows-1252
checks that a JSON reader recovers the full original text of all three cases.

The original unit test environment skipped eleven Knowledge Base tests
because Chroma was optional. The hosted jobs now install the same Chroma
version as the rollback exercise before running the Discovery suite.
They also exercise demo mode, local sign-in and OIDC in Chromium.
All eleven Knowledge Base tests ran on both platforms.

## What the checks cover

The M6 browser checks use controlled fixtures. The lab data preservation test
covers the saved data and local index, without new Splunk searches, provider
requests or dashboards.

The release includes the full application ZIP, a separate MIT examples ZIP,
and the unchanged Companion 0.4.6 package and registration files.
Verify the files you download against [SHA256SUMS](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/download/v3.6.0/SHA256SUMS).
