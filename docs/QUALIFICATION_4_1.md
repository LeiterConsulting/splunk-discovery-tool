# Rediscover Discovery · 4.1A local review

The published release remains [4.0.0](RELEASE_4_0_0.md). This branch previews evidence improvements and the public examples.

## Protect the original

Back up the stopped runtime, including its key, configuration, reports, user database and scoped Knowledge Base folders. Follow the [4.x recovery procedure](QUALIFICATION_4_0.md#preserve-the-runtime). An upgrade from 3.x is not fully reversible. Keep the matching application and runtime together. Restoring the pre-upgrade backup omits subsequent work.

Rebuild each connection’s Knowledge Base locally with its existing source settings. Index schema 4 reads bounded JSON reports and stores selected, labeled passages. Check both indexed files and passage content. Reject a rebuild that loses previously covered sources or skips a required report. Keep the prior index until the replacement has been opened and checked. Historical report files retain their original text and collection limits.

## Checks for a reviewer

1. Ask Chat how many apps were installed, which Splunk version was recorded and how many views were inspected. Try a selected report and Latest + live. Verify the date, source paths and numbers against the saved blueprint. Repeat with a second connection. A historical question must stay with the selected run.
2. Compare two runs. A lower bound must retain its qualifier. Caller context cannot establish a user population. Compare standard object listings separately from dependency inspection. A view need not be a dashboard.
3. Verify a named item late in a large report, a truncated ledger, an older report and an unavailable step. Check that the Knowledge Base never uses a different connection to fill a gap. Check summary and blueprint coverage separately.
4. Check a bounded, read-only SPL result through the app against the same caller and time range in Splunk. Live counts can differ from historical observations.
5. Follow [the offline examples](../examples/README.md) without a network connection. Check a dependency, challenge an incomplete total and explain the calculation behind each panel. Use synthetic fixtures for public demonstrations.
