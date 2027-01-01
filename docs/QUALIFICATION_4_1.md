# Rediscover Discovery · 4.1C local review

The published release remains [4.0.0](RELEASE_4_0_0.md). This branch previews evidence improvements and the public examples.

## Explore a saved environment

1. **What did I inherit?** Choose a **Briefing report**. The date is the saved run's server time. The search window gives UTC bounds when recorded. Expand a fact and select a field to open the underlying blueprint in the Report Library. Use Back to return. A successful tool call can still omit rows or definitions. A lower bound (≥) is the minimum observed. An unknown count cannot support a claim of zero.
2. **What depends on this?** Filter the application list, then select an exact name. Installed software and object namespaces come from separate inventories. A name match is a lead. Try **Mixed view coverage** to find an app with both fully inspected and other views. Open a view or a recorded saved-search binding. Inspect both ends. Direct references are literals in saved definitions. Inferred paths go through other objects. Missing links cannot rule out consumers, and static relationships alone cannot establish execution.
3. **What changed?** With two reports, start with environment changes or switch to index activity. The oldest selected report pairs with the next one. Other selections pair with the preceding report. Use the date control above the questions to change either observation. The separate synthetic index exercise opens directly on index activity.

**Engineering brief** collects supporting fields for the selected report or app. **Ask in Chat** drafts a question against that run without sending it. Clear or finish an existing draft first. The two prepared questions use local evidence. Edited questions may follow the configured Chat route. Review identifying details before sharing.

## Compare two environments over time

Use two saved observations on **one connection**. Choose a category, filter by outcome and search by name or changed value. The earlier and later buttons open the supporting records in the Report Library. Both revisions are checked again before opening a record. Use **Ask in Chat** to prepare a local comparison of these dates or **Engineering brief** to review the counts and up to three examples per category.

| Outcome | How to interpret it |
|---|---|
| Changed | A comparable field differs. The record can also have gaps in other fields. |
| Earlier only or Later only | A single observation. Check permissions, namespace, naming and ownership before claiming creation or deletion. |
| Coverage gaps | A version, inspection or binding is missing or uncertain. A more complete extractor can reveal a reference without an edit. |
| Fields match | Compared attributes agree. This cannot establish identical source definitions. |
| Comparison unavailable | Review the two source receipts. Account, roles, collection status, identity scope or alert selection rules may differ. |

App matching uses exact installed names and comparable inventory methods. App visibility is separate from enablement. Older inventories defaulted missing disabled flags to false, so the app comparison leaves enablement out. Platform checks compare Splunk version and build. Object matching requires unique caller-scoped identifiers and verified counts. A legacy graph can establish its own caller scope even when both reports lack overview identities.

**Dashboards & views** includes other Splunk views. The reports store extracted references, not complete source code or a dependable dashboard subtype. A changed reference describes what the collector observed. Check native history for the edit itself. Alert candidates overlap saved searches and require the same normalized selection policy. A scheduled alert need not have fired. Never add the category counts together.

### Reuse and verify

The [environment projection](../src/discovery/briefing_environment.py) and [application projection](../src/discovery/briefing_apps.py) accept a decoded blueprint. The [interface](../src/discovery_four/environment.jsx) takes a scoped request function and report navigation callbacks. The host resolves the registered timestamp, checks the workspace and rejects changed report revisions on app selection. Neither projection needs a model or a live search.

Run `python -m unittest tests.test_briefing_environment tests.test_briefing_apps` and `node tools/test_briefing_browser.mjs` after building the frontend with the development dependencies. Set `FRONTEND_BUILD_PYTHON` to your environment's Python if needed. The browser test uses synthetic fixtures, checks narrow screens and contrast, and rejects a mismatched response. Set `BRIEFING_SCREENSHOTS=1` to update the two synthetic preview images.

For a reusable pair comparison, pass the earlier and later decoded blueprints to [compare_environment](../src/discovery/briefing_changes.py) after authorizing both. The [comparison component](../src/discovery_four/changes.jsx) handles filters, provenance and the engineering brief. Run `python -m unittest tests.test_briefing_changes tests.test_chat_comparison` and `node tools/test_changes_browser.mjs` for the synthetic comparison. Set `CHANGES_SCREENSHOTS=1` to capture its preview.

## Protect the original

Back up the stopped runtime, including its key, configuration, reports, user database and scoped Knowledge Base folders. Follow the [4.x recovery procedure](QUALIFICATION_4_0.md#preserve-the-runtime). An upgrade from 3.x is not fully reversible. Keep the matching application and runtime together. Restoring the pre-upgrade backup omits subsequent work.

Rebuild each connection’s Knowledge Base locally with its existing source settings. Index schema 4 reads bounded JSON reports and stores selected, labeled passages. Check both indexed files and passage content. Reject a rebuild that loses previously covered sources or skips a required report. Keep the prior index until the replacement has been opened and checked. Historical report files retain their original text and collection limits.

## Checks for a reviewer

1. Ask Chat how many apps were installed, which Splunk version was recorded and how many views were inspected. Try a selected report and Latest + live. Verify the date, source paths and numbers against the saved blueprint. Repeat with a second connection. A historical question must stay with the selected run.
2. Compare two runs. A lower bound must retain its qualifier. Caller context cannot establish a user population. Compare standard object listings separately from dependency inspection. A view need not be a dashboard.
3. Verify a named item late in a large report, a truncated ledger, an older report and an unavailable step. Check that the Knowledge Base never uses a different connection to fill a gap. Check summary and blueprint coverage separately.
4. Check a bounded, read-only SPL result through the app against the same caller and time range in Splunk. Live counts can differ from historical observations.
5. Follow [the offline examples](../examples/README.md) without a network connection. Check a dependency, challenge an incomplete total and explain the calculation behind each panel. Use synthetic fixtures for public demonstrations.
