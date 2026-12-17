# Investigate

These local checkpoints build on 3.1. Open **Investigate** as an analyst or administrator on the selected connection. Discovery uses the latest readable v2 intelligence blueprint and up to eleven earlier snapshots. Reload evidence after running discovery. No MCP or model call is needed to explore a saved report.

## 3.2 · Environment intelligence

Choose an application to see referenced indexes and their last reported activity. Choose an index to trace potential impact across objects. Clear the application filter to see other consumers. Search names, types or literal sources. History uses each run's 24-hour window and can overlap. The totals count only indexes with recorded evidence. Quiet means previously populated, empty means no historical events were recorded, and unknown covers absent, truncated and failed activity checks. Activity on an index cannot establish that a particular app, sourcetype or dashboard is working.

Dependency extraction runs before ledger sampling on new reports. It follows literal search references, embedded dashboard queries and unambiguous same-app macro, saved search and data model references up to five hops. It never executes a definition. Static matches are leads, including disabled objects. Cross-app sharing, tokens, generated SPL, lookup contents and full SPL semantics cannot be resolved reliably. An unlisted reference does not rule out impact. Older sampled ledgers and unsuccessful steps carry a warning.

Limits per report are 3,000 objects, 64 references per object, 12,000 references total, 50,000 traversal operations, 32 KiB of characters per query and 64 KiB per view. Investigate skips unreadable reports and files above 24 MiB. Data stays in the existing workspace report directory.
