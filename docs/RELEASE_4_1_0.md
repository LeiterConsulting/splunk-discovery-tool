# Splunk Discovery Tool 4.1.0

**Back up the complete stopped installation before upgrading.** The first Knowledge Base query on each connection can automatically rebuild a 4.0 index from schema 3 to schema 4. Before going back, make a separate stopped 4.1 backup. Keep both copies with their matching keys and data. [Read the recovery steps](#upgrade-and-recovery) before opening an existing workspace.

## What changed since 4.0.0

- **What did I inherit?** Open [Briefing](QUALIFICATION_4_1.md#explore-a-saved-environment) with one saved report. Check Splunk and app versions, object counts and inspection gaps. Follow a fact to its source field or draft a question in Chat for that report.
- **What depends on this?** [Trace dependencies](QUALIFICATION_4_1.md#trace-dependencies) in either direction from an app, view, saved search, macro or alert candidate. Inspect the records behind saved bindings, inferred names and alert settings. A reference alone cannot establish execution. An empty trace cannot establish that an object is unused.
- **What changed?** [Compare two reports](QUALIFICATION_4_1.md#compare-two-environments-over-time) from one connection. Check earlier and later values, one-sided observations and gaps separately. Discovery recognizes counted, untruncated MCP responses for app and platform information. Older reports keep their original collection limits.
- **Knowledge Base and examples.** Search labeled passages from structured reports. Try the [offline walkthrough](../examples/README.md#explore-in-a-browser) to trace a dashboard, spot an incomplete result and verify a four-panel handoff. The examples include synthetic data and reusable [MIT-licensed](../LICENSE) Python code.

## Download and verify

Use the named assets for [v4.1.0](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v4.1.0) with its matching [SHA256SUMS](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/download/v4.1.0/SHA256SUMS). GitHub's automatic source archives have different checksums.

| File | Use |
| --- | --- |
| [splunk-discovery-tool-4.1.0.zip](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/download/v4.1.0/splunk-discovery-tool-4.1.0.zip) | Application, built frontend, installers, documentation, optional Advisor installation files and examples |
| [discovery-examples-4.1.0.zip](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/download/v4.1.0/discovery-examples-4.1.0.zip) | Standalone walkthrough and Python examples |
| `discovery_companion_lab-0.5.0.tgz` | Optional Splunk app, build 18 |
| `discovery_companion_lab-0.5.0-registration.json` | Five Index Freshness tools |
| `discovery_companion_lab-0.5.0-dependencies.json` | Read-only object dependency tool |
| `discovery_companion_lab-0.5.0-evidence.json` | Separately authorized Evidence Advisor tool |

In the download folder, compare the full SHA-256 digest for each selected file with its exact entry in `SHA256SUMS` before extracting or importing it. Stop if the entry is missing or the digest differs.

**macOS or Linux**

```sh
shasum -a 256 splunk-discovery-tool-4.1.0.zip
grep '  splunk-discovery-tool-4\.1\.0\.zip$' SHA256SUMS
```

**Windows PowerShell**

```powershell
Get-FileHash -Algorithm SHA256 .\splunk-discovery-tool-4.1.0.zip
Select-String -Pattern '  splunk-discovery-tool-4\.1\.0\.zip$' .\SHA256SUMS
```

## Install and check a new workspace

1. Extract the application ZIP into a new private folder. Use Python 3.11+ with pip and venv. Windows also requires PowerShell 7+. The first install downloads dependencies.
2. From the folder containing the installers, run `./install.sh` on macOS or Linux (`chmod +x install.sh` if needed) or `.\install.ps1` on Windows. Open the printed loopback URL. Discovery prefers port 8003 and leaves a busy port alone.
3. **Sign-in starts off.** Anyone who can reach the listener can use the workspace. Enable sign-in and complete administrator setup locally before [sharing access](DISCOVERY_4.md#startup-and-recovery).
4. Open **How it works** for a sample. For a browser-only demo, extract the examples ZIP and open `show-how-it-works.html`.
5. To [connect to Splunk](../README.md#connect-to-splunk), keep certificate verification enabled, check the caller and MCP catalog, then choose **Collect without AI**. Open the saved report in Briefing and verify a fact against its source. Discovery installs no Splunk tools. Manage [Companion](../discovery-companion/README.md#companion-for-discovery-4) and its registrations separately.

## Upgrade and recovery

1. Finish collection and indexing. Stop Discovery from its own folder with `./install.sh --stop` or `.\install.ps1 -Stop`. Confirm shutdown with `./install.sh --status` or `.\install.ps1 -Status`. Never run two writers against one runtime.
2. [Preserve the entire stopped installation](QUALIFICATION_4_0.md#preserve-the-runtime) outside the working folder. Record versions, dependencies, paths and permissions. Include `.config.key`, `config.encrypted`, `security.db` and sidecars, `.discovery-plugins/` if present, all of `output/` including `.decisions/`, `.plugin-cases/`, private histories and per-connection Knowledge Base data, and any external storage, certificates or referenced files. Protect the backup and verify its inventory and hashes.
3. Extract 4.1.0 into a clean folder. Copy the stopped data into its original layout with matching permissions. Isolate external storage and check absolute paths. Leave the old virtual environment, PID file and installer manifest behind. If you use ChromaDB, [restore the optional dependency](RELEASE_4_0_0.md#restore-chromadb) before startup. The linked commands use ChromaDB 1.5.9. Match your working environment and rehearse version changes on a separate copy.
4. Start the new installer. Verify sign-in, profiles, reports, decisions, private histories and saved SPL windows. If a key is missing or data appears unexpectedly empty, stop and check paths before saving or reindexing.
5. **For each connection using the Knowledge Base**, check the source settings under **Manage Knowledge Base** and select **Reindex** to rebuild before the first query. Schema 4 replaces the derived index and leaves the original reports intact. Compare source coverage and retrieve known passages from an older report and an imported document. Stop if required sources are missing.

### Going back

Repeat steps 1 and 2 for 4.1 in a **separate backup location**. Earlier releases have no guaranteed compatibility with newer data or indexes.

- **Restore the earlier state.** Restore the complete pre-upgrade backup with its original code, dependencies, key and data into an empty folder. Verify hashes before startup. This excludes all later work. Retain the 4.1 backup to reopen and reconcile it.
- **Evaluate newer data in an older release.** Use a separate copy of the stopped 4.1 data with the older code and matching dependencies. Discovery 4.0 does not automatically downgrade schema 4. Select **Reindex** in the older version for each affected connection and verify coverage and retrieval again. Preserve both backups if anything fails.
- **Coming from 3.x?** The [3.x to 4.x upgrade](RELEASE_4_0_0.md#upgrade-and-recovery) is only partly reversible. Discovery 3.9 cannot display or edit 4.x decisions. Switching to the classic interface changes only the layout.
