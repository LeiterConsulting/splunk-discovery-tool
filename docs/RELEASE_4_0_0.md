# Splunk Discovery Tool 4.0.0

**Upgrading from 3.x to 4.x is not fully reversible.** Back up the entire stopped 3.x installation before upgrading. Keep a separate backup of the stopped 4.x installation before rolling back. Each backup needs its own matching key and data. [Read the recovery steps](#upgrade-and-recovery) before changing an existing installation.

## Download and verify

Use the named assets for [v4.0.0](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v4.0.0) and the matching [SHA256SUMS](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/download/v4.0.0/SHA256SUMS). GitHub's automatic source archives have different checksums.

| File | Use |
| --- | --- |
| [splunk-discovery-tool-4.0.0.zip](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/download/v4.0.0/splunk-discovery-tool-4.0.0.zip) | Application, built frontend, installers, documentation, optional Advisor installation files and examples |
| [discovery-examples-4.0.0.zip](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/download/v4.0.0/discovery-examples-4.0.0.zip) | Standalone offline walkthrough and twelve Python examples with synthetic data |
| `discovery_companion_lab-0.5.0.tgz` | Optional Splunk app, build 18 |
| `discovery_companion_lab-0.5.0-registration.json` | Five Index Freshness tools |
| `discovery_companion_lab-0.5.0-dependencies.json` | Read-only object dependency tool |
| `discovery_companion_lab-0.5.0-evidence.json` | Separately authorized Evidence Advisor tool |

In the download folder, compare the full SHA-256 digest with the entry for the exact filename. Repeat for each selected asset before extracting or importing it. Stop if the entry is missing or the digest differs.

**macOS or Linux**

```sh
shasum -a 256 splunk-discovery-tool-4.0.0.zip
grep '  splunk-discovery-tool-4\.0\.0\.zip$' SHA256SUMS
```

**Windows PowerShell**

```powershell
Get-FileHash -Algorithm SHA256 .\splunk-discovery-tool-4.0.0.zip
Select-String -Pattern '  splunk-discovery-tool-4\.0\.0\.zip$' .\SHA256SUMS
```

## Install and check a new workspace

1. Extract the application ZIP into a new private folder. Use Python 3.11+ with pip and venv. Windows also requires PowerShell 7+. The first install downloads dependencies.
2. From the folder containing the installers, run `./install.sh` on macOS or Linux (`chmod +x install.sh` if needed) or `.\install.ps1` on Windows. Open the printed loopback URL. Discovery prefers port 8003 and leaves a busy port alone.
3. **Sign-in starts off.** Anyone who can reach the listener can use the workspace. Enable sign-in and complete administrator setup locally before [sharing access](DISCOVERY_4.md#startup-and-recovery).
4. Open **How it works** and trace a sample dashboard. To try the walkthrough without installing anything, open `show-how-it-works.html` from the extracted examples ZIP.
5. For live collection, [connect to Splunk](../README.md#connect-to-splunk), keep certificate verification enabled and check the caller and tool catalog. Choose **Collect without AI** and inspect a saved record for its time range and coverage. A missing count stays unknown.

## Upgrade and recovery

1. Let collection and indexing finish. Stop the installation from its own folder with `./install.sh --stop` or `.\install.ps1 -Stop`. Confirm shutdown with `./install.sh --status` or `.\install.ps1 -Status`. Never run two writers against one runtime.
2. Save the **complete stopped installation** outside the working folder. Record its code version, dependencies, paths and permissions. Include `.config.key`, `config.encrypted`, `security.db` and sidecars, `.discovery-plugins/` if present, all of `output/` including `.decisions/` and `.plugin-cases/`, and any external data, CA bundles or referenced files. Protect the backup and verify its inventory and hashes.
3. Extract the verified 4.0.0 application into a clean folder. Keep the old installation intact. For a standard installation, copy the stopped data listed above into the new application root with its original layout and permissions. Check any absolute paths before starting. Keep external storage isolated when rehearsing. Leave the old virtual environment, PID file and installer manifest behind.
4. If the old installation used ChromaDB, [restore the optional package](#restore-chromadb) first. Run `./install.sh` or `.\install.ps1` from the new folder to install core dependencies and start 4.0.0. Check sign-in, profile assignments, scoped reports, Knowledge Base retrieval, saved SPL windows and private histories. If the key is missing or a workspace unexpectedly appears empty, stop and [check the runtime](QUALIFICATION_4_0.md#preserve-the-runtime) before saving or reindexing.
5. Before going back, repeat steps 1 and 2 for **4.x** in a separate backup location. Keep both backups intact. **Open classic · 3.9** changes the interface only.

| Goal | Procedure and limits |
| --- | --- |
| Run [3.9.0](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v3.9.0) on newer data | Use 3.9.0 code and dependencies on a separate copy of the stopped 4.x data. In the [synthetic rollback rehearsal](QUALIFICATION_4_0.md#what-survived-the-version-switch), the decision journal survived, but 3.9.0 could neither display nor edit it. Reopen it in 4.x. |
| Restore a backup | Restore the complete matching installation, key and data into a separate empty folder. Verify hashes before startup and repeat the workspace checks. Restoring the 3.x backup excludes every later change. Retain the 4.x installation and backup to review and reconcile later work. |

### Restore ChromaDB

Skip this step if the old workspace did not use ChromaDB. The installer restores core dependencies. Copied settings can still show the Knowledge Base as installed while the new Python environment lacks its package. Record the old environment's ChromaDB version with `.venv/bin/python -m pip show chromadb` or `.\.venv\Scripts\python.exe -m pip show chromadb` in the old folder.

In the **new** application folder, create the environment and install the same supported version before the first start. These examples use the tested version, 1.5.9. If your version differs, substitute the recorded version and test on a separate copy first. Keep a matching dependency environment for rollback.

The commands require a prebuilt `bcrypt` package. This avoids an unexpected Rust build on Intel macOS or under Rosetta. If your package source has no compatible wheel, check the Python version and architecture against the working installation before proceeding.

**macOS or Linux**

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --only-binary=bcrypt -r requirements.txt "chromadb==1.5.9"
.venv/bin/python -m pip check
```

**Windows PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --only-binary=bcrypt -r requirements.txt "chromadb==1.5.9"
.\.venv\Scripts\python.exe -m pip check
```

If a command fails, resolve the dependency issue before continuing. After startup, retrieve a known passage from an older report and a saved document on the expected connection. Check the installation path, package version and data location before attempting any reindex.

## Optional components and verification limits

Installing Discovery registers no Splunk tools. Administer [Companion](../discovery-companion/README.md#companion-for-discovery-4) and its registrations separately. Install and turn on the [M-26-14 Advisor](M-26-14/README.md) explicitly, even after using the earlier built-in version. Its observations cannot certify compliance. [Constellation](SPLUNK_DASHBOARDS.md) is independent of Companion. Review [Incognito limits](INCOGNITO_MODE.md) before sending evidence to a model. Knowledge Base internet downloads require separate opt-in.

The [P7 handoff review](P7_PARITY.md#handoff-exception) found unsupported details in 4 outgoing and 9 incoming handoffs even though both shifts cited all 96 required records. Verify each claim against the original records under the receiving analyst's permissions. The dated results cover the revisions and scenarios exercised. Checksums verify file contents against the manifest and cannot establish compatibility with your environment.
