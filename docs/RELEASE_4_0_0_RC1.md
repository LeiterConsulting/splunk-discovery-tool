# Splunk Discovery Tool 4.0.0-RC1

Start with one question. Did an index stop reporting, or did the second collection miss it? Compare the same indexes in **Briefing**, open the two records and inspect the scope of each search. Pin Chat to ask what would disprove the conclusion. Prepare a handoff that lets another analyst repeat the check.

This guide applies to the RC1 evaluation build. [3.9.0](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v3.9.0) was its stable baseline. For the final packages, see the [4.0.0 guide](RELEASE_4_0_0.md). See the [screenshots](../README.md#follow-an-investigation) and [changelog](../CHANGELOG.md#400-rc1---release-candidate).

## Choose a download

Use the named files in [the RC1 release](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v4.0.0-RC1). The automatic GitHub source archives have different checksums.

| File | Purpose |
|---|---|
| `splunk-discovery-tool-4.0.0-RC1.zip` | The application with built web assets, installers, documentation, optional Advisor installation files and MIT examples |
| `discovery-examples-4.0.0-RC1.zip` | Standalone browser walkthrough and twelve reusable Python examples with synthetic data |
| `discovery_companion_lab-0.5.0.tgz` | Optional Splunk app, build 18 |
| `discovery_companion_lab-0.5.0-registration.json` | Five separately administered Index Freshness tools |
| `discovery_companion_lab-0.5.0-dependencies.json` | Read-only object dependency tool |
| `discovery_companion_lab-0.5.0-evidence.json` | Optional, separately authorized Evidence Advisor tool |
| `SHA256SUMS` | SHA-256 digests of the six downloads |

Download the manifest with your selected files. Compare the digest of each file with the line bearing its exact name before extraction. For the application on macOS or Linux, run the following in the download folder.

```sh
shasum -a 256 splunk-discovery-tool-4.0.0-RC1.zip
grep '  splunk-discovery-tool-4.0.0-RC1.zip$' SHA256SUMS
```

On Windows use PowerShell.

```powershell
Get-FileHash -Algorithm SHA256 .\splunk-discovery-tool-4.0.0-RC1.zip
Select-String -SimpleMatch '  splunk-discovery-tool-4.0.0-RC1.zip' .\SHA256SUMS
```

## Evaluate safely

**A 3.x to 4.x upgrade is not fully reversible.** Discovery 3.9 cannot display or edit the 4.x decision journal. A full restore of the stopped pre-upgrade installation excludes later work. Keep a separate stopped 4.x backup with its own data and key before rolling back. Follow the [backup and restore procedure](QUALIFICATION_4_0.md#preserve-the-runtime). Never let two copies write the same runtime directory.

1. Extract the application to a new, private folder. For a side-by-side evaluation keep the old folder intact. Use Python 3.11+ with pip and venv. On Windows use PowerShell 7+.
2. In the extracted application folder run `./install.sh` on macOS or Linux (use `chmod +x install.sh` if necessary), or `.\install.ps1` in PowerShell. The first install downloads dependencies. Open the loopback URL printed by the installer. Sign-in is off initially. Set up administrator access before sharing the installation.
3. Try the sample investigation under **How it works**. For a fully offline walkthrough, open `show-how-it-works.html` from the examples ZIP directly. The examples have no dependency on a model or live Splunk.
4. For live work, follow [Connect to Splunk](../README.md#connect-to-splunk) and verify the caller before collecting. Try **Collect without AI** first. Review [Incognito boundaries](INCOGNITO_MODE.md) before using a model. Knowledge Base internet downloads require a separate opt-in.
5. Verify one claim from the original record. Check the caller, time range and collection gaps. A citation links a record you opened. You are responsible for checking that it supports the claim. A missing count cannot prove zero activity. Save decisions before leaving and copy any unsaved handoff text before reloading.

[Companion](../discovery-companion/README.md#companion-for-discovery-4), [M-26-14](M-26-14/README.md) and [Constellation](SPLUNK_DASHBOARDS.md) are optional. Installing Discovery registers no Splunk tools. Review the caller's permissions and enable only the tools needed. An earlier built-in Advisor requires explicit plugin installation and activation. Its observations do not certify compliance.

## Qualification and reuse

The [P7 record](P7_PARITY.md) reports 11 workflow passes and one [approved exception](P7_PARITY.md#handoff-exception) for independently checking analyst-authored statements. Both shifts reached 36 of 36 decisions with 96 required records opened and cited. The 134-read target remains a measure of efficiency. Historical lab tests describe the versions and scopes they actually exercised.

For a reproducible build, check out the tag with full history and use the [development dependencies](../requirements-dev.txt), application requirements and Chroma version in [Repo Validation](../.github/workflows/repo-validation.yml). Use a new destination for each build.

```sh
python -B tools/package_release.py build/release
python -B tools/check_installer.py --archive build/release
python -B tools/check_upgrade_40.py --archive build/release --previous-archive /path/to/splunk-discovery-tool-3.9.0.zip
```

The builder reads committed Git files and packages the examples and Companion from a verified export. The installer test uses a temporary loopback installation. The recovery exercise uses synthetic identities and disposable copies. Omit `--previous-archive` to use the original 3.9.0 tag instead of its ZIP.

Keep the [MIT notice](../LICENSE) when reusing the examples or other substantial portions. The application also ships [third-party notices](../src/static/THIRD_PARTY_NOTICES.txt).
