# Discovery Companion for Splunk

## Companion for Discovery 4

**Companion 0.5.0, build 18** adds one optional [Evidence Advisor](../docs/M-26-14/README.md) tool. It ships disabled. The five Index Freshness registrations and the object dependency registration are independent. Published 3.x downloads below still refer to the earlier app.

1. Use the [Discovery 4.0.0 release files](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v4.0.0) when available, or run `python discovery-companion/package_lab.py build/companion` from the Discovery 4.0.0 checkout root. Verify the files against the `SHA256SUMS` from the same release or local build. The packager checks the approved plugin digest before including the five fixed event searches and the identities of all eight checks. Rebuilding Companion requires the reviewed package source.
2. Install or upgrade the archive in Splunk Web, keeping existing local configuration. Check the operator status and verify the local management TLS transport before enabling event checks. Preserve the existing pilot, dependencies and role assignments.
3. Register only the definition from `discovery_companion_lab-0.5.0-evidence.json` in MCP Server. Confirm its schema and endpoint, then enable that tool. The standard setup commands for Index Freshness leave this registration alone. A check must return `evidence_disabled` while the evidence allowlist is empty.
4. In the app's `local/discovery_companion_lab.conf`, set `allowed_users` under a separate `[evidence]` stanza to the approved comma-separated Splunk usernames. Wildcards provide no access. Verify through a TLS-checked connection with both `splunk_get_user_info` and `discovery_companion_lab_run_evidence_check`. The authenticated user needs the native search capability and permissions for the data being reviewed.
5. To revoke this capability, clear that allowlist and disable its MCP registration. Removing a Discovery plugin deletes the local installation. It leaves shared Splunk configuration under the Splunk administrator's control.

The new POST endpoint is `/services/discovery_companion_lab/v1/evidence`. It accepts six strings only. They are `schema_version` (1), `request_id` (32 lowercase hex characters), `check_id`, `query_sha256`, `earliest_epoch` and `latest_epoch`. Current settings use two literal zeros. Event searches require a positive bounded window of at most 30 days ending no later than dispatch. A request cannot provide SPL, a principal, a REST path or an existing job ID.

The receipt echoes the six inputs and binds the principal, kind, aggregate and proof. Event jobs have a 12-second budget. A successful response requires a matching owner, ID, native search, dispatch parameters, window, final job and one non-preview aggregate. Settings use a local REST projection in pages of 200 with a 5,000-record ceiling. Two passes must agree on the ordered identities, totals and fields used by the check. The response exposes counts and extrema only. A changed or incomplete inventory cannot produce a completion receipt. Repeated scans establish agreement at observation time, not transactional isolation.

## Published 3.x versions

[Discovery 3.9.0](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v3.9.0) includes **Companion 0.4.6, build 17**, unchanged from Discovery 3.5.0. Use the setup commands from the matching checkout. The [live gateway comparison](../docs/PUBLICATION_REVIEW_3_5.md#native-comparison) used a single approved caller per lab.

This optional app provides [dependency evidence](#optional-dependency-evidence) and five separately managed MCP tools with an administrator status page for [Index Freshness](../docs/INDEX_FRESHNESS.md). It supports one search head with local event indexes. The Splunk app ID remains `discovery_companion_lab` so existing registrations, local settings and the duplicate-submission ledger survive upgrades. The supported search scope is local. Distributed searches, search head clusters and Splunk Cloud are outside this verification.

## Install or upgrade

For dependency evidence only, follow steps 1–2, then follow [Optional dependency evidence](#optional-dependency-evidence). Steps 3–5 enable Index Freshness separately.

1. Use the [Discovery 4.0.0 release files](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v4.0.0) when available, or [build locally](#package-and-verify). Verify `discovery_companion_lab-0.5.0.tgz` and the registration files against the matching `SHA256SUMS`. The `-registration.json` file covers the five Index Freshness tools. The `-dependencies.json` file covers the optional read-only dependency tool. The `-evidence.json` file is only for the separately administered Advisor tool. Retain the previous package, local configuration and ledger before upgrading. Pause new requests and finish pending runs first.
2. Install the archive in Splunk Web under **Apps → Manage Apps → Install app from file**. Use the upgrade option if the app is already installed. Keep the pilot off during setup. The archive contains no credentials, site certificate or lab address.
3. Configure native management TLS, register the tools, then enable their catalog entries. Run the commands below from `discovery-companion` in the matching Discovery checkout with the Discovery Python environment. Supply the actual management DNS name and port of this search head. The example assumes a single private CA in a PEM file. Omit `--ca` for system trust.
4. Check **Discovery Companion Status** in Splunk as described below. Verify the installed build and handler build agree, native TLS is verified and all five tools are registered and enabled. If an old handler persists, stop setup and follow the site's app reload or restart procedure.
5. Set an explicit pilot policy. Check the intended user's access with **Settings → Connections → Check capabilities** in Discovery. Enable runs only after the expected index count and identity appear.

### Setup commands

The helper prompts for a management bearer token with app configuration and MCP tool administration rights. Use an interactive terminal. The client uses verified HTTPS. Only the direct origin is accepted. Each command displays a sanitized status report.

```sh
python setup_companion.py https://splunk.example.org:8089 status --ca /path/to/ca.pem
python setup_companion.py https://splunk.example.org:8089 configure-tls --ca /path/to/ca.pem
python setup_companion.py https://splunk.example.org:8089 register --ca /path/to/ca.pem
python setup_companion.py https://splunk.example.org:8089 enable-tools --ca /path/to/ca.pem
```

`status` only reads. `configure-tls` writes the certificate name, management port and optional public CA to the app's local `transport` stanza. The native submit and cancel transport always connects to 127.0.0.1 and verifies the configured certificate identity. Even an upgraded lab installation needs this setting. Only use a direct management endpoint with a certificate valid on that search head.

`register` checks the five contracts, stops on conflicts and adds missing definitions. `enable-tools` uses the returned IDs and touches only these five definitions. Neither command grants callers permission to search. If a setup request fails, inspect status before continuing. A partially applied catalog change can be resumed by repeating the command. For separately managed catalogs, the registration JSON contains the five definitions. Submit each entry under `tools` individually and enable each corresponding ID.

### Caller and index policy

Use the app's `local/discovery_companion_lab.conf` or the app-scoped Splunk configuration endpoint. Preserve the existing `transport` stanza. Replace the example values with exact Splunk token users and up to 50 local event indexes.

```ini
[pilot]
mode = probe
allowed_users = example_analyst
allowed_indexes = example_events,main
```

- `off` blocks new searches. A new install has empty allowlists.
- `probe` allows eligibility checks. Set `mode = enabled` to allow Start. Splunk permissions and the operator allowlists both apply.
- To pause, set `mode = off`. Keep existing users, indexes and tools available while reconciling requests. Disable the five catalog entries afterwards if needed. Never clear the ledger to free capacity. It retains claims for seven days with limits of 32 per caller and 128 overall. Expired claims are pruned on new claims.
- On upgrade failure, leave the pilot off. Check handler build, TLS, registrations and local settings before rolling back the app package. Keep the original ledger and avoid restoring a stale copy over newer claims.

The provider check accounts for the different empty role settings documented for [Splunk 10.2.8](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.2/configuration-file-reference/10.2.8-configuration-file-reference/authorize.conf) and [Splunk 10.4](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.4/configuration-file-reference/10.4.0-configuration-file-reference/authorize.conf). The empty-list exception requires a verified 10.2 version and an explicitly present empty provider list on every role. Explicit restrictions and index permissions still apply.

## Tools

Splunk MCP Server prefixes these names with `discovery_companion_lab_` for this app. `get_capabilities` takes an empty argument object. The other tools take `schema_version` with value `"1"`.

| Tool | Additional arguments | Behavior |
|---|---|---|
| `get_capabilities` | | Returns the version, verified principal, pilot mode, and search limits. |
| `list_event_indexes` | | Returns approved local event indexes available to the same caller. |
| `start_index_freshness` | `request_id`, `index`, `earliest_utc`, `latest_utc`, `max_runtime_seconds` | Claims one request and submits one native job. The ID is a Unix timestamp and 32 lowercase hex digits separated by `-`. Timestamps use whole-second UTC `YYYY-MM-DDTHH:MM:SSZ`. The runtime is a decimal string from `1` through `45`. A window can span up to 24 hours. Identical replay reads the original job. Changing the request under the same ID returns `request_conflict`. |
| `get_index_freshness_status` | `request_id` | Returns the caller’s status and exposes the aggregate only for a verified complete run. A verified zero yields count `0` and a null latest timestamp. |
| `cancel_index_freshness` | `request_id` | Returns `cancel_confirmed`, `already_terminal`, `cancel_unconfirmed`, or `not_found`. Once cancellation is requested, Status withholds results. |

The template selects one named index on the local search head and aggregates event count and latest `_time`. It keeps Splunk role filters in effect. Before returning an aggregate, the companion checks caller and job ownership, effective absolute bounds, dispatch settings, completion flags, diagnostics, and the final result shape. The native transport verifies TLS and sends the native submit once. The app-owned SQLite ledger under `$SPLUNK_HOME/var/lib/splunk/discovery_companion_lab` survives upgrades and preserves Phase 1 records.

## Optional dependency evidence

Version 0.4.1 adds one independently controlled GET endpoint for [Investigate](../docs/INVESTIGATE.md). Both the Splunk caller allowlist and a separate MCP catalog entry are required for Discovery. The five Index Freshness registrations, setup commands and operator status checks keep their original scope. Turning freshness on or off has no effect on dependency access.

1. Use the verified release files or [build and verify them locally](#package-and-verify). Before an approved upgrade, record the current app build, local policy, ledger, catalog definitions and enabled IDs. Verify the new app and active handler builds agree after the upgrade.
2. For initial setup leave the dependency allowlist empty. Check for a conflicting definition before adding the single entry in `*-dependencies.json` to the MCP Server catalog. Register the entry individually, read back its exact API method, path, input schema and parameters, then enable only that ID. Verify existing entries and enablement are unchanged. The standard `register` and `enable-tools` commands do not perform this step.
3. With an empty allowlist, verify that calling the tool returns `dependencies_disabled` without any rows. In `local/discovery_companion_lab.conf`, preserve the other stanzas and add only the approved token usernames under `[dependencies]` with `allowed_users = example_analyst`. A wildcard grants no access. The handler checks the session identity against Splunk current context and requires `search`. It reads views, referenced shared panels, saved searches, macros, data models, index metadata and lookup file metadata under the caller's ACLs.
4. In the saved, TLS-verified Discovery connection, check for `discovery_companion_lab_get_object_dependencies` and `splunk_get_user_info`. Run a fresh report. Compare each expanded list against an independent native inventory for that caller, preserving duplicates across apps and owners. Test an unapproved caller for denial. To withdraw access, clear the dependency allowlist and disable that one catalog ID. Verify new runs use the standard inventory.

The endpoint is `GET /services/discovery_companion_lab/v1/dependencies`. The three string inputs are `schema_version=1`, `kind` (one of `views`, `view_details`, `view_bindings`, `saved_searches`, `saved_search_details`, `macros`, `data_models`, `indexes`, `lookup_files`) and `offset` (0 through 900 in steps of 100). There is no caller-defined path, SPL, search job or write action. Responses carry version, principal, kind, numeric offset, total and results. Each view, saved search, macro or data model row contains an opaque deduplication key, app, name, disabled state, inspection state and typed references. Source XML, raw definitions and owner fields stay on Splunk. Discovery drops the page principal and raw keys when writing the graph. For local comparison, new reports retain a scoped digest for each object, bound to the verified endpoint, caller and object type.

**Version 0.4.6** supports the optional `view_bindings` read on the existing registration. In addition to `view_details`, each view returns a map from referenced saved-search names to opaque owner-aware keys or the statuses `not_visible`, `ambiguous` and `unverified`. The handler reads at most four app namespaces per page using the authenticated caller and the view ACL app, with one GET per namespace to `/servicesNS/{caller}/{app}/saved/searches` limited to 1,000 entries and filtered to disabled state and ACL metadata. A cross-app match must be global. Discovery verifies the key and name against that caller’s saved-search inventory. Unsupported path segments, incomplete lists and budget exhaustion provide no binding. Older clients can still request the original kinds. No new tools, permissions or search dispatch are needed.

The shared extractor recognizes Studio SPL2 sources containing a single literal `spl1` string and simple generated rows. Unsupported syntax remains partial. See [Investigate](../docs/INVESTIGATE.md#32--environment-intelligence).

**Version 0.4.5** adds `saved_search_details` to the same registration. It reads the same paginated, caller-scoped `/servicesNS/-/-/saved/searches` collection as `saved_searches`. The response adds four booleans in `alert_flags`. The original kind keeps its previous schema.

| Field | Native evidence |
| --- | --- |
| `tracked` | `alert.track` is enabled |
| `condition` | `alert_type` is set to a value other than `always` |
| `threshold` | `alert_threshold` has a value, including zero |
| `scheduled` | `is_scheduled` is enabled |

Discovery uses the first three fields to identify [alert candidates](../docs/INVESTIGATE.md#alert-coverage). It reports scheduling and disabled state independently. The response excludes threshold values, condition text and action settings. If a required setting is absent or unreadable, the handler rejects the page. No new endpoint, role, wildcard or tool registration is needed.

Version 0.4.4 extends the optional tool on its existing registration. Review the additional fixed reads with the administrator before deployment. Preserve the caller allowlist and existing catalog ID. Older clients can continue using `views`.

| Kind | Native collection | Scope |
| --- | --- | --- |
| `view_details` | `/servicesNS/-/-/data/ui/views` | Adds one fixed reason code for incomplete inspection. When a view references a shared panel, the handler can read `/servicesNS/-/-/data/ui/panels` once per page. It accepts a complete collection of at most 100 caller-visible panels and follows only unique same-app references, one level deep. The parent view and its panels share inspection limits. |
| `saved_searches` | `/servicesNS/-/-/saved/searches` | Returns the owner-aware key, app, name, disabled state, inspection state and literal references extracted from the saved search text. Discovery compares these with the standard inventory. |

Version 0.4.3 adds two fixed metadata reads to this same endpoint. Existing registrations are compatible. Review the expanded metadata scope with the administrator before upgrading. No new capabilities or tools are required.

| Kind | Native collection | Returned fields |
| --- | --- | --- |
| `indexes` | `/services/data/indexes` with `datatype=all` | Name, type (event, metric or unknown), disabled flag and historical count for event indexes only |
| `lookup_files` | `/servicesNS/-/-/data/lookup-table-files` | Filename, ACL app and opaque key for duplicate detection |

The handler never reads lookup contents or dispatches a search. Discovery measures event and metric activity through the existing query tool. The five Index Freshness tools remain event-only.

Version 0.4.2 retains the v1 registration and supports views up to 512 KiB with independent query, element and reference budgets. It recognizes Simple XML post-process searches. Empty and label-only view shells have no readable query. Unsupported sources remain unverified. See [inspection limits and comparison semantics](../docs/INVESTIGATE.md#32--environment-intelligence).

Discovery checks up to 1,000 objects per type within 60 seconds and the remaining MCP phase budget. It requires stable totals, matching offsets and caller, distinct keys and coverage of the original names and app pairs. Each type falls back independently. Paging cannot guarantee a point-in-time snapshot if definitions change during a run. Static definition evidence stays in the local dependency graph. Verified index and lookup file metadata update the inventories used in new reports.

## Package and verify

Run from `discovery-companion`.

```sh
PYTHONPATH=splunk/discovery_companion_lab/bin python3 -m unittest discover -s tests -v
python3 package_lab.py /path/to/build-output
(cd /path/to/build-output && shasum -a 256 -c SHA256SUMS)
```

The packager includes the shared extractor from `../src/discovery_dependencies.py` and produces a reproducible archive, three separate catalog payloads and SHA-256 checksums. Local settings and certificates are excluded.

`tests/lab52.py` contains the parity, dropped-response, native job readback, and audit-count checks used to qualify the tools. The parity search uses a native credential for the same Splunk principal and the same index and absolute time window as the MCP call. The independent Splunk HTTP access and search audit logs verify one submit and execution after the lost-reply test.

## Splunk operator status

Open `/en-US/app/discovery_companion_lab/operator_status` in Splunk Web as an administrator with `mcp_tool_admin`. The companion stays out of the app launcher. The status view shows the installed build, pilot mode and limits, the MCP catalog’s registration and enablement, and a read check of the request ledger. **Refresh status** reads the current settings and catalog. The page reports an unavailable reading when Splunk cannot verify it.

The view is restricted to the `admin` role. Its Splunk Web endpoint exposes only GET and checks the current Splunk identity and `mcp_tool_admin` capability. It returns counts and state, with no request records, token material, index names, or caller names.
