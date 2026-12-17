# Discovery Companion for Splunk 0.4.0

This optional app adds five MCP tools and an administrator status page for [Index Freshness](../docs/INDEX_FRESHNESS.md). The first release supports one search head with local event indexes. The Splunk app ID remains `discovery_companion_lab` so existing registrations, local settings and the duplicate-submission ledger survive upgrades. The supported search scope is local. Distributed searches, search head clusters and Splunk Cloud are outside this verification.

## Install or upgrade

1. Get the [release archive, registration file and SHA256SUMS](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v3.1.0). Verify the archive digest. Retain the previous package, local configuration and ledger before upgrading. Pause new requests and finish pending runs first.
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

## Package and verify

Run from `discovery-companion`.

```sh
PYTHONPATH=splunk/discovery_companion_lab/bin python3 -m unittest discover -s tests -v
python3 package_lab.py /path/to/build-output
```

The packager produces a reproducible archive, catalog payload and SHA-256 checksums from the shipped app directories. Local settings and certificates are excluded.

`tests/lab52.py` contains the parity, dropped-response, native job readback, and audit-count checks used to qualify the tools. The parity search uses a native credential for the same Splunk principal and the same index and absolute time window as the MCP call. The independent Splunk HTTP access and search audit logs verify one submit and execution after the lost-reply test.

## Splunk operator status

Open `/en-US/app/discovery_companion_lab/operator_status` in Splunk Web as an administrator with `mcp_tool_admin`. The companion stays out of the app launcher. The status view shows the installed build, pilot mode and limits, the MCP catalog’s registration and enablement, and a read check of the request ledger. **Refresh status** reads the current settings and catalog. The page reports an unavailable reading when Splunk cannot verify it.

The view is restricted to the `admin` role. Its Splunk Web endpoint exposes only GET and checks the current Splunk identity and `mcp_tool_admin` capability. It returns counts and state, with no request records, token material, index names, or caller names.
