# What a Splunk connection adds in Discovery 3.9

[Ask about the current connection](INVESTIGATE.md#what-can-this-connection-do) to distinguish local settings, the Splunk MCP catalog and what the caller can actually do. The [offline example](../examples/README.md#compare-two-splunk-connections-offline) uses the same task definitions.

## How to repeat the exercise

1. Use a workspace with the optional Constellation tools and one without them. Start as an analyst. Identify the connection and ask what you can do. Keep a draft in the composer while checking.
2. Look for the difference between a listed search tool and proof of access to an index. Check Index Freshness in Discovery separately from the Companion tools in Splunk.
3. Identify the next action for a dashboard in each workspace. A positive authoring check can still be followed by a source, model or validation failure. Creation needs separate approval.
4. Select a historical report. The quick check should disappear. Return to **Latest + live** to check this connection again.
5. As an administrator, compare an inactive saved profile with the active one. Check that the original workspace remains active. For an unreachable or unverified server, expect **Unverified**.

## Verification and scope

The live exercise used separate analyst sessions on two Splunk connections. The table records the results of the availability checks. No dashboard submission or event search was part of the exercise.

| Check | Workspace A | Workspace B |
|---|---|---|
| Search | Listed | Listed |
| Companion object dependencies | Listed | Listed |
| Index Freshness | Uninstalled locally, 0 of 5 required tools listed | Uninstalled locally, 0 of 5 required tools listed |
| Dashboard | Constellation authoring and source inspection available | Required tools missing, panel SPL offered |

Three simulated analysts identified both dashboard paths. They found the Chat action easy to miss and interpreted a local setting as the Companion's overall status. We moved the action beside the starter questions, labeled the check with its workspace and time, and separated local settings from Splunk availability in both Chat and Capabilities.

Two fresh profiles then found the approval step and fallback on both connections. Both wanted easier access to dashboard details. One pointed out that “off” could mean either disabled or uninstalled. The final version links directly to dashboard details, distinguishes these local states and reports the object dependency tool independently. A separate read of both MCP catalogs confirmed the tool lists for the same callers. A missing tool in this view cannot establish whether it is installed or available to another user.

A sixth simulated analyst identified both dashboard paths, the dependency tool and the two freshness limitations on both connections. The dashboard details link moved as a check finished. It now precedes the changing text, and the browser regression checks its position across status changes.

The administrator comparison used controlled profiles in API and browser tests. Tests cover permission checks, a stale workspace, preservation of the active profile, unavailable connections, and exclusion of untrusted tool descriptions. Live analyst checks used each connection independently. The exercise does not establish dashboard creation, permissions on any particular index or usability for human operators.

Run `python -m unittest tests.test_connection_skills tests.test_security_access tests.test_example_reuse`, `npm run test:settings-profiles-browser` and `npm run test:dashboards-browser` for local regression coverage. The decision logic accepts only known tasks. Additional MCP tools need reviewed contracts before Discovery can use them.

## Upgrading and rolling back

Stop Discovery and back up the installation, key and encrypted settings, users, reports and Knowledge Base together. Follow the [upgrade procedure](QUALIFICATION_3_6.md#upgrading-and-rolling-back) for the desired version. Rolling back to 3.8.0 removes the connection guide and profile comparison. No new connection store is required.

**Rolling back to 3.5.0** requires care with [saved SPL windows](QUALIFICATION_3_6.md#before-downgrading-saved-spl). Keep the SPL Library read-only if the same SPL has different saved time windows. Saving one in 3.5.0 can overwrite another. Upgrading again cannot recover an overwritten window.
