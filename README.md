# Splunk Discovery Tool

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Discovery version](https://img.shields.io/badge/version-4.1.0-blue.svg)](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v4.1.0)

Trace a dashboard back to its saved search. Find which service accounts for a spike in failures. Turn the evidence into a shift handoff or a dashboard plan. **Discovery** is an MIT-licensed web app that reads the Splunk objects and events available to your account through Splunk MCP Server. You can collect and compare reports without an AI provider.

**Discovery 4.1.0** · [Install and verify](docs/RELEASE_4_1_0.md) · [Changes since 4.0](CHANGELOG.md#410---2027-01-01) · [Explore a saved environment](docs/QUALIFICATION_4_1.md#explore-a-saved-environment)

The links below target [v4.1.0](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v4.1.0) and its [SHA-256 checksums](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/download/v4.1.0/SHA256SUMS). If you're reading a branch before publication, use the [latest published release](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/latest) with its matching instructions.

| Start here | First step |
| --- | --- |
| [Run it today](#start-41) | Extract the [application ZIP](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/download/v4.1.0/splunk-discovery-tool-4.1.0.zip). Run the installer, open the local workspace and try a sample before connecting to Splunk. |
| [Give an offline demo](#try-it-offline) | Extract the [examples ZIP](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/download/v4.1.0/discovery-examples-4.1.0.zip) and open `show-how-it-works.html`. The examples use synthetic data and need only a browser. |
| [Build your own Splunk MCP solution](#reuse-the-code) | Start with [12 MIT recipes](examples/recipes/README.md). Inspect a tool catalog, verify a bounded query or write a custom handler using standard-library Python. |

> **Upgrading from 4.0?** Back up the entire stopped workspace first. The first Knowledge Base query can rebuild the index for that connection. [Check report coverage and plan recovery](docs/RELEASE_4_1_0.md#upgrade-and-recovery) before you switch versions.
>
> **Upgrading from 3.x to 4.x is not fully reversible.** Back up and verify the entire stopped 3.x installation, including its key and data, before upgrading. Make a separate stopped 4.x backup before attempting a rollback. Discovery 3.9 cannot display or edit 4.x investigation decisions. Restoring the original backup omits all later work. Follow the [backup and recovery procedure](docs/QUALIFICATION_4_0.md#preserve-the-runtime).

[Investigate a change](#investigate-a-change) · [Optional features](#optional-features) · [Troubleshooting](#-troubleshooting) · [Latest published release](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/latest) · [3.9 setup](https://github.com/LeiterConsulting/splunk-discovery-tool/tree/v3.9.0#-quick-start)

## Explore Discovery 4.1

**What did I inherit?** Open Briefing with one saved discovery. Check the platform, installed software, data, activity, knowledge objects, alerts and collection gaps. Expand a fact to jump to its field in the saved report.

![Synthetic environment Briefing with a dated platform profile, data inventory and suggested checks](docs/screenshots/discovery-41-environment.png)

**What depends on this?** Before editing a macro, find which searches reference it and which dashboards might be affected. Follow a path in either direction. Each step links to its original report record. Discovery distinguishes recorded search bindings, inferred names and the alert settings on a saved search.

![Synthetic trace from a view and an alert candidate to the Order failures search and its inferred recent_orders macro](docs/screenshots/discovery-41-dependencies.png)

<details>
<summary>See the application investigation with synthetic records</summary>

![Synthetic web store showing a dependency from the delivery app to a shared search](docs/screenshots/discovery-41-applications.png)

</details>

**What changed?** Compare two saved reports. Check a version change, inspect a dashboard reference or see why a missing search needs follow-up. Open the earlier and later records, ask Chat about the pair, or switch to index activity. [Walk through the three questions](docs/QUALIFICATION_4_1.md#explore-a-saved-environment).

![Synthetic comparison with an app version change, an unavailable version and two one-sided listings](docs/screenshots/discovery-41-changes.png)

## Try it offline

Open `show-how-it-works.html` in the extracted examples kit or [src/static/show-how-it-works.html](src/static/show-how-it-works.html) in a local checkout. **Show How It Works** runs offline in your browser without installation, credentials or a model.

### Discover · What depends on this saved search?

An app owner is about to change **Error watch**. Select **Web health** to see the dashboard reference, then **Error watch** to inspect its SPL. In the separate owner review, the **Daily errors** search uses a macro and has no recorded owner. The missing **Team overview** definition leaves its dependency unknown.

![Synthetic app map showing Web health reaching web_demo through Error watch](docs/screenshots/discovery-41-discover.png)

### Investigate · Which service failed most often?

Select **checkout**. Six of its 60 requests failed (10%). The overall rate is nine in 120 (7.5%). Choose **Try a two-row limit** to see what happens when the busiest service drops out of the response. The remaining rows show 5%, a subtotal covering only half the requests. Compare the [sample request](examples/fixtures/web-traffic/sample-request.json) and [response](examples/fixtures/web-traffic/sample-response.json) with the events.

![Synthetic traffic table with checkout selected and six failures among 60 requests](docs/screenshots/discovery-41-investigate.png)

### Create · What can the shift lead share?

Select each panel and check the calculation against the three original service rows. **Mark panel reviewed** on all four to unlock **View shift brief**. The brief carries the full-hour scope, SPL, request ID and panel values. Review marks clear on reload. The demo never runs a panel search or saves a dashboard.

![Four reviewed preview panels with the per-service failure rate calculation and shift brief action](docs/screenshots/discovery-41-create.png)

[Challenge a conclusion](examples/README.md#challenge-a-conclusion) about a missing index, a changing count or a possible outage. For a real dashboard, see [reviewed authoring with Constellation](docs/SPLUNK_DASHBOARDS.md).

## Start 4.1

Extract the application ZIP into a new folder. Run the installer there with Python 3.11+, `venv` and pip. The frontend is already built. Windows also requires PowerShell 7+.

**Windows**

```powershell
.\install.ps1
```

**macOS or Linux**

```bash
chmod +x install.sh
./install.sh
```

Open the URL printed by the installer. New installations prefer `http://127.0.0.1:8003/?ui=4` and leave a busy port alone. Sign-in starts **off**. Anyone who can reach the listener can use the workspace. Complete administrator setup locally and follow [startup and recovery](docs/DISCOVERY_4.md#startup-and-recovery) before enabling network access.

### Try an investigation offline

Open **How it works** or choose **Try a sample investigation** in **Investigate**. Why did the same hour return 118 events and then 120? Compare the windows, replay the observations and follow the citations in the sample handoff. The download includes only synthetic records. You can leave the example and return to your filters without saving a decision or running a search.

Open **Developer examples** for the standalone MIT [example kit](examples/README.md), including the original files, SPL and simulated MCP exchanges.

### Connect to Splunk

On an empty **Briefing**, choose **Trace a sample dashboard** to follow a dashboard through its saved search to an index. The sample works offline. An administrator can use **Set up connection** for the first live collection. Discovery reads what the Splunk token owner is permitted to see. An AI provider is optional for collection.

Live collection needs a [Splunk MCP Server](https://splunkbase.splunk.com/app/7931) endpoint and an authorized bearer token. With sign-in enabled, administrators manage connections and assign them to accounts. Analysts and administrators can check tools and collect evidence. If you already have an assigned connection, start at step 3.

1. Choose **Set Up Connections** on the welcome screen or open **Settings → Connections**. Under **MCP servers**, choose **Add MCP Server**. Enter the endpoint (for example `https://splunk.example.org:8089/services/mcp`) and token. Keep **Verify SSL Certificate** enabled. For a private CA, set **CA Bundle File** to the PEM file on the Discovery host.
2. Select **Test Connection**, then **Save as New Configuration**. Name the profile, choose to use it after saving and confirm. A profile has its own reports and imported knowledge, even if two profiles share a host.
3. Open **Connections → Check MCP tools** to verify the active Splunk identity and catalog without searching events. A listed tool can still require additional permissions. If the check fails, open **Settings → Troubleshoot**.

### Investigate a change

1. In **Discovery**, choose **Collect without AI** and confirm **Collect evidence**. This runs read-only collection through MCP and uses local rules. **Run Discovery** can send evidence to a configured model.
2. In **Report Library**, open the run and choose **Read findings**. Check the time window, caller and limits in the saved record. The [report guide](docs/REPORT_PRODUCTS_4.md) explains the findings, insights brief, operator runbook and developer handoff.
3. In **Briefing**, choose **What did I inherit?**. Expand a fact and follow the link to its saved field. Choose **What depends on this?** to follow a dashboard binding or see which searches reference a macro. Use **Check coverage** to find definitions that still need inspection.
4. With two runs on the same connection, choose **What changed?**. Pick a category and open the earlier and later records. A version change and a newly visible application call for different conclusions. Compare the caller and [collection evidence](docs/QUALIFICATION_4_1.md#compare-two-environments-over-time) before inferring an installation or removal.
5. Select **Engineering brief** to review the evidence with a colleague, or **Ask in Chat** to draft a question about the same reports. Review names and sensitive details before sharing.

**For an index investigation**, switch to **Index activity** and start with **Indexes checked both times**. A lower share of active indexes can result from a change in coverage. Check event counts before inferring a drop in volume.

1. Select an index and choose **Inspect saved records**. A missing count stays unknown. **Recheck in Splunk** runs a separate live check where the original bounds and index type allow it. **Trace dependencies** shows possible consumers. A reference alone cannot establish execution.
2. Rate both counts, choose an action, enter your reason and next check, then select **Save decision**. Reopen it in **Decisions** to amend it. A [shift handoff](docs/DISCOVERY_4.md#prepare-a-shift-handoff) drafted in the report reader stays in that tab and clears on reload. Use the protected report export for sharing. **Share summary** prepares a separate masked copy for review. Check for sensitive details before sharing it.

See the [4.0 workspace guide](docs/DISCOVERY_4.md#using-the-40-layout) for navigation. At the foot of the sidebar, select your name and role to open **Appearance** or **Sign out**. In a local workspace without sign-in, the button opens **Appearance** directly. This browser remembers your choice of **Light**, **Dark**, **Neo** or **System**. **Open classic · 3.9** changes the layout for this session. The 4.1 server and data stay in place. Choose **Back to briefing** to return.

### Follow an investigation

<details>
<summary>See the 4.0 briefing, evidence reader and pinned Chat</summary>

Both synthetic reports cover 62 common indexes. The later record has no event count for `edge_proxy`, so the comparison cannot tell us whether it stopped reporting.

![Briefing showing comparable index membership and the selected index’s missing count](docs/screenshots/discovery-4-rc1-briefing.png)

Check the original observation and its limits. Pin Chat to compare the saved reports beside the evidence.

![Activity evidence and the limits of the saved observation](docs/screenshots/discovery-4-rc1-reader.png)

![Pinned Chat comparing two synthetic reports beside their records](docs/screenshots/discovery-4-rc1-chat.png)

These images use the 4.0 synthetic preview. The [handoff review](docs/P7_PARITY.md#handoff-exception) explains what the reader checks and what the analyst must verify.

</details>

## Optional features

| To do this | Where to start |
| --- | --- |
| Generate an interpretation or plan a Chat goal | **Settings → Connections → AI models → Add AI Model**. Choose an approved provider, test it, save the profile and select **Load**. Review [Incognito limits](docs/INCOGNITO_MODE.md) before sending evidence. |
| Prepare a brief without a model | **Report Library → Tailor summary → Build from evidence**. [Choose an audience and inspect the cited records](docs/REPORT_PRODUCTS_4.md#define-a-summary-for-a-reader). |
| Search saved reports and reuse SPL | Enable **Knowledge Base** under **Capabilities** and open **SPL Library**. Online reference downloads are a separate opt-in. |
| Check dependencies or [Index Freshness](docs/INDEX_FRESHNESS.md) | [Discovery Companion](discovery-companion/README.md) is a separate Splunk app. Discovery 4.1 uses the same Companion 0.5.0 as 4.0. The 3.9 release includes 0.4.6. |
| Investigate M-26-14 evidence | In **Capabilities**, select **Install** and **Turn On** for the [Evidence Advisor](docs/M-26-14/README.md). Open it from **Investigate** or **Modules**. The eight checks describe scoped observations and cannot establish compliance. [Companion completion receipts](discovery-companion/README.md#companion-for-discovery-4) require separate setup. |
| Create an editable Splunk dashboard | [Constellation](docs/SPLUNK_DASHBOARDS.md) works independently of Companion. Review the source, time range and panels in Chat or Report before choosing **Create Dashboard**. |

With sign-in enabled, administrators manage capabilities. See the [capability guide](docs/OPTIONAL_CAPABILITIES_ARCHITECTURE.md) for installation and removal. **Modules → Open module library** lets you run approved workflows on saved evidence.

## Reuse the code

Build a small Splunk MCP client or tool from the [MIT example kit](examples/README.md). From the checkout or the extracted examples ZIP, use Python 3.11+ in the folder containing `examples/`. These exercises use local JSON-RPC exchanges and the standard library. No token, Splunk instance or model is needed.

```sh
python3 -B -S -m examples.recipes 1
python3 -B -S -m examples.recipes 2
python3 -B -S -m examples.recipes 9
python3 -B -S -m examples.recipes 10
```

| Recipe | What to inspect | When adapting it |
| --- | --- | --- |
| [1 · Enumerate tools](examples/recipes/tools.py) | A second catalog page reveals `demo_count_failures`. | Use the signed-in caller’s schemas. Listing a tool alone cannot establish permission to run it. |
| [2 · Verify a query](examples/web_traffic.py) | Recount 120 events and compare every service row and the response ID against the simulated reply. | Preserve the query and both time bounds. Treat missing groups and incomplete results explicitly. |
| [9 · Write a handler](examples/recipes/tools.py) | Request checkout failures by service name. Expect six failures and the fixed time bounds. | Supply your own authorization, bounded execution and registration. The sample only handles local requests. |
| [10 · Plan a dashboard](examples/recipes/tools.py) | Inspect a simulated rolling hour and prepare a four-panel brief. | Inspect the intended live source again and require user review before creation. The example submits nothing. |

To try your own question, save this beside `examples/` and run it with Python. Which service accounts for the largest share of all failures?

```python
from examples.recipes.catalog import recipe

measurement = recipe(2)["measurement"]
if measurement["failures"]:
    top = max(measurement["rows"], key=lambda row: row["failures"])
    print(top["service"], f'{top["failures"] / measurement["failures"]:.1%}')
```

Expect `checkout 66.7%`. This uses all nine failures as the denominator. The 10% service failure rate divides by the 60 checkout requests instead.

[See all 12 recipes and tests](examples/recipes/README.md) · [Match each recipe to Discovery source](examples/README.md#from-examples-to-discovery) · [Export the portable kit](examples/README.md#export-a-portable-kit) · [Reuse the JavaScript evidence checks](docs/DISCOVERY_4.md#reuse-the-evidence-checks) · [Adapt the Python report helpers](docs/REPORT_PRODUCTS_4.md#reuse-in-another-splunk-application)

Your application controls access to the underlying records. Include the [MIT copyright and permission notice](LICENSE) in copies or substantial portions.

## Connection reference

### AI models

Under **Settings → Connections → AI models**, choose OpenAI, Azure OpenAI, Anthropic, Gemini, Ollama or a custom OpenAI-compatible endpoint such as vLLM or LM Studio. Azure and custom connections need an endpoint URL. See the [provider settings](CONFIGURATION_VARIABLES.md) for overrides and model limits.

**Fetch Models** lists available choices. **Test Connection & Auto-Configure** sends a generation test and recommends settings. Chat settings can override the model defaults. For [AI provider certificate errors](#ai-provider-certificate-errors), check the trust configuration on the Discovery host.

### Updating an installation

Stop writes and follow the [4.x upgrade and recovery procedure](docs/RELEASE_4_1_0.md#upgrade-and-recovery) before changing versions. If you use ChromaDB, [restore its Python package](docs/RELEASE_4_0_0.md#restore-chromadb) in the new environment. Run `./install.sh` or `.\install.ps1` from that installation. If an existing workspace appears empty, stop and check the working directory, dependencies, data and key before saving or reindexing.

For earlier releases, see the [3.9 guide](docs/QUALIFICATION_3_9.md#upgrading-and-rolling-back) and the [SPL Library warning before downgrading to 3.5.0](docs/QUALIFICATION_3_6.md#before-downgrading-saved-spl).

## 💬 Chat, Goals, and Chat Settings

In Discovery 4, select **Chat panel** in the top bar to keep the conversation on the right as you move between pages. Select **Hide Chat** or use **Close chat** to hide it. The left navigation opens the full Chat page, where **Pin** returns the conversation to the right. Narrow screens open Chat over the page.

**Ask Chat**, **Ask about this run** and **Plan in Chat** open the panel beside your current page. You keep your place in the report or investigation. The sidebar keeps its own report selection. Opening a citation changes the page you’re reading. Use the source controls in Chat to change what the assistant uses. The pin lasts for this tab and resets on reload or a change of workspace, account or privacy mode.

Open a [live SPL card](docs/INVESTIGATE.md#run-an-spl-card) to check the connection and time range. **Run now** flips the card to a result. **Replay original window** uses the recorded times when available. Switch views, inspect the table or expand the card without running the search again. **Show SPL** returns to the query.

On a [bucket size card](docs/INVESTIGATE.md#which-index-is-largest), **Run now** sums storage for buckets overlapping the selected window. Use **Check total index sizes** to rank the indexes visible to your connection by their current stored size.

Chat helps you understand what Splunk collected, who uses the data, where coverage is uncertain, and what to check next. Choose a **Source** above the transcript when saved runs are available.

- **Latest + live** uses current workspace context, the latest discovery, optional Knowledge Base evidence and authorized MCP searches. Use this mode for current conditions, goals and dashboard planning.
- For a **single saved run**, pick a date and time or choose **Ask Chat** beside a run in the Report Library. Ask “What was the readiness score and how many indexes were recorded?” Open **Report evidence** to check the numbered excerpts and **Open report** to read the original blueprint. A missing report requires a new selection.
- **Compare with** appears after you select a saved run on a connection with at least two reports. Pick a second run and select **Ask Chat**, or ask “Which indexes changed activity?” **Side by side** opens the comparison. Chat labels the earlier report **[1]** and the later report **[2]** in either selection order. Use **Open earlier** and **Open later** to inspect the originals. **No comparison** keeps the first selection.

Two-report answers use the selected files directly, without a live search or model call. They separate overall rates from activity on indexes checked in both 24-hour windows. An index seen in just one window has no comparable activity in the other. Ask about a specific index, event counts, object definitions or saved recommendations for more detail. Missing identities or incomplete measurements limit what can be inferred.

A saved run stays selected after a reload in the same workspace. Switching sources starts separate model context and keeps the visible transcript. In report-only mode Chat reads the registered intelligence blueprint for that run. It can quote recorded facts directly and send selected excerpts to the configured model for interpretation under the existing Incognito policy. It skips live tools, other reports and the general Knowledge Base. Return to **Latest + live** to check whether a finding still applies.

To check a live answer, open **Search that ran** or **Searches (2)**. Each search has its own SPL, time range, row count and coverage note. For example, a baseline can return one row measuring 1,260 events in a week and an incomplete daily result. The daily count is unknown. A measured zero requires an explicit count.

For a new inventory search such as “top indexes last hour,” **Open original in Splunk** uses the recorded start and end times. **Rerun last 1h in Splunk** moves the window forward to now. Results can change even with fixed times as more data arrives. Older searches with relative times offer a rerun only. Copying SPL alone leaves out the time picker and gateway row limits.

The reply and **In this chat** show preview counts before you open a chart. **Chart · 8 of 10** means the chart displays eight of the ten returned groups or time buckets. **Chart · 8 shown** means the total is unknown. Neither label establishes complete coverage. The ranking searches `index=*` and displays up to 25 groups. An internal index can have events even when it is absent from the list.

After a reload, **Overview → Continue where you left off** can reopen the current connection’s chat or [restore investigation filters](docs/INVESTIGATE.md#return-to-an-investigation) without repeating a Splunk search.

To check a specific index in **Latest + live**, ask **top indexes last hour**. Select **Check another index**, search for an enabled event index such as `_internal`, choose it and review the SPL and UTC interval. **Count in original window** uses the same connection and exact timestamps. **Open direct check in Splunk** lets you repeat the check when Splunk Web links are enabled. A missing or partial count leaves activity unknown. A measured zero applies only to the events visible to this account.

The picker requires live index type and enabled status from the gateway or Discovery Companion. It excludes metrics, disabled indexes and unknown types. Run a new ranking if the original reply predates this feature or the connection credentials changed.

### Hand an index investigation to the next shift

In **Latest + live**, ask **top indexes last hour** or **baseline check for index=_internal**. Choose **Copy for handoff** beside the reply’s search controls. A preview shows the recorded observations, fixed UTC intervals, SPL, limits and a suggested next check. A potential consumer comes from a dated report definition. Confirm that it actually ran before reporting an impact.

Use **Check another index** to investigate an omission. Repeating a direct count for the same index on that ranking keeps the first and latest measurements together. Selecting another index starts a new comparison. Missing rows never count as a measured zero. A baseline keeps the daily and weekly windows separate.

1. Leave **Mask names and omit links** checked for a copy with stand-ins. When permitted, clear it to share the real connection, names and available Splunk Web links with an authorized colleague. Each link contains the original search and identifies the server.
2. Optionally add a brief operator note and select **Update preview**. Keep credentials, sensitive data and raw events out of the note.
3. Review the exact text and select **Copy handoff**. The recipient uses their own Splunk permissions. A later search over the same timestamps may find new arrivals.

Incognito requires a masked handoff. This also applies to observations originally taken under Incognito. Only new recorded index searches support this action. The note stays out of chat history and is discarded when the preview closes.

After a reload, **Overview** checks account access and Incognito before offering **Resume chat** or **Resume investigation**. Investigation filters apply in the same tab for the same account, connection and report. Select **Clear filters** to start over. Incognito disables this recovery.

**Save to Library** keeps separate Chat entries for the same SPL over different windows. Selecting a chart point opens details for that point. Its search actions use the full source query.

A dashboard suggestion requires a single eligible search with a supported window. A warning about partial, empty, capped or unconfirmed results stays visible when you reopen Chat. Review the scope before making a dashboard from any ranking.

- Choose **Beside evidence** in the Chat header to keep the report visible or **Expand** to open the full conversation.
- **Answers**: replies are formatted with headings, lists, tables, and code. The search that ran, the steps taken, charts, and evidence sit behind buttons under each reply, and a suggested next action runs as soon as you select it. Each reply has **Copy**, the download button in the chat header saves the whole chat as Markdown, and **Stop** ends an answer early
- **In this chat**: lists each question with the search it ran. Jump back to an answer, open its search or chart, copy the search, or open it in Splunk. **Data searched** shows the indexes, sourcetypes, and hosts the answers searched; select one to add it to your message
- **Goals**: type what you want to find out and select **Set goal**. The AI model breaks the goal into 3 to 6 questions that settle it and suggests the first questions to ask. **Start on this goal** sends a first message that runs the first search
- **Progress**: after each answer, the app checks which tracked questions the answer settled (only answers backed by search evidence count), may add up to 2 new open questions, and refreshes the suggestions. The goal bar shows progress such as "1 of 4 answered" and opens a checklist you can tick by hand, with **Plan again** and **Check progress now**
- **Goal Library**: add, rename, rewrite, finish, and delete goals; edit the tracked questions; and open, rename, and delete the chats saved under each goal. Each recorded answer saves the chat under its goal
- **Chat Settings** (gear icon in the chat header): each setting starts as Auto, from the AI model's tuning, and becomes Custom when you change it. Custom values stay across restarts and are cleared when the AI model changes. **Reset all to Auto** clears them
- **Search the Knowledge Base**: when it is on, chat adds matching Knowledge Base passages and downloaded Splunk documentation, with links, to its answers

Goals and saved chats are kept per user when sign-in is on and in one shared library when it is off, under `output/chat_data/`.

[Classic Chat screenshots](#classic-interface-screenshots)

## 🔭 What Changed

Overview lists what changed in your Splunk data. The app remembers the indexes, sourcetypes, and hosts it sees in each Splunk connection, from discovery runs, from the results of chat searches, and from an optional scheduled check, and notes each change:

- **New**: seen for the first time
- **Went quiet**: sent events before and has sent none for 24 hours (admins can change the threshold)
- **Back**: sending events again after it went quiet
- **Volume shift**: events in 24 hours rose or fell by more than half
- **Gone**: an index that discovery no longer lists

Select **Ask in Chat** on a change to start a focused question about it. Chat also knows what the app has seen, so it can suggest real indexes and mention what went quiet. Admins can select **Check Now**, and can turn on the scheduled check (off by default, every 6 hours when on), turn off learning from chat, change the quiet threshold, or clear the record under **Settings → Connections → Memory**. Everyone who uses a connection shares its record. It keeps only names that Splunk returned, never your questions, and it is not added to the Knowledge Base.

## 🕶️ Incognito Mode

Incognito masks recognized names and addresses in requests to the AI model. Discovery can restore the names it replaced in the reply. Detected credentials stay hidden. Splunk still receives the real query, and Discovery can retain local history. Unrecognized names in free text can reach the model. Preview the masking rules before sharing sensitive material.

- **Turn it on** with **Incognito** in the top bar. Each user has their own choice when sign-in is on
- **Admins** can turn it on by default, require it while a cloud AI model is in use (the server enforces the lock), add terms to always or never replace, preview the result, and reset the stand-ins, on the Settings **Security** tab
- **What the AI saw** lets the person who asked review the masked requests. Very long records are shortened
- Discovery stops the request if the final check still detects a name that should be masked
- **Share with stand-ins**: download a chat or a text report with stand-ins in place of real names, even when incognito mode is off
- Chat, chat goals, discovery analysis, AI summaries, task verification, remediation, optional AI review in the M-26-14 plugin, and infographics all use it. The stand-in mapping is encrypted and never leaves the server

See [docs/INCOGNITO_MODE.md](docs/INCOGNITO_MODE.md) for what is replaced, how requests are protected, and the limits.

## 📊 Splunk Dashboards

Discovery Tool and Constellation each run independently. Together, they can turn the investigation in your current chat or an open discovery report into a Splunk Dashboard Studio dashboard. The optional integration uses a Constellation build with dashboard tools registered in the Splunk environment's MCP Server. [Constellation repository](https://github.com/LeiterConsulting/constellation) · [Splunk MCP Server](https://splunkbase.splunk.com/app/7931)

1. Open **Dashboards → Check authoring**. With sign-in on, administrators and analysts create dashboards through their own assigned connection. Incognito pauses creation because Constellation sends real names to its model.
2. Choose **Plan in Chat** for an unsent request, or **Review dashboard plan** on a report. If authoring is unavailable, **Draft panel SPL in Chat** prepares a question about individual panel searches.
3. Use **Brief**, **Source** and **Panels** to edit the proposal. Check the Splunk user, SPL, time range and panel outline in **Review**. Changing an inspected search or time range requires a fresh inspection.
4. **Create Dashboard** submits the reviewed plan. If confirmation is interrupted, check the original request under **Dashboards → Your recent requests** before trying again. After successful creation, use **Open Dashboard** or **Edit in Constellation**.

See [docs/SPLUNK_DASHBOARDS.md](docs/SPLUNK_DASHBOARDS.md) for setup, results, and troubleshooting.

## Splunk workspaces

**Connections** shows the active MCP profile. With sign-in enabled, an assigned connection takes precedence for that account. Under **Settings → Connections → MCP servers**, **Load** switches to the selected profile. Choose **Review profile update** to check edits before saving. Discovery reports, environment observations, imported knowledge, saved SPL and the current chat follow the workspace.

Rotating a profile's token retains its workspace. Editing the endpoint opens a separate workspace, and switching back restores its reports and imports. Existing reports and imports without a verified endpoint association remain on disk. Run Discovery on the selected endpoint to build its evidence, and import any documents or saved SPL that belong there. Downloaded public Splunk documentation is shared, with recommendations and search ranking based on the selected workspace's discovery.

## 📚 Knowledge Library and Splunk Documentation

Library health on the Knowledge Base tab scores how well reference sources cover the environment from your latest discovery and lists gaps with a next action (missing or turned-off add-ons, outdated or archived apps, apps not marked Cloud compatible, and busy sourcetypes no public reference describes).

- **Sources**: Splunk Security Content data sources, Splunkbase records for your installed apps, and the help.splunk.com documentation index
- **Documentation**: **Download documentation** saves the help.splunk.com manuals for your platform version and installed apps (up to 8,000 pages) into a local search index. Downloads are slow on purpose and stop when the site refuses requests. Chat uses the pages only when Search the Knowledge Base is on
- **Online sources are off by default** on new installations and upgrades with no saved preference. An upgrade preserves a saved opt-in. Local reports and previously imported documentation remain searchable with downloads off. An admin can enable **Download sources from the internet** under Sources. Requests go only to `api.github.com`, `raw.githubusercontent.com`, `splunkbase.splunk.com`, and `help.splunk.com` over HTTPS
- **Servers without internet access**: **Export library pack** on a connected server and **Import library pack** on the offline one (up to 100 MB, checked before anything is saved)
- The documentation has its own index, so it never needs a Knowledge Base reindex. When the Knowledge Base is installed and turned on, discovery updates its index after saving reports and the report catalog; AI summaries update it again after saving. Documents you import are indexed when you import them. **Reindex needed** can still appear before the first index, after other file changes, after an automatic update fails, or when the index uses an older format. Select **Reindex** to rebuild or retry. An indexing failure does not discard saved discovery results; the discovery log or summary progress explains that the update needs attention

- **Report Library coverage** in the Chroma Knowledge Base shows how many eligible files contributed passages at the last index for the selected connection. New reports and AI summaries no longer displace older ones. By default, eligible files are Markdown, text and JSON reports. Images are excluded. Empty or very short files may yield no passages.
- **Indexing limits** still bound how much of each file is read and how much context reaches chat. `max_files` and `max_documents` apply to other sources, including managed imports. You can leave those settings unchanged as the Report Library grows. Reindexing builds a replacement in batches and switches over after verification. Allow space for both indexes during the rebuild.

## Classic interface screenshots

These images show the earlier layout, available from **Appearance → Open classic · 3.9**.

| Workflow | Screenshots |
| --- | --- |
| Workspace | [Welcome](docs/screenshots/welcome-splash-current.png) · [Overview](docs/screenshots/workspace-overview-current.png) · [Findings](docs/screenshots/workspace-findings-current.png) · [Discovery](docs/screenshots/workspace-discovery-current.png) |
| Chat | [Conversation](docs/screenshots/chat-conversation-current.png) · [Goal](docs/screenshots/chat-goal-current.png) · [Goal Library](docs/screenshots/chat-goal-library-current.png) · [Settings](docs/screenshots/chat-settings-current.png) |
| SPL Library | [Save from Chat](docs/screenshots/spl-library-save-from-chat.png) · [Browse](docs/screenshots/spl-library-listing.png) · [Inspect](docs/screenshots/spl-library-detail.png) · [Reuse in Chat](docs/screenshots/spl-library-chat-context.png) |

## 🔐 Security

- New installations start on loopback with sign-in off. Enable sign-in before shared use. Follow [startup and recovery](docs/DISCOVERY_4.md#startup-and-recovery) for network access.
- Optional local username/password sign-in with a password reset on first login
- OIDC sign-in with provider metadata, claim mapping, and local-user linking support
- Per-user MCP assignment plus admin-managed connection, user, and token controls
- Read-only external RAG REST API and inbound MCP access with scoped tokens and rate limiting
- Chat goals and saved chats are kept per user when sign-in is on
- Protect `config.encrypted` and its key, `.config.key`, together with local accounts, reports and backups. Review diagnostic reports before sharing them.
- New MCP profiles verify server certificates by default. Saving an existing connection preserves its explicit setting.
- Host/CORS protections available via server settings
- Knowledge library downloads are off until an admin turns them on, and reach only four allowed HTTPS hosts
- Incognito mode replaces recognized names with stand-ins before model calls. Admins can require it while a cloud AI model is in use
- With sign-in on, only admins install, turn on, turn off, remove, test, or configure capabilities, and Splunk dashboards are created only through the user's own assigned connection

## 📁 Key Paths

```text
install.ps1 / install.sh        Installer + service control
src/main.py                     Runtime entrypoint
src/app_version.py              Release version
src/web_app.py                  FastAPI API + frontend delivery/runtime orchestration
src/discovery_four/             Briefing, evidence reader, decisions and navigation
src/frontend_legacy_template.html Shared application controls and classic interface
src/frontend_legacy.py          Frontend template loader for runtime and build tooling
src/static/                     Shipped local frontend bundle (built, checked in)
src/discovery/                  Discovery engine, v2 pipeline, and environment profile
src/chat_agent.py               Grounded chat prompts, tool outcomes, and evidence
src/chat_settings.py            Chat settings with Auto values from the model's tuning
src/chat_goals.py               Chat goals, tracked questions, and saved chats
src/incognito/                  Incognito mode: stand-ins, masking, and records of what the AI saw
src/llm/                        AI provider clients, model profiles, and auto-tuning
src/knowledge_library/          Library sources, documentation index, ranking, and scorecard
src/capabilities/               Optional capabilities, local plugin store and shared evidence engine
plugins/m26_14_advisor/         M-26-14 Evidence Advisor installation package and reading guide
src/troubleshooting.py          Settings > Troubleshoot checks
src/config_manager.py           Encrypted config manager
src/security_manager.py         Local auth, OIDC, sessions, roles, and token management
src/runtime_job_worker.py       Detached worker entrypoint for durable discovery/summary jobs
tools/build_frontend.mjs        Build the shared template and workspace components into src/static/
tools/check_frontend_sync.py    Validate frontend bundle sync before release
tools/test_*_browser.mjs        Browser regression suites (Playwright)
tools/run_account_function_tests.mjs Account/auth regression entrypoint
.github/workflows/repo-validation.yml  GitHub Actions validation workflow for repo quality gates
output/                         Discovery reports, summaries, chat data, the knowledge library, and incognito files
```

## 📚 Documentation

- [Discovery 4.1](docs/QUALIFICATION_4_1.md) covers environment investigations, comparison rules, evidence limits and reusable components
- [Discovery 4.0](docs/DISCOVERY_4.md) covers the workspace, synthetic preview and release criteria
- [Report guide](docs/REPORT_PRODUCTS_4.md) explains collection, evidence, summaries and handoffs
- [CHANGELOG.md](CHANGELOG.md): release history, highlights, and upgrade notes
- [CONFIGURATION_VARIABLES.md](CONFIGURATION_VARIABLES.md): settings, limits, defaults, and routes
- [docs/DEVELOPER_REFERENCE.md](docs/DEVELOPER_REFERENCE.md): code layout, extension points, and the endpoint map
- [docs/DISCOVERY_ARCHITECTURE_GUIDE.md](docs/DISCOVERY_ARCHITECTURE_GUIDE.md): discovery artifacts, the workspace model, and chat architecture
- [docs/OPTIONAL_CAPABILITIES_ARCHITECTURE.md](docs/OPTIONAL_CAPABILITIES_ARCHITECTURE.md): the optional capability model (Knowledge Base, exports, charts, links, capability tabs)
- [docs/SECURITY_ACCESS_ROADMAP.md](docs/SECURITY_ACCESS_ROADMAP.md): the shipped security model plus extension notes
- [docs/INCOGNITO_MODE.md](docs/INCOGNITO_MODE.md): incognito mode, what it replaces, admin settings, and shareable copies
- [docs/SPLUNK_DASHBOARDS.md](docs/SPLUNK_DASHBOARDS.md): Splunk Dashboards through Constellation, what each Splunk environment needs, and troubleshooting
- [docs/AUTH_TESTING.md](docs/AUTH_TESTING.md): local-password, OIDC, and account-function test guidance
- [docs/EXTERNAL_RAG_API_QUICKSTART.md](docs/EXTERNAL_RAG_API_QUICKSTART.md): read-only external RAG API setup and examples
- [docs/EXTERNAL_MCP_QUICKSTART.md](docs/EXTERNAL_MCP_QUICKSTART.md): inbound MCP setup, helper client, and stdio bridge usage
- [M-26-14 Evidence Advisor](docs/M-26-14/README.md) covers installation, removal, verification and the plugin contract

## ✅ Validation

For a development checkout, use a fresh Python virtual environment and Node.js 22. Run these checks from the project root. The browser tests below use disposable servers.

```sh
python -m pip install -r requirements.txt -r requirements-dev.txt
npm ci
npx playwright install chromium
python tools/check_frontend_sync.py
node --test tools/test_reader.cjs tools/test_reader_gaps.cjs tools/test_four_evidence.cjs
node tools/test_briefing_browser.mjs
node tools/test_changes_browser.mjs
python -B tools/test_four_restart.py
node tools/test_four_privacy.mjs
python -B tools/check_plugin.py
```

For the full Windows and Ubuntu checks, follow [GitHub Actions](.github/workflows/repo-validation.yml). The installer and rollback jobs require full Git history, the original 3.5.0, 3.9.0 and 4.0.0 tags, and ChromaDB. See the [4.1 verification guide](docs/QUALIFICATION_4_1.md#protect-the-original) for per-connection checks.

## 🛠️ Installer Commands

| Command | Description |
|---------|-------------|
| `(no arguments)` | Install dependencies and start service |
| `--public_only` / `-PublicOnly` | Install using public PyPI only (skip private/local indexes) |
| `--start` / `-Start` | Start service |
| `--stop` / `-Stop` | Stop service |
| `--restart` / `-Restart` | Restart service |
| `--status` / `-Status` | Show status |
| `--uninstall` / `-Uninstall` | Remove the environment and logs. Private runtime data stays in place. |
| `--help` / `-Help` | Show help |

## 🐛 Troubleshooting

### Saving or connecting fails: use Settings > Troubleshoot

Open **Settings > Troubleshoot**, pick **MCP Server** or **AI Provider**, enter the values that fail, and click **Run Checks**. Nothing is saved. The checks run in stages and explain what to fix:

- **App and server**: whether the running server still uses the code in the install folder, missing Python packages, other copies of the app on ports 8003-8023, and whether your account may save settings
- **Values entered**: the same validation the save uses, URL mistakes (Splunk Web port 8000 instead of 8089, `http` on 8089, missing `/services/mcp`), pasted `Bearer ` prefixes or spaces, expired tokens, and CA bundle files
- **Saving**: where settings are stored, folder permissions and disk space, whether the settings file opens with its key, and a test save to a temporary copy
- **Network**: proxy, DNS, TCP, and TLS certificate trust (including Splunk's self-signed certificate)
- **Response**: what the MCP server or AI provider answered (401, 403, 404, web pages instead of MCP, tool count, model errors)

The **Troubleshoot** buttons next to **Test Connection** carry the values from the form, and a failed save or test offers to open the troubleshooter. **Copy Report** copies a plain-text report with tokens and keys hidden, which you can send with a support request.

### Saves still fail after `git pull`

The browser loads the new pages as soon as the files change, but the server keeps running the old code until it restarts, so fixes don't take effect and new pages can fail against the old server. Settings shows a banner when this happens. Restart from the install folder:

```bash
./install.sh --restart
```

```powershell
.\install.ps1 -Restart
```

The installers reinstall Python packages when `requirements.txt` changes, warn when the running service is older than the files, always start the app from the install folder (settings, keys, and output are stored there), and print the port the app actually uses.

### Port 8003 is already in use, or the banner stays after a restart

Use the URL printed by the installer. A previous installation may still be serving a different workspace on port 8003. Check `./install.sh --status` or `.\install.ps1 -Status` in the intended folder and verify its address and process ID. If the process has just started, check the log and status again before restarting. Preserve any other installation until you know who is using it.

### Windows script execution blocked

Use your organization's approved PowerShell policy for local scripts. Confirm that you are running the intended installer with PowerShell 7 or later.

### MCP connection errors

- Run **Settings > Troubleshoot** with the URL and token
- For private certificate chains, keep **Verify SSL Certificate** enabled and enter the path of a trusted PEM bundle on the Discovery host in **CA Bundle File**. Check that the endpoint hostname matches the certificate.

### AI provider certificate errors

**Fetch Models** or **Test Connection** fails with `CERTIFICATE_VERIFY_FAILED` (for example `unable to get local issuer certificate`):

- AI requests trust Python's system certificate store and the bundled public CAs.
- Run **Settings > Troubleshoot** with **AI Provider**. Its TLS check uses the same certificate trust as the AI requests
- If the error remains, your network probably inspects HTTPS with a company CA. Ask IT for the CA bundle as a PEM file and start the app with it:

```bash
SSL_CERT_FILE=/path/to/company-ca.pem ./install.sh --restart
```

```powershell
$env:SSL_CERT_FILE = "C:\path\to\company-ca.pem"; .\install.ps1 -Restart
```

`SSL_CERT_FILE` (or `SSL_CERT_DIR` for a folder of certificates) replaces the default trust, so the file must include every CA the app needs. It also applies to other outbound HTTPS that uses the default trust, such as knowledge library downloads and MCP servers without a CA bundle. Don't turn off certificate verification for AI providers; there is no setting for it.

### pip install timeout / `repo.splunkdev.net` unreachable

- Some systems have a global/private pip index configured; if that index is unavailable, dependency install can time out.
- The installers now retry automatically against public PyPI (`https://pypi.org/simple`).
- To bypass private/local indexes immediately, use the installer public-only flag:

```bash
./install.sh --public_only
```

```powershell
.\install.ps1 -PublicOnly
```

- If needed, force PyPI for the current shell session before reinstall:

```bash
export PIP_INDEX_URL=https://pypi.org/simple
./install.sh
```

```powershell
$env:PIP_INDEX_URL = "https://pypi.org/simple"
.\install.ps1
```

### Frontend changes are not showing up or startup warns about stale assets

Both layouts use the checked-in files in `src/static/`. After editing `src/discovery_four/` or `src/frontend_legacy_template.html`, rebuild and verify the bundle, then restart your development instance.

```sh
npm run build:frontend
python tools/check_frontend_sync.py
```

See [validation](#-validation) for the browser tests.

## 🤝 Contributing

Pull requests are welcome. Include a reproducible example with synthetic data and the checks you ran. Keep private reports, configuration, installation keys and credentials out of commits and issue reports.

## 📄 License

Discovery is available under the [MIT license](LICENSE). If you reuse the bundled browser assets, keep the [third-party notices](src/static/THIRD_PARTY_NOTICES.txt) with them. The frontend build regenerates the notices from the installed packages.
