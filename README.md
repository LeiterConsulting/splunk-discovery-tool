# 🔍 Splunk Discovery Tool

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Current release](https://img.shields.io/badge/version-3.9.0-blue.svg)](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v3.9.0)

> Finds what a Splunk environment contains, explains what to do next, and answers questions with live Splunk searches through the Splunk MCP server.

> **Upgrading from 3.x to 4.x is not fully reversible.** Back up the entire stopped 3.x installation and its data before upgrading. Keep a separate copy of your 4.x work before attempting a rollback. Discovery 3.9 cannot display or edit 4.x investigation decisions. Restoring the original backup omits everything saved since that backup. See the [upgrade and recovery guide](docs/QUALIFICATION_4_0.md#preserve-the-runtime).

**Local review build 4.0.0-p7** · The 4.0 feature set is frozen for [final qualification](docs/DISCOVERY_4.md). The installers in this checkout open the new briefing. Use the stable downloads below for 3.9.0.

**Current release [3.9.0](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/tag/v3.9.0)** (December 20, 2026) shows [what the agent can do on this Splunk connection](docs/INVESTIGATE.md#what-can-this-connection-do). Ask in Chat, check which tasks need additional access, or compare two saved MCP profiles as an administrator.

[Download Discovery](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/download/v3.9.0/splunk-discovery-tool-3.9.0.zip) · [Get the offline examples](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/download/v3.9.0/discovery-examples-3.9.0.zip) · [Verify SHA-256 checksums](https://github.com/LeiterConsulting/splunk-discovery-tool/releases/download/v3.9.0/SHA256SUMS)

[Discovery Companion 0.4.6 for Splunk](discovery-companion/README.md) adds caller-scoped dependency evidence and bounded Index Freshness checks. [Constellation](docs/SPLUNK_DASHBOARDS.md) creates editable dashboards from Chat and Report. Both integrations are optional and work independently.

See the [release notes](CHANGELOG.md#390---2026-12-20), [upgrade and rollback procedure](docs/QUALIFICATION_3_6.md#upgrading-and-rolling-back) and [verification results and limits](docs/QUALIFICATION_3_9.md).

**Rolling back to 3.5.0?** [Check the SPL Library first](docs/QUALIFICATION_3_6.md#before-downgrading-saved-spl). If the same query has different saved time windows, re-saving one on 3.5.0 can overwrite another. Keep those entries read-only until you return to 3.6.0 or later.

**Try [Show How It Works](examples/README.md) offline.** Open [show-how-it-works.html](src/static/show-how-it-works.html) from your checkout in a browser. Trace an index dependency, explore 120 synthetic requests and preview a four-panel dashboard. Try the two-row limit to see how a missing service changes the answer. The page works without an installation, account or server.

Under **Investigate**, [challenge three conclusions](examples/README.md#challenge-a-conclusion) about a missing index, a changing count and a possible outage. Compare the SPL, MCP exchanges and synthetic events before deciding what the evidence supports.

**Build your own investigation.** Start with [12 MIT-licensed examples](examples/recipes/README.md), or try [shifting a five-minute alert by two minutes](examples/recipes/README.md#would-a-five-minute-alert-catch-the-burst). The [portable kit](examples/README.md#export-a-portable-kit) runs on standard-library Python 3.11+ without a Discovery account or a Splunk connection.

## ✨ What's Included

- **Discovery**: a worker-backed pipeline that surveys the environment through MCP, keeps its progress across restarts, and saves an intelligence blueprint, an insights brief, an operator runbook, and a developer handoff (`v2_*` files in `output/`)
- **Workspace**: Overview, Findings, Discovery, Investigate, Knowledge Base, and Capabilities tabs, plus tabs that enabled capabilities add (such as M-26-14)
- **AI summaries**: an on-demand summary of each discovery run with an executive summary, SPL queries, and admin tasks
- **Chat grounded in Splunk**: the chat agent runs one search at a time against the live MCP tool catalog, shows the SPL and time range that ran, and offers follow-on searches
- **Chat goals**: set a goal, and the AI model breaks it into questions, tracks which ones your answers settle, and suggests what to ask next. The Goal Library keeps goals, tracked questions, and saved chats
- **Settings tuned to the model**: model profiles, ranking, and auto-tuning for hosted and local models. Chat Settings start from the model's tuning and show each value as Auto or Custom
- **Knowledge library**: the environment profile from discovery, Splunk Security Content, Splunkbase records, and help.splunk.com documentation for your Splunk version and installed apps, downloaded for offline search, with a coverage scorecard and library packs for servers without internet access
- **Splunk Dashboards** (optional capability): ask in chat or select Review dashboard plan on a report, inspect the source, and review the panel outline. Constellation creates a private Splunk Dashboard Studio dashboard and an editable draft as your Splunk user. Connections without the dashboard tools show setup links. [Setup and verified compatibility](docs/SPLUNK_DASHBOARDS.md)
- **Knowledge Base** (optional capability): managed knowledge assets, the SPL Library, and context previews. Discovery and AI summaries update its index after saving, and a Reindex needed notice shows when other sources change
- **Index Freshness** shows event counts, age, and verified job evidence for an approved local index. Reloading a pending check looks up the original job. No AI model is involved.
- **Check capabilities** on a saved MCP server in Settings checks the catalog, token identity and Companion readiness without switching servers or running a search.
- **Troubleshooting**: Settings > Troubleshoot explains why an MCP server or AI model connection or save fails, without saving anything
- **Incognito mode** replaces recognized names and addresses with stand-ins such as `host_0012` before sending text to an AI model. Admins can require it for cloud AI models, and you can download chats and reports with stand-ins to share
- **Security**: optional local sign-in and OIDC, per-user MCP assignment, scoped tokens for a read-only external RAG API and an inbound MCP surface (HTTP plus a stdio bridge), and Fernet-encrypted settings with no plaintext secrets
- **Themes and accessibility**: Light, Dark, Neo, and System themes that meet WCAG AA contrast, checked by a browser test in CI
- **Installers** for Windows (`install.ps1`) and macOS or Linux (`install.sh`)

## 📋 Prerequisites

### Required

- Python 3.11+
- pip
- PowerShell 7+ (Windows only, if using `install.ps1`)

### External Services

- Splunk MCP server endpoint + bearer token
- An AI model: an API key for OpenAI, Azure OpenAI, Anthropic, or Gemini, or a local or custom OpenAI-compatible endpoint (such as Ollama, vLLM, or LM Studio)

## 🚀 Quick Start

### Windows

```powershell
.\install.ps1
```

### Unix/macOS

```bash
chmod +x install.sh
./install.sh
```

Open the URL printed by the installer. A new installation starts on loopback at `http://127.0.0.1:8003/?ui=4` if the port is free. See [startup and recovery](docs/DISCOVERY_4.md#startup-and-recovery) before moving an existing installation or enabling network access.

### Upgrading

Before changing a 3.x installation, verify a full stopped backup of its data and keys. Use a separate folder for P7. For updates within an installation, restart with the installer so it runs the new code and updates its Python packages.

```bash
git pull
./install.sh --restart
```

```powershell
git pull
.\install.ps1 -Restart
```

Settings, keys and `output/` stay in the install folder. Back up the encrypted profile vault, user assignments, reports and Knowledge Base first. Follow the [3.9 upgrade guide](docs/QUALIFICATION_3_9.md#upgrading-and-rolling-back) or see the procedure for [3.5.0 to 3.6.0](docs/QUALIFICATION_3_6.md#upgrading-and-rolling-back) or the [earlier 3.1.0 to 3.5.0 upgrade](docs/QUALIFICATION_3_5.md#upgrading-and-rolling-back).

## ⚙️ First-Time Configuration

1. Open the startup URL shown in the console (default `http://127.0.0.1:8003/?ui=4`). Choose **Set Up Connections** on the welcome screen or open **Settings**. A configured MCP connection skips the introduction. To revisit it, choose **Settings → Appearance → Show Welcome Screen**.
2. On **Settings > Connections**:
   - **Add MCP Server**: the MCP URL (for example `https://<splunk-host>:8089/services/mcp`), token, SSL verification, and an optional CA bundle file. Select **Test Connection**, then save
   - **Add AI Model**: provider, API key, endpoint URL (when required), and model. Select **Fetch Models** for a ranked list with a recommendation, then **Test Connection & Auto-Configure**, then save
3. Saved connections apply right away. You can keep several saved MCP configurations and AI model connections and switch between them
4. Optional: turn on sign-in, OIDC, and external access on **Settings > Users** and **Settings > Security**, and pick a theme on **Settings > Appearance**
5. Run discovery from the **Discovery** tab

If a test or save fails, open **Settings > Troubleshoot** (see [Troubleshooting](#-troubleshooting)).

### AI Model Notes

- Providers: `openai`, `azure`, `anthropic`, `gemini`, `ollama`, `custom` (any OpenAI-compatible endpoint, such as vLLM or LM Studio)
- Endpoint URL required for: `azure`, `custom`
- Endpoint URL optional override for: `anthropic`, `gemini`, `ollama` (defaults to the local Ollama port)
- For `custom`, you can use a base URL (for example `http://host:port/v1`); the app tries the common completion paths
- **Auto-tune** (on by default) sets the output length, temperature, context window, request timeout, and reasoning effort from the model's profile. You can override each value
- **Test Connection & Auto-Configure** runs a connectivity probe and a generation test with the tuned settings, and recommends settings for the model
- **Fetch Models** and **Test Connection** use the active model's saved API key when the key field is blank, so you don't need to paste the key again to refresh the list
- OpenAI GPT-6 (Astra, Sol, Terra, Luna) and GPT-5.6 models have built-in profiles with their real context and output limits. GPT-5 and newer models run as reasoning models through the Responses API, without a temperature setting. A newer GPT generation than the app knows about uses the closest GPT-6 profile, and the model profile says so
- AI model requests trust Python's system certificate store plus the bundled public CAs (certifi), and certificate verification is always on. If your network inspects HTTPS with a CA that neither list has, set `SSL_CERT_FILE` to an IT-provided PEM bundle before starting the app (see [AI provider certificate errors](#ai-provider-certificate-errors))

## 🧠 Workspace Overview

The header holds the connection status, Chat, sign-in, and Settings. Each tab keeps its own actions, and the theme choice lives in Settings > Appearance.

- **Overview**: Discovery status, key numbers, the top three next steps, what changed in your Splunk data, the runbook, and report packages
- **Findings**: The full next-step lists for admins, analysts, and executives, the environment profile, key evidence, and patterns
- **Investigate** lets you [review potential impact](docs/INVESTIGATE.md#review-potential-impact), follow references through macros and saved searches, and identify gaps in the latest report.
- **Discovery**: Run discovery, follow each stage, and open saved reports and summaries
- **Knowledge Base**: Library health (how well public Splunk references, Splunkbase, and versioned docs cover your environment, with gaps to fix), searchable Splunk documentation for your versions and installed apps, managed knowledge assets, the SPL Library, reusable query evidence, and context previews
- **Capabilities**: Optional add-ons for the knowledge base, exports, charts, Splunk search links, and Splunk dashboards. Each can be installed, turned on or off, tested, and removed (by admins when sign-in is on)
- **Capability tabs** can extend the workspace. The optional [M-26-14 Evidence Advisor](docs/M-26-14/README.md) offers eight investigations with [Companion completion receipts](discovery-companion/README.md#development-build-for-discovery-4), separate Splunk Web calculations, supporting records and remediation guidance.
- **Chat and Summary**: Investigation chat, which opens as a Chat tab or in a window, plus the runbook and summary views when you need more detail

## 💬 Chat, Goals, and Chat Settings

Open a [live SPL card](docs/INVESTIGATE.md#run-an-spl-card) to check the connection and time range. **Run now** flips the card to a result. **Replay original window** uses the recorded times when available. Switch views, inspect the table or expand the card without running the search again. **Show SPL** returns to the query.

On a [bucket size card](docs/INVESTIGATE.md#which-index-is-largest), **Run now** sums storage for buckets overlapping the selected window. Use **Check total index sizes** to rank the indexes visible to your connection by their current stored size.

Chat helps you understand what Splunk collected, who uses the data, where coverage is uncertain, and what to check next. Choose a **Source** above the message box when saved runs are available.

- **Latest + live** uses current workspace context, the latest discovery, optional Knowledge Base evidence and authorized MCP searches. Use this mode for current conditions, goals and dashboard planning.
- **Saved discovery** lets you pick a date and time, or choose **Ask in Chat** beside a run in the Report Library. Ask “What was the readiness score and how many indexes were recorded?” Open **Report evidence** to check the numbered excerpts and **Open report** to read the original blueprint. A missing report requires a new selection.
- **Compare with** appears after you select a saved run on a connection with at least two reports. Pick a second run and select **Compare runs**, or ask “Which indexes changed activity?” Chat labels the earlier report **[1]** and the later report **[2]** in either selection order. Use **Open earlier** and **Open later** to inspect the originals. **No comparison** keeps the first selection.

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

- **Layout**: chat opens as a Chat tab. On wide screens, a side column next to the conversation holds the goal and **In this chat**. The window button in the chat header shows chat in a window instead, and the app remembers your choice
- **Answers**: replies are formatted with headings, lists, tables, and code. The search that ran, the steps taken, charts, and evidence sit behind buttons under each reply, and a suggested next action runs as soon as you select it. Each reply has **Copy**, the download button in the chat header saves the whole chat as Markdown, and **Stop** ends an answer early
- **In this chat**: lists each question with the search it ran. Jump back to an answer, open its search or chart, copy the search, or open it in Splunk. **Data searched** shows the indexes, sourcetypes, and hosts the answers searched; select one to add it to your message
- **Goals**: type what you want to find out and select **Set goal**. The AI model breaks the goal into 3 to 6 questions that settle it and suggests the first questions to ask. **Start on this goal** sends a first message that runs the first search
- **Progress**: after each answer, the app checks which tracked questions the answer settled (only answers backed by search evidence count), may add up to 2 new open questions, and refreshes the suggestions. The goal bar shows progress such as "1 of 4 answered" and opens a checklist you can tick by hand, with **Plan again** and **Check progress now**
- **Goal Library**: add, rename, rewrite, finish, and delete goals; edit the tracked questions; and open, rename, and delete the chats saved under each goal. Each recorded answer saves the chat under its goal
- **Chat Settings** (gear icon in the chat header): each setting starts as Auto, from the AI model's tuning, and becomes Custom when you change it. Custom values stay across restarts and are cleared when the AI model changes. **Reset all to Auto** clears them
- **Search the Knowledge Base**: when it is on, chat adds matching Knowledge Base passages and downloaded Splunk documentation, with links, to its answers

Goals and saved chats are kept per user when sign-in is on and in one shared library when it is off, under `output/chat_data/`.

![Chat answer with its search and next action, and In this chat listing the question, the search it ran, and the data searched](docs/screenshots/chat-conversation-current.png)

![Chat with a goal, its progress checklist, and the next questions for the goal in the side column](docs/screenshots/chat-goal-current.png)

![Goal Library with a goal, its tracked questions, and a saved chat](docs/screenshots/chat-goal-library-current.png)

![Chat Settings showing Auto values that come from the AI model's tuning](docs/screenshots/chat-settings-current.png)

## 🔭 What Changed

Overview lists what changed in your Splunk data. The app remembers the indexes, sourcetypes, and hosts it sees in each Splunk connection, from discovery runs, from the results of chat searches, and from an optional scheduled check, and notes each change:

- **New**: seen for the first time
- **Went quiet**: sent events before and has sent none for 24 hours (admins can change the threshold)
- **Back**: sending events again after it went quiet
- **Volume shift**: events in 24 hours rose or fell by more than half
- **Gone**: an index that discovery no longer lists

Select **Ask in Chat** on a change to start a focused question about it. Chat also knows what the app has seen, so it can suggest real indexes and mention what went quiet. Admins can select **Check Now**, and can turn on the scheduled check (off by default, every 6 hours when on), turn off learning from chat, change the quiet threshold, or clear the record under **Settings > Connections > Environment Memory**. Everyone who uses a connection shares its record. It keeps only names that Splunk returned, never your questions, and it is not added to the Knowledge Base.
## 🕶️ Incognito Mode

Incognito masks recognized names and addresses in requests to the AI model. Discovery can restore the names it replaced in the reply. Detected credentials stay hidden. Splunk still receives the real query, and Discovery can retain local history. Unrecognized names in free text can reach the model. Preview the masking rules before sharing sensitive material.

- **Turn it on** with **Incognito** in the top bar. Each user has their own choice when sign-in is on
- **Admins** can turn it on by default, require it while a cloud AI model is in use (the server enforces the lock), add terms to always or never replace, preview the result, and reset the stand-ins, on the Settings **Security** tab
- **What the AI saw** lets the person who asked review the masked requests. Very long records are shortened
- Discovery stops the request if the final check still detects a name that should be masked
- **Share with stand-ins**: download a chat or a text report with stand-ins in place of real names, even when incognito mode is off
- Chat, chat goals, discovery analysis, AI summaries, task verification, remediation, the M-26-14 AI Review, and infographics all use it. The stand-in mapping is encrypted and never leaves the server

See [docs/INCOGNITO_MODE.md](docs/INCOGNITO_MODE.md) for what is replaced, how requests are protected, and the limits.

## 📊 Splunk Dashboards

Discovery Tool and Constellation each run independently. Together, they can turn the investigation in your current chat or an open discovery report into a Splunk Dashboard Studio dashboard. The optional integration uses a Constellation build with dashboard tools registered in the Splunk environment's MCP Server. [Constellation repository](https://github.com/LeiterConsulting/constellation) · [Splunk MCP Server](https://splunkbase.splunk.com/app/7931)

- **Check availability in chat** with “Can you build dashboards here?” Discovery checks your current connection. If it cannot create a dashboard, it explains the Constellation option first, then offers SPL for individual Dashboard Studio panels. Accept the starter set with “Yes, please” or “Use index=main”. Review the searches before running them.
- **Ask for a plan** with “Turn these results into a dashboard” or select **Review dashboard plan** on a report. The app drafts a plan with the data source, time range, pages, and panels, and shows the Splunk connection and Splunk user it will use
- **Review first**. Use **Browse Splunk data** to choose a live index and sourcetype with that connection, or select **Edit Plan** for manual edits. **Create Dashboard** submits the plan and returns links to the dashboard and its Constellation draft after Splunk confirms creation
- **Check each Splunk connection** to see whether it offers the Constellation dashboard tools. When the tools are missing, Capabilities shows **Tools unavailable** for that connection and links to setup resources
- **Your own Splunk user**: with sign-in on, admins and analysts create dashboards only through their own assigned connection. Dashboards cannot be created while incognito mode is on, because Constellation sends the plan to its own AI model with the real names

See [docs/SPLUNK_DASHBOARDS.md](docs/SPLUNK_DASHBOARDS.md) for setup, results, and troubleshooting.
## Splunk workspaces

The header, Report Library, and Knowledge Base show the effective MCP connection. With sign-in enabled, an assigned connection takes precedence for that user. In **Settings > Connections**, **Load** switches to a saved connection immediately. **Save Settings** applies MCP edits to the loaded profile. When saving a new profile, select **Use this connection for my account after saving** to switch immediately. Discovery reports, environment observations, imported knowledge, saved SPL, and the current chat follow the workspace. Profiles on the same host have separate workspaces because their Splunk permissions can differ.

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

## 📸 Current Workspace Snapshots

### First-run splash and workspace shell

![Current Splunk Discovery Tool welcome screen and workspace](docs/screenshots/welcome-splash-current.png)

### Overview tab

![Overview tab showing discovery status, key numbers, and the top next steps](docs/screenshots/workspace-overview-current.png)

### Findings tab

![Findings tab showing next steps for each audience, the environment profile, and key evidence](docs/screenshots/workspace-findings-current.png)

### Discovery tab

![Discovery tab showing the run status, a formatted Insights brief with its SPL, and the report library](docs/screenshots/workspace-discovery-current.png)

## 📸 SPL Library Workflow

The SPL Library keeps reusable SPL in the managed context workspace so operators can save good queries from chat, inspect stored context, and reuse saved SPL without leaving the tool.

### Save a Query From Chat

![Save a chat-generated SPL query to the SPL Library](docs/screenshots/spl-library-save-from-chat.png)

### Browse the SPL Library

![SPL Library listing in the Knowledge Base tab](docs/screenshots/spl-library-listing.png)

### Inspect Stored Asset Detail

![SPL Library asset detail view with stored sections and chunk browser](docs/screenshots/spl-library-detail.png)

### Reuse Library Context in Chat

![Chat response showing SPL Library context and reusable SPL evidence](docs/screenshots/spl-library-chat-context.png)

## 🔐 Security

- New 4.0 installations start on loopback with sign-in off. Enable sign-in before shared use. Follow [startup and recovery](docs/DISCOVERY_4.md#startup-and-recovery) for network access.
- Optional local username/password sign-in with a password reset on first login
- OIDC sign-in with provider metadata, claim mapping, and local-user linking support
- Per-user MCP assignment plus admin-managed connection, user, and token controls
- Read-only external RAG REST API and inbound MCP access with scoped tokens and rate limiting
- Chat goals and saved chats are kept per user when sign-in is on
- Credentials encrypted at rest (`config.encrypted`, `.config.key`); no plaintext secrets are stored, and troubleshooting reports hide tokens and keys
- Configurable SSL verification and CA bundle support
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
src/frontend_legacy_template.html Source-of-truth frontend template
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
tools/build_frontend.mjs        Rebuild shipped frontend assets from src/frontend_legacy_template.html
tools/check_frontend_sync.py    Validate frontend bundle sync before release
tools/test_*_browser.mjs        Browser regression suites (Playwright)
tools/run_account_function_tests.mjs Account/auth regression entrypoint
.github/workflows/repo-validation.yml  GitHub Actions validation workflow for repo quality gates
output/                         Discovery reports, summaries, chat data, the knowledge library, and incognito files
```

## 📚 Documentation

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

From an activated virtual environment with the dev requirements (`pip install -r requirements-dev.txt`) and the Node packages (`npm ci`, then `npx playwright install chromium` once), the release checks are:

```bash
npm run build:frontend
python tools/check_frontend_sync.py
npm run test:browser
npm run test:settings-profiles-browser
npm run test:settings-troubleshoot-browser
npm run test:environment-memory-browser
npm run test:dashboards-browser
npm run test:workbench-browser
npm run test:examples-browser
npm run test:ui-contrast-browser
npm run test:auth-browser
npm run test:account-functions
python -m ruff check src tests
python -W error::SyntaxWarning -m compileall -q src tests
python -m unittest discover -v
```

See [GitHub Actions](.github/workflows/repo-validation.yml) for the Ubuntu and Windows checks. Install Chroma to include Knowledge Base integration tests. The [3.5.0 rollback test](docs/QUALIFICATION_3_6.md#repeat-the-isolated-upgrade-test) and [earlier 3.1.0 rollback test](docs/QUALIFICATION_3_5.md#repeat-the-version-check) also require their original Git tags.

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

The app moves to the next free port automatically, and the installer prints the address it uses. A copy of the app installed earlier in another folder keeps answering on its port with its own code, so a bookmark for `http://<host>:8003` reaches that copy, and restarting the new install doesn't change it. When the server is out of date, the Settings banner names its port and links to an up-to-date copy if one is running on a nearby port. The installers list the other copies with their process IDs and folders after starting, and with `--status` / `-Status`:

```text
⚠ Other programs are using the app's ports on this computer:
    port 8003: another copy of the app (PID 21079), started from /home/me/old-folder
  To run only this copy: kill 21079 && ./install.sh --restart
```

Run the printed command in the folder of the copy you want to keep, so that copy moves back to port 8003. On Windows the command uses `Stop-Process -Id <PID>; .\install.ps1 -Restart`.

### Windows script execution blocked

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

### MCP connection errors

- Run **Settings > Troubleshoot** with the URL and token
- For private certificate chains, turn on **Verify SSL Certificate** and enter the path of a `.pem` file on the app server in **CA Bundle File**, or turn verification off for a self-signed lab server

### AI provider certificate errors

**Fetch Models** or **Test Connection** fails with `CERTIFICATE_VERIFY_FAILED` (for example `unable to get local issuer certificate`):

- AI requests trust both Python's system certificate store and the bundled public CAs. In version 2.0.0 and earlier, **Fetch Models** and the **Test Connection** probe used only the bundled list, so update to version 2.0.1 or later and restart (`./install.sh --restart` or `.\install.ps1 -Restart`)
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

- The shipped UI is served from checked-in files under `src/static/`.
- After editing the frontend source template in `src/frontend_legacy_template.html`, rebuild and verify the shipped bundle:

```bash
npm run build:frontend
python tools/check_frontend_sync.py
```

- To run the deterministic browser regression for visualization previews, install the Chromium test browser once and run:

```bash
npx playwright install chromium
npm run test:browser
```

- To check the portable walkthrough, its links from the compiled app and the synthetic results offline, run `npm run test:examples-browser` and `python -m unittest tests.test_offline_examples`.

- To check saving, loading, testing, and deleting MCP configurations in Settings (including names with quotes, slashes, and `#`), and the Troubleshoot tab, run:

```bash
npm run test:settings-profiles-browser
npm run test:settings-troubleshoot-browser
```

- To check the What changed panel on Overview and the Environment Memory settings, run:

```bash
npm run test:environment-memory-browser
```

- To check Splunk Dashboards (the potential capability, the plan card, Create, results, incognito mode, and the Splunk Web addresses) against a stand-in MCP server, run:

```bash
npm run test:dashboards-browser
```

- To validate auth-enabled flows and the account-function matrix, run:

```bash
npm run test:auth-browser
npm run test:account-functions
```

## 🤝 Contributing

Contributions are welcome via pull requests. Repo validation is also mirrored in `.github/workflows/repo-validation.yml`, which runs the documented frontend build, sync, browser regression, auth/account checks, lint, compile, and unittest gates on GitHub-hosted runners.

## 📄 License

MIT. See [LICENSE](LICENSE).
