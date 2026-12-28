// Splunk Dashboards (Constellation): the Capabilities card, the chat plan card, Create, receipts, and the
// report viewer, against a fake Splunk MCP server that can offer or hide the Constellation tools.
import { spawn } from 'node:child_process';
import { access, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

import { chromium } from 'playwright';
import {testDashboardEditor} from './four_workflows.mjs';

import { buildOperatorFixtureBlueprint, OPERATOR_FIXTURE_CREATED_AT, OPERATOR_FIXTURE_TIMESTAMP } from './browser_fixtures.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const srcDir = path.join(repoRoot, 'src');

const SPLUNK_USER = 'analyst.contoso';
const MCP_TOKEN = 'contoso-fixture-token';
const REPORT_NAME = `v2_operator_runbook_${OPERATOR_FIXTURE_TIMESTAMP}.md`;
const EARLIER_RUN = '20260515_010203';
const EARLIER_BLUEPRINT = `v2_intelligence_blueprint_${EARLIER_RUN}.json`;
const REQUEST_ID_RE = /^[0-9]{8}T[0-9]{6}Z-[a-f0-9]{32}$/;

function assert(condition, message) {
    if (!condition) {
        throw new Error(message);
    }
}

async function pathExists(targetPath) {
    try {
        await access(targetPath);
        return true;
    } catch {
        return false;
    }
}

async function resolvePythonCommand() {
    const candidates = [
        process.env.DASHBOARDS_TEST_PYTHON,
        process.env.FRONTEND_BUILD_PYTHON,
        process.platform === 'win32'
            ? path.join(repoRoot, '.venv', 'Scripts', 'python.exe')
            : path.join(repoRoot, '.venv', 'bin', 'python'),
        'python',
    ].filter(Boolean);
    for (const candidate of candidates) {
        if (candidate === 'python' || await pathExists(candidate)) {
            return candidate;
        }
    }
    return 'python';
}

function findFreePort() {
    return new Promise((resolve, reject) => {
        const server = net.createServer();
        server.unref();
        server.on('error', reject);
        server.listen(0, '127.0.0.1', () => {
            const address = server.address();
            if (!address || typeof address === 'string') {
                server.close(() => reject(new Error('Failed to allocate a local TCP port.')));
                return;
            }
            const { port } = address;
            server.close((closeError) => (closeError ? reject(closeError) : resolve(port)));
        });
    });
}

function startServer(pythonCommand, port, cwd) {
    const logs = [];
    const child = spawn(
        pythonCommand,
        ['-m', 'uvicorn', 'web_app:app', '--app-dir', srcDir, '--host', '127.0.0.1', '--port', String(port), '--log-level', 'warning'],
        {
            cwd,
            env: { ...process.env, PYTHONUTF8: process.env.PYTHONUTF8 || '1' },
            stdio: ['ignore', 'pipe', 'pipe'],
        },
    );
    child.stdout.on('data', (chunk) => logs.push(chunk.toString()));
    child.stderr.on('data', (chunk) => logs.push(chunk.toString()));
    return { child, getLogs: () => logs.join('').trim() };
}

async function stopServer(serverHandle) {
    if (!serverHandle?.child || serverHandle.child.exitCode !== null) {
        return;
    }
    const { child } = serverHandle;
    await new Promise((resolve) => {
        child.once('exit', () => resolve());
        if (process.platform === 'win32') {
            const killer = spawn('taskkill', ['/pid', String(child.pid), '/t', '/f'], { stdio: 'ignore' });
            killer.once('exit', () => resolve());
            killer.once('error', () => {
                child.kill();
                resolve();
            });
            return;
        }
        child.kill('SIGTERM');
        setTimeout(() => {
            if (child.exitCode === null) {
                child.kill('SIGKILL');
            }
        }, 2000).unref();
    });
}

async function removeTempDir(targetPath, attempts = 6) {
    for (let attempt = 0; attempt < attempts; attempt += 1) {
        try {
            await rm(targetPath, { recursive: true, force: true });
            return;
        } catch (error) {
            const retry = ['EBUSY', 'EPERM', 'ENOTEMPTY'].includes(error?.code);
            if (!retry || attempt === attempts - 1) {
                throw error;
            }
            await delay(250 * (attempt + 1));
        }
    }
}

async function waitForServer(baseUrl, timeoutMs = 30000) {
    const deadline = Date.now() + timeoutMs;
    let lastError = null;
    while (Date.now() < deadline) {
        try {
            const response = await fetch(baseUrl, { redirect: 'manual' });
            if (response.ok) {
                return;
            }
            lastError = new Error(`Unexpected HTTP ${response.status}`);
        } catch (error) {
            lastError = error;
        }
        await delay(400);
    }
    throw new Error(`Timed out waiting for ${baseUrl}: ${lastError instanceof Error ? lastError.message : String(lastError)}`);
}

// A Splunk MCP Server stand-in. The Constellation tools are listed only once `offerConstellation` is set.
const SOURCE_INSPECTION_TOOL = 'constellation_inspect_dashboard_source';
function startFakeSplunkMcp(port) {
    const webBase = `https://127.0.0.1:${port}`;
    const state = { offerConstellation: false, authoringMode: 'authoring', statusProbeMode: false, calls: [], authorizations: new Set(), requests: {} };
    const schema = (names) => ({
        type: 'object',
        properties: Object.fromEntries(names.map((name) => [name, name === 'schema_version' ? { type: 'string', enum: ['1'] } : { type: 'string' }])),
        required: names,
    });
    const listTools = () => {
        const tools = ['splunk_run_query', 'splunk_get_info', 'splunk_get_indexes', 'splunk_get_user_info']
            .map((name) => ({
                name, description: `${name} fixture`,
                inputSchema: name === 'splunk_run_query' ? schema(['query', 'earliest_time', 'latest_time'])
                    : name === 'splunk_get_indexes' ? { type: 'object', properties: { count: { type: 'integer' } } }
                        : { type: 'object', properties: {} },
            }));
        if (state.offerConstellation) {
            tools.push({ name: 'constellation_create_dashboard', description: 'Create a dashboard', inputSchema: schema(['schema_version', 'request_id', 'expected_user', 'brief_json']) });
            tools.push({ name: 'constellation_get_creation_status', description: 'Creation status', inputSchema: schema(['schema_version', 'request_id', 'expected_user']) });
            tools.push({ name: SOURCE_INSPECTION_TOOL, description: 'Inspect a source', inputSchema: schema(['schema_version', 'expected_user', 'scope_json']) });
        }
        return tools;
    };
    // Splunk MCP Server wraps REST replies as {"results": [reply]} inside a text content item.
    const wrapped = (payload) => ({ content: [{ type: 'text', text: JSON.stringify({ results: [payload] }) }] });
    const server = createServer((request, response) => {
        state.authorizations.add(String(request.headers.authorization || ''));
        let body = '';
        request.on('data', (chunk) => { body += chunk; });
        request.on('end', () => {
            let message = {};
            try {
                message = JSON.parse(body || '{}');
            } catch {
                message = {};
            }
            const reply = (result) => {
                response.writeHead(200, { 'Content-Type': 'application/json' });
                response.end(JSON.stringify({ jsonrpc: '2.0', id: message.id ?? 1, result }));
            };
            if (message.method === 'tools/list') {
                reply({ tools: listTools() });
                return;
            }
            if (message.method !== 'tools/call') {
                reply({});
                return;
            }
            const name = message.params?.name;
            const args = message.params?.arguments || {};
            state.calls.push({ name, args });
            if (name === 'splunk_get_user_info') {
                reply(wrapped({ username: SPLUNK_USER, roles: ['user'] }));
                return;
            }
            if (name === 'splunk_get_indexes') {
                reply({ structuredContent: { results: [{ title: 'contoso_app' }, { title: 'contoso_web' }] } });
                return;
            }
            if (name === 'splunk_run_query' && args.query?.startsWith('| tstats count where index="contoso_web" by sourcetype')) {
                const sourcetype = args.earliest_time === '-7d' ? 'access_combined' : 'access_recent';
                reply({ structuredContent: { results: [{ sourcetype }] } });
                return;
            }
            if (name === SOURCE_INSPECTION_TOOL) {
                const { source, time_range } = JSON.parse(args.scope_json);
                const isOlderScope = source.index === 'contoso_web' && time_range.earliest === '-24h';
                const empty = source.index === 'contoso_app';
                const field = isOlderScope ? 'previous_scope_field' : 'status_code';
                const sendProfile = () => reply(wrapped({
                    schema_version: '1',
                    source: { ...source, language: 'spl', query: undefined },
                    time_range,
                    status: empty ? 'empty' : 'observed',
                    sample: { rows: empty ? 0 : 3, row_limit: 200,
                        grain: source.kind === 'spl' ? 'existing_search_output' : 'indexed_observations',
                        completion: empty || source.kind === 'spl' ? 'complete' : 'partial', reasons: empty || source.kind === 'spl' ? [] : ['resource_limit'] },
                    fields: empty ? [] : source.kind === 'spl' ? [
                        { name: 'label', present: 3, missing: 0, numeric: 0, multivalue: 0 },
                        { name: 'count', present: 3, missing: 0, numeric: 3, multivalue: 0 },
                    ] : [{ name: field, present: 3, missing: 0, numeric: 3, multivalue: 0 }],
                }));
                if (isOlderScope) {
                    setTimeout(sendProfile, 1800);
                } else {
                    sendProfile();
                }
                return;
            }
            if (name === 'constellation_create_dashboard') {
                const brief = JSON.parse(args.brief_json || '{}');
                state.requests[args.request_id] = { brief, statusCalls: 0, problem: state.nextCreateProblem };
                state.nextCreateProblem = null;
                reply(wrapped({ schema_version: '1', request_id: args.request_id, status: 'running', stage: 'authoring', poll_after_ms: 500 }));
                return;
            }
            if (name === 'constellation_get_creation_status') {
                const record = state.requests[args.request_id];
                if (!record || state.statusProbeMode) {
                    reply(wrapped({
                        schema_version: '1', request_id: args.request_id, status: 'not_found',
                        warnings: [], pilot: { mode: record ? 'probe' : state.authoringMode, identity_verified: true },
                    }));
                    return;
                }
                record.statusCalls += 1;
                if (record.problem) {
                    reply(wrapped({ schema_version: '1', request_id: args.request_id, warnings: [], ...record.problem }));
                    return;
                }
                if (record.statusCalls < 2) {
                    reply(wrapped({ schema_version: '1', request_id: args.request_id, status: 'running', stage: 'validating', poll_after_ms: 500 }));
                    return;
                }
                reply(wrapped({
                    schema_version: '1',
                    request_id: args.request_id,
                    status: 'created',
                    title: record.brief.title,
                    message: 'Saved as a private dashboard.',
                    dashboard_id: 'contoso_web_errors',
                    draft_id: 'draft_contoso_1',
                    view_url: `${webBase}/en-US/app/constellation/contoso_web_errors`,
                    edit_url: `${webBase}/en-US/app/constellation/workspace?draft=draft_contoso_1`,
                    warnings: [],
                }));
                return;
            }
            reply({ content: [{ type: 'text', text: JSON.stringify({ results: [] }) }] });
        });
    });
    return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, '127.0.0.1', () => resolve({ server, state, webBase }));
    });
}

async function seedOutput(outputDir, workspace) {
    const reportDir = path.join(outputDir, 'scopes', Buffer.from(workspace.scope_key).toString('base64url'));
    await mkdir(reportDir, { recursive: true });
    const blueprint = buildOperatorFixtureBlueprint(OPERATOR_FIXTURE_TIMESTAMP, OPERATOR_FIXTURE_CREATED_AT);
    const reports = {
        [`v2_intelligence_blueprint_${OPERATOR_FIXTURE_TIMESTAMP}.json`]: JSON.stringify(blueprint, null, 2),
        [REPORT_NAME]: '# Operator Runbook\n\n## Action Queue\n1. Validate authentication monitoring coverage (high)\n2. Track failed logins on the contoso web tier.\n',
    };
    for (const [name, content] of Object.entries(reports)) {
        await writeFile(path.join(reportDir, name), content, 'utf8');
    }
    const earlier = { readiness_score: 46, overview: { total_indexes: 7 } };
    await writeFile(path.join(reportDir, EARLIER_BLUEPRINT), JSON.stringify(earlier), 'utf8');
    await writeFile(path.join(outputDir, 'discovery_sessions.json'), JSON.stringify([{
        timestamp: OPERATOR_FIXTURE_TIMESTAMP,
        ...workspace,
        created_at: OPERATOR_FIXTURE_CREATED_AT,
        overview: blueprint.overview,
        report_paths: Object.keys(reports),
        readiness_score: blueprint.readiness_score,
        stats: { discovery_steps: 3, classification_groups: 1, recommendation_count: 1, suggested_use_case_count: 1 },
    }, {
        timestamp: EARLIER_RUN,
        ...workspace,
        created_at: '2026-05-15T01:02:03',
        report_paths: [EARLIER_BLUEPRINT],
        ...earlier,
    }], null, 2), 'utf8');
}

async function requestJson(baseUrl, route, options = {}) {
    const response = await fetch(new URL(route, baseUrl), {
        method: options.method || 'GET',
        headers: options.body ? { 'Content-Type': 'application/json' } : undefined,
        body: options.body ? JSON.stringify(options.body) : undefined,
    });
    const data = await response.json().catch(() => ({}));
    return { status: response.status, data };
}

async function dismissSplash(page) {
    const splash = page.locator('[data-testid="welcome-splash-modal"]');
    await splash.waitFor({ state: 'visible', timeout: 15000 }).catch(() => {});
    if (await splash.isVisible().catch(() => false)) {
        await splash.getByRole('button', { name: 'Get Started' }).click();
        await splash.waitFor({ state: 'hidden', timeout: 15000 });
    }
}

async function openCapabilities(page) {
    await page.locator('#workspace-tab-capabilities').click({ force: true });
    const card = page.locator('[data-testid="capability-card"][data-capability="splunk_dashboards"]');
    await card.waitFor({ state: 'visible', timeout: 30000 });
    return card;
}

async function waitForSupport(card, expected, timeoutMs = 20000) {
    const chip = card.getByTestId('dashboard-support-state');
    const deadline = Date.now() + timeoutMs;
    let current = '';
    while (Date.now() < deadline) {
        current = await chip.getAttribute('data-state').catch(() => '');
        if (current === expected) {
            return;
        }
        await delay(250);
    }
    throw new Error(`Expected the dashboard support state ${expected}, got ${current}.`);
}

async function runCapabilityAction(page, card, action) {
    const button = card.locator(`[data-capability-action="${action}"]`);
    await button.waitFor({ state: 'visible', timeout: 10000 });
    await button.click();
    await card.locator(`[data-capability-action="${action}"]`).waitFor({ state: 'detached', timeout: 15000 });
}

// Saves a screenshot of a key step when DASHBOARDS_TEST_SHOTS_DIR is set, for reviewing the cards by eye.
async function snap(page, name, locator = null) {
    const dir = process.env.DASHBOARDS_TEST_SHOTS_DIR;
    if (!dir) {
        return;
    }
    await mkdir(dir, { recursive: true });
    const target = path.join(dir, `${name}.png`);
    if (locator) {
        await locator.screenshot({ path: target }).catch(() => {});
        return;
    }
    await page.screenshot({ path: target, fullPage: true }).catch(() => {});
}

async function setIncognito(page, enabled) {
    await page.getByTestId('header-incognito').click();
    const popover = page.getByTestId('incognito-popover');
    await popover.waitFor({ state: 'visible', timeout: 5000 });
    const toggle = popover.getByTestId('incognito-switch');
    if ((await toggle.getAttribute('aria-checked')) !== String(enabled)) {
        await toggle.click();
        await popover.locator(`[data-testid="incognito-switch"][aria-checked="${enabled}"]`).waitFor({ timeout: 5000 });
    }
    await popover.getByRole('button', { name: 'Close incognito mode details' }).click();
    await popover.waitFor({ state: 'hidden', timeout: 5000 });
}

async function verifyHistoricalChat(page) {
    const source = page.getByTestId('chat-report-source');
    const composer = page.getByLabel('Chat message input');
    await composer.fill('Keep this unsent question');
    await page.getByTestId('connection-guide').click();
    await page.getByTestId('connection-guide-scope').waitFor({ state: 'visible', timeout: 20000 });
    assert((await composer.inputValue()) === 'Keep this unsent question', 'Checking tools must preserve the draft.');
    await composer.fill('');
    await source.selectOption(EARLIER_RUN);
    assert((await page.getByTestId('connection-guide').count()) === 0, 'A saved report must stay offline.');
    const historical = await sendChat(page, 'What was the readiness score and how many indexes were recorded?');
    const body = await historical.innerText();
    assert(body.includes('46/100') && body.includes('7 indexes') && !body.includes('78/100'), 'Only the chosen blueprint supplies facts.');
    const citation = page.getByTestId('chat-report-citation').last();
    assert(await citation.getAttribute('title') === EARLIER_BLUEPRINT, 'The answer should link to the earlier run.');
    const evidence = page.getByTestId('chat-reply-toggle-evidence').last();
    await evidence.click();
    const excerpts = await page.locator(`[id="${await evidence.getAttribute('aria-controls')}"]`).innerText();
    assert(excerpts.includes(EARLIER_BLUEPRINT) && !excerpts.includes(OPERATOR_FIXTURE_TIMESTAMP), 'Citations must match the selected run.');
    const reportHandoff = await sendChat(page, 'Create a dashboard of web errors');
    assert((await reportHandoff.innerText()).includes('Latest + live'), 'Report-only chat should explain how to leave the saved run.');
    const compare = page.getByTestId('chat-report-compare');
    assert(await compare.locator(`option[value="${EARLIER_RUN}"]`).count() === 0, 'A run cannot be paired with itself.');
    await compare.selectOption(OPERATOR_FIXTURE_TIMESTAMP);
    const comparison = await sendChat(page, 'Compare these reports.');
    const comparisonText = await comparison.innerText();
    assert(comparisonText.includes('46 → 78') && comparisonText.includes('7 → 12'), 'Compare both saved inventories.');
    assert(comparisonText.includes('incomplete'), 'Missing activity evidence must stay unknown.');
    const links = page.getByTestId('chat-report-citation');
    assert(await links.last().getAttribute('title') === `v2_intelligence_blueprint_${OPERATOR_FIXTURE_TIMESTAMP}.json`);
    assert(await links.nth(-2).getAttribute('title') === EARLIER_BLUEPRINT);
    await page.getByRole('button', {name:'Verify index changes'}).last().click();
    const pair = page.getByTestId('activity-comparison');
    await pair.getByText('Index activity could not be verified in both reports').waitFor({timeout:8000});
    assert(await pair.getByTestId('pair-0').inputValue() === EARLIER_RUN, 'Keep the first source.');
    assert(await pair.getByTestId('pair-1').inputValue() === OPERATOR_FIXTURE_TIMESTAMP, 'Keep the second source.');
    await pair.getByText('How to verify the evidence').click();
    assert((await pair.innerText()).includes(EARLIER_BLUEPRINT));
    await pair.getByTestId('pair-0').selectOption('');
    assert(await pair.getByText('Open earlier report').count() === 0, 'Changing the selection drops prior results.');
    // Exercise the display of a reconciled legacy comparison after the incomplete live fixture.
    await page.route('**/api/discovery/compare/activity?*', route => route.fulfill({json:{
        sources:[EARLIER_RUN, OPERATOR_FIXTURE_TIMESTAMP].map((timestamp,i) => ({
            timestamp, file:`v2_intelligence_blueprint_${timestamp}.json`, untyped:true,
            coverage:(2-i) + ' of 2 active', complete:true
        })),
        context:'test-context', shared:{checked:2, active:[2,1], only:[0,0]},
        rows:[{name:'example', state:'events_earlier', earlier:42, later:null,
            records:[{recent_event_counts:{example:42}},{indexes_without_recent_events:['example']}]},
            {name:'web', state:'volume', earlier:8, later:4,
            records:[{recent_event_counts:{web:8}},{recent_event_counts:{web:4}}]}]
    }}), {times:1});
    await pair.getByTestId('pair-0').selectOption(EARLIER_RUN);
    await pair.getByText('New check only').first().waitFor();
    await pair.getByLabel('Find an index').fill('examp');
    await pair.getByLabel('Exact name').check();
    assert(await pair.getByRole('button', {name:'Verify example'}).count() === 0);
    await pair.getByLabel('Find an index').fill('example');
    await pair.getByRole('button', {name:'Verify example'}).click();
    assert((await pair.innerText()).includes('1 total · 0 up · 1 down · 0 unchanged'));
    assert(await pair.getByTestId('pair-records').evaluate(row => {
        const panel = row.closest('dialog');
        return row.getBoundingClientRect().top >= panel.querySelector('header').getBoundingClientRect().bottom - 1
            && row.getBoundingClientRect().top < panel.getBoundingClientRect().bottom;
    }), 'Expanded fields should be visible without another scroll.');
    assert(await pair.getByText('Replay both windows').count() === 0, 'Legacy windows cannot be replayed.');
    await page.route('**/api/discovery/compare/check', route => {
        const b = route.request().postDataJSON();
        assert(b.mode === 'current' && b.index === 'example' && b.context === 'test-context' && !b.query);
        return route.fulfill({json:{index:'example',query:'| tstats count as event_count where index=example',planned:1,
            searches:1,checks:[{side:'current',window:[100,86500],expected:null,observed:0,state:'current'}]}});
    }, {times:1});
    await pair.getByRole('button', {name:'Check last 24 hours'}).click();
    const live = await pair.getByTestId('followup-receipt').innerText();
    assert(live.includes('New observation') && live.includes('0 events') && live.includes('UTC'));
    assert((await pair.getByTestId('pair-records').innerText()).includes('zero unconfirmed'));
    const saved = await pair.getByTestId('pair-records').innerText();
    assert(saved.includes(EARLIER_BLUEPRINT) && saved.includes(OPERATOR_FIXTURE_TIMESTAMP));
    assert(saved.includes('42') && saved.includes('indexes_without_recent_events') && saved.includes('zero unconfirmed'));
    await pair.getByLabel('Find an index').fill('');
    await pair.getByLabel('Sort changes').selectOption('drop');
    assert((await pair.getByTestId('pair-rows').locator('tbody tr').first().innerText()).includes('-4 events'));
    assert(!(await pair.innerText()).includes('-42 events'), 'Missing counts have no numeric difference.');
    await pair.getByTestId('pair-1').selectOption('');
    assert(await pair.getByTestId('pair-records').count() === 0);
    await pair.getByRole('button', {name:'Close',exact:true}).click();
    await compare.selectOption('');
    assert(await source.inputValue() === EARLIER_RUN, 'Ending a comparison keeps the original selection.');
    await source.selectOption('');
}

async function sendChat(page, text) {
    const input = page.getByLabel('Chat message input');
    if (!(await input.isVisible().catch(() => false))) {
        await page.getByRole('button', { name: 'Open chat', exact: true }).click();
        await input.waitFor({ state: 'visible', timeout: 15000 });
    }
    const before = await page.getByTestId('chat-reply-markdown').count();
    await input.fill(text);
    await page.getByRole('button', { name: 'Send chat message' }).click();
    await page.waitForFunction(
        (count) => document.querySelectorAll('[data-testid="chat-reply-markdown"]').length > count,
        before,
        { timeout: 30000 },
    );
    return page.getByTestId('chat-reply-markdown').last();
}

async function main() {
    const pythonCommand = await resolvePythonCommand();
    const appPort = await findFreePort();
    const mcpPort = await findFreePort();
    const tempDir = await mkdtemp(path.join(os.tmpdir(), 'dt4sms-dashboards-'));
    const baseUrl = `http://127.0.0.1:${appPort}/`;
    const mcpUrl = `http://127.0.0.1:${mcpPort}/services/mcp`;
    const fakeMcp = await startFakeSplunkMcp(mcpPort);
    const serverHandle = startServer(pythonCommand, appPort, tempDir);
    let browser = null;
    let page = null;
    const pageErrors = [];

    try {
        await waitForServer(baseUrl);
        const saved = await requestJson(baseUrl, '/api/config', { method: 'POST', body: { mcp: { url: mcpUrl, token: MCP_TOKEN, verify_ssl: false } } });
        assert(saved.status === 200, `Saving the MCP connection failed with HTTP ${saved.status}: ${JSON.stringify(saved.data)}`);

        const connection = await requestJson(baseUrl, '/connection-info');
        await seedOutput(path.join(tempDir, 'output'), connection.data.workspace);

        const initial = await requestJson(baseUrl, '/api/dashboards/status?refresh=true');
        assert(initial.status === 200, `Dashboard status returned HTTP ${initial.status}.`);
        assert(initial.data.installed === false && initial.data.can_create === false, 'Splunk Dashboards starts not installed.');
        assert(initial.data.support?.state === 'potential', `Without the Constellation tools the connection is a potential one, got ${JSON.stringify(initial.data.support)}.`);

        browser = await chromium.launch({ headless: true });
        const context = await browser.newContext({ viewport: { width: 1440, height: 1100 } });
        page = await context.newPage();
        page.on('pageerror', (error) => pageErrors.push(String(error)));
        page.on('dialog', (dialog) => dialog.accept());

        await page.goto(baseUrl, { waitUntil: 'domcontentloaded' });
        await dismissSplash(page);

        // Potential capability: the card names what to install in Splunk, with links.
        let card = await openCapabilities(page);
        await waitForSupport(card, 'potential');
        const requirements = card.getByTestId('dashboard-requirements');
        await requirements.waitFor({ state: 'visible', timeout: 10000 });
        const hrefs = await requirements.locator('a').evaluateAll((links) => links.map((link) => link.getAttribute('href')));
        assert(hrefs.includes('https://github.com/LeiterConsulting/constellation/releases') && hrefs.includes('https://splunkbase.splunk.com/app/7931'),
            `The potential card should link to Constellation releases and Splunk MCP Server, got ${hrefs.join(', ')}.`);
        assert((await card.getByTestId('dashboard-support-message').innerText()).includes('does not offer the dashboard tools yet'), 'The card should say the tools are missing.');
        assert((await card.getByTestId('dashboard-support-message').innerText()).includes('MCP-enabled Constellation build'),
            'The card should explain that an existing Constellation installation may need an MCP-enabled build.');
        await snap(page, 'capability-potential', card);

        const summary = page.getByTestId('connection-dashboard-summary');
        const details = summary.getByRole('button', {name: 'Dashboard details'});
        const detailsPosition = () => details.evaluate(button => {
            const rect = button.getBoundingClientRect();
            const container = button.parentElement.getBoundingClientRect();
            return [rect.x - container.x, rect.y - container.y];
        });
        const beforeCheck = await detailsPosition();
        await runCapabilityAction(page, card, 'install');
        await runCapabilityAction(page, card, 'enable');
        await card.locator('[data-capability-action="disable"]').waitFor({ state: 'visible', timeout: 10000 });

        await card.locator('button.ui-link', { hasText: 'Check Again' }).first().click();
        await waitForSupport(card, 'potential');

        assert((await card.getByTestId('capability-health').innerText()).includes('Tools unavailable'),
            'A locally enabled package must reflect missing tools on the current connection.');
        assert((await summary.innerText()).includes('Ask Chat for panel SPL'), 'Show the panel SPL fallback at the top.');
        const afterCheck = await detailsPosition();
        assert(beforeCheck.every((value, i) => Math.abs(value - afterCheck[i]) < 1),
            'The Dashboard details target must stay put when the connection status changes.');
        assert(!/installed and ready/i.test(await card.innerText()),
            'The local health message must not contradict the connection badge.');
        await details.click();
        const unavailableDetail = page.getByRole('dialog', {name: 'Splunk Dashboards'});
        const statusText = await unavailableDetail.innerText();
        assert(statusText.includes('Tools unavailable') && !/installed and ready|available now/i.test(statusText),
            'The detail dialog must distinguish installation from authoring on this connection.');
        await unavailableDetail.getByRole('button', {name:'Close', exact:true}).first().click();

        // While the tools are missing, a chat request explains what to install instead of drafting a plan.
        let reply = await sendChat(page, 'Could I get a dashboard for index=web over the last hour?');
        const potentialReply = await reply.innerText();
        assert(potentialReply.includes('does not offer the dashboard tools yet'), `The chat reply should explain the missing tools, got: ${potentialReply}`);
        assert(await reply.locator('a[href="https://github.com/LeiterConsulting/constellation/releases"]').count() === 1, 'The chat reply should link to Constellation releases.');
        assert(await page.getByTestId('chat-dashboard').count() === 0, 'No plan card should appear while the tools are missing.');
        assert(potentialReply.includes('SPL for individual panels') && potentialReply.indexOf('Constellation') < potentialReply.indexOf('SPL for individual panels'));
        const starters = await sendChat(page, 'Yes, please');
        assert(((await starters.innerText()).match(/index=web earliest=-1h latest=now/g) || []).length === 4,
            'A quick acceptance should return four panel searches for the requested index and hour.');
        assert(!fakeMcp.state.calls.some((call) => call.name.startsWith('constellation_')), 'Missing tools should prevent the authoring check.');
        await verifyHistoricalChat(page);
        await page.getByRole('button', { name: 'Close chat' }).first().click();

        // Constellation is installed in Splunk: Check Again finds the tools.
        fakeMcp.state.offerConstellation = true;
        fakeMcp.state.authoringMode = 'probe';
        card = await openCapabilities(page);
        await card.locator('button.ui-link', { hasText: 'Check Again' }).first().click();
        await waitForSupport(card, 'available');
        await card.getByTestId('dashboard-blocked-reason').filter({ hasText: 'Constellation is in read-only probe mode.' }).waitFor();
        reply = await sendChat(page, 'Create a dashboard of web errors');
        assert((await reply.innerText()).includes('read-only probe mode'), 'Chat should explain why the tools cannot author.');
        assert(await page.getByTestId('chat-dashboard').count() === 0, 'Probe mode should stop before drafting a plan.');
        await page.getByRole('button', { name: 'Close chat' }).first().click();
        fakeMcp.state.authoringMode = 'authoring';
        await card.locator('button.ui-link', { hasText: 'Check Again' }).first().click();
        await card.getByTestId('dashboard-authoring-status').filter({ hasText: `Constellation authoring is enabled for Splunk user ${SPLUNK_USER}.` }).waitFor();

        // Admin view: each connection, with the guessed Splunk Web address and a check on what is typed.
        const settings = card.getByTestId('dashboard-connection-settings');
        await settings.locator('summary').click();
        const row = settings.getByTestId('dashboard-connection-row').first();
        await row.waitFor({ state: 'visible', timeout: 15000 });
        assert(await row.getByTestId('dashboard-connection-support').getAttribute('data-state') === 'available', 'The connection row should show the tools were found.');
        const addressInput = row.locator('input[type="url"]');
        assert(await addressInput.getAttribute('placeholder') === fakeMcp.webBase, `The guessed Splunk Web address should be ${fakeMcp.webBase}.`);
        await addressInput.fill('http://splunk.example.com:8000');
        await settings.getByTestId('dashboard-save-web-urls').click();
        await settings.getByTestId('dashboard-web-url-error').getByText('Enter an HTTPS Splunk Web address').waitFor({ timeout: 10000 });
        await snap(page, 'capability-available-settings', card);
        const savedAddress = async () => {
            const listed = await requestJson(baseUrl, '/api/capabilities/splunk_dashboards/connections');
            return listed.data.connections?.[0]?.splunk_web_url;
        };
        assert(await savedAddress() === '', 'A refused address must not be saved.');
        await addressInput.fill('https://splunk.example.com:8000');
        await settings.getByTestId('dashboard-save-web-urls').click();
        await settings.getByTestId('dashboard-web-url-notice').waitFor({ timeout: 10000 });
        assert(await savedAddress() === 'https://splunk.example.com:8000', 'A valid HTTPS address should be saved for the connection.');
        await addressInput.fill('');
        await settings.getByTestId('dashboard-save-web-urls').click();
        await settings.getByTestId('dashboard-web-url-notice').waitFor({ timeout: 10000 });
        assert(await savedAddress() === '', 'Clearing the address should go back to the guessed one.');

        // Chat: readiness can read status before the user approves the plan.
        reply = await sendChat(page, 'Create a dashboard of web errors');
        assert((await reply.innerText()).includes('sends the plan to Splunk only when you click Create'), 'The chat reply should introduce the plan.');
        const plan = page.getByTestId('chat-dashboard').last();
        await plan.waitFor({ state: 'visible', timeout: 15000 });
        assert((await plan.getByTestId('chat-dashboard-identity').innerText()).includes(`Splunk user ${SPLUNK_USER}`), 'The plan should name the Splunk user it is created as.');
        assert((await plan.getByTestId('chat-dashboard-title').innerText()) === 'Web errors', 'The starter plan title should come from the request.');
        assert(!fakeMcp.state.calls.some((call) => call.name === 'constellation_create_dashboard'), 'Drafting a plan may only check Constellation status.');
        const createButton = plan.getByTestId('chat-dashboard-create');
        if (await plan.getByTestId('chat-dashboard-problems').count()) {
            assert(await createButton.isDisabled(), 'Create should stay disabled while the plan has problems.');
        }
        await plan.getByTestId('chat-dashboard-browse-data').click();
        const picker = plan.locator('[data-testid$="-source-picker"]');
        await picker.getByRole('option', { name: 'contoso_web', exact: true }).waitFor({ state: 'attached' });
        const indexSearch = picker.getByLabel('Search indexes', { exact: true });
        await indexSearch.fill('WeB');
        assert(await picker.getByRole('option', { name: 'contoso_app' }).count() === 0);
        assert(await picker.getByLabel('Index', { exact: true }).inputValue() === '');
        const [oldScopeRequest] = await Promise.all([
            page.waitForRequest((request) => request.url().endsWith('/api/dashboards/inspect-source')),
            indexSearch.press('Enter'),
        ]);
        const oldScope = oldScopeRequest.postDataJSON().scope;
        assert(oldScope.source.index === 'contoso_web' && oldScope.time_range.earliest === '-24h',
            'Enter should inspect the matching index at the initial time range.');
        assert(await indexSearch.inputValue() === '', 'Selecting the index should clear the search.');
        await picker.getByRole('option', { name: 'access_recent', exact: true }).waitFor({ state: 'attached' });
        await picker.getByLabel('Time range', { exact: true }).selectOption('-7d');
        await picker.getByRole('option', { name: 'access_combined', exact: true }).waitFor({ state: 'attached' });
        assert(await picker.getByRole('option', { name: 'access_recent', exact: true }).count() === 0, 'A range change must clear the prior options.');
        await picker.getByLabel('Sourcetype', { exact: true }).selectOption('access_combined');
        const coverage = plan.getByTestId('chat-dashboard-coverage');
        await coverage.filter({ hasText: '3 sampled rows · indexed observations · Partial coverage' }).waitFor();
        await delay(1800);
        const inspectedFields = plan.getByTestId('chat-dashboard-sample-fields');
        assert((await inspectedFields.textContent()).includes('status_code'), 'The latest scope should expose observed field metadata.');
        assert(!(await inspectedFields.textContent()).includes('previous_scope_field'), 'The late response from the earlier time range must be ignored.');
        const panelRoute = '**/api/dashboards/suggest-panels';
        await page.route(panelRoute, (route) => route.fulfill({
            json: { pages: [{ name: 'Overview', panels: ['Status code distribution'] }] },
        }));
        await plan.getByRole('button', { name: 'Suggest panels', exact: true }).click();
        const suggested = plan.getByTestId('chat-dashboard-suggested-panels');
        await suggested.getByText('Status code distribution').waitFor();
        await suggested.getByRole('button', { name: 'Use suggested panels', exact: true }).click();
        await page.unroute(panelRoute);
        await plan.getByTestId('chat-dashboard-panel-outline').getByText('Status code distribution').waitFor();
        assert(!fakeMcp.state.calls.some((call) => call.name === 'constellation_create_dashboard'), 'Browsing data must only read from Splunk.');
        await snap(page, 'chat-plan-source-picker', plan);
        await plan.getByTestId('chat-dashboard-edit').click();
        const editor = plan.getByTestId('chat-dashboard-editor');
        assert(await editor.getByLabel('Index').inputValue() === 'contoso_web', 'The editor should keep the chosen index.');
        assert(await editor.getByLabel('Sourcetype (optional)').inputValue() === 'access_combined', 'The editor should keep the chosen sourcetype.');
        await editor.getByLabel('Sourcetype (optional)').fill('bad sourcetype');
        await plan.getByTestId('chat-dashboard-problems').getByText('Enter a single sourcetype').waitFor({ timeout: 5000 });
        assert(await createButton.isDisabled(), 'A bad sourcetype should keep Create disabled.');
        await editor.getByLabel('Sourcetype (optional)').fill('access_combined');
        await editor.getByLabel('Time range').selectOption('-7d');
        await editor.getByRole('textbox', { name: 'Panel 1 on page 1', exact: true }).fill('Server errors over time');
        assert(await plan.getByTestId('chat-dashboard-problems').count() === 0, 'A complete plan should have no problems.');
        await snap(page, 'chat-plan-editor', plan);
        await plan.getByTestId('chat-dashboard-edit').click();
        await snap(page, 'chat-plan-summary', plan);
        assert((await plan.getByTestId('chat-dashboard-summary').innerText()).includes('Last 7 days'), 'The summary should show the edited time range.');

        fakeMcp.state.statusProbeMode = true;
        await createButton.click();
        const receipt = page.getByTestId('chat-dashboard-receipt').last();
        await receipt.waitFor({ state: 'visible', timeout: 15000 });
        await receipt.getByText('Constellation is in probe mode. Check Status again when authoring is available.', { exact: true })
            .waitFor({ timeout: 15000 });
        assert(await receipt.getAttribute('data-status') === 'unconfirmed', 'A probe reply should leave the request unconfirmed.');
        assert(await receipt.getByTestId('chat-dashboard-retry').count() === 0, 'Probe mode should not offer a new create.');
        fakeMcp.state.statusProbeMode = false;
        await receipt.getByTestId('chat-dashboard-check-status').click();
        await page.waitForFunction(
            () => document.querySelector('[data-testid="chat-dashboard-receipt"]')?.getAttribute('data-status') === 'created',
            null,
            { timeout: 30000 },
        );
        assert((await receipt.getByTestId('chat-dashboard-receipt-status').innerText()).includes('Dashboard created'), 'The receipt should say the dashboard was created.');
        await snap(page, 'chat-receipt-created', receipt);
        const openLink = receipt.getByTestId('chat-dashboard-open-dashboard');
        assert(await openLink.getAttribute('href') === `${fakeMcp.webBase}/en-US/app/constellation/contoso_web_errors`, 'Open Dashboard should use the verified view link.');
        assert(await openLink.getAttribute('target') === '_blank' && (await openLink.getAttribute('rel')).includes('noopener'), 'Dashboard links should open in a new tab without an opener.');
        assert(await receipt.getByTestId('chat-dashboard-edit-constellation').getAttribute('href') === `${fakeMcp.webBase}/en-US/app/constellation/workspace?draft=draft_contoso_1`,
            'Edit in Constellation should use the verified draft link.');
        const handoff = receipt.getByTestId('dashboard-handoff');
        assert((await handoff.innerText()).includes('leaves the original dashboard unchanged'), 'The card should explain the independent Studio copy.');

        const creates = fakeMcp.state.calls.filter((call) => call.name === 'constellation_create_dashboard');
        assert(creates.length === 1, `Exactly one create call should reach Splunk, got ${creates.length}.`);
        const createArgs = creates[0].args;
        assert(createArgs.schema_version === '1' && createArgs.expected_user === SPLUNK_USER && REQUEST_ID_RE.test(createArgs.request_id),
            `Create arguments do not follow the contract: ${JSON.stringify({ ...createArgs, brief_json: '(omitted)' })}`);
        const sentBrief = JSON.parse(createArgs.brief_json);
        assert(!Object.hasOwn(sentBrief, 'profile') && !Object.hasOwn(sentBrief, 'sample'), 'Advisory inspection must stay out of Create.');
        assert(sentBrief.title === 'Web errors' && sentBrief.source?.index === 'contoso_web' && sentBrief.source?.sourcetype === 'access_combined'
            && sentBrief.time_range?.earliest === '-7d' && sentBrief.pages?.[0]?.panels?.[0] === 'Server errors over time',
            `The sent plan should match the edited card: ${createArgs.brief_json}`);
        assert(sentBrief.provenance?.kind === 'conversation', 'A chat plan should say it came from the conversation.');
        const statusCalls = fakeMcp.state.calls.filter((call) => call.name === 'constellation_get_creation_status');
        const receiptChecks = statusCalls.filter((call) => call.args.request_id === createArgs.request_id);
        assert(receiptChecks.length >= 2 && statusCalls.length > receiptChecks.length && statusCalls.every((call) => call.args.expected_user === SPLUNK_USER),
            'The same Splunk identity should be used for readiness and receipt checks.');
        assert(statusCalls.every((call) => !Object.hasOwn(call.args, 'brief_json')), 'Status checks must not send the dashboard plan.');
        assert([...fakeMcp.state.authorizations].every((value) => value === `Bearer ${MCP_TOKEN}`), 'Every MCP call should use the saved connection token.');

        // The card keeps its receipt after a reload.
        await page.reload({ waitUntil: 'domcontentloaded' });
        await dismissSplash(page);
        await page.getByRole('button', { name: 'Open chat', exact: true }).click();
        const restored = page.getByTestId('chat-dashboard-receipt').last();
        await restored.waitFor({ state: 'visible', timeout: 15000 });
        assert(await restored.getAttribute('data-status') === 'created', 'After a reload the card should still show the created dashboard.');
        assert(await restored.getByTestId('chat-dashboard-open-dashboard').count() === 1, 'After a reload Open Dashboard should still be there.');
        const restoredHandoff = restored.getByTestId('dashboard-handoff');
        await restoredHandoff.getByText('Trouble opening a link?').click();
        const savedRequest = fakeMcp.state.requests[createArgs.request_id];
        savedRequest.problem = {
            status: 'created', dashboard_id: 'contoso_web_errors',
            view_url: `${fakeMcp.webBase}/en-US/app/constellation/contoso_web_errors`,
        };
        await restoredHandoff.getByRole('button', { name: 'Refresh links' }).click();
        await restored.getByText(/did not return a usable draft link/).waitFor();
        assert(await restored.getByTestId('chat-dashboard-edit-constellation').count() === 0, 'A missing draft must lose its edit action.');
        assert(await restored.getByTestId('chat-dashboard-open-dashboard').count() === 1, 'The Studio view should remain available.');
        savedRequest.problem = null;
        await page.getByRole('button', { name: 'Close chat' }).first().click();

        // Capabilities lists the dashboard under recent dashboards.
        card = await openCapabilities(page);
        const recent = card.getByTestId('dashboard-recent');
        await recent.waitFor({ state: 'visible', timeout: 15000 });
        assert((await recent.innerText()).includes('Web errors'), 'Recent dashboards should list the new dashboard.');
        const recentHandoff = recent.getByTestId('dashboard-handoff').first();
        await recentHandoff.getByText('Trouble opening a link?').click();
        await recentHandoff.getByRole('button', { name: 'Refresh links' }).click();
        await recent.getByRole('link', { name: 'Edit in Constellation' }).waitFor();
        assert(fakeMcp.state.calls.filter(call => call.name === 'constellation_create_dashboard').length === 1,
            'Neither link refresh may send another Create.');
        const refreshCalls = fakeMcp.state.calls.filter(call => call.name === 'constellation_get_creation_status'
            && call.args.request_id === createArgs.request_id).slice(receiptChecks.length);
        assert(refreshCalls.length === 2 && refreshCalls.every(call => call.args.expected_user === SPLUNK_USER && !call.args.brief_json),
            'Refresh should send only Status under the original user and request.');
        await recentHandoff.getByText('Trouble opening a link?').click();
        await snap(page, 'capability-recent', card);

        // Report viewer: Create Dashboard drafts a plan from the report, and Cancel sends nothing.
        await page.locator('#workspace-tab-discovery').click({ force: true });
        const reportRow = page.getByTestId('discovery-report-row').filter({ hasText: REPORT_NAME }).first();
        await reportRow.waitFor({ state: 'visible', timeout: 30000 });
        await reportRow.click({ force: true });
        fakeMcp.state.authoringMode = 'fixture';
        await page.getByTestId('report-create-dashboard').click();
        await page.getByTestId('report-dashboard-error').filter({ hasText: 'Constellation is in fixture mode' }).waitFor();
        fakeMcp.state.authoringMode = 'authoring';
        await page.getByTestId('report-create-dashboard').click();
        const reportPlan = page.getByTestId('report-dashboard');
        await reportPlan.waitFor({ state: 'visible', timeout: 30000 });
        assert((await reportPlan.innerText()).includes(`Based on ${REPORT_NAME}`), 'A report plan should say which report it is based on.');
        const reportTitle = await reportPlan.getByTestId('report-dashboard-title').innerText();
        assert(reportTitle === 'Findings from the Operator Runbook report', `The starter plan title should name the report, got ${reportTitle}.`);
        await reportPlan.getByTestId('report-dashboard-browse-data').click();
        await reportPlan.getByRole('option', { name: 'contoso_web', exact: true }).waitFor({ state: 'attached' });
        await reportPlan.getByLabel('Index', { exact: true }).selectOption('contoso_app');
        await reportPlan.getByTestId('report-dashboard-coverage').filter({ hasText: 'No rows returned' }).waitFor();
        assert(!await reportPlan.getByTestId('report-dashboard-create').isDisabled(), 'Advisory coverage must not disable Create.');
        const callsBeforeCancel = fakeMcp.state.calls.filter((call) => call.name.startsWith('constellation_')).length;

        // Incognito mode on: the open plan says why it cannot be created, and the server refuses Create too.
        await setIncognito(page, true);
        await reportPlan.getByTestId('report-dashboard-incognito').waitFor({ state: 'visible', timeout: 5000 });
        assert(await reportPlan.getByTestId('report-dashboard-create').isDisabled(), 'Create should be disabled while incognito mode is on.');
        assert(await reportPlan.getByTestId('report-dashboard-browse-data').count() === 0, 'Incognito should hide live browsing.');
        assert(await reportPlan.getByTestId('report-dashboard-inspection').count() === 0, 'Incognito should hide source inspection.');
        await snap(page, 'report-plan-incognito', reportPlan);
        const incognitoCreate = await requestJson(baseUrl, '/api/dashboards/create', {
            method: 'POST',
            body: { proposal_id: 'contoso-proposal', binding_key: 'contoso-binding', brief: { title: 'Blocked' } },
        });
        assert(incognitoCreate.status === 409 && String(incognitoCreate.data.detail).includes('incognito mode is on'),
            `Create should be refused while incognito mode is on, got HTTP ${incognitoCreate.status}: ${JSON.stringify(incognitoCreate.data)}.`);
        const incognitoStatus = await requestJson(baseUrl, '/api/dashboards/status');
        assert(incognitoStatus.status === 200 && incognitoStatus.data.can_create === false, 'Status stays readable and reports that creation is blocked.');
        await setIncognito(page, false);
        await reportPlan.getByTestId('report-dashboard-incognito').waitFor({ state: 'detached', timeout: 5000 });
        await reportPlan.getByTestId('report-dashboard-cancel').click();
        await reportPlan.waitFor({ state: 'detached', timeout: 5000 });
        assert(fakeMcp.state.calls.filter((call) => call.name.startsWith('constellation_')).length === callsBeforeCancel, 'Cancel must not send anything to Splunk.');

        await page.getByTestId('report-create-dashboard').click();
        await reportPlan.getByTestId('report-dashboard-browse-data').click();
        await reportPlan.getByLabel('Index', { exact: true }).selectOption('contoso_web');
        await reportPlan.getByTestId('report-dashboard-coverage').filter({ hasText: 'Checking sample coverage' }).waitFor();
        fakeMcp.state.nextCreateProblem = { status: 'failed', code: 'validation_failed' };
        await reportPlan.getByTestId('report-dashboard-create').click();
        const reportReceipt = page.getByTestId('report-dashboard-receipt');
        await reportReceipt.getByTestId('report-dashboard-receipt-status').filter({ hasText: 'Review the dashboard plan' }).waitFor();
        const reportCreates = () => fakeMcp.state.calls.filter((call) =>
            call.name === 'constellation_create_dashboard' && call.args.request_id !== createArgs.request_id
        );
        assert(reportCreates().length === 1, 'Discovery must retain the failed report request without resending it.');
        await reportReceipt.getByRole('button', { name: 'Revise panels', exact: true }).click();
        await reportPlan.getByTestId('report-dashboard-repair-note').filter({ hasText: 'gave no specific reason' }).waitFor();
        await page.route(panelRoute, (route) => {
            const body = route.request().postDataJSON();
            assert(body.repair_request_id === reportCreates()[0].args.request_id, 'The repair must use the request that failed.');
            return route.fulfill({ json: { pages: [{ name: 'Overview', panels: ['Event count'] }] } });
        });
        await reportPlan.getByRole('button', { name: 'Suggest a fix', exact: true }).click();
        const repair = reportPlan.getByTestId('report-dashboard-suggested-panels');
        await repair.getByRole('button', { name: 'Use suggested panels', exact: true }).click();
        await page.unroute(panelRoute);
        assert(reportCreates().length === 1, 'Applying a repair must leave Create for user confirmation.');
        await reportPlan.getByTestId('report-dashboard-create').click();
        await reportReceipt.getByTestId('report-dashboard-receipt-status').filter({ hasText: 'Dashboard created' }).waitFor();
        await reportReceipt.getByTestId('dashboard-handoff').getByText(/leaves the original dashboard unchanged/).waitFor();
        const [failedReport, repairedReport] = reportCreates();
        assert(failedReport.args.request_id !== repairedReport.args.request_id, 'The repaired plan must use a fresh request ID.');
        const failedBrief = JSON.parse(failedReport.args.brief_json);
        const repairedBrief = JSON.parse(repairedReport.args.brief_json);
        assert(repairedBrief.source.index === failedBrief.source.index && repairedBrief.time_range.earliest === failedBrief.time_range.earliest
            && repairedBrief.pages[0].panels.length === 1, 'Repair should preserve the scope and use the reviewed panels.');

        // A plan keeps the exact inspected search through edits to its panel outline.
        await page.getByRole('button', { name: 'Open chat', exact: true }).click();
        const source = '| makeresults count=3  | streamstats count AS label | eval label="a  b".label | stats count BY label';
        await sendChat(page, `Create a dashboard from this search\n\n\`\`\`spl\n${source}\n\`\`\``);
        const splPlan = page.getByTestId('chat-dashboard').last();
        const splCreate = splPlan.getByTestId('chat-dashboard-create');
        const splOutline = splPlan.getByTestId('chat-dashboard-panel-outline');
        await splPlan.getByRole('button', { name: 'Inspect search', exact: true }).click();
        await splPlan.getByText('Inspected SPL', { exact: true }).waitFor();
        assert(await splPlan.getByTestId('chat-dashboard-source-query').textContent() === source, 'The plan should show the exact inspected SPL.');
        await splPlan.getByTestId('chat-dashboard-edit').click();
        const splEditor = splPlan.getByTestId('chat-dashboard-editor');
        await splEditor.getByRole('textbox', { name: 'Panel 1 on page 1', exact: true }).fill('Count by label');
        await splOutline.getByText('Count by label', { exact: true }).waitFor();
        await splEditor.getByLabel('Time range').selectOption('-1h');
        assert(await splCreate.isDisabled(), 'Changing the inspected range requires a new inspection.');
        await splPlan.getByRole('button', { name: 'Inspect search', exact: true }).click();
        await splPlan.getByTestId('chat-dashboard-coverage').filter({ hasText: 'search output' }).waitFor();
        await splPlan.getByText('Review four panels from inspected fields').click();
        await splPlan.getByRole('button', { name: 'Replace outline with these four panels' }).click();
        await splOutline.getByText(/Detail table of dimension/).waitFor();
        const [submissionRequest] = await Promise.all([
            page.waitForRequest((request) => request.url().endsWith('/api/dashboards/create')),
            splCreate.click(),
        ]);
        const splSubmission = submissionRequest.postDataJSON();
        assert(splSubmission.brief.pages[0].panels.length === 4, 'Inspected fields should yield four reviewed panels.');
        assert(splSubmission.inspected_scope?.source.query === source && splSubmission.brief.source.query === source
            && splSubmission.inspected_scope?.time_range.earliest === '-1h', 'Create should reuse the reviewed SPL and latest inspected range.');
        await page.getByTestId('chat-dashboard-receipt').last().getByText('Dashboard created', { exact: true }).waitFor();
        await page.getByRole('button', { name: 'Close chat' }).first().click();

        // Only grouped executed searches qualify. A single tile and a suggested query do not.
        const createsBeforeLeads = fakeMcp.state.calls.filter(c => c.name === 'constellation_create_dashboard').length;
        await page.evaluate(query => {
            const key = Object.keys(localStorage).find(k => k.startsWith('dt4sms_chat_state_v1'));
            const state = JSON.parse(localStorage.getItem(key));
            state.chatMessages = [1,2,3].map(n => ({
                type:'assistant', id:'sample-'+n, content:'Grouped operational results '+n,
                ...(n===2 ? {spl_in_text:query} : {spl_query:query, search_evidence:{
                    tool:'splunk_run_query', state:'returned', rows:n, bounds:{earliest_time:'-7d', latest_time:'now'},
                }}),
                visualization_spec:{chart_type:'bar',x_field:'label',y_field:'count',point_count:n,
                    points:['a','b','c'].slice(0,n).map((label,i)=>({label,value:i+1}))}
            }));
            localStorage.setItem(key,JSON.stringify(state));
        }, source);
        const reportDir = path.join(tempDir,'output','scopes',Buffer.from(connection.data.workspace.scope_key).toString('base64url'));
        await writeFile(path.join(reportDir,REPORT_NAME),'# Grouped counts\n\n```spl\n'+source+'\n```\n');
        await page.reload({ waitUntil: 'domcontentloaded' });
        await dismissSplash(page);
        await page.getByRole('button', { name: 'Open chat', exact: true }).click();
        const invite = page.getByTestId('chat-dashboard-opportunity');
        await invite.waitFor();
        assert(await invite.count()===1,'Offer one comparison with at least three plotted labels.');
        await invite.getByRole('button',{name:'Draft dashboard request'}).click();
        const draftInput = page.getByLabel('Chat message input');
        assert((await draftInput.inputValue()).includes('-7d to now'), 'Preserve the executed search window.');
        assert((await draftInput.inputValue()).includes(source),'The unsent draft should preserve the executed source.');
        await draftInput.fill('');
        await page.getByRole('button', { name: 'Close chat' }).first().click();
        await page.locator('#workspace-tab-discovery').click({ force: true });
        await page.getByTestId('discovery-report-row').filter({hasText:REPORT_NAME}).first().click({force:true});
        await page.getByTestId('report-dashboard-opportunity').getByRole('button').click();
        const opportunityPlan = page.getByTestId('report-dashboard');
        await opportunityPlan.waitFor();
        assert(await opportunityPlan.getByTestId('report-dashboard-source-query').textContent()===source,
            'The review should preserve the grouped report source.');
        assert(fakeMcp.state.calls.filter(c=>c.name==='constellation_create_dashboard').length===createsBeforeLeads,'Recommendations must not create dashboards.');
        await opportunityPlan.getByTestId('report-dashboard-cancel').click();

        await testDashboardEditor(browser,baseUrl,sendChat,source,REPORT_NAME,()=>
            fakeMcp.state.calls.filter(c=>c.name==='constellation_create_dashboard').length);

        // Turned off: chat answers as usual and Create Dashboard leaves the report viewer.
        card = await openCapabilities(page);
        await runCapabilityAction(page, card, 'disable');
        await page.locator('#workspace-tab-discovery').click({ force: true });
        await page.getByTestId('discovery-report-row').filter({ hasText: REPORT_NAME }).first().click({ force: true });
        await page.getByTestId('report-viewer-title').waitFor({ state: 'visible', timeout: 15000 });
        assert(await page.getByTestId('report-create-dashboard').count() === 0, 'Create Dashboard should be hidden while the capability is off.');
        const blocked = await requestJson(baseUrl, '/api/dashboards/propose', { method: 'POST', body: { report_name: REPORT_NAME } });
        assert(blocked.status === 409 && String(blocked.data.detail).includes('turned off'), `Proposing while off should be refused, got HTTP ${blocked.status}.`);

        assert(pageErrors.length === 0, `Page errors: ${pageErrors.join(' | ')}`);
        console.log(`Dashboards browser regression passed: chat and report coverage, reviewable panel suggestions, report failure and approved repair, probe-mode recovery with ${receiptChecks.length} receipt checks, links after reload, Incognito, and capability controls.`);
    } catch (error) {
        if (page && process.env.DASHBOARDS_TEST_SCREENSHOT) {
            await page.screenshot({ path: process.env.DASHBOARDS_TEST_SCREENSHOT, fullPage: true }).catch(() => {});
        }
        const logs = serverHandle.getLogs();
        if (logs) {
            console.error(logs.slice(-4000));
        }
        if (pageErrors.length) {
            console.error(`Page errors: ${pageErrors.join(' | ')}`);
        }
        throw error;
    } finally {
        if (browser) {
            await browser.close();
        }
        await stopServer(serverHandle);
        await new Promise((resolve) => fakeMcp.server.close(() => resolve()));
        await removeTempDir(tempDir);
    }
}

main().catch((error) => {
    console.error(error instanceof Error ? error.stack || error.message : String(error));
    process.exit(1);
});
