// node tools/test_four_privacy.mjs. Never accepts an existing server or runtime.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {randomUUID} from 'node:crypto';
import {mkdir, mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {chromium} from 'playwright';
import {buildOperatorFixtureBlueprint} from './browser_fixtures.mjs';

const src = fileURLToPath(new URL('../src/', import.meta.url));
const home = await mkdtemp(path.join(tmpdir(), 'discovery-four-privacy-'));
const python = process.env.ACCOUNT_FUNCTION_TEST_PYTHON || process.env.VISUALIZATION_BROWSER_TEST_PYTHON
    || process.env.FRONTEND_BUILD_PYTHON || 'python';
const env = {HOME:home, USERPROFILE:home, PYTHONDONTWRITEBYTECODE:'1', PYTHONUTF8:'1'};
for (const key of ['PATH','SYSTEMROOT','WINDIR','TEMP','TMP','TMPDIR']) {
    if (process.env[key]) env[key] = process.env[key];
}

// Have Uvicorn claim the port itself. No port search, saved configuration or
// service credentials. The app serves the built frontend from the checkout.
const server = spawn(python, ['-m','uvicorn','web_app:app','--app-dir',src,
    '--host','127.0.0.1','--port','0','--no-access-log','--no-use-colors'],
    {cwd:home, env, stdio:['ignore','ignore','pipe']});
const stopped = new Promise(resolve => server.once('close', resolve));
async function ready() {
    let timer;
    try {
        return await new Promise((resolve, reject) => {
            timer = setTimeout(() => reject(Error('Timed out starting the disposable app')), 45000);
            server.once('error', reject);
            server.once('exit', code => reject(Error('Disposable app exited during startup: '+code)));
            let log = '';
            server.stderr.on('data', chunk => {
                log = (log + chunk.toString()).slice(-2000);
                const match = log.match(/Uvicorn running on (http:\/\/127\.0\.0\.1:\d+) /);
                if (match) resolve(match[1]);
            });
        });
    } finally { clearTimeout(timer); }
}

const user = 'shift-reader';
const problems = [];
let browser;
async function context(baseURL) {
    const ctx = await browser.newContext({baseURL, serviceWorkers:'block', viewport:{width:1440,height:960}});
    ctx.setDefaultTimeout(15000);
    ctx.on('page', page => page.on('pageerror', error => problems.push(error.name)));
    await ctx.route('**/*', route => {
        if (new URL(route.request().url()).origin === baseURL) return route.continue();
        problems.push('Off-origin request');
        return route.abort();
    });
    return ctx;
}

async function request(ctx, method, url, data, expected = 200) {
    const response = await ctx.request.fetch(url, {method, data, maxRedirects:0});
    assert.equal(response.status(), expected, method+' '+url+' returned '+response.status());
    return response.json();
}

async function seed(admin, origin) {
    const files = [];
    for (const [name, stamp, host] of [
        ['North', '20261221_090000', 'orchardnorthnode'],
        ['South', '20261222_090000', 'orchardsouthnode'],
    ]) {
        // The names select separate workspaces. No Splunk server is involved.
        await request(admin, 'POST', '/api/mcp-configs', {
            name, url:origin+'/unused/'+name, token:randomUUID(), activate:true,
        });
        const info = await request(admin, 'GET', '/connection-info');
        assert.equal(info.mcp.profile_name, name);
        assert.equal(info.llm.configured, false);
        const key = info.workspace.scope_key;
        const folder = path.join(home, 'output', 'scopes', Buffer.from(key).toString('base64url'));
        await mkdir(folder, {recursive:true});
        const filename = 'v2_intelligence_blueprint_'+stamp+'.json';
        const created_at = '2026-12-'+stamp.slice(6,8)+'T09:00:00Z';
        const report = buildOperatorFixtureBlueprint(stamp, created_at);
        report.discovered_inventory = {hosts:[host]};
        report.finding_ledger[0].data.hosts = [host];
        report.note = '<em>'+name+' field</em>';
        await writeFile(path.join(folder, filename), JSON.stringify(report));
        files.push({name, host, filename, key, note:report.note, session:{
            ...info.workspace, timestamp:stamp, created_at, report_paths:[filename], overview:report.overview,
        }});
    }
    assert.notEqual(files[0].key, files[1].key);
    await writeFile(path.join(home, 'output', 'discovery_sessions.json'),
        JSON.stringify(files.map(file => file.session)));
    return files;
}

async function accountFor(page, username, role) {
    const label = {admin:'Administrator', analyst:'Analyst', viewer:'Viewer'}[role];
    const account = page.getByRole('button', {name:'Account menu for '+username, exact:true});
    await account.getByText(label, {exact:true}).waitFor();
    assert.equal(await account.locator('b').innerText(), username);
    assert((await account.getAttribute('title')).includes(role+' access'));
    return account;
}

async function reportEntry(page, file) {
    await accountFor(page, user, 'analyst');
    await page.locator('.d4-workspace').filter({hasText:file.name}).waitFor();
    // Account and privacy checks settle independently. Resolving privacy
    // changes the reader's scope and clears any earlier selection.
    await page.getByTestId('header-incognito').waitFor();
    const [catalog] = await Promise.all([
        page.waitForResponse('**/reports'),
        page.locator('.d4-rail').getByRole('button',{name:'Report Library',exact:true}).click(),
    ]);
    assert.equal(catalog.status(), 200, 'Report Library catalog request failed');
    const listed = (await catalog.json()).reports.find(report => report.name === file.filename);
    assert(listed, 'Assigned report missing from the browser catalog');
    // These fixtures have no collection receipt. The listing and the
    // actual file read must identify the same revision.
    assert.match(listed.catalog_tag, /^[a-f0-9]{64}$/);
    const row = page.locator('article[data-run="'+file.session.timestamp+'"]');
    return {button:row.getByRole('button',{name:'Read findings',exact:true}), tag:listed.catalog_tag};
}

async function openReport(page, file) {
    const {button,tag} = await reportEntry(page, file);
    const [response] = await Promise.all([
        page.waitForResponse('**/reports/'+file.filename),
        button.click(),
    ]);
    assert.equal(response.status(), 200, 'Read findings request failed');
    assert.equal((await response.json()).catalog_tag, tag, 'Report revision changed between listing and read');
    await page.getByTestId('report-viewer-title').waitFor();
    await page.getByRole('button',{name:'View full JSON',exact:true}).click();
    const raw = page.locator('.d4-record > pre');
    await raw.filter({hasText:file.host}).waitFor();
    assert((await raw.innerText()).includes(file.note), 'The literal report label must be visible');
    assert.equal(await raw.locator('em').count(), 0);
}

// Delay delivery of a real response that the server authorized before reassignment.
async function holdResponse(page, url, start) {
    let release, captured;
    const gate = new Promise(resolve => { release = resolve; });
    const ready = new Promise(resolve => { captured = resolve; });
    await page.route(url, async route => {
        const response = await route.fetch({timeout:15000});
        captured(response);
        await gate;
        await route.fulfill({response});
    }, {times:1});
    await start();
    let timeout;
    try {
        const response = await Promise.race([ready, new Promise((_, reject) => {
            timeout = setTimeout(() => reject(Error('Expected a pending response')), 15000);
        })]);
        assert.equal(response.status(), 200);
        return {response,release};
    } finally { clearTimeout(timeout); }
}

async function pendingReport(ctx, file) {
    const page = await ctx.newPage();
    await page.goto('/?ui=4');
    const url = '**/reports/'+file.filename;
    const {button,tag} = await reportEntry(page, file);
    const {response,release} = await holdResponse(page, url, () => button.click());
    assert.equal((await response.json()).catalog_tag, tag, 'Pending report revision differs from the listing');
    assert((await response.text()).includes(file.host));
    return async current => {
        await page.locator('.d4-workspace').filter({hasText:current.name}).waitFor();
        const delivered = page.waitForResponse(url);
        release();
        await (await delivered).finished();
        await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
        assert.equal(await page.getByTestId('report-viewer-title').count(), 0);
        assert(!(await page.locator('body').innerText()).includes(file.host));
        await page.close();
    };
}

async function askForBrief(page, file) {
    await page.getByRole('button',{name:'Ask about this run',exact:true}).click();
    await page.locator('#d4-chat.d4-pinned').waitFor();
    assert(await page.getByTestId('report-viewer-title').isVisible());
    assert.equal(await page.getByTestId('chat-report-source').inputValue(), file.session.timestamp);
    await page.getByLabel('Chat message input').fill('Give me an evidence brief');
    await page.getByRole('button',{name:'Send chat message',exact:true}).click();
}

async function exportedHost(page, file, privateMarker) {
    const [download] = await Promise.all([
        page.waitForEvent('download'),
        page.getByTestId('report-export-stand-ins').click(),
    ]);
    assert.equal(download.suggestedFilename(), file.filename.replace('.json','-stand-ins.json'));
    const content = await readFile(await download.path(), 'utf8');
    assert(!content.includes(file.host), 'Known fixture host remained in stand-in download');
    if (privateMarker) assert(!content.includes(privateMarker), 'Private finding entered stand-in download');
    const saved = JSON.parse(content);
    const alias = saved.discovered_inventory.hosts[0];
    assert.match(alias, /^host_\d+$/);
    assert.equal(saved.finding_ledger[0].data.hosts[0], alias);
    assert.equal(saved.overview.total_indexes, 12);
    return alias;
}

// Exercise requests from each tab separately. Old workspace requests conflict.
// Under the new workspace an earlier file is absent from the caller's catalog.
async function lostAccess(page, old, current) {
    const result = await page.evaluate(async ({old, current}) => {
        const read = async (path, key) => {
            const response = await fetch(path, {cache:'no-store', headers:{'X-Discovery-Workspace':key}});
            return [response.status, response.headers.get('X-Discovery-Workspace-Changed'),
                response.headers.get('Cache-Control')?.includes('no-store'), (await response.text()).includes(old.host)];
        };
        const calls = [];
        for (const prefix of ['/reports/', '/api/incognito/export/report/']) {
            calls.push(await read(prefix+old.filename, old.key), await read(prefix+old.filename, current));
        }
        return calls;
    }, {old, current});
    const denied = [[409,'1',true,false],[404,null,true,false]];
    assert.deepEqual(result, [...denied,...denied]);
}

async function transition(pages, old, current, label) {
    await Promise.all(pages.map(async page => {
        await lostAccess(page, old, current);
        // Wait for the app's normal connection poll. Do not refresh the page.
        await page.locator('.d4-workspace').filter({hasText:label}).waitFor();
        await page.getByTestId('report-viewer-title').waitFor({state:'detached'});
        const text = await page.locator('body').innerText();
        assert(!text.includes(old.host) && !text.includes(old.filename), 'Earlier report survived transition');
    }));
}

async function run(origin) {
    browser = await chromium.launch({headless:true});
    const admin = await context(origin);
    const [north,south] = await seed(admin, origin);
    const guest = await admin.newPage();
    await guest.goto('/?ui=4');
    await guest.locator('.d4-workspace').filter({hasText:south.name}).waitFor();
    const enabled = await request(admin, 'POST', '/api/config', {security:{auth_enabled:true, password_min_length:14}});
    assert.equal(enabled.sign_in_required, true);
    assert.equal(enabled.connection_info, null);
    await guest.locator('#login-form').waitFor();
    assert.equal(await guest.locator('.d4-workspace').count(), 0);
    await guest.close();
    console.log('Enabling sign-in retired the anonymous workspace and returned the open tab to sign-in.');
    const initial = {username:'admin', password:'password'};
    await request(admin, 'POST', '/api/auth/login', initial);
    const reset = randomUUID()+'Aa1!';
    await request(admin, 'POST', '/api/auth/reset-password', {
        current_password:initial.password, new_password:reset, confirm_password:reset,
    });
    const operator = await admin.newPage();
    await operator.goto('/?ui=4');
    const operatorAccount = await accountFor(operator, 'admin', 'admin');
    const password = randomUUID()+'Aa1!';
    const {user:reader} = await request(admin, 'POST', '/api/security/users', {
        username:user, password, role:'analyst', require_password_reset:false, mcp_config_name:north.name,
    });
    const change = async data => {
        const {user:updated} = await request(admin, 'PATCH', '/api/security/users/'+reader.id, data);
        for (const [key,value] of Object.entries(data)) assert.equal(updated[key], value);
    };
    const analyst = await context(origin);
    const first = await analyst.newPage();
    await first.goto('/?ui=4');
    await first.locator('#username').fill(user);
    await first.locator('#password').fill(password);
    await Promise.all([first.waitForURL(origin+'/'), first.getByRole('button',{name:'Sign In',exact:true}).click()]);
    const pages = [first, await analyst.newPage()];
    await Promise.all(pages.map(page => page.goto('/?ui=4')));
    const show = file => Promise.all(pages.map(page => openReport(page, file)));
    await show(north);
    const alias = await exportedHost(first, north);
    const toggle = first.locator('#d4-chat-toggle');
    const composer = first.getByLabel('Chat message input');
    await askForBrief(first, north);
    const citation = first.getByTestId('chat-report-citation');
    await citation.waitFor();
    assert.equal(await citation.getAttribute('title'), north.filename);
    await composer.fill('North draft stays here');
    console.log('North opened in both tabs. Literal JSON and masked download checked.');

    const finishPending = await pendingReport(analyst, north);
    const late = await holdResponse(pages[1], '**/chat/stream', () => askForBrief(pages[1],north));
    const reply = (await late.response.text()).split('\n').filter(line=>line.startsWith('data: '))
        .map(line=>JSON.parse(line.slice(6))).find(event=>event.type==='response');
    assert.equal(reply?.data?.report_source, north.filename);
    const aborted = pages[1].waitForEvent('requestfailed', req => req.url()===origin+'/chat/stream');
    await change({mcp_config_name:south.name});
    await transition(pages, north, south.key, south.name);
    await aborted;
    late.release();
    await finishPending(south);
    for (const page of pages) {
        const pin = page.locator('#d4-chat-toggle');
        assert.equal(await pin.getAttribute('aria-expanded'),'false');
        await pin.click();
        await page.getByTestId('chat-report-source').locator('option[value="'+south.session.timestamp+'"]').waitFor({state:'attached'});
        assert.equal(await page.getByLabel('Chat message input').inputValue(),'');
        assert.equal(await page.getByTestId('chat-report-source').inputValue(),'');
        assert.equal(await page.getByTestId('chat-report-citation').count(),0);
        assert.equal(await page.getByTestId('chat-reply-markdown').count(),0);
        assert(!(await page.locator('#d4-chat').innerText()).includes('Give me an evidence brief'));
    }
    await composer.fill('South analyst draft');
    console.log('North report, citations, drafts and pending Chat reply isolated from South in both tabs.');
    // A role transition need not change the server or the storage scope.
    for (const role of ['admin', 'analyst']) {
        await change({role});
        await Promise.all(pages.map(page => accountFor(page, user, role)));
        assert.equal(await toggle.getAttribute('aria-expanded'),'false');
        const {workspace} = await request(analyst, 'GET', '/connection-info');
        assert.equal(workspace.scope_key, south.key);
    }
    await request(analyst, 'GET', '/api/config', undefined, 403);
    console.log('Same-workspace role changes reached both tabs. Analyst access restored.');
    await show(south);
    console.log('Reassigned to South. Both tabs cleared North and rejected old reads and exports.');

    // Save a provisional finding in one tab and review an independent
    // handoff in the other. Neither operation should publish either draft.
    const second = pages[1];
    const handoff = first.getByTestId('reader-handoff');
    const marker = randomUUID();
    const privateMarker = randomUUID();
    let leaked = false;
    analyst.on('request', req => {
        const sent = [req.url(), req.postData(), JSON.stringify(req.headers())].join(' ');
        if (sent.includes(privateMarker) || sent.includes(marker)) leaked = true;
    });
    const provisional = (page, name) => page.getByTestId('provisional-finding').getByTestId('provisional-'+name);
    const blank = async page => {
        const toggle = page.getByTestId('provisional-toggle');
        assert.equal(await toggle.getAttribute('aria-expanded'), 'false');
        assert.equal(await page.getByTestId('provisional-finding').count(), 0);
        await toggle.click();
        assert.equal(await toggle.getAttribute('aria-expanded'), 'true');
        for (const name of ['decision','finding-input','unknown','next'])
            assert.equal(await provisional(page, name).inputValue(), '');
        assert.equal(await provisional(page, 'text').count(), 0);
    };
    const saveFinding = async () => {
        await provisional(second, 'decision').selectOption('Use');
        await provisional(second, 'finding-input').fill('Private finding '+privateMarker);
        await provisional(second, 'cite').click();
        await provisional(second, 'save').click();
        await provisional(second, 'text').filter({hasText:privateMarker}).waitFor();
    };
    await blank(second);
    await saveFinding();
    await blank(first);
    assert.notEqual(await exportedHost(second, south, privateMarker), alias);
    await second.reload();
    await openReport(second, south);
    await blank(second);
    await saveFinding();
    await handoff.getByTestId('handoff-toggle').click();
    assert.equal(await handoff.getByTestId('handoff-finding').inputValue(), '');
    await handoff.getByTestId('handoff-decision').selectOption('Use');
    for (const [field,text] of [['finding',marker],['unknown','Unverified '+marker],['detail','Supporting '+marker]]) {
        const input=handoff.getByTestId('handoff-'+field);
        await input.fill(text);
        await handoff.getByTestId('handoff-cite').click();
        // The editor returns focus on the next animation frame. Finish that
        // interaction before moving the insertion cursor to another field.
        await handoff.locator('[data-testid="handoff-'+field+'"]:focus').waitFor();
        assert.match(await input.inputValue(),/\[[A-Z]+\d+\]/);
    }
    await handoff.getByTestId('handoff-review').click();
    const errors=handoff.getByTestId('handoff-errors');
    if(await errors.count()) throw Error('Unexpected handoff validation: '+await errors.innerText());
    assert.equal(await handoff.getByTestId('handoff-reconfirm').count(),0,'unexpected handoff scope change');
    await handoff.getByTestId('checkpoint-detail').waitFor();
    await handoff.getByTestId('handoff-text').filter({hasText:'Still unknown — Unverified '+marker}).waitFor();
    await handoff.getByTestId('handoff-text').filter({hasText:marker}).waitFor();
    for(const page of pages) {
        assert(!await page.evaluate(ids=>{
            const shared=JSON.stringify([localStorage,sessionStorage,history.state,location.href]);
            return ids.some(id=>shared.includes(id));
        },[marker,privateMarker]));
    }
    assert(!(await first.locator('body').innerText()).includes(privateMarker));
    assert(!(await second.locator('body').innerText()).includes(marker));
    await provisional(second, 'text').filter({hasText:privateMarker}).waitFor();
    assert.equal(await pages[1].getByTestId('handoff-toggle').getAttribute('aria-expanded'),'false');
    await change({role:'viewer'});
    const info = await request(analyst, 'GET', '/connection-info');
    assert.equal(info.mcp.configured, false);
    await transition(pages, south, info.workspace.scope_key, 'No MCP connection');
    await Promise.all(pages.map(page => accountFor(page, user, 'viewer')));
    for(const page of pages) assert.equal(await page.getByTestId('provisional-finding').count(),0);
    assert.deepEqual((await request(analyst, 'GET', '/reports')).reports, []);
    assert.equal((await request(analyst, 'GET', '/api/auth/status')).user.role, 'viewer');
    console.log('Viewer retained sign-in with no MCP connection or previous report in either tab.');

    // Reopen confidential content before disabling so the final check cannot
    // pass simply because the viewer already had an empty workspace.
    await change({role:'analyst'});
    await show(south);
    await blank(second);
    assert.equal(await handoff.getByTestId('handoff-toggle').getAttribute('aria-expanded'),'false');
    await handoff.getByTestId('handoff-toggle').click();
    assert.equal(await handoff.getByTestId('handoff-finding').inputValue(),'');
    assert.equal(await handoff.getByTestId('handoff-unknown').inputValue(),'');
    assert.equal(await handoff.getByTestId('handoff-detail').inputValue(),'');
    assert.equal(await handoff.getByTestId('handoff-decision').inputValue(),'');
    assert.equal(leaked, false, 'A private finding or handoff entered a request');
    console.log('Provisional finding cleared on reload. Both drafts isolated by tab and cleared after reassignment.');
    await change({is_enabled:false});
    assert.equal((await request(analyst, 'GET', '/api/auth/status')).authenticated, false);
    await request(analyst, 'GET', '/api/incognito/export/report/'+south.filename, undefined, 401);
    const blocked = await analyst.request.get('/reports/'+south.filename, {maxRedirects:0});
    assert([303,401].includes(blocked.status()));
    if (blocked.status() === 303) assert.equal(blocked.headers().location, '/');
    assert(!(await blocked.text()).includes(south.host));
    console.log('Disabled account denied by server for both report and masked export.');
    const automatic = await Promise.all(pages.map(async page => {
        try {
            await page.locator('#login-form').waitFor();
            return !(await page.locator('body').innerText()).includes(south.host);
        } catch (error) {
            if (error.name !== 'TimeoutError') throw error;
            return false;
        }
    }));
    console.log('Automatic return to sign-in after disablement: '+automatic.filter(Boolean).length+'/2 tabs.');
    for (const page of pages) {
        await page.reload();
        await page.locator('#login-form').waitFor();
        assert(!(await page.locator('body').innerText()).includes(south.host));
    }
    assert.equal((await request(admin, 'GET', '/api/auth/status')).user.username, 'admin');
    await operatorAccount.click();
    await operator.getByRole('menu',{name:'Account',exact:true}).getByRole('menuitem',{name:'Sign out',exact:true}).click();
    await operator.locator('#login-form').waitFor();
    assert.equal((await request(admin, 'GET', '/api/auth/status')).authenticated, false);
    assert.deepEqual(problems, []);
    assert(automatic.every(Boolean), 'Disabled analyst tabs must clear the report and return to sign-in without a reload');
    console.log('4.0 privacy checks passed, including reload and independent admin sign-out.');
}

try {
    await run(await ready());
} finally {
    await browser?.close();
    if (server.exitCode === null && server.signalCode === null) server.kill('SIGTERM');
    const timeout = setTimeout(() => server.kill('SIGKILL'), 8000);
    await stopped;
    clearTimeout(timeout);
    await rm(home, {recursive:true, force:true, maxRetries:5});
}
