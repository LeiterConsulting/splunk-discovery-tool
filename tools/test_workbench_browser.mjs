// Full app with an isolated local workspace. No MCP server or AI provider is required.
import assert from 'node:assert/strict';
import {testModuleEditor} from './four_workflows.mjs';
import { spawn } from 'node:child_process';
import { mkdtemp, mkdir, readFile, writeFile, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { auditContrast } from './browser_contrast.mjs';
import { chromium } from 'playwright';

const root = fileURLToPath(new URL('../', import.meta.url));
const temp = await mkdtemp(path.join(tmpdir(),'discovery-workbench-'));
const listener = createServer();
await new Promise(resolve => listener.listen(0,'127.0.0.1',resolve));
const port = listener.address().port;
await new Promise(resolve => listener.close(resolve));
const url = 'http://127.0.0.1:' + port;
const server = spawn(process.env.FRONTEND_BUILD_PYTHON || 'python', [
    '-m','uvicorn','web_app:app','--app-dir',path.join(root,'src'),'--host','127.0.0.1','--port',String(port),'--log-level','warning'
],{cwd:temp,stdio:'inherit'});
let browser;
let page;
const shots = process.env.WORKBENCH_SCREENSHOTS;
const errors = [];
const shot = async name => {
    if (shots) await page.screenshot({path:path.join(shots,name+'.png'),fullPage:true});
};

// Stop startup between each response. The first usable Chat target must
// still open Chat after the account controls and privacy indicator appear.
async function checkStartup(resume) {
    const auth = '**/api/auth/status';
    const privacy = '**/api/incognito/status';
    const pending = page.getByTestId('workspace-checks');
    const chat = page.getByRole('button',{name:'Open chat',exact:true});
    const signOut = page.getByTestId('header-logout-button');
    const account = {auth_enabled:true,authenticated:true,user:{role:'analyst',username:'long-name-'.repeat(12)}};
    const position = async () => {
        const {box,viewport,content,hit} = await chat.evaluate(el => {
            const {x,y,width,height} = el.getBoundingClientRect();
            return {box:{x,y,width,height},viewport:innerWidth,content:document.documentElement.scrollWidth,
                hit:document.elementFromPoint(x+width/2,y+height/2)?.closest('button') === el};
        });
        assert(box.width >= 32);
        assert(content <= viewport, `Overview spans ${content}px at ${viewport}px`);
        assert(hit, `Chat center is covered at ${viewport}px`);
        return box;
    };
    for (const [width,privacyFirst] of [[1280,false],[390,true],[1024,true],[320,false],[768,false],[1536,true]]) {
        await page.setViewportSize({width,height:900});
        let sendAccount, sendPrivacy;
        const heldAuth = new Promise(resolve=>{sendAccount=resolve;});
        const heldPrivacy = new Promise(resolve=>{sendPrivacy=resolve;});
        const accountRoute = async route => {await heldAuth; await route.fulfill({json:account});};
        const privacyRoute = async route => {await heldPrivacy; await route.fulfill({json:{state:{active:false}}});};
        await page.route(auth,accountRoute);
        await page.route(privacy,privacyRoute);
        try {
            await page.reload({waitUntil:'domcontentloaded'});
            await pending.waitFor();
            assert.equal(await resume.count(),0);
            assert.equal(await signOut.count(),0);
            const first = await position();
            if (privacyFirst) {
                sendPrivacy();
                await page.getByTestId('header-incognito').waitFor();
            } else {
                sendAccount();
                await signOut.waitFor();
            }
            assert.deepEqual(await position(),first);
            assert(await pending.isVisible());
            assert.equal(await resume.count(),0);
            sendAccount();
            sendPrivacy();
            await resume.waitFor();
            await signOut.waitFor();
            assert.equal(await pending.count(),0);
            assert.deepEqual(await position(),first);
            // The partial report arrives independently of auth and privacy.
            // Check its actual cards even when they render after the header.
            const stats = page.getByTestId('overview-stats');
            await stats.getByText('Unavailable',{exact:true}).first().waitFor();
            const overflow = await stats.evaluate(grid => Array.from(grid.children)
                .filter(card => card.scrollWidth > card.clientWidth)
                .map(card => card.firstElementChild.textContent));
            assert.deepEqual(overflow,[],`Overview card overflow at ${width}px: ${overflow.join(', ')}`);
            assert.deepEqual(await position(),first);
            assert(await page.getByTestId('active-mcp-workspace').evaluate(el=>el.clientWidth>0));
            await shot('ready-'+width);
        } finally {
            sendAccount();
            sendPrivacy();
            await page.unroute(auth,accountRoute);
            await page.unroute(privacy,privacyRoute);
        }
    }
    await page.setViewportSize({width:1380,height:960});
    // A failed account request must not inherit standalone privileges.
    await page.route(auth,route=>route.fulfill({status:503,json:{}}),{times:1});
    await page.reload();
    const retry=page.getByRole('button',{name:'Retry account check'});
    await retry.waitFor();
    await page.getByTestId('header-incognito').waitFor();
    assert.equal(await resume.count(),0);
    await retry.click();
    await resume.waitFor();
    await page.route(auth,route=>route.fulfill({json:{...account,user:{...account.user,role:'viewer'}}}),{times:1});
    await page.reload();
    await signOut.waitFor();
    await page.getByTestId('header-incognito').waitFor();
    assert.equal(await resume.count(),0);
}

try {
    const sample = {
        generated_at:'2026-12-17T13:15:00Z',
        discovery_step_status:{'analytics:recent_metric_activity':{status:'ok'},'analytics:recent_index_activity':{status:'ok'},'knowledge_objects:views':{status:'ok'}},
        discovery_metrics:{metric_activity:{status:'measured',checked_indexes:2,active_indexes:1},freshness:{status:'measured',stale_indexes:['billing','silent'],empty_indexes:['new']}},
        discovered_inventory:{indexes:['unmeasured','perf','gauge'],index_types:{
            billing:'event',silent:'event',new:'event',auth:'event',large:'event',perf:'metric',gauge:'metric'}},
        finding_ledger:[
            {kind:'knowledge_object',data:{name:'Payments overview',app:'Commerce',ko_type:'views','eai:data':'<query>`payments`</query>'}},
            {kind:'knowledge_object',data:{name:'payments',app:'Commerce',ko_type:'macros',definition:'index=billing'}},
            {kind:'knowledge_object',data:{name:'Login rate',app:'Security',ko_type:'saved_searches',search:'index=auth'}},
            {kind:'knowledge_object',data:{name:'Payment alerts',app:'Commerce',ko_type:'saved_searches',disabled:'0',search:'index=billing',
                acl:{owner:'test_ops'},last_execution_at:'2026-12-17T13:00:00Z'}},
            {kind:'knowledge_object',data:{name:'Daily balances',app:'Commerce',ko_type:'saved_searches',disabled:'0',search:'`payments`'}},
            {kind:'knowledge_object',data:{name:'Old balances',app:'Commerce',ko_type:'saved_searches',disabled:'1',search:'index=silent'}},
            ...Array.from({length:107},(_,i)=>({kind:'knowledge_object',data:{
                name:'Archived '+String(i).padStart(3,'0'),app:'Commerce',ko_type:'saved_searches',disabled:'1',search:'index=large'}})),
            {kind:'knowledge_object',data:{name:'Tail view',app:'Commerce',ko_type:'views','eai:data':'<query>index=large</query>'}},
            {kind:'knowledge_object',data:{name:'Check me',app:'Commerce',ko_type:'saved_searches',disabled:'0',search:'index=large `missing`'}},
            {kind:'analytics',data:{analytics_id:'recent_metric_activity',data:{recent_metric_points:{perf:32,gauge:0}}}},
            {kind:'analytics',data:{analytics_id:'recent_index_activity',data:{recent_event_counts:{auth:352,large:12}}}},
        ]
    };
    // A report without the installation key is an incomplete restore.
    // Wait for first-run initialization before writing the synthetic fixture.
    const deadline = Date.now() + 45000;
    while (true) {
        if (server.exitCode !== null) throw Error('Discovery exited before startup');
        if (await fetch(url + '/connection-info').then(r => r.ok).catch(() => false)) break;
        if (Date.now() > deadline) throw Error('Discovery did not finish first-run setup');
        await delay(250);
    }
    await mkdir(path.join(temp,'output'),{recursive:true});
    const reportPath = path.join(temp,'output','v2_intelligence_blueprint_20261217_131500.json');
    await writeFile(reportPath,JSON.stringify(sample));
    browser = await chromium.launch({headless:true});
    page = await browser.newPage({viewport:{width:1380,height:960}});
    page.setDefaultTimeout(10000);
    page.on('pageerror',e=>errors.push(String(e)));
    page.on('dialog',d=>d.accept());
    const sent = [];
    const moduleCalls = [];
    page.on('request',r=>{if (/\/catalog\/(run|page|test)$/.test(r.url())) moduleCalls.push(r.url());});
    page.on('request', r=>{if(/\/(?:chat(?:\/stream)?|start-discovery|api\/dashboards\/create)$/.test(r.url())) sent.push(r.url());});
    const button = name => page.getByRole('button',{name,exact:true});
    const work = page.getByTestId('workbench');
    const open = async () => {
        await page.goto(url);
        const welcome = page.getByTestId('welcome-splash-modal');
        await welcome.waitFor({timeout:1800}).catch(()=>{});
        if(await welcome.isVisible()) await welcome.getByRole('button',{name:'Get Started'}).click();
        await page.getByTestId('workspace-tab-investigate').click();
        await work.getByLabel('Search environment indexes').waitFor();
    };
    // The demo server has no user. Give this browser an isolated navigation key.
    const connection = '**/connection-info';
    const originalWorkspace = 'workbench-test-user';
    const otherWorkspace = 'different-workspace';
    let storageKey = originalWorkspace;
    const withKey = async route => {
        const response = await route.fetch();
        const json = await response.json();
        json.workspace.storage_key = storageKey;
        json.mcp = {configured:true};
        json.status = 'partial';
        await route.fulfill({response,json});
    };
    await page.route(connection,withKey);
    await open();
    await work.getByText('Inferred · billing via payments').first().waitFor();
    const impact = work.getByTestId('impact-review');
    const impactRows = impact.getByTestId('impact-row');
    const impactSelect = (label,value) => impact.getByLabel(label,{exact:true}).selectOption(value);
    const environmentSearch = work.getByLabel('Search environment indexes');
    await environmentSearch.fill('ILL');
    assert.equal(await work.getByLabel('Index',{exact:true}).inputValue(),'');
    await button('Use billing').click();
    await work.getByText('Selected · billing').waitFor();
    assert.equal(await environmentSearch.inputValue(),'');
    await work.getByText('Potential impact on billing').waitFor();
    assert.match(await impact.getByTestId('impact-summary').innerText(),/3 potential consumers[\s\S]*1 direct · 2 via macro[\s\S]*2 enabled[\s\S]*1 state unknown[\s\S]*1 with owner recorded[\s\S]*1 with a dated run/);
    assert.equal(await impactRows.count(),3);
    await impactSelect('Reference path','macro');
    assert.equal(await impactRows.count(),2);
    await impactSelect('Enabled state','enabled');
    assert.equal(await impactRows.count(),1);
    await impact.getByText('Daily balances',{exact:true}).waitFor();
    await impact.getByText(/Macro “payments” \[State unknown\] → billing/).waitFor();
    await impactSelect('Available evidence','known');
    await impact.getByText('No matches for these filters.').waitFor();
    await impact.getByText('Reset list').click();
    await impactSelect('Available evidence','run');
    assert.equal(await impactRows.count(),1);
    await impact.getByText('Owner · test_ops').waitFor();
    await impact.getByText('Run evidence · 2026-12-17 13:00:00 UTC').waitFor();
    await impact.getByText('Supporting definitions · 1').click();
    await impact.getByText('payments',{exact:true}).waitFor();
    await work.getByLabel('Index',{exact:true}).selectOption('large');
    await impactSelect('Enabled state','disabled');
    assert.equal(await impactRows.count(),10);
    await impactSelect('Impact page','11');
    await impact.getByText('Showing 101–107 of 107').waitFor();
    assert.equal(await impactRows.count(),7);
    await impact.getByText('Previous',{exact:true}).click();
    await impact.getByText('Showing 91–100 of 107').waitFor();
    await impactSelect('Enabled state','enabled');
    await impact.getByText('Showing 1–1 of 1').waitFor();
    await impact.getByText(/Coverage gaps ·/).click();
    await impactSelect('Definition coverage','unresolved');
    await impact.getByText('Check me',{exact:true}).waitFor();
    await work.getByLabel('Index',{exact:true}).selectOption('billing');
    await impact.getByText('Consumers · 3').waitFor();
    await shot('impact-review');
    assert.equal(await environmentSearch.inputValue(),'');
    const resumeWork = page.getByTestId('resume-work');
    const resume = resumeWork.getByRole('button',{name:'Resume investigation'});
    const resumeChat = resumeWork.getByRole('button',{name:'Resume chat',exact:true});
    const savedFiltersKey = `dt-investigation:${originalWorkspace}`;
    const waitForFilters = (group,evidence) => page.waitForFunction(({key,group,evidence}) => {
        const saved = JSON.parse(sessionStorage.getItem(key));
        return saved?.index === 'billing' && saved.impact?.group === group && saved.impact.evidence === evidence;
    }, {key:savedFiltersKey,group,evidence});
    await impactSelect('Reference path','macro');
    await impactSelect('Enabled state','enabled');
    await impactSelect('Available evidence','unknown');
    await waitForFilters('consumers','unknown');
    await checkStartup(resume);
    // Both resume actions require completed account and privacy checks. Only
    // the other workspace has a chat, so a loading screen cannot pass isolation.
    await page.evaluate(scope => {
        localStorage.setItem(`dt4sms_chat_state_v1:${scope}`,JSON.stringify({
            chatMessages:[{type:'user',content:'Which indexes were checked?'}]
        }));
    },otherWorkspace);
    storageKey = otherWorkspace;
    await page.reload({waitUntil:'domcontentloaded'});
    await resumeChat.waitFor();
    assert.equal(await resume.count(),0);
    storageKey = originalWorkspace;
    await page.reload({waitUntil:'domcontentloaded'});
    await resume.waitFor();
    assert.equal(await resumeChat.count(),0);
    await resume.click();
    await work.getByText(/Restored filters in this tab/).waitFor();
    assert.equal(await work.getByLabel('Index',{exact:true}).inputValue(),'billing');
    for (const [key,value] of [['Reference path','macro'],['Enabled state','enabled'],['Available evidence','unknown']]) {
        assert.equal(await impact.getByLabel(key,{exact:true}).inputValue(),value);
    }
    await impact.getByText(/Coverage gaps ·/).click();
    await impactSelect('Definition coverage','unresolved');
    await waitForFilters('gaps','unresolved');
    await page.reload();
    await resume.click();
    await work.getByText(/Restored filters in this tab/).waitFor();
    assert.equal(await impact.getByLabel('Definition coverage').inputValue(),'unresolved');
    await impact.getByText('Consumers · 3').click();
    assert.equal(await impact.getByLabel('Reference path').inputValue(),'');
    // Change the actual report. A synthetic sessionStorage write can race
    // the effect that persists the user's last filter selection.
    await waitForFilters('consumers','');
    await writeFile(reportPath,JSON.stringify({...sample,generated_at:'2026-12-17T13:15:00.500Z'}));
    await page.reload();
    await resume.click();
    await work.getByText(/report or available filters changed/).waitFor();
    assert.equal(await work.getByLabel('Index',{exact:true}).inputValue(),'');
    assert.equal(await page.evaluate(key => sessionStorage.getItem(key),savedFiltersKey),null);
    await environmentSearch.fill('ILL');
    await environmentSearch.press('Enter');
    await waitForFilters('consumers','');
    await page.reload();
    await resume.click();
    await work.getByRole('button',{name:'Clear filters'}).click();
    assert.equal(await work.getByLabel('Index',{exact:true}).inputValue(),'');
    await page.waitForFunction(key => sessionStorage.getItem(key) === null,savedFiltersKey);
    await page.unroute(connection,withKey);
    await work.getByRole('button',{name:/silent · Quiet 1 reference · 0 enabled saved searches/}).waitFor();
    await work.getByRole('button',{name:/billing · Quiet 4 references · 2 enabled saved searches/}).click();
    await work.getByLabel(/Private note/).fill('Ask the billing team about the gap');
    await button('Save investigation').click();
    await work.getByText('Observation saved.').waitFor();
    await shot('investigation');
    await open();
    await work.getByLabel('Resume investigation').selectOption({index:1});
    await work.getByText('Ask the billing team about the gap').waitFor();
    await button('Add observation').click();
    await work.getByText('Observation saved.').waitFor();
    await button('Modules').click();
    const modules = page.getByTestId('module-panel');
    const runTarget = async (buttonText,expected) => {
        const action = button(buttonText);
        const label = action.locator('..').getByTestId('module-scope');
        assert(await label.isVisible());
        assert.equal(await label.locator('bdi').innerText(),expected);
        assert(await action.evaluate((el,name) => document.getElementById(el.getAttribute('aria-describedby'))
            ?.querySelector('bdi')?.textContent === name, expected));
    };
    const pinnedTarget = async (parent,name) => {
        const label = parent.getByRole('navigation',{name:'Result navigation'}).getByTestId('module-scope');
        assert.equal(await label.locator('bdi').innerText(),name);
        assert(await label.locator('bdi').evaluate(el => {
            const b = el.getBoundingClientRect();
            return b.top >= 0 && b.bottom <= innerHeight && el.contains(document.elementFromPoint(b.left + 3,b.top + 4));
        }), 'Pinned scope scrolled off the screen or is covered');
    };
    await modules.getByLabel('Module',{exact:true}).selectOption('index-impact');
    const indexSearch = modules.getByLabel('Search indexes',{exact:true});
    const scope = modules.getByLabel('Index',{exact:true});
    await indexSearch.fill('L');
    await indexSearch.press('Enter');
    assert.equal(await scope.inputValue(),'','An ambiguous fragment cannot choose a scope');
    assert(await button('Run module').isDisabled());
    await indexSearch.fill('  iLLi  ');
    assert.deepEqual(await scope.locator('option').allTextContents(),['Choose index','billing · quiet']);
    await indexSearch.press('Escape');
    assert.equal(await indexSearch.inputValue(),'');
    assert(await scope.locator('option').count()>3);
    await button('Use investigation filters').click();
    await runTarget('Run module','billing');
    await modules.getByText(/Saved evidence only · Up to 50 rows per page · 25 by default/).waitFor();
    assert.equal(moduleCalls.length,0);
    await button('Run module').click();
    const result = page.getByTestId('module-result');
    await result.getByText(/Review the latest quiet window/).waitFor();
    await modules.getByText('My recent module runs · 1').waitFor();
    await modules.getByText('Review workflow').click();
    assert.doesNotMatch(await modules.innerText(),/\$(?:inputs|steps)\./);
    await result.getByText(/Counts across all pages of Potential consumers/).waitFor();
    await modules.getByText('Review workflow').click();
    await indexSearch.fill('no-such-index');
    await indexSearch.press('Enter');
    await modules.getByText(/No matching indexes.*Still selected: billing/).waitFor();
    assert(await button('Run module').isDisabled());
    await result.getByText('Run finished',{exact:true}).waitFor();
    await runTarget('Run module','billing');
    assert.equal(await result.getByTestId('module-scope').locator('bdi').innerText(),'billing');
    assert.equal(await scope.inputValue(),'billing');
    assert(await result.isVisible());
    assert.equal(moduleCalls.length,1);
    await indexSearch.press('Escape');
    await shot('module');
    await modules.getByText('Author and manage local modules').click();
    await button('Copy selection into editor').click();
    const source = modules.getByLabel('Module JSON');
    const advanced = modules.getByText('Advanced · Edit module JSON');
    assert(await source.isHidden());
    const def = JSON.parse(await source.inputValue());
    const testScope = modules.getByLabel('Index for draft test',{exact:true});
    await testScope.waitFor();
    assert.equal(await testScope.inputValue(),'');
    assert(await button('Validate and test').isDisabled());
    const draftSearch = modules.getByLabel('Search draft indexes');
    await draftSearch.fill('BiLL');
    assert.equal(await indexSearch.inputValue(),'');
    await draftSearch.press('Enter');
    assert.equal(await testScope.inputValue(),'billing');
    assert.equal(await draftSearch.inputValue(),'');
    await draftSearch.fill('wrong target');
    assert(await button('Validate and test').isDisabled());
    assert(await button('Run module').isEnabled());
    await draftSearch.press('Escape');
    const control = name => modules.getByLabel(name,{exact:true});
    const valid = () => modules.getByText('Definition valid. Review the test inputs below.').waitFor();
    await control('Module name').fill('Consumer triage');
    await control('Module ID').fill('Invalid ID');
    await modules.getByRole('alert').filter({hasText:/metadata.id/}).waitFor();
    assert(await button('Download module').isDisabled());
    assert(await button('Validate and test').isDisabled());
    await control('Module ID').fill('consumer-triage');
    await control('Version').fill('2.');
    await modules.getByRole('alert').filter({hasText:/metadata.version/}).waitFor();
    await control('Version').pressSequentially('0.1');
    await control('Description').fill('Review possible consumers and unresolved evidence.');
    await control('Result 1 title').fill('');
    await modules.getByRole('alert').filter({hasText:/interface.0.title/}).waitFor();
    await control('Result 1 title').fill('Consumer totals');
    await control('Result 3 title').fill('Review all consumers');
    await control('Guidance').selectOption('dependency_scope');
    await control('Recommend a check').selectOption('unresolved');
    await control('Follow-up action').selectOption('none');
    await valid();
    await modules.getByText('Test draft · Consumer triage · 2.0.1',{exact:true}).waitFor();
    assert.equal(await testScope.inputValue(),'billing');
    await testScope.selectOption('large');
    assert.equal(await control('Index').inputValue(),'billing');
    await runTarget('Validate and test','large');
    await runTarget('Run module','billing');
    await button('Validate and test').click();
    const formResult = modules.locator('fieldset').getByTestId('module-result');
    await formResult.getByText('Consumer triage · 2.0.1',{exact:true}).waitFor();
    await formResult.getByText('Draft preview',{exact:true}).waitFor();
    await formResult.getByText('Consumer totals · Counted available matches',{exact:true}).waitFor();
    await formResult.getByText(/Counts across all pages of Review all consumers/).waitFor();
    await formResult.getByRole('heading',{name:'Review all consumers'}).waitFor();
    await formResult.getByText(/Inspect unresolved object definitions/).waitFor();
    await button('Publish reviewed version').waitFor();
    const fileDownload = page.waitForEvent('download');
    await button('Download module').click();
    const file = await fileDownload;
    assert.equal(file.suggestedFilename(),'consumer-triage-2.0.1.json');
    const exported = await readFile(await file.path());
    const portable = JSON.parse(exported.toString());
    assert.deepEqual(portable, {...def,metadata:{name:'Consumer triage',id:'consumer-triage',version:'2.0.1',
        description:'Review possible consumers and unresolved evidence.'},
        interface:def.interface.map((o,i)=>({...o,title:['Consumer totals',o.title,'Review all consumers'][i]})),
        agent:{guidance:'dependency_scope',recommend:'unresolved',action:'none'}});
    await control('Recommend a check').selectOption('never');
    assert.equal(await button('Publish reviewed version').count(),0);
    await valid();
    await button('Validate and test').click();
    await button('Publish reviewed version').waitFor();
    assert.equal(await formResult.getByText(/Inspect unresolved object definitions/).count(),0);
    await control('Result 2 title').fill('Changed title');
    assert.equal(await button('Publish reviewed version').count(),0);
    await valid();
    const importDraft = async buffer => {
        const choose = page.waitForEvent('filechooser');
        await button('Import module').click();
        await (await choose).setFiles({name:'draft.json',mimeType:'application/json',buffer});
    };
    await importDraft(Buffer.from('{"bad":true}'));
    await modules.getByRole('alert').filter({hasText:'Import failed'}).waitFor();
    assert.equal(await control('Result 2 title').inputValue(),'Changed title');
    await importDraft(exported);
    await page.waitForFunction(()=>document.querySelector('[aria-label="Result 2 title"]')?.value==='Activity by report');
    assert.equal(await testScope.inputValue(),'');
    assert(await button('Validate and test').isDisabled());
    assert(await source.isHidden());
    assert.equal(await control('Recommend a check').inputValue(),'unresolved');
    await page.setViewportSize({width:390,height:844});
    assert(await work.evaluate(el=>el.scrollWidth<=el.clientWidth+2),'Module form overflows on mobile');
    await control('Module name').evaluate(el=>el.scrollIntoView({block:'center'}));
    if (shots) await page.screenshot({path:path.join(shots,'identity-mobile.png')});
    await page.setViewportSize({width:1380,height:960});
    await control('Result 1 title').evaluate(el=>el.scrollIntoView({block:'center'}));
    if (shots) await page.screenshot({path:path.join(shots,'presentation.png')});
    await button('Copy selection into editor').click();
    await valid();
    assert.equal(await control('Module ID').inputValue(),def.metadata.id);
    await testScope.selectOption('billing');
    const picker = modules.getByTestId('block-picker');
    const chooseBlock = name => picker.getByRole('button',{name:'Choose ' + name + ' ·'});
    const search = picker.getByLabel('Search approved blocks');
    const addStep = button('Add step and result');
    await search.fill('bad-missing-name');
    await picker.getByText(/No matching blocks/).waitFor();
    await search.fill('manual review');
    await chooseBlock('unresolved').click();
    assert.equal(await picker.getByLabel('Source for objects').inputValue(),'$steps.objects');
    assert.equal(await picker.getByLabel('Result title').inputValue(),'Evidence gaps for manual review');
    await picker.getByLabel('Result title').fill('Manual review');
    await picker.getByLabel('Result position').selectOption('2');
    await addStep.click();
    await testScope.waitFor();
    const inserted = JSON.parse(await source.inputValue());
    assert.equal(inserted.workflow.at(-1).inputs.objects,'$steps.objects');
    assert.equal(inserted.interface[2].bind,'$steps.unresolved');
    assert.equal(inserted.interface[2].title,'Manual review');
    assert.equal(await testScope.inputValue(),'billing');
    await search.fill('summarize');
    await chooseBlock('summarize').click();
    assert(await addStep.isDisabled());
    await picker.getByLabel('Source for objects').selectOption('$steps.unresolved');
    await page.setViewportSize({width:390,height:844});
    assert(await work.evaluate(el=>el.scrollWidth<=el.clientWidth+2),'Picker overflows on mobile');
    await picker.scrollIntoViewIfNeeded();
    await shot('picker-mobile');
    await page.setViewportSize({width:1380,height:960});
    await addStep.click();
    await testScope.waitFor();
    await search.fill('activity');
    await chooseBlock('activity').click();
    assert(await addStep.isDisabled());
    await button('Close').click();
    await button('Undo last change').click();
    await testScope.waitFor();
    assert.deepEqual(JSON.parse(await source.inputValue()), inserted);
    await testScope.selectOption('large');
    await button('Validate and test').click();
    const authored = modules.locator('fieldset').getByTestId('module-result');
    const jump = authored.getByLabel('Jump to result');
    const jumpTo = async (target,n) => {
        const before = moduleCalls.length;
        await target.selectOption(String(n));
        await page.waitForFunction(i => document.activeElement?.querySelector('[data-testid="module-output-'+i+'"]'), n);
        assert(await target.evaluate(el => {
            const rect = el.getBoundingClientRect();
            return el.contains(document.elementFromPoint(rect.x+16,rect.y+10));
        }), 'Result menu hidden while navigating');
        assert(await page.evaluate(() => {
            const heading = document.activeElement.querySelector('h4');
            const rect = heading.getBoundingClientRect();
            return rect.top >= 0 && heading.contains(document.elementFromPoint(rect.left + 4,rect.top + 5));
        }), 'Jump destination covered by the pinned navigation');
        assert.equal(moduleCalls.length,before);
    };
    await jumpTo(jump,3);
    await pinnedTarget(authored,'large');
    const full = authored.getByTestId('module-output-3');
    let releasePage;
    const held = new Promise(resolve => {releasePage=resolve;});
    await page.route('**/catalog/page',async route => {await held; await route.continue();},{times:1});
    const loading = page.waitForRequest('**/catalog/page');
    await full.getByLabel('Page for Potential consumers',{exact:true}).selectOption({label:'5'});
    await loading;
    await jumpTo(jump,2);
    releasePage();
    await full.getByText(/Showing 101–109/).waitFor();
    await page.evaluate(()=>new Promise(done=>requestAnimationFrame(()=>requestAnimationFrame(()=>done(true)))));
    assert(await page.evaluate(()=>!!document.activeElement.querySelector('[data-testid="module-output-2"]')));
    const subset = authored.getByTestId('module-output-2');
    await subset.getByLabel('Filter Manual review').selectOption('gaps');
    await subset.getByText(/1 filtered/).waitFor();
    await jumpTo(jump,3);
    assert.equal(await subset.getByLabel('Filter Manual review').inputValue(),'gaps');
    await full.getByText(/Showing 101–109/).waitFor();
    if (shots) await page.screenshot({path:path.join(shots,'jump.png')});
    await authored.getByRole('button',{name:'Back to top'}).click();
    assert(await authored.locator('h3').evaluate(e=>e===document.activeElement));
    await picker.getByText('Review and change bindings').click();
    assert(await picker.getByLabel('unresolved · objects').isDisabled());
    await picker.getByLabel('totals · objects').selectOption('$steps.unresolved');
    await testScope.waitFor();
    assert.equal(await button('Publish reviewed version').count(),0);
    assert.equal(await picker.getByLabel('totals · objects').inputValue(),'$steps.unresolved');
    assert(await picker.getByLabel('totals · objects').isVisible());
    assert.equal(JSON.parse(await source.inputValue()).workflow[1].inputs.objects,'$steps.unresolved');
    await button('Validate and test').click();
    await authored.getByText('Counts across all pages of Manual review · Partial evidence').waitFor();
    assert.doesNotMatch(await authored.innerText(),/\$(?:inputs|steps)\./);
    assert.match(await picker.getByLabel('totals · objects').locator('option:checked').innerText(),/\$steps\.unresolved/);
    await authored.getByText('1 total match',{exact:true}).waitFor();
    await button('Undo last change').click();
    await testScope.waitFor();
    assert.equal(await picker.getByLabel('totals · objects').inputValue(),'$steps.objects');
    assert.equal(await testScope.inputValue(),'large');
    await picker.getByText('Review and change bindings').click();
    await search.fill('coverage');
    await chooseBlock('coverage').click();
    await addStep.click();
    await picker.getByText(/5 \/ 5 results/).waitFor();
    assert.equal(JSON.parse(await source.inputValue()).inputs.app.type,'app');
    assert(await button('Validate and test').isDisabled());
    await testScope.selectOption('billing');
    await advanced.click();
    await source.fill(JSON.stringify({...def,shell:'unsupported'}));
    await modules.getByRole('alert').filter({hasText:'shell'}).waitFor();
    assert(await button('Validate and test').isDisabled());
    await source.fill(JSON.stringify({...def,metadata:{...def.metadata,description:'x'.repeat(101)}}));
    await modules.getByRole('alert').filter({hasText:'metadata.description · Use 1–100 characters'}).waitFor();
    await source.fill(JSON.stringify({...def,policies:{...def.policies,max_rows:101}}));
    await modules.getByRole('alert').filter({hasText:'policies.max_rows'}).waitFor();
    const hiddenSource = structuredClone(def);
    hiddenSource.interface = hiddenSource.interface.filter(output => output.bind !== '$steps.objects');
    await source.fill(JSON.stringify(hiddenSource));
    await testScope.selectOption('large');
    await button('Validate and test').click();
    await authored.getByText(/Counts across all pages of Potential index consumers/).waitFor();
    assert.doesNotMatch(await authored.innerText(),/\$(?:inputs|steps)\./);
    const mixed = structuredClone(def);
    mixed.workflow.push({id:'quiet',block:'quiet_consumers',version:1,inputs:{history:'$steps.review'}});
    mixed.interface.push({title:'Quiet searches',component:'dependencies',version:1,bind:'$steps.quiet'});
    await source.fill(JSON.stringify(mixed));
    await testScope.selectOption('auth');
    await button('Validate and test').click();
    const draftResult = modules.locator('fieldset').getByTestId('module-result');
    assert.equal(await control('Result 4 title').inputValue(),'Quiet searches');
    await draftResult.getByText('Quiet-index check · Active index').waitFor();
    await draftResult.getByText('Login rate').waitFor();
    const text = await draftResult.innerText();
    assert(await draftResult.evaluate(el => Boolean(el.querySelector('[data-testid="module-output-2"]')
        .compareDocumentPosition(el.querySelector('[data-testid="quiet-outcome"]')) & Node.DOCUMENT_POSITION_FOLLOWING)));
    assert(!text.includes('This check only lists consumers'));
    await testScope.selectOption('unmeasured');
    await button('Validate and test').click();
    await draftResult.getByText('Quiet-index check · Activity unknown').waitFor();
    assert(!(await draftResult.innerText()).includes('consumers not assessed'));
    await testScope.selectOption('billing');
    await button('Validate and test').click();
    await draftResult.getByText('Quiet-index check · Quiet · 2 enabled saved searches').waitFor();
    await draftResult.getByTestId('module-output-3').getByText('Payment alerts').waitFor();
    for(const version of ['1.0.0','1.1.0']) {
        def.metadata.version=version;
        await source.fill(JSON.stringify(def,null,2));
        await testScope.waitFor();
        assert.equal(await testScope.inputValue(),'billing');
        if(version==='1.0.0') {
            await testScope.selectOption('large');
            await button('Validate and test').click();
            const preview = modules.getByTestId('module-output-2');
            await preview.getByText(/Showing 1–25 of 109 total/).waitFor();
            await preview.getByRole('button',{name:'Next',exact:true}).click();
            await preview.getByText(/Showing 26–50 of 109/).waitFor();
            await testScope.selectOption('billing');
            assert(await button('Publish reviewed version').isDisabled());
        }
        await button('Validate and test').click();
        await button('Publish reviewed version').click();
        await modules.getByText('Published in this workspace.',{exact:true}).waitFor();
        await modules.getByText(/This version is already saved/).waitFor();
    }
    await button('Activate 1.0.0').click();
    await modules.getByText('local-index-impact · 1.0.0',{exact:true}).waitFor();
    await button('Disable module').click();
    await modules.getByText('local-index-impact · Disabled').waitFor();
    await button('Load quiet index example').click();
    const example = await readFile(path.join(root,'docs/examples/quiet-index-consumers.json'),'utf8');
    // Textarea values use LF even when Git checks out the example with CRLF.
    assert.equal(await source.inputValue(),example.replace(/\r\n/g,'\n'));
    await testScope.waitFor();
    await testScope.selectOption('auth');
    await button('Validate and test').click();
    await modules.getByText(/The latest window has events/).waitFor();
    for (const [value,points] of [['perf',32],['gauge',0]]) {
        await testScope.selectOption(value);
        await button('Validate and test').click();
        const outcome = draftResult.getByTestId('quiet-outcome');
        await outcome.getByText('Metric index · outside the quiet check').waitFor();
        await outcome.getByText(new RegExp(points+' metric points')).waitFor();
        assert.doesNotMatch(await draftResult.innerText(),/Review the latest quiet window|0 events/);
    }
    await testScope.selectOption('billing');
    await modules.getByText(/Inputs changed/).waitFor();
    assert(await button('Publish reviewed version').isDisabled());
    await button('Validate and test').click();
    await modules.getByText(/Payment alerts/).waitFor();
    await button('Publish reviewed version').click();
    await modules.getByText('quiet-index-consumers · 1.0.0',{exact:true}).waitFor();
    await modules.getByText('Author and manage local modules').click();
    await modules.getByLabel('Module',{exact:true}).selectOption('quiet-index-consumers');
    await button('Use investigation filters').click();
    await button('Run module').click();
    await result.getByText(/Payment alerts/).waitFor();
    assert.equal(await result.getByText(/Payments overview/).count(),0);
    const outcome = result.getByTestId('quiet-outcome');
    const outcomeVisible = async () => page.waitForFunction(el => {
        const {left, width, top, bottom} = el.getBoundingClientRect();
        return [top + 4, bottom - 4].every(y => el.contains(document.elementFromPoint(left + width / 2, y)));
    }, await outcome.elementHandle(), {timeout:2000});
    await outcome.getByText('Quiet · 2 enabled saved searches').waitFor();
    await outcomeVisible();
    await result.getByText('Inferred · billing via payments').waitFor();
    await result.getByText('Direct · billing').waitFor();
    assert.equal(await result.getByText('Review ownership in Environment').count(),2);
    await shot('quiet');
    await button('Review in Environment').click();
    await work.getByText('Potential impact on billing').waitFor();
    await button('Modules').click();
    await result.getByText('Daily balances').waitFor();
    assert.equal(await scope.inputValue(),'billing');
    assert.equal(await modules.getByLabel('Module',{exact:true}).inputValue(),'quiet-index-consumers');
    await modules.getByText('My recent module runs · 2').click();
    const initial = modules.locator('summary').filter({hasText:/Quiet index consumers .* · billing · .*#/}).first();
    const receipt = await initial.innerText();
    await initial.click();
    await initial.locator('..').getByText(/Up to 50 rows per page · 25 by default/).waitFor();
    const expanded = modules.locator('details[open] > summary').filter({hasText:/Quiet index consumers .*#/});
    for (const [name,heading] of [
        ['unmeasured','Activity unknown · consumers not assessed'],
        ['auth','Active · outside the quiet check'],
        ['silent','Quiet · no enabled matches in available evidence'],
        ['new','No recorded history · outside the quiet check']
    ]) {
        await scope.selectOption(name);
        await button('Run module').click();
        await outcome.getByText(heading,{exact:true}).waitFor();
        assert.equal(await result.getByText('Potential impact',{exact:false}).count(),0);
        assert.equal(await expanded.innerText(),receipt,'Another run took over the expanded receipt');
        await outcomeVisible();
        if(name==='unmeasured') {
            await outcome.getByText(/No measurement/).waitFor();
            await shot('unknown');
        }
    }
    await button('Reuse inputs').click();
    assert.equal(await scope.inputValue(),'billing');
    assert.equal(await result.count(),0);
    await modules.getByText('My recent module runs · 6').waitFor();
    await indexSearch.fill('does-not-exist');
    await runTarget('Run module','billing');
    assert(await button('Run module').isDisabled());
    await button('clear search').click();
    assert(await button('Run module').isEnabled());
    await button('Run module').click();
    await outcome.getByText('Quiet · 2 enabled saved searches').waitFor();
    await indexSearch.press('Escape');
    assert.equal(await expanded.innerText(),receipt);
    await page.setViewportSize({width:390,height:844});
    await button('Run module').click();
    await modules.getByText('My recent module runs · 8').waitFor();
    await outcomeVisible();
    await shot('quiet-mobile');
    assert(await work.evaluate(el=>el.scrollWidth<=el.clientWidth+2),'Module overflows on mobile');
    await modules.getByLabel('Module',{exact:true}).selectOption('index-impact');
    await indexSearch.fill('ArG');
    await indexSearch.press('ArrowDown');
    assert(await scope.evaluate(el=>el===document.activeElement));
    assert(await work.evaluate(el=>el.scrollWidth<=el.clientWidth+2),'Index search overflows on mobile');
    await scope.selectOption('large');
    assert.equal(await indexSearch.inputValue(),'');
    await button('Run module').click();
    const paged = result.getByTestId('module-output-2');
    await paged.getByText(/Showing 1–25 of 109/).waitFor();
    assert.equal(await paged.getByLabel('Rows per page for Potential consumers').inputValue(),'25');
    await paged.getByTestId('module-row').nth(18).scrollIntoViewIfNeeded();
    await pinnedTarget(result,'large');
    if (shots) await page.screenshot({path:path.join(shots,'pinned-mobile.png')});
    await paged.getByText(/Enabled saved searches first/).waitFor();
    assert.match(await paged.getByTestId('module-row').first().innerText(), /Check me/);
    assert(await work.evaluate(el=>el.scrollWidth<=el.clientWidth+2),'Pagination overflows on mobile');
    await paged.getByLabel('Page for Potential consumers',{exact:true}).selectOption({label:'5'});
    await paged.getByText(/Showing 101–109 of 109/).waitFor();
    assert.equal(await paged.getByTestId('module-row').count(),9);
    await paged.getByRole('button',{name:'Previous page'}).click();
    await paged.getByText(/Showing 76–100 of 109/).waitFor();
    await jumpTo(result.getByLabel('Jump to result'),1);
    await jumpTo(result.getByLabel('Jump to result'),2);
    await pinnedTarget(result,'large');
    await paged.getByText(/Showing 76–100 of 109/).waitFor();
    await paged.getByLabel('Rows per page for Potential consumers').selectOption('50');
    await paged.getByText(/Showing 1–50 of 109/).waitFor();
    await paged.getByLabel('Filter Potential consumers').selectOption('kind:views');
    await paged.getByText(/Showing 1–1 of 1 filtered · 109 total/).waitFor();
    assert.equal(await paged.getByText(/Enabled saved searches first/).count(),0);
    await paged.getByText('Tail view').waitFor();
    await modules.getByText('My recent module runs · 9').waitFor();
    await shot('filtered-mobile');
    await button('Environment').click();
    await shot('mobile');
    assert(await work.evaluate(el=>el.scrollWidth<=el.clientWidth+2),'Investigation overflows on mobile');
    await button('Draft question in Chat').click();
    await page.waitForFunction(()=>Array.from(document.querySelectorAll('textarea')).some(el=>el.value.includes('Review possible dependencies')));
    assert.equal(await page.evaluate(()=>Array.from(document.querySelectorAll('textarea')).some(el=>el.value.includes('billing team'))),false);
    await page.setViewportSize({width:1380,height:960});
    for (const theme of ['light','dark','neo']) {
        await page.evaluate(name => localStorage.setItem('dt4sms_theme_preference',name),theme);
        await open();
        await work.getByLabel('Resume investigation').selectOption({index:1});
        await work.getByText('Ask the billing team about the gap').waitFor();
        await page.waitForFunction(name=>document.documentElement.dataset.theme===name,theme);
        for(const panel of ['Environment','Modules']) {
            if(panel==='Modules') {
                await button('Modules').click();
                await modules.getByLabel('Module',{exact:true}).selectOption('quiet-index-consumers');
                await button('Use investigation filters').click();
                await button('Run module').click();
                await result.waitFor();
            }
            await page.evaluate(() => Promise.all(document.getAnimations().filter(a=>a.effect.getTiming().iterations===1).map(a=>a.finished.catch(()=>{}))));
            const audit=await page.evaluate(auditContrast,'[data-testid="workbench"]');
            console.log(theme,panel,audit.checked,'contrast checks');
            assert(audit.checked>10);
            errors.push(...audit.failures.filter(f=>!f.disabled),...audit.small,...audit.nestedControls);
            if(theme==='dark') await shot('dark-'+panel);
        }
    }
    const enriched = {...sample,object_dependencies:{
        sources:{views:{listed:1,status:'ok',verified:2,identity_scope:'a'.repeat(64)}},limited:true,
        objects:[
            {kind:'views',name:'Payments overview',app:'Commerce',disabled:false,inspected:true,refs:[['macros','payments']]},
            {kind:'views',name:'Large view',app:'Commerce',disabled:false,inspected:false,inspection:'limited',refs:[]},
            {kind:'macros',name:'payments',app:'Commerce',disabled:false,inspected:true,refs:[['index','billing']]}
        ]
    }};
    enriched.object_dependencies.objects[0].object_id='b'.repeat(64);
    enriched.object_dependencies.objects[1].object_id='c'.repeat(64);
    await writeFile(path.join(temp,'output','v2_intelligence_blueprint_20261217_131501.json'),JSON.stringify(enriched));
    await button('Reload evidence').click();
    await work.getByText('1 search or dashboard definition could not be inspected. Other consumers may be missing.').waitFor();
    assert.equal(await result.count(),0);
    await modules.getByText(/My recent module runs/).click();
    await initial.click();
    await button('Reuse inputs').click();
    await modules.getByText(/Report changed/).waitFor();
    assert.equal(await result.count(),0);
    await open();
    await work.getByText(/Evidence by object type/).click();
    await work.getByText('Companion · 1 in standard list').waitFor();
    await work.getByText('1 over limit').waitFor();
    await work.getByLabel('Index',{exact:true}).selectOption('billing');
    await impact.getByText('Consumers · 1').waitFor();
    await impact.getByText(/Coverage gaps ·/).click();
    await impactSelect('Definition coverage','partial');
    await impact.getByText('Large view',{exact:true}).waitFor();
    await impactRows.getByText('No verified path to billing',{exact:true}).waitFor();
    await work.getByLabel('Index',{exact:true}).selectOption('');
    await work.getByText('Compare object evidence').click();
    await button('Compare with latest').click();
    await work.getByText(/lack matching Companion identities/).waitFor();
    enriched.object_dependencies.objects[0].disabled=true;
    enriched.object_dependencies.objects[1].refs=[['index','x'.repeat(120)]];
    await writeFile(path.join(temp,'output','v2_intelligence_blueprint_20261217_131502.json'),JSON.stringify(enriched));
    await button('Reload evidence').click();
    await work.getByText('Compare object evidence').click();
    await button('Compare with latest').click();
    await work.getByText(/0 with matching evidence.*Evidence changed 2/).waitFor();
    await work.getByText(/Payments overview.*Evidence changed.*enabled state/).waitFor();
    await work.getByText(/Evidence by object type/).click();
    await page.setViewportSize({width:390,height:844});
    assert(await work.evaluate(el=>el.scrollWidth<=el.clientWidth+2),'Evidence table overflows on mobile');
    await page.setViewportSize({width:320,height:844});
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
        'Long index names or the app header expanded the page');
    assert.deepEqual(sent,[]);
    await testModuleEditor(browser,url);
    assert.deepEqual(errors,[]);
    console.log('Workbench browser passed. Investigation reload, partial data, local test and publish, rollback, disable, mobile, unsent draft.');
} catch(e) {
    console.error(errors);
    if(page) await shot('failed');
    throw e;
} finally {
    await browser?.close();
    if(server.exitCode===null) {
        const stopped=new Promise(resolve=>server.once('exit',resolve));
        server.kill();
        await stopped;
    }
    await rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:200});
}
