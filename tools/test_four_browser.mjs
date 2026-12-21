// Run after tools/preview_four.py. Refuse to exercise a real installation.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {chromium} from 'playwright';
import {auditContrast} from './browser_contrast.mjs';
import evidence from '../src/discovery_four/evidence.js';

const url='http://127.0.0.1:'+(Number(process.env.PREVIEW_PORT)||8004);
const info=await (await fetch(url+'/connection-info')).json();
assert.equal(info.synthetic_preview,true);
assert.equal(info.mcp.configured,false);
assert.equal(info.llm.configured,false);
assert.equal((await fetch(url+'/')).url,url+'/?ui=4');
for(const body of ['null','invalid','{}','{"compare_report_timestamp":"anything"}']) {
    assert.equal((await fetch(url+'/chat',{method:'POST',body})).status,403);
}
const workspace=info.workspace.scope_key;
const stamps=['20261003_090000','20261024_090000'];
const headers={'X-Discovery-Workspace':workspace,'Content-Type':'application/json'};
const pair=await (await fetch(url+'/api/discovery/compare/activity?first='+stamps[1]+'&second='+stamps[0],{headers})).json();
const data=evidence.compareEvidence(pair,workspace,stamps);
assert(data.ok);
assert.equal(data.focus.name,'edge_proxy');
assert.equal(data.focus.delta,null);
assert.equal(data.focus.later,null);
assert(!evidence.compareEvidence(pair,'other',stamps).ok);
assert(!evidence.compareEvidence(pair,workspace,stamps.slice().reverse()).ok);
assert(!evidence.compareEvidence({...pair,shared:{...pair.shared,checked:61}},workspace,stamps).ok);
assert(!evidence.compareEvidence({...pair,rows:pair.rows.concat(pair.rows[0])},workspace,stamps).ok);

const claim=evidence.expectedRecord(workspace,pair.sources[0],data.focus,0);
// A live search receipt must match both the requested scope and the returned facts.
const claims=stamps.map((timestamp,i)=>({workspace,timestamp,index:'example',count:10+i,window:[i+1,i+86401]}));
const replay={workspace,index:'example',mode:'replay',first:stamps[0],second:stamps[1],planned:2,
    checks:[1,0].map(i=>({side:i?'later':'earlier',state:'matched',window:claims[i].window,expected:10+i,observed:10+i}))};
assert.equal(evidence.assessReplay(claims,replay).length,2);
for(const change of [{workspace:'elsewhere'},{first:stamps[1]},{mode:'current'},{checks:replay.checks.slice(0,1)},
    {checks:[{...replay.checks[0],observed:30},replay.checks[1]]},
    {checks:[{...replay.checks[0],window:claims[0].window},replay.checks[1]]}])
    assert.equal(evidence.assessReplay(claims,{...replay,...change}),null);
const mismatch={...replay.checks[0],state:'different',observed:5};
assert.equal(evidence.assessReplay(claims,{...replay,checks:[mismatch]})[0].state,'different');
assert.equal(evidence.assessReplay(claims,{...replay,checks:[mismatch,replay.checks[1]]}),null);
const read=(timestamp,index,scope=workspace)=>fetch(url+'/api/discovery/compare/record',{
    method:'POST',headers:{...headers,'X-Discovery-Workspace':scope},body:JSON.stringify({timestamp,index})});
const receipt=await (await read(stamps[0],claim.index)).json();
for(const [state,change] of [
    ['matched',{}],['incomplete',{state:'incomplete'}],['changed',{count:22}],['changed',{fields:{}}],
    ['stale',{timestamp:'20240101_100000'}],['different_window',{window:[1,86401]}],
    ['out_of_scope',{workspace:'different'}],['out_of_scope',{index:'other'}],['out_of_scope',{file:'other'}],
]) assert.equal(evidence.assessRecord(claim,{...receipt,...change}),state);
assert.equal(evidence.assessRecord(claim,null),'unavailable');
assert.equal((await read(stamps[0],'missing')).status,200);
assert.equal((await (await read(stamps[0],'missing')).json()).state,'not_checked');
assert.equal((await read(stamps[0],claim.index,'other')).status,409);
assert.equal((await read(stamps[0],claim.index,'')).status,409);
assert.equal((await read('20300101_100000',claim.index)).status,404);
assert.equal((await read('latest',claim.index)).status,422);
assert.equal((await (await read('20251003_090000',claim.index)).json()).count,0);

const browser=await chromium.launch();
const failures=[];
try {
    const page=await browser.newPage({viewport:{width:1440,height:1010}});
    page.on('pageerror',e=>failures.push(e.message));
    await page.route('**/*',route=>{
        if(route.request().url().startsWith(url+'/')) return route.continue();
        failures.push('Off-origin request');
        return route.abort();
    });
    page.setDefaultTimeout(6000);
    const button=(name,scope=page)=>scope.getByRole('button',{name,exact:true});
    const see=async text=>await page.getByText(text,{exact:false}).filter({visible:true}).first().waitFor();
    const click=async name=>button(name).click();
    const view=async()=>{await page.goto(url+'/?ui=4');await see('Are we losing data?')};
    await view();
    if(process.env.FOUR_SCREENSHOT) await page.screenshot({path:process.env.FOUR_SCREENSHOT});
    assert.equal(await page.locator('.d4-cells button').count(),231);
    const firstGrid=page.locator('.d4-cells').first();
    await firstGrid.locator('button[tabindex="0"]').focus();
    await page.keyboard.press('ArrowRight');
    assert(await firstGrid.locator('button').nth(1).evaluate(el=>el===document.activeElement));
    await page.keyboard.press('Tab');
    assert(await page.locator('.d4-cells').nth(1).evaluate(el=>el.contains(document.activeElement)));
    await click('Same 62');
    assert.equal(await page.locator('.d4-cells button').count(),124);
    await click('All checked');
    await click('Next');
    await see('16–30 of 169');
    await click('Previous');
    await page.getByLabel('Find an index').fill('edge_proxy');
    await see('Index records · 1');
    await click('Trace dependencies');
    await see('Via Edge request rate');
    await see('1 of 2 views');
    await see('1 unresolved');
    await page.getByText('Review dashboard coverage',{exact:true}).click();
    await see('Uninspected view');
    await see('Inspection incomplete');
    await see('Coverage is incomplete.');
    await click('Review the counts');
    await click('Recheck earlier record');
    await see('Saved count matches');
    await click('Recheck later record');
    await see('Entry matches · count unknown');
    assert.equal(await page.getByText('Recheck attempts · 1').count(),2);
    const earlier=page.getByLabel('Support for the earlier event count');
    const later=page.getByLabel('Support for the later event count');
    await earlier.selectOption('Supported');
    assert(await later.evaluate(select=>Array.from(select.options).find(opt=>opt.value==='Supported').disabled));
    await later.selectOption('Incomplete');
    const decision=page.getByRole('combobox',{name:'Decision',exact:true});
    await decision.selectOption('Keep monitoring');
    await page.getByLabel('Reason and next check').fill('Check original cutoff and source type.');
    if(process.env.FOUR_TEST_SAVES==='1') {
        assert.notEqual(new URL(url).port,'8004','Use a disposable preview for write tests.');
        await page.getByRole('button',{name:/^Save (decision|amendment)$/}).click();
        await see('Saved · revision');
    }
    await click('Challenge in Chat');
    await see('How Discovery answered');
    await see('[1] 851 → [2] Count unknown');
    await click('Expand');
    assert((await page.locator('.d4-stream').innerText()).includes('851 events'));
    assert.equal(await page.getByTestId('chat-report-citation').count(),2);
    assert.equal(await page.getByTestId('chat-report-source').inputValue(),stamps[0]);
    assert.equal(await page.getByTestId('chat-report-compare').inputValue(),stamps[1]);
    await page.getByText('How Discovery answered').click();
    await see('No other Chat history');
    await click('Beside evidence');
    await click('Close chat');
    await click('Preview handoff');
    const got=page.waitForEvent('download');
    await click('Save synthetic handoff');
    const text=await readFile(await (await got).path(),'utf8');
    for(const t of ['Synthetic example','Keep monitoring','851 events','Count unknown','Incomplete',...stamps]) assert(text.includes(t));
    const independent=await browser.newPage();
    independent.setDefaultTimeout(6500);
    const link=text.trim().split('\n').at(-1);
    assert.equal(new URL(link).origin,url);
    await independent.goto(link);
    await independent.getByRole('heading',{name:'edge_proxy',exact:true}).waitFor();
    assert.equal(await independent.getByRole('combobox',{name:'Decision',exact:true}).inputValue(),'');
    assert.equal(await independent.getByLabel('Support for the earlier event count').inputValue(),'');
    assert.equal(await independent.getByLabel('Reason and next check').inputValue(),'');
    await button('Recheck earlier record',independent).click();
    await independent.getByText('Saved count matches').waitFor();
    const other=url+'/?ui=4#review?run=20251003_090000&run=20261003_090000&index=service_10';
    await independent.goto(other);
    await independent.getByRole('heading',{name:'service_10',exact:true}).waitFor();
    await independent.getByText('Earlier · 2025-10-03 · 09:00:00',{exact:true}).waitFor();
    assert.equal(await independent.getByText('Not rechecked',{exact:true}).count(),2);
    await independent.goto(other.replace('service_10','missing'));
    await independent.getByRole('heading',{name:'Index unavailable'}).waitFor();
    await independent.goto(other+'&run=20261024_090000');
    await independent.getByRole('heading',{name:'A selected report is unavailable'}).waitFor();
    await independent.close();
    const path='**/api/discovery/compare/record';
    await page.route(path,route=>route.fulfill({json:{...receipt,timestamp:'20240101_100000'}}),{times:1});
    await click('Recheck earlier record');
    await see('Earlier run returned');
    await see('Recheck attempts · 2');
    assert.equal(await earlier.inputValue(),'');
    assert.equal(await decision.inputValue(),'Keep monitoring');
    assert.equal(await later.inputValue(),'Incomplete');
    assert(await button('Save synthetic handoff').isDisabled());
    await page.route(path,route=>route.fulfill({json:{...receipt,workspace:'other',index:'foreign-detail'}}),{times:1});
    await click('Recheck earlier record');
    await see('Different workspace · details withheld');
    assert(!(await page.locator('body').innerText()).includes('foreign-detail'));
    await page.route(path,route=>route.fulfill({status:404,json:{}}),{times:1});
    await click('Recheck earlier record');
    await see('Record unavailable');
    await click('Back to briefing');
    await click('Inspect saved records');
    await click('v2_intelligence_blueprint_20261003_090000.json');
    await page.getByTestId('report-viewer-title').waitFor();
    await click('Back to briefing');
    await click('Inspect saved records');
    assert.equal(await decision.inputValue(),'Keep monitoring');
    await page.locator('.d4-scope>button').click();
    await page.getByRole('combobox',{name:'Earlier report',exact:true}).selectOption('20251003_090000');
    await see('Are we losing data?');
    await page.locator('.d4-scope>button').click();
    await click('Inspect saved records');
    assert.equal(await decision.inputValue(),'');
    assert.equal(await earlier.inputValue(),'');
    await click('Back to briefing');
    for(const width of [375,768,1024,1280]) {
        await page.setViewportSize({width,height:820});
        for(const name of ['Inspect saved records','Back to briefing']) {
            await click(name);
            assert(await page.evaluate(()=>[document.documentElement,document.querySelector('#d4-main')].every(el=>el.scrollWidth<=el.clientWidth+1)),'horizontal overflow at '+width);
        }
    }
    await click('Open classic · 3.9');
    await click('← Back to briefing');
    const nav=name=>button(name,page.locator('.d4-rail')).click();
    for(const action of ['Overview','Findings','Investigate','Decisions','SPL Library','Discovery','Report Library',
                         'Knowledge Base','Dashboards','Modules','Capabilities','How it works','Summaries']) {
        await nav(action);
        await page.locator('.d4-panel-title').getByRole('heading',{name:action,exact:true}).waitFor();
        assert.equal(await page.locator('.dt4sms-top-shell:visible').count(),0);
        if(action==='Report Library') {
            await page.locator('#report-library-heading').waitFor();
            assert.equal(await page.getByTestId('discovery-status-card').count(),0);
        }
        if(action==='SPL Library') await page.getByTestId('context-library-filter-spl_library').waitFor();
    }
    await click('Open summary');
    await page.locator('.d4-summary').getByText('Synthetic example · 15 of 169',{exact:false}).first().waitFor({timeout:12000}).catch(async e=>{
        console.error((await page.locator('body').innerText()).slice(-650),failures);
        throw e;
    });
    await nav('Chat');
    await page.getByTestId('chat-report-compare').selectOption('');
    await page.getByLabel('Chat message input').fill('Describe this report.');
    await click('Send chat message');
    await page.getByTestId('chat-report-citation').nth(2).waitFor();
    await nav('Briefing');
    if(process.env.FOUR_TEST_SAVES==='1'){
        await view();
        await nav('Decisions');
        await click('Open decision');
        await see('Saved · revision');
        assert.equal(await earlier.inputValue(),'Supported');
        assert.equal(await later.inputValue(),'Incomplete');
        assert.equal(await decision.inputValue(),'Keep monitoring');
        const rival=await browser.newPage();
        rival.setDefaultTimeout(6000);
        await rival.goto(url);
        await button('Inspect saved records',rival).click();
        await rival.getByText('Saved · revision',{exact:false}).waitFor();
        await rival.getByLabel('Reason and next check').fill('Recheck permissions.');
        await button('Save amendment',rival).click();
        await rival.getByText('Unsaved changes').waitFor({state:'hidden'});
        await rival.close();
        await page.getByLabel('Reason and next check').fill('Inspect original boundaries.');
        await click('Save amendment');
        await click('Compare versions');
        await see('Recheck permissions.');
        await click('Keep my draft for review');
        assert.equal(await page.getByLabel('Reason and next check').inputValue(),'Inspect original boundaries.');
        await click('Save amendment');
        await see('Saved · revision');
        await page.locator('.d4-history summary').click();
        await see('Recheck permissions.');
        await see('Inspect original boundaries.');
    }
    for(const theme of ['light','dark','neo']) {
        await page.evaluate(name=>localStorage.setItem('dt4sms_theme_preference',name),theme);
        await view();
        for(const step of ['Briefing','Inspect saved records']) {
            if(step!=='Briefing') await click(step);
            const audit=await page.evaluate(auditContrast,'.d4');
            assert(audit.checked>10);
            assert.deepEqual(audit.failures,[]);
            assert.deepEqual(audit.nestedControls,[]);
        }
    }
    await page.goto(url+'/?ui=3');
    await page.getByTestId('workspace-tab-knowledge-base').waitFor();
    assert.equal(await page.locator('.d4').count(),0);
    assert.deepEqual(failures,[]);
    console.log('4.0 briefing, evidence, relationship paths, Chat, handoff, isolation, classic and responsive checks passed');
} finally {await browser.close()}
