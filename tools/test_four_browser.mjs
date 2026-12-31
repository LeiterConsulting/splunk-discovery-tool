// Run after tools/preview_four.py. Refuse to exercise a real installation.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {chromium} from 'playwright';
import {testFourKeyboard} from './four_keyboard.mjs';
import {auditContrast} from './browser_contrast.mjs';
import evidence from '../src/discovery_four/evidence.js';

const url='http://127.0.0.1:'+(Number(process.env.PREVIEW_PORT)||8004);
// Background timers also fire while an analyst is reading. Only exact,
// bodyless status fetches on this preview are independent of reader actions.
const pollURLs=new Set(['/connection-info','/api/discovery/status','/api/incognito/status'].map(p=>url+p));
const isWorkspacePoll=req=>req.method()==='GET' && req.resourceType()==='fetch'
    && req.postData()===null && pollURLs.has(req.url());

// A reused loopback connection can be reset between catalog reads. Only the
// fixture's GET may retry ECONNRESET. Never replay mutations or HTTP errors.
function readFixture(route) {
    assert.equal(route.request().method(), 'GET');
    return route.fetch({maxRetries: 1});
}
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
assert.equal(evidence.windowRelation(claims),'Overlap · 23h 59m 59s');
assert.equal(evidence.windowRelation([claims[0],{window:[90002,176402]}]),'Gap · 1h 0m 1s');
assert.match(evidence.windowRelation([claims[0],{window:null}]),/unavailable/);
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
assert.equal(evidence.assessRecord(claim,{...receipt,metric_points:10}),'changed');
const metric={...claim,state:'not_checked',fields:null,count:null,metric_points:12};
assert.equal(evidence.assessRecord(metric,metric),'metric');
const invalidMetric=structuredClone(pair);
invalidMetric.rows[0].points=[1,2];
assert(!evidence.compareEvidence(invalidMetric,workspace,stamps).ok);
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
    await checkConflictingDates(browser);
    const page=await browser.newPage({viewport:{width:1440,height:1010}});
    page.on('pageerror',e=>failures.push(e.message));
    await page.route('**/*',route=>{
        if(route.request().url().startsWith(url+'/')) return route.continue();
        const request = route.request();
        const target = new URL(request.url());
        const issue = 'Off-origin request · '+request.resourceType()+' · '+target.origin;
        if (!failures.includes(issue)) console.error(issue);
        failures.push(issue);
        return route.abort();
    });
    page.setDefaultTimeout(6000);
    const button=(name,scope=page)=>scope.getByRole('button',{name,exact:true});
    const see=async text=>await page.getByText(text,{exact:false}).filter({visible:true}).first().waitFor();
    const click=async name=>button(name).click();
    const view=async()=>{await page.goto(url+'/?ui=4');await page.getByRole('heading',{level:1,name:'Index activity',exact:true}).waitFor()};
    // Give two older runs a second measurement and an unrelated extra in this browser only.
    const older='20251003_090000';
    const additional=stamp=>'v2_detailed_discovery_'+stamp+'.txt';
    const extra=stamp=>'training_notes_'+stamp+'.txt';
    await page.route(url+'/reports',async route=>{
        const response=await readFixture(route);
        const data=await response.json();
        for(const stamp of [stamps[0],older]) {
            for(const name of [additional(stamp),extra(stamp)]) data.reports.push({
                name,session_timestamp:stamp,type:'txt',artifact_kind:'report',size:128,size_bytes:128,
                observation:{kind:'observation',source_scope:'Lab west',...(name===additional(stamp)?
                    {start:'2026-10-03T09:01:00Z'}:{time_utc:'07:50'})}
            });
        }
        await route.fulfill({response,json:data});
    });
    await view();
    if(process.env.FOUR_SCREENSHOT) await page.screenshot({path:process.env.FOUR_SCREENSHOT});
    await testFourKeyboard(page);
    // The error can arrive while onboarding still owns focus. Retry must make
    // sense on its own and preserve the chosen pair through repeated failures.
    const recovery=await browser.newPage();
    recovery.setDefaultTimeout(6000);
    const requests=[];
    let resume;
    const delayed=new Promise(resolve=>{resume=resolve});
    await recovery.route('**/api/discovery/compare/activity?*',async route=>{
        requests.push(route.request().url());
        if(requests.length===5) await delayed;
        if([1,2,4].includes(requests.length)) return route.fulfill({status:503,json:{}});
        return route.continue();
    });
    const retryComparison=button('Retry comparison. The selected records are unavailable. Check the connection and report access.',recovery);
    const focusedHeading=async name=>recovery.getByRole('heading',{name,exact:true}).evaluate(el=>el===document.activeElement);
    await recovery.goto(url+'/?ui=4');
    await retryComparison.press('Enter');
    await retryComparison.waitFor();
    await recovery.waitForFunction(()=>document.activeElement?.textContent==='Comparison unavailable');
    assert(await focusedHeading('Comparison unavailable'));
    await retryComparison.press('Enter');
    await recovery.waitForFunction(()=>document.activeElement?.textContent==='Index activity');
    assert(await focusedHeading('Index activity'));
    await recovery.getByRole('status').filter({hasText:'Index activity loaded for the selected reports.'}).waitFor();
    await recovery.reload();
    await retryComparison.press('Enter');
    const differentControl=button('Report Library',recovery);
    await differentControl.focus();
    resume();
    await recovery.getByRole('heading',{name:'Index activity',exact:true}).waitFor();
    assert(await differentControl.evaluate(el=>el===document.activeElement));
    assert.equal(requests.length,5);
    assert.equal(new Set(requests).size,1);
    await recovery.close();
    const counts=page.locator('.d4-counts span');
    assert.deepEqual(await counts.allTextContents(),['Zero events 0','Unknown 46','Zero events 0','Unknown 47']);
    assert.equal(await page.locator('.d4-cells button').count(),124);
    await click('Coverage of each run');
    assert.deepEqual(await counts.allTextContents(),['Zero events 0','Unknown 46','Zero events 0','Unknown 154']);
    assert.equal(await page.locator('.d4-cells button').count(),231);
    const firstGrid=page.locator('.d4-cells').first();
    await firstGrid.locator('button[tabindex="0"]').focus();
    await page.keyboard.press('ArrowRight');
    assert(await firstGrid.locator('button').nth(1).evaluate(el=>el===document.activeElement));
    await page.keyboard.press('Tab');
    assert(await page.locator('.d4-cells').nth(1).evaluate(el=>el.contains(document.activeElement)));
    await click('Indexes checked both times');
    assert.deepEqual(await counts.allTextContents(),['Zero events 0','Unknown 46','Zero events 0','Unknown 47']);
    assert.equal(await page.locator('.d4-cells button').count(),124);
    await click('Coverage of each run');
    await click('Next');
    await see('16–30 of 169');
    await click('Previous');
    await page.getByLabel('Find an index').fill('edge_proxy');
    await see('Index records · 1');
    await button('edge_proxy · Earlier 851 · Later Count unknown').waitFor();
    await button('edge_proxy View supporting records').waitFor();
    await click('Trace dependencies');
    await see('Via Edge request rate');
    await see('1 of 2 views');
    await see('1 unresolved');
    await page.getByText('Review dashboard coverage',{exact:true}).click();
    await see('Uninspected view');
    await see('Inspection incomplete');
    await see('Coverage is incomplete.');
    await click('Review the counts');
    const strip=page.locator('.d4-case');
    await strip.getByText('edge_proxy',{exact:true}).waitFor();
    assert((await strip.locator('small').innerText()).trim());
    assert.equal(await strip.locator('button,a').count(),0,'Supporting records should not link to itself');
    const path='**/api/discovery/compare/record';
    const recheck=button('Recheck earlier record');
    await recheck.and(page.locator(':enabled')).waitFor(); // The initial journal read disables the fieldset.
    let releaseRead,reads=0;
    const holdRead=new Promise(resolve=>{releaseRead=resolve});
    const holdRecord=async route=>{reads++;await holdRead;await route.continue()};
    await page.route(path,holdRecord);
    try {
        const pending=page.waitForRequest(path);
        await recheck.press('Enter');
        await pending;
        await see('Reopening report…');
        assert.equal(await recheck.getAttribute('aria-busy'),'true');
        assert.equal(await recheck.getAttribute('aria-disabled'),'true');
        assert(await recheck.evaluate(el=>el===document.activeElement));
        await page.keyboard.press('Enter');
    } finally { releaseRead() }
    await see('Saved count matches');
    await page.unroute(path,holdRecord);
    assert.equal(reads,1,'A second Enter while busy must not submit a second read');
    assert(await recheck.isEnabled());
    assert(await recheck.evaluate(el=>el===document.activeElement));
    await page.keyboard.press('Tab');
    assert(await page.getByLabel('Support for the earlier event count').evaluate(el=>el===document.activeElement));
    await button('Recheck later record').press('Enter');
    await see('Entry matches · count unknown');
    assert(await button('Recheck later record').evaluate(el=>el===document.activeElement));
    assert.equal(await page.getByText('Recheck attempts · 1').count(),2);
    const earlier=page.getByLabel('Support for the earlier event count');
    const later=page.getByLabel('Support for the later event count');
    await page.getByLabel('Investigation question').fill('Should we escalate edge delivery?');
    await earlier.selectOption('Supported');
    assert(await later.evaluate(select=>Array.from(select.options).find(opt=>opt.value==='Supported').disabled));
    await later.selectOption('Incomplete');
    const decision=page.getByRole('combobox',{name:'Decision',exact:true});
    await decision.selectOption('Keep monitoring');
    await page.getByLabel('Reason and next check').fill('Check original cutoff and source type.');
    if(process.env.FOUR_TEST_SAVES==='1') {
        assert.notEqual(new URL(url).port,'8004','Use a disposable preview for write tests.');
        const desktop=page.viewportSize();
        await page.setViewportSize({width:402,height:874});
        const preview=button('Preview handoff');
        await preview.evaluate(el=>el.scrollIntoView({block:'center',behavior:'instant'}));
        const before=await preview.boundingBox();
        await page.getByRole('button',{name:/^Save (decision|amendment)$/}).click();
        await see('Saved · revision');
        const after=await preview.boundingBox();
        assert(Math.abs(before.x-after.x)<2&&Math.abs(before.y-after.y)<2,'Saving moved the mobile preview button');
        assert(await preview.evaluate((el,b)=>el.contains(document.elementFromPoint(b.x+b.width/2,b.y+b.height/2)),before));
        await page.setViewportSize(desktop);
    }
    await page.route('**/chat/stream',r=>r.abort('failed'),{times:1});
    const fromRecords=await page.evaluate(()=>history.state.discovery);
    await click('Challenge in Chat');
    await see('Saved question interrupted');
    assert(await page.locator('#d4-chat.d4-pinned').isVisible());
    assert.deepEqual(await page.evaluate(()=>history.state.discovery),fromRecords);
    const retry=page.waitForRequest(r=>r.url().endsWith('/chat/stream'));
    await click('Retry question');
    const request=(await retry).postDataJSON();
    assert.equal(request.message,'For index edge_proxy, What evidence could challenge this finding?');
    assert.deepEqual([request.report_timestamp,request.compare_report_timestamp],stamps);
    await see('How Discovery answered');
    await see('[1] 851 → [2] Count unknown');
    assert.equal(await page.getByText(request.message,{exact:true}).count(),1);
    await click('Verify index changes');
    assert.equal(await page.getByText('Recheck attempts · 1').count(),2);
    assert.equal(await page.getByLabel('Investigation question').inputValue(),'Should we escalate edge delivery?');
    await click('Challenge in Chat');
    await see('How Discovery answered');
    await click('Expand');
    assert((await page.locator('.d4-stream').innerText()).includes('851 events'));
    await page.getByTestId('chat-report-citation').nth(3).waitFor();
    assert.equal(await page.getByTestId('chat-report-citation').count(),4);
    assert.equal(await page.getByTestId('chat-report-source').inputValue(),stamps[0]);
    assert.equal(await page.getByTestId('chat-report-compare').inputValue(),stamps[1]);
    await page.getByText('How Discovery answered').last().click();
    await see('No other Chat history');
    await click('Pin Chat to right');
    const sidebar=page.locator('#d4-chat.d4-pinned');
    const chatDraft=page.getByLabel('Chat message input');
    const pin=page.locator('#d4-chat-toggle');
    const retained=async()=>{
        await sidebar.waitFor();
        assert.equal(await pin.getAttribute('aria-expanded'),'true');
        assert.equal(await chatDraft.count(),1);
        assert.equal(await chatDraft.inputValue(),'Check the original pair');
        assert.equal(await page.getByTestId('chat-report-source').inputValue(),stamps[0]);
        assert.equal(await page.getByTestId('chat-report-compare').inputValue(),stamps[1]);
        assert((await sidebar.innerText()).includes('851 events'));
    };
    await chatDraft.fill('Check the original pair');
    await retained();
    const sources=sidebar.locator('.d4-sidebar-sources summary');
    await sources.click();
    assert(await page.getByTestId('chat-report-source').isVisible());
    await sources.click();
    assert(!await page.getByTestId('chat-report-source').isVisible());
    const originalViewport=page.viewportSize();
    for (const width of [1440,1024]) {
        await page.setViewportSize({width,height:810});
        const layout=await sidebar.evaluate(el=>{
            const panes=['#d4-main','#d4-chat','[data-d4-stream=messages]','[data-d4-stream=composer]'].map(q=>document.querySelector(q));
            return panes.map(n=>[n.scrollWidth-n.clientWidth,n.clientHeight,n.getBoundingClientRect().right]);
        });
        assert(layout.every(([overflow,height,x])=>overflow<=2 && height>0 && x<=width+1),JSON.stringify(layout));
        assert(layout[2][1]>100,'Keep space for the conversation');
        assert(layout[0][2]<layout[1][2]);
        const notice=sidebar.getByTestId('pair-baseline');
        assert(await notice.isVisible() && await notice.evaluate(n=>n.scrollHeight<=n.clientHeight+1));
        assert(await button('Inspect baseline',notice).isVisible());
    }
    await page.setViewportSize({width:390,height:844});
    await page.locator('#d4-chat').waitFor({state:'hidden'});
    await page.setViewportSize(originalViewport);
    await retained();
    const railTo=name=>button(name,page.locator('.d4-rail')).click();
    await railTo('Report Library');
    await retained();
    await railTo('How it works');
    await page.getByTestId('investigation-example').waitFor();
    await retained();
    await page.goBack();
    await page.locator('.d4-panels[data-page="Report Library"]').waitFor();
    await retained();
    await page.getByTestId('chat-report-citation').first().click();
    await page.getByTestId('report-viewer-title').waitFor();
    await retained();
    await railTo('Briefing');
    await retained();
    await pin.click();
    assert(!await page.locator('#d4-chat').isVisible());
    await pin.click();
    await retained();
    await chatDraft.fill('');
    await click('Close chat');
    assert.equal(await pin.getAttribute('aria-expanded'),'false');
    await page.setViewportSize({width:390,height:844});
    await pin.click();
    await page.getByRole('dialog',{name:'Chat',exact:true}).waitFor();
    await chatDraft.press('Escape');
    await page.locator('#d4-chat').waitFor({state:'hidden'});
    assert(await pin.evaluate(el=>document.activeElement===el));
    await page.setViewportSize(originalViewport);
    await click('Inspect saved records');
    await click('Preview handoff');
    const journalState=process.env.FOUR_TEST_SAVES==='1'?'Saved · revision':'Draft · unsaved decision edits';
    assert((await page.locator('#d4-handoff .d4-decision-state').innerText()).includes(journalState));
    const got=page.waitForEvent('download');
    await click('Save synthetic handoff');
    const handoffFile=await got;
    const text=await readFile(await handoffFile.path(),'utf8');
    const handoffStatus=page.locator('#d4-handoff .d4-download-status');
    assert(text.includes('Journal · '+journalState));
    await handoffStatus.filter({hasText:'Download requested'}).waitFor();
    assert((await handoffStatus.innerText()).includes(handoffFile.suggestedFilename()));
    for(const t of ['Synthetic example','Should we escalate edge delivery?','views inspected','Keep monitoring','851 events','Count unknown','Incomplete',...stamps]) assert(text.includes(t));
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
    await recheck.press('Enter');
    await see('Record unavailable');
    assert(await recheck.evaluate(el=>el===document.activeElement));
    await page.keyboard.press('Enter');
    await see('Saved count matches');
    assert(await recheck.evaluate(el=>el===document.activeElement));
    await click('Back to briefing');
    await click('Inspect saved records');
    await click('v2_intelligence_blueprint_20261003_090000.json');
    await page.getByTestId('report-viewer-title').waitFor();
    await click('Back to briefing');
    await click('Inspect saved records');
    assert.equal(await decision.inputValue(),'Keep monitoring');
    await page.locator('.d4-scope>button').click();
    const otherRun=page.getByRole('combobox',{name:'Earlier report',exact:true});
    const discard=page.getByRole('dialog',{name:'Discard unsaved decision edits?'});
    await otherRun.selectOption(older);
    await discard.waitFor();
    await page.keyboard.press('Escape');
    await discard.waitFor({state:'hidden'});
    assert.equal(await otherRun.inputValue(),stamps[0]);
    assert.equal(await decision.inputValue(),'Keep monitoring');
    await otherRun.selectOption(older);
    await button('Discard and continue',discard).click();
    await page.getByRole('heading',{level:1,name:'Index activity',exact:true}).waitFor();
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
    await click('Appearance settings');
    await page.getByTestId('settings-tab-appearance').waitFor();
    assert.equal(await page.getByTestId('settings-tab-appearance').getAttribute('aria-pressed'),'true');
    await click('Open classic · 3.9');
    assert.equal(await page.locator('.d4-app').count(),0);
    await click('← Back to briefing');
    const nav=name=>button(name,page.locator('.d4-rail')).click();
    const savedSearch={asset_type:'spl_query_library',asset_id:'example_search',title:'Example SPL',
        attributes:{spl_query:'index=edge_proxy | stats count'}};
    await page.route('**/api/capabilities/rag/assets',route=>route.fulfill({
        json:{details:{assets:[savedSearch],asset_count:1}},
    }));
    await page.route('**/api/capabilities/rag/assets/example_search',route=>route.fulfill({
        json:{details:{asset:savedSearch}},
    }));
    // Keep a pair of case-distinct choices in the list, alongside a longer substring match.
    await page.route('**/api/modules/workbench',async route=>{
        const response=await readFixture(route);
        const data=await response.json();
        data.indexes.push('alpha_more','Alpha','alpha');
        await route.fulfill({response,json:data});
    });
    // The workspace has independent connection, discovery and privacy timers. The lesson itself is local.
    const sampleOnly=async run=>{
        const requests=[];
        const http=/^https?:\/\//;
        const guard=route=>{
            const req=route.request();
            if(isWorkspacePoll(req)) return route.fallback();
            requests.push(req.method()+' '+new URL(req.url()).pathname);
            return route.abort();
        };
        await page.route(http,guard);
        try {await run()} finally {await page.unroute(http,guard)}
        assert.deepEqual(requests,[],'Sample investigation contacted a service');
    };
    const fixture=new URL('../examples/fixtures/changing-count/expected-results.json',import.meta.url);
    const checks=JSON.parse(await readFile(fixture,'utf8')).investigate.checks;
    const exerciseSample=async scope=>{
        const lesson=scope.getByTestId('investigation-example');
        const choose=name=>button(name,lesson).click();
        const rows=lesson.locator('table:visible tbody tr');
        await rows.first().waitFor();
        assert.deepEqual(await rows.locator('td').allTextContents(),[
            '11:01','10:00 – 11:00','118','11:06','10:00 – 11:00','120',
        ]);
        await choose('Test the cause');
        assert.deepEqual(await rows.nth(1).locator('td').allTextContents(),['10:59:40','11:04:00','2','Second only']);
        assert.deepEqual(await rows.last().locator('td').allTextContents(),['11:00:00','11:00:10','1','Outside hour']);
        for(const [time,count] of [['11:06','120'],['11:01','118']]) {
            await choose('At '+time);
            assert.equal(await lesson.getByTestId('sample-count').innerText(),count);
        }
        await choose('Share evidence');
        const record=lesson.locator('input[type=radio]:checked');
        const exchange=lesson.getByTestId('sample-exchange');
        let original;
        for(const [label,id] of [['First count','first'],['Repeat count','repeat'],['Arrivals','arrivals']]) {
            await choose(label);
            await record.and(page.locator(':focus')).waitFor();
            assert.equal(await record.inputValue(),id);
            if(id==='first'){
                assert(!await exchange.isVisible());
                await lesson.locator('.d4-sample-raw summary').click();
            }
            await exchange.waitFor();
            assert(await exchange.evaluate(el=>el.scrollTop===0 && el.scrollHeight<=el.clientHeight+1));
            const {request,response}=JSON.parse(await exchange.innerText());
            assert.equal(request.id,'changing-count-'+id);
            assert.equal(response.id,request.id);
            assert.deepEqual(response.result.structuredContent.results,checks[id].results);
            if(id==='first') original=request.params.arguments;
            if(id==='repeat') assert.deepEqual(request.params.arguments,original);
        }
        await record.press('ArrowLeft');
        assert.equal(await record.inputValue(),'repeat');
        assert(await exchange.isVisible());
        assert.equal(JSON.parse(await exchange.innerText()).id,'repeat');
        await record.press('ArrowRight');
        assert.equal(await record.inputValue(),'arrivals');
        assert(await lesson.evaluate(el=>el.scrollWidth<=el.clientWidth+1),'Sample evidence overflows the lesson');
        await choose('Compare runs');
    };
    let delayedCatalog;
    for(const action of ['Overview','Findings','Investigate','Decisions','SPL Library','Discovery','Report Library',
                         'Knowledge Base','Dashboards','Modules','Capabilities','How it works','Summaries']) {
        if(action==='Capabilities') {
            // Deliver an earlier tab's response only after the sample's network guard is active.
            await page.route(url+'/api/capabilities',route=>{delayedCatalog=route},{times:1});
        }
        await nav(action);
        await page.locator('.d4-panel-title').getByRole('heading',{name:action,exact:true}).waitFor();
        assert.equal(await page.locator('.dt4sms-top-shell:visible').count(),0);
        if(action==='Investigate') {
            const work=page.getByTestId('workbench');
            await work.getByText('Dependency evidence',{exact:true}).waitFor();
            await work.getByLabel('Only objects with gaps').check();
            assert.equal(await work.locator('.d4-objects details').count(),1);
            await work.getByLabel('Only objects with gaps').uncheck();
            const indexSearch=work.getByLabel('Search environment indexes');
            await indexSearch.fill('alpha');
            await indexSearch.press('Enter');
            await see('Names differ only by capitalization');
            assert.equal(await page.getByTestId('impact-review').count(),0);
            assert(await button('Use alpha',work).isVisible());
            await button('Use Alpha',work).click();
            await page.getByTestId('impact-review').waitFor();
            assert((await work.locator('.d4-scope-summary').innerText()).includes('Alpha'));
            const scoped=page.waitForResponse(r=>r.url().endsWith('/api/modules/workbench/knowledge')
                &&r.request().postDataJSON().topic==='edge_proxy');
            await work.getByLabel('Search environment indexes').fill('edge_proxy');
            await work.getByLabel('Search environment indexes').press('Enter');
            await scoped;
            await page.getByTestId('impact-review').waitFor();
            // The same legacy report is untyped in Compare, so a quiet zero would be misleading.
            assert.equal(await work.locator('.d4-scope-totals b').last().innerText(),'unknown');
            const filter=work.getByLabel('Object or source');
            await filter.fill('Edge request rate');
            const opener=button('Try a sample investigation');
            const sample=page.getByTestId('investigation-example-dialog');
            const resumed=async()=>{
                await sample.waitFor({state:'hidden'});
                await opener.and(page.locator(':focus')).waitFor();
                assert.equal(await filter.inputValue(),'Edge request rate');
                assert.match(await work.locator('.d4-scope-summary strong').innerText(),/edge_proxy/);
            };
            await sampleOnly(async()=>{
                await opener.press('Enter');
                await sample.waitFor();
                assert(await sample.evaluate(el=>el.matches('dialog:modal')&&el.contains(document.activeElement)));
                await exerciseSample(sample);
                await button('Share evidence',sample).click();
                const download=page.waitForEvent('download');
                await button('Download sample handoff',sample).click();
                const exported=await readFile(await (await download).path(),'utf8');
                for(const fact of ['Synthetic','Offline simulation','edge_demo','changing-count-first','changing-count-repeat',
                    'changing-count-arrivals','1767265180']) assert(exported.includes(fact),fact);
                for(const privateText of ['edge_proxy','Edge request rate',...stamps]) assert(!exported.includes(privateText));
                await button('Close sample',sample).click();
                await resumed();
                await opener.click();
                await sample.waitFor();
                await page.keyboard.press('Escape');
                await resumed();
            });
            await filter.fill('');
            await button('Case notes',work).click();
            const note=work.getByPlaceholder('What should you check next?');
            await note.fill('Verify the edge path');
            await button('Activity history',work).click();
            await work.getByText('Activity history · edge_proxy').waitFor();
            await work.getByLabel('Search environment indexes').fill('service_01');
            await work.getByLabel('Search environment indexes').press('Enter');
            await button('Case notes',work).click();
            assert.equal(await note.inputValue(),'');
            await work.getByLabel('Search environment indexes').fill('edge_proxy');
            await work.getByLabel('Search environment indexes').press('Enter');
            assert.equal(await note.inputValue(),'Verify the edge path');
            await pin.click();
            await sidebar.waitFor();
            await click('Hand off index');
            await page.locator('.d4-confirmation').getByText(/Investigate.*edge_proxy/).waitFor();
            await page.keyboard.press('Escape');
            await nav('Findings');
            await sidebar.waitFor();
            await nav('Investigate');
            await sidebar.waitFor();
            await pin.click();
            await work.getByLabel('Search environment indexes').fill('edge_proxy');
            await work.getByLabel('Search environment indexes').press('Enter');
            await button('Case notes',work).click();
            assert.equal(await note.inputValue(),'Verify the edge path');
            await button('Dependencies',work).click();
            await button('Clear filters',work).click();
            await work.getByText('Dependency evidence',{exact:true}).waitFor();
        }
        if(action==='How it works') {
            assert(delayedCatalog,'Expected the preceding Capabilities request');
            const catalogResponse=await readFixture(delayedCatalog);
            assert(catalogResponse.ok());
            assert.equal(await button('Hand off index').count(),0);
            assert(!await page.getByTestId('investigation-example-dialog').isVisible());
            const desktop=page.viewportSize();
            await page.setViewportSize({width:375,height:812});
            await sampleOnly(async()=>{
                await delayedCatalog.fulfill({response:catalogResponse});
                await exerciseSample(page);
                await page.locator('summary',{hasText:'Developer examples'}).click();
                await page.locator('details[open] a[href$="#investigate/changing-count"]').waitFor();
                assert(await page.evaluate(()=>[document.documentElement,document.querySelector('#d4-panels')]
                    .every(el=>el.scrollWidth<=el.clientWidth+1)),'Sample page overflows at 375px');
            });
            await page.setViewportSize(desktop);
        }
        if(action==='Report Library') {
            if(await page.getByTestId('report-viewer-title').isVisible()) await click('All saved runs');
            await page.locator('#report-library-heading').waitFor();
            // Contextual links share a panel, even when classic Chat prefers its own page.
            const panels=page.locator('#d4-panels');
            const route=()=>page.evaluate(()=>history.state.discovery);
            const libraryRoute=await route();
            const opened=async (stamp,other='')=>{
                await sidebar.waitFor();
                await chatDraft.and(page.locator(':focus')).waitFor();
                assert.equal(await sidebar.getByTestId('chat-report-source').inputValue(),stamp);
                assert.equal(await sidebar.getByTestId('chat-report-compare').inputValue(),other);
                assert(await panels.isVisible());
            };
            const find=page.getByLabel('Find saved discoveries');
            await find.fill(stamps[0]);
            const row=panels.locator('[data-run="'+stamps[0]+'"]');
            await button('Ask Chat',row).click();
            await opened(stamps[0]);
            assert.deepEqual(await route(),libraryRoute);
            assert.equal(await find.inputValue(),stamps[0]);
            await chatDraft.fill('Keep my unsent question');
            await button('Ask Chat',row).click();
            await opened(stamps[0]);
            assert.equal(await chatDraft.inputValue(),'Keep my unsent question');
            await chatDraft.fill('');
            await pin.click();
            await find.fill('');
            // A successful aggregate comparison is not an inspection of its baseline.
            const pairDialog=page.getByTestId('activity-comparison');
            const notice=pairDialog.getByTestId('pair-baseline');
            const compare=page.locator('.d4-finder').getByTestId('compare-saved-reports');
            await compare.click();
            await pairDialog.getByTestId('pair-0').selectOption(stamps[1]);
            await pairDialog.getByTestId('pair-1').selectOption(stamps[0]);
            await notice.getByText('Earlier report unopened in this tab').waitFor();
            assert((await notice.innerText()).includes('2026-10-03'));
            await pairDialog.getByTestId('pair-1').selectOption('');
            await notice.waitFor({state:'detached'});
            await pairDialog.getByTestId('pair-1').selectOption(stamps[0]);
            await button('Inspect baseline',notice).click();
            await page.getByTestId('report-viewer-title').waitFor();
            await click('All saved runs');
            await compare.click();
            await button('Verify sources',pairDialog).waitFor();
            assert.equal(await notice.count(),0);
            const comparisonRoute=await route();
            await button('Use both reports in Chat',pairDialog).click();
            await opened(stamps[1],stamps[0]);
            assert.deepEqual(await route(),comparisonRoute);
            await pin.click();
            const reportRequest=page.waitForResponse(r=>r.url().endsWith('/reports/v2_intelligence_blueprint_20261024_090000.json'));
            await button('Read findings').first().click();
            const reportBody=(await (await reportRequest).json()).content;
            await page.getByTestId('report-viewer-title').waitFor();
            const brief=page.getByLabel('Evidence brief',{exact:true});
            await brief.getByText(/15 of 169 checked names/).waitFor();
            await button('Freshness',brief).click();
            await see('/discovery_metrics/freshness');
            const readerRoute=await route();
            await button('Ask about this run',panels).click();
            await opened(stamps[1]);
            assert.deepEqual(await route(),readerRoute);
            assert.equal(await page.locator('.d4-pointer').innerText(),'/discovery_metrics/freshness');
            await pin.click();
            await click('Browse archive');
            await page.locator('#report-library-heading').waitFor();
            await click('Hide archive');
            const filter=page.getByLabel('Filter section names');
            await filter.fill('discovered inventory');
            assert.equal(await page.locator('.d4-record-section').count(),1);
            await page.locator('.d4-record-section button').click();
            await see('This object is empty in the saved report');
            await click('Section JSON');
            assert.deepEqual(JSON.parse(await page.locator('.d4-report-fields pre').textContent()),{});
            await filter.fill('discovery metrics');
            await page.locator('.d4-record-section button').click();
            await click('Open Freshness');
            assert.equal(await page.locator('.d4-pointer').innerText(),'/discovery_metrics/freshness');
            await click('Open Stale indexes');
            await button('Next',page.locator('.d4-report-fields')).click();
            await see('11–20 of 154 items');
            await click('View full JSON');
            await click('Browse sections');
            await see('11–20 of 154 items');
            await page.getByLabel('Filter these fields or values').fill('edge_proxy');
            await page.locator('.d4-report-fields dd').getByText('"edge_proxy"').waitFor();
            await button('Discovery metrics',page.locator('.d4-crumbs')).click();
            await click('Section JSON');
            assert.deepEqual(JSON.parse(await page.locator('.d4-report-fields pre').textContent()),reportBody.discovery_metrics);
            await click('View full JSON');
            const source=JSON.parse(await page.locator('.d4-record pre').textContent());
            assert.equal(source.overview.total_indexes,169);
            assert.deepEqual(source,reportBody);
            await click('Browse sections');
            assert.equal(await filter.inputValue(),'discovery metrics');
            await click('Open Freshness');
            await click('Open Stale indexes');
            assert.equal(await page.getByLabel('Filter these fields or values').inputValue(),'edge_proxy');
            // Inspect a different source without returning to the run list. A
            // pending, failed or superseded response must not count as opened.
            const rail=page.getByRole('complementary',{name:'Sources for this run'});
            const sourceButton=file=>rail.locator('[data-file="'+file+'"]');
            const findings='v2_intelligence_blueprint_20261024_090000.json';
            const interpretation='v2_ai_summary_20261024_090000.json';
            const endpoint=url+'/reports/'+interpretation;
            const editor=rail.getByTestId('reader-handoff');
            const title=page.getByTestId('report-viewer-title');
            const progress=(scope,file)=>scope.locator('.d4-question').filter({
                has:page.locator('[data-file="'+file+'"]')
            }).getByTestId('question-check');
            await rail.getByText('1 of 2 opened').waitFor();
            await progress(rail,findings).filter({hasText:'1 of 1 opened'}).waitFor();
            await progress(rail,interpretation).filter({hasText:'0 of 1 opened'}).waitFor();
            assert.equal(await editor.getByTestId('handoff-toggle').getAttribute('aria-expanded'),'false');
            await page.getByTestId('reader-gaps').getByText('Definitions need review').waitFor();
            const coverage=page.getByTestId('reader-gaps').getByTestId('definition-coverage');
            await coverage.getByText('2 listed · 1 confirmed fully inspected',{exact:true}).waitFor();
            await coverage.getByText('1 listed · 1 confirmed fully inspected',{exact:true}).waitFor();
            await page.getByTestId('reader-gaps').getByText(findings,{exact:true}).first().waitFor();
            await button('All files',rail).click();
            await page.route(endpoint,r=>r.fulfill({status:404,json:{detail:'private server message'}}),{times:1});
            await sourceButton(interpretation).click();
            await button('Retry source').waitFor();
            await page.getByRole('alert').filter({hasText:'No conclusion can be drawn'}).waitFor();
            assert.equal(await title.count(),0);
            assert.equal(await page.getByText('private server message').count(),0);
            await rail.getByText('1 of 2 opened').waitFor();
            let resume;
            const pause=new Promise(resolve=>{resume=resolve});
            await page.route(endpoint,async r=>{await pause;await r.continue()},{times:1});
            const pending=page.waitForRequest(endpoint);
            await click('Retry source');
            await pending;
            await rail.getByText(/Opening…/).waitFor();
            assert.equal(await editor.getByTestId('handoff-toggle').getAttribute('aria-expanded'),'false');
            await sourceButton(findings).click();
            await title.filter({hasText:'Full findings'}).waitFor();
            const late=page.waitForResponse(endpoint);
            resume();
            await (await late).finished();
            await rail.getByText('1 of 2 opened').waitFor();
            assert.equal(await sourceButton(findings).getAttribute('aria-current'),'true');
            await button('Group by question',rail).click();
            await progress(rail,interpretation).filter({hasText:'0 of 1 opened'}).waitFor();
            await sourceButton(interpretation).click();
            await rail.getByText('2 of 2 opened').waitFor();
            await progress(rail,interpretation).filter({hasText:'1 of 1 opened'}).waitFor();
            await editor.getByTestId('handoff-toggle').click();
            await editor.getByTestId('finding-limits').getByText('2 listed · 1 confirmed fully inspected',{exact:true}).waitFor();
            await editor.getByTestId('handoff-toggle').click();
            assert.equal(await sourceButton(interpretation).getAttribute('aria-current'),'true');
            await page.goBack();
            await title.filter({hasText:'Full findings'}).waitFor();
            await page.goForward();
            await title.filter({hasText:'AI summary'}).waitFor();
            assert(!JSON.stringify(await page.evaluate(()=>history.state)).includes(interpretation));
            const together=button('Compare findings and summary · 2 files',rail);
            const group=page.getByRole('region',{name:'Read together'});
            await page.route(endpoint,r=>r.fulfill({status:403,json:{detail:'private server message'}}),{times:1});
            await together.click();
            await group.getByRole('alert').getByText(interpretation,{exact:true}).waitFor();
            // An earlier successful open cannot fill in a failure on this comparison.
            await group.getByTestId('question-check').filter({hasText:'1 of 2 opened'}).waitFor();
            assert.equal(await editor.getByTestId('handoff-toggle').getAttribute('aria-expanded'),'false');
            assert.equal(await group.getByTestId('question-record').count(),2);
            assert.equal(await group.getByText('private server message').count(),0);
            await group.getByTestId('reader-gaps').getByText('Definitions need review').waitFor();
            await group.getByTestId('definition-coverage').getByText('2 listed · 1 confirmed fully inspected',{exact:true}).waitFor();
            await group.locator('[data-file="'+findings+'"]').getByTestId('reader-gaps').getByText(findings,{exact:true}).first().waitFor();
            await button('Retry separately',group).click();
            await title.filter({hasText:'AI summary'}).waitFor();
            await together.click();
            await group.getByText(/Synthetic example · 15 of 169/).first().waitFor();
            await group.getByTestId('question-check').filter({hasText:'2 of 2 opened'}).waitFor();
            assert.equal(await group.getByRole('alert').count(),0);
            await click('All saved runs');
            await page.locator('.d4-archive .d4-finder').waitFor();
            assert.equal(await page.getByTestId('discovery-status-card').count(),0);

            // List choices follow the current run between the library and the rail.
            // Opening a regular file must preserve an explicitly expanded extras list.
            const run=stamp=>page.locator('.d4-finder [data-run="'+stamp+'"]');
            const baseline=run(stamps[0]);
            const original='v2_intelligence_blueprint_'+stamps[0]+'.json';
            const otherFile=additional(stamps[0]);
            const reads=[];
            const countSource=request=>{
                if(request.url().startsWith(url+'/reports/')) reads.push(request.url().slice((url+'/reports/').length));
            };
            page.on('request',countSource);
            await button('3 files',baseline).click();
            await progress(baseline,original).filter({hasText:'1 of 2 opened'}).waitFor();
            const clock=scope=>scope.locator('input[type="datetime-local"]');
            await baseline.getByText(/Other files · 1/).waitFor();
            await clock(baseline).fill('2026-10-03T09:00');
            const observed=baseline.locator('[data-file="'+otherFile+'"]').getByTestId('source-stamp');
            await observed.filter({hasText:'After cutoff'}).waitFor();
            assert.match(await observed.innerText(),/Lab west.*09:01:00 UTC/);
            assert.deepEqual(reads,[]);
            await baseline.locator('[data-file="'+extra(stamps[0])+'"]').waitFor();
            await baseline.getByTestId('source-stamp').filter({hasText:'07:50 UTC · date unavailable'}).waitFor();
            await baseline.locator('[data-file="'+original+'"]').click();
            await title.waitFor();
            await sourceButton(extra(stamps[0])).waitFor();
            assert.equal(await clock(rail).inputValue(),'2026-10-03T09:00');
            await click('All saved runs');
            await baseline.locator('[data-file="'+extra(stamps[0])+'"]').waitFor();
            await button('All files',baseline).click();
            await baseline.locator('[data-file="'+original+'"]').click();
            await title.waitFor();
            await button('Group by question',rail).waitFor();
            await click('All saved runs');
            await button('Group by question',baseline).waitFor();
            assert.deepEqual(reads,[original,original]);
            await button('3 files',run(older)).click();
            await button('All files',run(older)).waitFor();
            assert.equal(await clock(run(older)).inputValue(),'');
            assert.equal(await run(older).locator('details').evaluate(el=>el.open),true);

            // A failed member stays visibly unresolved, with no retries or unrelated reads.
            await button('3 files',baseline).click();
            await page.route(url+'/reports/'+otherFile,r=>r.fulfill({status:403,json:{}}),{times:1});
            await baseline.locator('[data-file="'+extra(stamps[0])+'"]').waitFor();
            await baseline.getByTestId('read-question').click();
            await group.locator('[data-file="'+otherFile+'"]').getByRole('alert').filter({hasText:'Source unavailable'}).waitFor();
            await progress(rail,original).filter({hasText:'1 of 2 opened'}).waitFor();
            await click('All saved runs');
            await progress(baseline,original).filter({hasText:'1 of 2 opened'}).waitFor();
            await baseline.locator('[data-file="'+extra(stamps[0])+'"]').waitFor();
            await page.unroute(url+'/reports');
            page.off('request',countSource);
            assert.deepEqual(reads,[original,original,original,otherFile]);
        }
        if(action==='SPL Library') {
            await page.getByTestId('context-library-filter-spl_library').waitFor();
            assert.equal(await page.getByTestId('rag-workspace-status').count(),0);
            await page.getByTestId('context-library-view-spl-details').click();
            await page.getByTestId('context-library-detail-spl-query').waitFor();
            assert((await page.getByTestId('library-detail').textContent()).includes(savedSearch.attributes.spl_query));
            await click('Close Detail');
            await page.getByTestId('library-detail').waitFor({state:'hidden'});
        }
        if(action==='Knowledge Base') {
            assert(!await page.getByTestId('rag-workspace-status').isVisible());
            await click('Manage Knowledge Base');
            await page.getByTestId('rag-workspace-status').waitFor();
            await click('Back to sources');
        }
        if(action==='Overview') {
            await see('Readiness was not recorded for this run.');
            assert(!/\b0\/100\b/.test(await page.locator('.d4-panels').innerText()));
            await see('No discovery running');
        }
        if(action==='Findings') {
            await see('Some sections are missing from this report.');
            assert(!/\b0 coverage gaps/.test(await page.locator('.d4-panels').innerText()));
        }
        if(action==='Discovery') {
            if(await page.getByTestId('report-viewer-title').isVisible()) await click('All saved runs');
            await button('Browse saved runs').waitFor();
            assert.equal(await page.locator('.d4-finder').count(),0);
        }
    }
    const readySummary=page.waitForResponse(r=>r.url().endsWith('/summarize-session'),{timeout:12000});
    await click('Open summary');
    const summaryResponse=await readySummary;
    assert.equal(summaryResponse.request().postDataJSON().timestamp,'20261024_090000');
    assert.equal(summaryResponse.status(),200);
    assert.equal(summaryResponse.request().postDataJSON().saved_only,true);
    await page.locator('.d4-summary').getByText('Synthetic example · 15 of 169',{exact:false}).first().waitFor({timeout:12000}).catch(async e=>{
        console.error((await page.locator('body').innerText()).slice(-650),failures);
        throw e;
    });
    const savedProduct=page.locator('.d4-summary');
    await savedProduct.getByText(/This count measures index membership/).waitFor();
    await savedProduct.getByText(/Compare the same indexes across runs/).first().waitFor();
    const share=page.getByRole('dialog',{name:'Review summary for sharing'});
    await page.route('**/api/incognito/export',route=>route.fulfill({status:409,json:{detail:'private error'}}),{times:1});
    await button('Share summary',savedProduct).click();
    await share.getByText(/Could not prepare a masked copy/).waitFor();
    assert.equal(await share.locator('pre').count(),0);
    assert.equal(await share.getByRole('button').count(),1);
    assert.equal(await share.getByText(/private error/).count(),0);
    await button('Close',share).click();
    await button('Share summary',savedProduct).click();
    const shared=await share.locator('pre').innerText();
    assert.match(shared,/Synthetic example/);
    assert.match(shared,/Evidence gaps/);
    assert.match(shared,/Next check/);
    assert.match(shared,/\[1\] Activity/);
    assert.match(shared,/\[2\] Missing event count/);
    assert.match(shared,/idx_\d+.*?\[2\]/);
    assert(!shared.includes('edge_proxy'),'An index leaked into the prepared copy');
    const transfer=page.waitForEvent('download');
    await button('Download summary',share).click();
    const summaryFile=await transfer;
    assert.equal((await readFile(await summaryFile.path(),'utf8')).trim(),shared.trim());
    const requested=share.locator('.d4-download-status');
    await requested.filter({hasText:'Download requested'}).waitFor();
    assert((await requested.innerText()).includes(summaryFile.suggestedFilename()));
    await page.keyboard.press('Escape');
    await share.waitFor({state:'hidden'});
    await savedProduct.getByText('Check the evidence used for this interpretation').click();
    await savedProduct.getByText('[1] Activity',{exact:true}).waitFor();
    await savedProduct.getByText('[2] Missing event count',{exact:true}).waitFor();
    await savedProduct.getByRole('button',{name:/Inspect Missing event count · Recorded findings · entry 1/}).click();
    await see('/finding_ledger/0/data');
    assert.equal(await page.locator('.d4-pointer').innerText(),'/finding_ledger/0/data');
    await page.goBack();
    await savedProduct.waitFor();
    const summaryEntry=await page.evaluate(()=>history.state.discovery);
    await nav('Overview');
    // The workspace records a new entry in an effect after rendering.
    // Wait for both before exercising a single Back from Overview.
    await page.locator('#d4-panels[data-page="Overview"]').waitFor();
    await page.waitForFunction(({id,n})=>history.state?.discovery?.id===id &&
        history.state.discovery.n>n,summaryEntry);
    const overviewEntry=await page.evaluate(()=>history.state.discovery);
    for(let pass=0; pass<2; pass++) {
        if(pass) {
            await page.goForward();
            await page.locator('#d4-panels[data-page="Overview"]').waitFor();
            assert.deepEqual(await page.evaluate(()=>history.state.discovery),overviewEntry);
        }
        await page.goBack();
        await savedProduct.waitFor();
        assert.deepEqual(await page.evaluate(()=>history.state.discovery),summaryEntry);
    }
    assert(!page.url().includes('20261024'));
    // A separate owner-defined product from a run that already has a saved summary.
    const designer=page.locator('dialog.d4-designer');
    await button('Tailor summary',page.locator('.d4-summary')).click();
    await button('Shift handoff',designer).click();
    await designer.getByLabel('Owner context').fill('Unconfirmed incoming shift concern');
    await designer.getByLabel('Who is this for?').fill('Telemetry team');
    await designer.getByLabel('What decision').fill('Should the shift lead escalate missing traffic?');
    assert.equal(await button('Interpret with AI',designer).count(),0);
    const preview=page.waitForResponse(r=>r.url().endsWith('/chat'));
    await button('Build from evidence',designer).click();
    const reply=await preview;
    assert.equal(reply.request().postDataJSON().brief_mode,'evidence');
    assert.equal((await reply.json()).report_route,'local');
    await designer.getByText(/15 of 169 checked names/).waitFor();
    const template=page.waitForEvent('download');
    await button('Download template',designer).click();
    const saved=await readFile(await (await template).path(),'utf8');
    assert(!saved.includes('Unconfirmed')&&!saved.includes('20261024'));
    assert.equal(JSON.parse(saved).audience,'Telemetry team');
    const output=page.waitForEvent('download');
    await button('Download brief',designer).click();
    const briefText=await readFile(await (await output).path(),'utf8');
    for(const literal of ['Unconfirmed incoming shift concern','15 of 169','discovery_metrics.freshness','v2_intelligence_blueprint_20261024_090000.json']){
        assert(briefText.includes(literal));
    }
    await designer.getByLabel('Who is this for?').fill('');
    assert(await button('Build from evidence',designer).isDisabled());
    await designer.locator('input[type=file]').setInputFiles({name:'brief.json',mimeType:'application/json',buffer:Buffer.from(saved)});
    await designer.getByText(/Template loaded/).waitFor();
    assert.equal(await designer.getByLabel('Owner context').inputValue(),'');
    await button('Build from evidence',designer).click();
    await button('Inspect activity',designer).click();
    await see('/discovery_metrics/freshness');
    await nav('Chat');
    // Reading other pages didn't change the single-run scope selected in the reader.
    assert.equal(await page.getByTestId('chat-report-source').inputValue(),stamps[1]);
    assert.equal(await page.getByTestId('chat-report-compare').inputValue(),'');
    await page.getByTestId('chat-report-source').selectOption(stamps[0]);
    await page.getByTestId('chat-report-compare').selectOption(stamps[1]);
    await click('Open chat settings');
    await click('Sources');
    await page.getByText('Search the Knowledge Base',{exact:true}).first().waitFor();
    await click('Model behavior');
    await page.locator('#chat-settings-model-title').waitFor();
    await page.keyboard.press('Escape');
    await page.locator('.chat-settings-modal-shell').waitFor({state:'hidden'});
    assert(await button('Open chat settings').evaluate(el=>document.activeElement===el));
    await click('Side by side');
    const comparison=page.getByTestId('activity-comparison');
    await button('Index evidence',comparison).click();
    await comparison.getByLabel('Find an index').fill('edge_proxy');
    await button('Verify sources',comparison).click();
    await comparison.getByText('How to verify the evidence').waitFor();
    await button('Index evidence',comparison).click();
    assert.equal(await comparison.getByLabel('Find an index').inputValue(),'edge_proxy');
    await page.setViewportSize({width:390,height:844});
    await comparison.getByLabel('Find an index').fill('EDGE_PROXY');
    const exactName=comparison.getByRole('checkbox',{name:/Exact name/});
    const verify=button('Verify edge_proxy',comparison);
    assert(await verify.isVisible());
    await exactName.check();
    assert.equal(await verify.count(),0);
    await comparison.getByLabel('Find an index').fill('edge_proxy');
    await verify.click();
    await comparison.getByTestId('pair-records').waitFor();
    assert(await comparison.evaluate(el=>el.scrollWidth<=el.clientWidth+1));
    await page.setViewportSize({width:1440,height:1010});
    await page.keyboard.press('Escape');
    await comparison.waitFor({state:'hidden'});
    await page.getByTestId('chat-report-compare').selectOption('');
    await click('Hand off index');
    await page.locator('.d4-confirmation').getByText(/Current selection.*Chat/).waitFor();
    await page.keyboard.press('Escape');
    await page.locator('.d4-next-source').getByText('Next question',{exact:false}).waitFor();
    await see('Earlier questions used');
    await page.getByLabel('Chat message input').fill('Give me an evidence brief');
    await click('Send chat message');
    await page.getByTestId('chat-report-citation').nth(2).waitFor();
    await page.getByTestId('chat-reply-markdown').last().getByText('This measures membership',{exact:false}).waitFor();
    await nav('Briefing');
    if(process.env.FOUR_TEST_SAVES==='1'){
        await view();
        await nav('Decisions');
        await click('Open decision');
        await see('Saved · revision');
        assert.equal(await earlier.inputValue(),'Supported');
        assert.equal(await later.inputValue(),'Incomplete');
        assert.equal(await decision.inputValue(),'Keep monitoring');
        await see('Restored from revision 1 · no rechecks since reopening');
        const amendment=page.getByLabel('Reason and next check');
        const unsaved='Review original scope before resolving.';
        await amendment.fill(unsaved);
        await see('Draft · unsaved decision edits');
        // Simulate a second saved target without writing an unrelated decision.
        await page.route('**/api/discovery/decisions/recent?*',async route=>{
            const response=await readFixture(route);
            const data=await response.json();
            const original=data.entries[0];
            data.entries.push({...original,target:{...original.target,earlier:older}});
            await route.fulfill({response,json:data});
        },{times:1});
        await nav('Decisions');
        const openSaved=button('Open decision');
        await openSaved.nth(1).click();
        await button('Cancel',discard).click();
        await openSaved.first().click();
        await see('Draft · unsaved decision edits');
        assert.equal(await amendment.inputValue(),unsaved);
        assert.equal(await earlier.inputValue(),'Supported');
        assert.equal(await later.inputValue(),'Incomplete');
        await page.locator('.d4-scope>button').click();
        await click('Refresh evidence');
        await button('Cancel',discard).click();
        assert.equal(await amendment.inputValue(),unsaved);
        await page.locator('.d4-scope>button').click();
        await click('Back to briefing');
        await firstGrid.locator('button').nth(1).click();
        await button('Return to draft',discard).click();
        await see('Draft · unsaved decision edits');
        assert.equal(await amendment.inputValue(),unsaved);
        await click('Preview handoff');
        const restored=page.locator('#d4-handoff');
        assert.match(await restored.textContent(),/Restored from revision 1 · no rechecks since reopening/);
        assert(!(await restored.textContent()).includes('attempts 0'));
        await click('Back to briefing');
        await click('Inspect saved records');
        await click('Recheck earlier record');
        await see('Recheck attempts · 1');
        await see('Saved count matches');
        await earlier.selectOption('Supported');
        assert.equal(await page.getByText('no rechecks since reopening',{exact:false}).filter({visible:true}).count(),1);
        const rival=await browser.newPage();
        rival.setDefaultTimeout(6000);
        await rival.goto(url);
        await button('Inspect saved records',rival).click();
        await rival.getByText('Saved · revision',{exact:false}).waitFor();
        await rival.getByLabel('Reason and next check').fill('Recheck permissions.');
        const amended=rival.waitForResponse(r=>r.url().endsWith('/api/discovery/decisions/save'));
        await button('Save amendment',rival).click();
        assert.equal((await amended).status(),200);
        await rival.getByText('Saved · revision',{exact:false}).waitFor();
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
    for(const theme of ['light','dark','neo','system']) {
        await page.evaluate(name=>localStorage.setItem('dt4sms_theme_preference',name),theme);
        await view();
        if(theme==='system') {
            for(const colorScheme of ['dark','light']) {
                await page.emulateMedia({colorScheme});
                await page.locator('html[data-theme="'+colorScheme+'"] .d4').waitFor();
                // A single contrast sample can miss the low-contrast middle of a crossfade.
                const fadingLabels=await page.locator('.d4-account-tools .dt4sms-shell-action').evaluateAll(
                    buttons=>buttons.filter(button=>getComputedStyle(button).transitionProperty
                        .split(/,\s*/).some(prop=>['all','color','background-color'].includes(prop)))
                        .map(button=>button.dataset.testid));
                assert.deepEqual(fadingLabels,[]);
                assert.deepEqual((await page.evaluate(auditContrast,'.d4')).failures,[]);
            }
        }
        for(const step of ['Briefing','Inspect saved records','Chat','Appearance settings']) {
            if(step==='Chat') {
                await nav(step);
                await page.getByLabel('Chat message input').waitFor();
                await page.getByTestId('chat-report-source').waitFor();
                assert.equal(await page.locator('.d4-source-controls #chat-report-source').count(),1);
            } else if(step!=='Briefing') await click(step);
            if(step==='Appearance settings') {
                await page.locator('.d4-swatch').first().waitFor();
                assert.equal(await page.getByTestId('settings-theme-option-'+theme).getAttribute('aria-pressed'),'true');
            }
            const audit=await page.evaluate(auditContrast,step==='Appearance settings'?'.settings-modal-shell':'.d4');
            assert(audit.checked>10);
            assert.deepEqual(audit.failures,[]);
            assert.deepEqual(audit.nestedControls,[]);
        }
    }
    await page.setViewportSize({width:390,height:844});
    await view();
    // Keep paired dates legible and the evidence limitation visible on narrow screens.
    for(const width of [320,375,390,430,768,1024,1440]) {
        await page.setViewportSize({width,height:900});
        const dates=page.locator('.d4-chart time');
        assert.deepEqual(await dates.allTextContents(),['2026-10-03','2026-10-24']);
        assert.deepEqual(await dates.evaluateAll(list=>list.map(t=>t.getClientRects().length)),[1,1]);
        const bounds=page.locator('.d4-case small');
        assert(await bounds.isVisible());
        assert.match(await bounds.innerText(),/Exact search times unavailable/);
        assert(await page.locator('#d4-main').evaluate(el=>el.scrollWidth<=el.clientWidth+1),'horizontal overflow at '+width);
    }
    await page.setViewportSize({width:390,height:844});
    const mobileNav=async name=>{
        await click('Navigation');
        await nav(name);
    };
    for(const name of ['Overview','Discovery','SPL Library','Chat']) {
        await mobileNav(name);
        const panel=page.locator(name==='Chat'?'.d4-conversation':'.d4-panels');
        await panel.waitFor();
        if(name==='Chat') await page.getByTestId('chat-report-source').waitFor();
        else await panel.getByRole('heading',{level:1,name,exact:true}).waitFor();
        assert(await panel.evaluate(el=>el.scrollWidth<=el.clientWidth+1),name+' scrolls horizontally');
    }
    await page.getByTestId('header-incognito').click();
    const privacyPanel=page.getByTestId('incognito-popover');
    assert.equal(await page.getByTestId('incognito-provider-status').innerText(),'Offline preview · AI is off');
    assert.match(await privacyPanel.innerText(),/no AI provider or live Splunk searches/);
    assert.match(await privacyPanel.innerText(),/can miss names in free text/);
    assert.doesNotMatch(await privacyPanel.innerText(),/cloud service|on your own network/i);
    await button('Close incognito mode details',privacyPanel).click();
    const providerRequests=[];
    page.on('request',r=>{
        const path=new URL(r.url()).pathname;
        if(/^\/api\/(llm|credentials)(\/|$)/.test(path)) providerRequests.push(path);
    });
    await mobileNav('Settings');
    await click('Add MCP Server');
    await page.locator('#mcp-url').fill('https://example.invalid/services/mcp');
    await click('AI models');
    const aiPanel=page.getByTestId('ai-provider-status');
    await aiPanel.waitFor();
    assert.match(await aiPanel.innerText(),/Offline preview · AI is off/);
    assert.match(await aiPanel.innerText(),/Do not enter credentials/);
    assert.equal(await button('Add AI Model').count(),0);
    assert.equal(await page.locator('#llm-provider,#llm-api-key,#llm-model,#llm-test-results').count(),0);
    assert.equal(await page.getByTestId('llm-test-connection').count(),0);
    await click('Memory');
    assert(!await aiPanel.isVisible());
    await click('MCP servers');
    assert.equal(await page.locator('#mcp-url').inputValue(),'https://example.invalid/services/mcp');
    assert.equal(await button('Review settings').count(),0);
    await click('Save as New Configuration');
    await page.getByLabel(/Use this connection.*after saving/).waitFor();
    assert(!await page.getByLabel(/Use this connection.*after saving/).isChecked());
    await page.keyboard.press('Escape');
    await click('AI models');
    assert.equal(await button('Review settings').count(),0);
    assert.equal(await button('Save Connection').count(),0);
    await page.getByTestId('settings-tab-troubleshoot').click();
    await page.getByTestId('settings-troubleshooter').waitFor();
    assert.equal(await page.getByTestId('troubleshoot-kind-llm').count(),0);
    assert.equal(await page.locator('#troubleshoot-llm-api-key').count(),0);
    assert.deepEqual(providerRequests,[]);
    await page.getByTestId('settings-tab-access').click();
    await click('Incognito');
    assert.equal(await page.getByTestId('settings-incognito-provider').innerText(),'Offline preview · AI is off');
    await click('Sign-in & API');
    await click('Review settings');
    await page.locator('.d4-settings-review').waitFor();
    await button('Save access settings').waitFor();
    await click('Back to editing');
    let packageCalls=0;
    await page.route('**/api/dependencies',r=>++packageCalls===1?r.fulfill({status:503,json:{}}):
        r.fulfill({json:{packages:[{name:'example',version:'1.3'},{name:'other',version:'0.2'}]}}));
    await page.getByTestId('settings-tab-packages').click();
    await click('Try again');
    await page.getByLabel('Filter packages').fill('1.3');
    await see('1 of 2 packages');
    assert.equal(await page.locator('.d4-packages dt').innerText(),'example');
    assert.equal(packageCalls,2);
    assert(!await button('Review settings').isVisible());
    await page.getByTestId('settings-tab-connections').click();
    assert.equal(await page.locator('#mcp-url').inputValue(),'https://example.invalid/services/mcp');
    await page.getByTestId('settings-tab-appearance').click();
    await page.getByTestId('settings-theme-option-light').click();
    await page.locator('html[data-theme=light] .d4-swatch[aria-pressed=true]').waitFor();
    assert(await page.locator('.d4-settings-pane').evaluate(el=>el.scrollWidth<=el.clientWidth+1));
    await page.getByTestId('settings-preview-welcome-splash').click();
    await page.getByTestId('welcome-splash-steps').waitFor();
    await page.setViewportSize({width:1280,height:820});
    // An assigned analyst can change browser preferences without the admin configuration endpoint.
    const reader=await browser.newPage();
    reader.setDefaultTimeout(8000);
    reader.on('pageerror',e=>failures.push(e.message));
    let opening=false,configReads=0;
    let releasePrivacy;
    const delayedPrivacy=new Promise(resolve=>{releasePrivacy=resolve;});
    await reader.route('**/*',async route=>{
        const target=route.request().url();
        if(!target.startsWith(url+'/')) return route.abort();
        if(target===url+'/api/incognito/status') await delayedPrivacy;
        if(target===url+'/api/auth/status') return route.fulfill({json:{
            authenticated:true,auth_enabled:true,user:{id:9,username:'analyst',role:'analyst'},
        }});
        if(target===url+'/api/config') {
            if(opening) configReads++;
            return route.fulfill({status:403,json:{}});
        }
        return route.continue();
    });
    await reader.goto(url+'/?ui=4');
    const account=button('Account menu for analyst',reader.locator('.d4-rail'));
    const menu=reader.getByRole('menu',{name:'Account',exact:true});
    const appearance=menu.getByRole('menuitem',{name:'Appearance',exact:true});
    const signOut=menu.getByRole('menuitem',{name:'Sign out',exact:true});
    const focused=target=>target.and(reader.locator(':focus')).waitFor();
    await account.waitFor();
    const early=reader.locator('#d4-chat-toggle');
    await early.click();
    const pending=button('Cancel opening Chat',reader);
    await pending.waitFor();
    assert.equal(await early.getAttribute('aria-expanded'),'false');
    await pending.click();
    await early.click();
    await pending.waitFor();
    releasePrivacy();
    await reader.locator('#d4-chat.d4-pinned').waitFor();
    await early.click();
    assert.equal(await account.locator('b').innerText(),'analyst');
    assert.equal(await account.locator('small').innerText(),'Analyst');
    assert.match(await account.getAttribute('title'),/analyst access/);
    assert.equal(await account.getAttribute('aria-haspopup'),'menu');
    assert.equal(await account.getAttribute('aria-expanded'),'false');
    assert.equal(await reader.getByTestId('header-auth-indicator').count(),0);
    assert.equal(await reader.getByTestId('header-logout-button').count(),0);
    opening=true;
    await account.press('ArrowUp');
    await focused(signOut);
    assert.equal(await account.getAttribute('aria-expanded'),'true');
    await reader.keyboard.press('ArrowDown');
    await focused(appearance);
    await reader.keyboard.press('ArrowUp');
    await focused(signOut);
    await reader.keyboard.press('Escape');
    await focused(account);
    assert.equal(await account.getAttribute('aria-expanded'),'false');
    await account.press('ArrowDown');
    await focused(appearance);
    await reader.getByRole('heading',{level:1,name:'Index activity',exact:true}).click();
    await menu.waitFor({state:'hidden'});

    await reader.setViewportSize({width:390,height:844});
    const navigation=button('Navigation',reader);
    const drawer=reader.getByRole('dialog',{name:'Navigation',exact:true});
    await navigation.click();
    await account.click();
    await focused(appearance);
    await reader.keyboard.press('Escape');
    await menu.waitFor({state:'hidden'});
    await focused(account);
    assert(await drawer.isVisible());
    await reader.keyboard.press('Escape');
    await focused(navigation);
    await navigation.click();
    await account.click();
    await appearance.click();
    await drawer.waitFor({state:'hidden'});
    await reader.getByTestId('settings-theme-option-dark').click();
    await reader.locator('html[data-theme=dark] .d4-personal').waitFor();
    assert.equal(await reader.getByTestId('settings-connections-panel').count(),0);
    assert.equal(await reader.getByTestId('settings-tab-users').count(),0);
    assert.equal(await reader.getByTestId('settings-tab-packages').count(),0);
    assert.equal(configReads,0);
    await reader.close();
    // Only the displayed status changes. No provider is configured or contacted.
    const statusPage=await browser.newPage();
    statusPage.setDefaultTimeout(6000);
    statusPage.on('pageerror',e=>failures.push(e.message));
    await statusPage.addInitScript(()=>localStorage.setItem('dt4sms_welcome_splash_dismissed_v1','1'));
    let configured,provider_kind;
    await statusPage.route('**/*',route=>{
        const target=route.request().url();
        if(!target.startsWith(url+'/')) return route.abort();
        if(target===url+'/connection-info') return route.fulfill({json:{
            ...info,synthetic_preview:false,status:configured?'partial':'disconnected',
            llm:{configured,provider:'CUSTOM',model:configured?'example':''},
        }});
        if(target===url+'/api/incognito/status') return route.fulfill({json:{state:{active:false,provider_kind}}});
        return route.continue();
    });
    for(const [enabled,kind,expected] of [
        [false,'cloud',/No AI model configured/],
        [true,undefined,/AI location unknown/],
        [true,'local',/Local AI endpoint/],
        [true,'cloud',/Cloud AI/],
    ]) {
        configured=enabled;
        provider_kind=kind;
        await statusPage.goto(url+'/?ui=4');
        await statusPage.getByTestId('header-incognito').click();
        assert.match(await statusPage.getByTestId('incognito-provider-status').innerText(),expected);
        const details=await statusPage.getByTestId('incognito-popover').innerText();
        assert.match(details,/earlier messages/);
        assert.match(details,/retain reports and chat history/);
        assert.match(details,/real search terms/);
    }
    await statusPage.close();
    await page.goto(url+'/?ui=3');
    await page.getByTestId('workspace-tab-knowledge-base').waitFor();
    assert.equal(await page.locator('.d4').count(),0);
    assert.deepEqual(failures,[]);
    console.log('4.0 briefing, evidence, relationship paths, Chat, handoff, isolation, classic and responsive checks passed');
} finally {await browser.close()}

// Separate from the analyst exercise. Only this browser context sees the conflicting dates.
async function checkConflictingDates(browser) {
    const page=await browser.newPage({viewport:{width:1440,height:1010},timezoneId:'America/Los_Angeles'});
    page.setDefaultTimeout(6000);
    page.on('pageerror',e=>failures.push(e.message));
    const cutoff='2026-12-21T16:00:00Z';
    const stamp='20261223_100000',conflict='20261224_100000';
    const history='Object L7 was assigned to Blue on 2026-12-20 at 12:00 UTC.';
    // Clock order contradicts calendar order. Neither the filename nor the modification
    // date is an observation; the historical fact also predates its later observation.
    const examples=[
        ['panel_definition_archive',{start:'2026-12-20T23:59:59Z'},/2026-12-20 23:59:59 UTC.*Earlier than cutoff/],
        ['saved_search_archive',{start:cutoff},/2026-12-21 16:00:00 UTC.*At cutoff/],
        ['view_response',{start:'2026-12-22T00:00:01Z'},/2026-12-22 00:00:01 UTC.*After cutoff/],
        ['collection_status',{kind:'collection',start:'2026-12-21T15:59:59Z',end:'2026-12-21T16:00:01Z'},
            /Collection window.*15:59:59.*16:00:01 UTC.*Spans cutoff/],
        ['search_receipt',{time_utc:'15:59'},/15:59 UTC.*date unavailable.*Cannot compare/],
        ['access_history',{},/Observation time unavailable.*Cannot compare/],
        ['object_history',{start:'2026-12-21T16:00:01Z'},/2026-12-21 16:00:01 UTC.*After cutoff/],
    ];
    const rows=examples.map(([kind,observation])=>({
        name:kind+'_'+stamp+'.txt',session_timestamp:stamp,type:'txt',artifact_kind:'report',
        size_bytes:128,modified_at:'2026-12-25T00:00:00Z',briefing_cutoff:cutoff,
        observation:{kind:'observation',source_scope:'Lab west',...observation},
    }));
    const disagreement=rows.slice(0,2).map((file,i)=>({...file,
        name:file.name.replace(stamp,conflict),session_timestamp:conflict,
        briefing_cutoff:i?'2026-12-21T17:00:00Z':cutoff,
    }));
    const guided='20261225_100000';
    const records=['panel_definition','saved_search','archive_policy','bookmark','UI_search'].map(kind=>({
        ...rows[1],name:kind+'_'+guided+'.txt',session_timestamp:guided,
    }));
    const [panel,search,archive,bookmark,ui]=records.map(file=>file.name);
    const provisionalRun='20261226_100000';
    const provisionalFiles=['P35_panel_definition','S78_saved_search','B52_bookmark'].map(kind=>({
        ...rows[1],name:kind+'_'+provisionalRun+'.txt',session_timestamp:provisionalRun,
    }));
    const correctionRun='20261228_100000';
    const corrections=['L1_ledger','C2_correction','C3_correction'].map((kind,i)=>({
        ...rows[i],name:kind+'_'+correctionRun+'.txt',session_timestamp:correctionRun,
    }));
    // Only observation scope distinguishes these catalog candidates. Both decoys
    // precede the relevant file, with the same workspace and exact cutoff.
    const scopeRun='20261227_100000';
    const west='West node · current · operator';
    const scopeFiles=[
        ['view_response',west],
        ['A_catalog','East node · current · operator'],
        ['B_catalog','West node · current · guest'],
        ['C_catalog',west],
    ].map(([kind,source_scope])=>({
        ...rows[1],name:kind+'_'+scopeRun+'.txt',session_timestamp:scopeRun,workspace_label:'Shared library',
        observation:{...rows[1].observation,source_scope},
    }));
    const migration='D870 records a failed migration from Copper to Cedar in the archive.';
    const relay='T541 logged a cobalt relay interruption on Thursday.';
    const bookmarkBody='Synthetic source · '+bookmark+'\n'+relay;
    const permission='Rae lost team_reader at 13:30. No alternative read grant for billing at cutoff.';
    const calendar='Planned migration of accounts. No completion record.';
    const bodies=new Map([[rows[6].name,history],[panel,migration],[bookmark,bookmarkBody],
        [rows[0].name,calendar],[rows[1].name,permission],
        [corrections[0].name,'Copper ledger total 50.'],
        [corrections[1].name,'First correction gives 42.'],
        [corrections[2].name,'Second correction gives 47. Timeout before page 2.']]);
    const reads=[];
    let catalogReads=0;
    await page.route('**/*',async route=>{
        const target=route.request().url();
        if(!target.startsWith(url+'/')) {
            failures.push('Off-origin request in cutoff test');
            return route.abort();
        }
        if(target===url+'/reports') {
            catalogReads++;
            const response=await readFixture(route);
            const data=await response.json();
            data.reports.push(...rows,...disagreement,...records,...provisionalFiles,...scopeFiles,...corrections);
            return route.fulfill({response,json:data});
        }
        if(target.startsWith(url+'/reports/')) {
            const name=target.slice((url+'/reports/').length);
            reads.push(name);
            const file=[...rows,...records,...provisionalFiles,...scopeFiles,...corrections].find(f=>f.name===name);
            if(!file) return route.fulfill({status:404,json:{}});
            return route.fulfill({json:{type:'text',observation:file.observation,
                content:bodies.get(name)??'Synthetic source · '+name}});
        }
        return route.continue();
    });
    const button=(scope,name)=>scope.getByRole('button',{name,exact:true});
    const run=id=>page.locator('.d4-finder [data-run="'+id+'"]');
    const listed=run(stamp);
    const clock=scope=>scope.getByLabel('Compare with cutoff (UTC)');
    const source=(scope,i)=>scope.locator('[data-file="'+rows[i].name+'"]');
    const checkStamp=async(scope,i)=>source(scope,i).getByTestId('source-stamp').filter({hasText:examples[i][2]}).waitFor();
    const warnings=/Earlier than cutoff|At cutoff|After cutoff|Spans cutoff|Cannot compare/;
    await page.goto(url+'/?ui=4');
    await button(page.locator('.d4-rail'),'Report Library').click();
    await button(listed,'7 files').click();
    await clock(listed).waitFor();
    assert.equal(await clock(listed).getAttribute('type'),'datetime-local');
    assert.equal(await clock(listed).inputValue(),'2026-12-21T16:00');
    for(const i of rows.keys()) await checkStamp(listed,i);
    assert.deepEqual(reads,[]);

    // The same draft follows the run through the finder, single-file and grouped readers.
    const initialCatalogReads=catalogReads;
    const draft=page.getByTestId('reader-handoff');
    const field=name=>draft.getByTestId('handoff-'+name);
    const finding=field('finding'),decision=field('decision'),detail=field('detail'),next=field('next');
    const preview=field('text'),notes=field('sources'),review=field('review');
    const checkpoint=draft.getByTestId('evidence-checkpoint');
    const assessments=checkpoint.getByTestId('question-assessments');
    const checkAssessment=async(title,value)=>{
        assert.equal(await assessments.locator('b').count(),1);
        assert.equal(await assessments.locator('b').innerText(),value);
        assert((await assessments.innerText()).includes(title));
        assert.doesNotMatch(await notes.innerText(),/Evidence gap|Disputed|Supported/);
        for(const row of await checkpoint.locator('.d4-checkpoint-row span').allInnerTexts())
            assert.doesNotMatch(row,/Gap|Disputed|Supported/);
    };
    const chip=name=>draft.locator('[data-testid="handoff-cite"][data-name="'+name+'"]');
    const cite=async i=>{
        await finding.focus();
        await chip(rows[i].name).click();
    };
    const references=text=>text.match(/\[[^\[\]]+\]/g)||[];
    const offered=()=>field('cite').evaluateAll(buttons=>buttons.map(b=>b.dataset.name).sort());
    const unreviewed=async()=>{
        assert.equal(await preview.count(),0);
        assert.equal(await checkpoint.count(),0);
    };
    const reject=async invalid=>{
        await review.click();
        await field('errors').filter({hasText:/\S/}).waitFor();
        // The error renders before focus moves on the next animation frame.
        // Wait for both so a pending focus change cannot redirect the next edit.
        await field(invalid).and(page.locator(':focus')).waitFor();
        await unreviewed();
    };
    await listed.getByTestId('handoff-toggle').click();
    assert.equal(await field('toggle').getAttribute('aria-expanded'),'true');
    await reject('decision');
    assert.deepEqual(await offered(),[]);
    assert.deepEqual(reads,[]);

    await source(listed,6).click();
    const rail=page.getByRole('complementary',{name:'Sources for this run'});
    const current=page.getByTestId('record-check').getByTestId('source-stamp');
    await current.filter({hasText:examples[6][2]}).waitFor();
    await page.getByText(history,{exact:true}).waitFor();
    const attribution=scope=>scope.getByTestId('historical-attribution');
    const cue=attribution(page.getByTestId('record-check'));
    await cue.waitFor();
    assert.match(await cue.innerText(),/contained.*author.*audit trail.*binding.*active definition/s);
    await checkStamp(rail,6);
    await clock(rail).fill('2026-12-22T00:00');
    await current.filter({hasText:'Earlier than cutoff'}).waitFor();
    await checkStamp(rail,2);
    await button(rail,'Use briefing cutoff').click();
    await current.filter({hasText:examples[6][2]}).waitFor();
    assert.deepEqual(reads,[rows[6].name]);

    assert.equal(await rail.getByTestId('handoff-toggle').getAttribute('aria-expanded'),'true');
    assert.deepEqual(await offered(),[rows[6].name]);
    const claim='Check the effective assignment.';
    await decision.selectOption('Use');
    await finding.fill(claim);
    await reject('finding');
    await cite(6);
    const single=(await finding.inputValue()).trim();
    assert(single.includes(claim));
    assert.equal(references(single).length,1);
    await review.click();
    assert((await preview.innerText()).includes(single));
    assert((await notes.innerText()).includes(rows[6].name));
    assert(!(await preview.innerText()).includes(history),'No source body in the handoff');
    await finding.fill(single+' [Unknown999]');
    assert.equal(await preview.count(),0);
    await reject('finding'); // A valid citation does not excuse a second, unknown one.
    await finding.fill(single);
    await decision.selectOption('Hold');
    await reject('next'); // A hold needs a resolving check even with a valid reference.
    const action='Verify which saved search was bound at the cutoff.';
    await next.fill(action);

    const question=rail.locator('.d4-question').filter({has:source(page,0)});
    const assessment=question.getByTestId('claim-assessment');
    await question.getByTestId('read-question').click();
    const together=page.getByRole('region',{name:'Read together'});
    await together.getByTestId('question-check').filter({hasText:'2 of 2 opened'}).waitFor();
    for(const i of [0,1]) await checkStamp(together,i);
    assert.equal(await attribution(together.getByTestId('question-record')).count(),1,'Two archived definitions need only one reminder');
    await assessment.selectOption('disputed');
    assert.equal(await assessment.inputValue(),'disputed');
    assert.deepEqual(await offered(),[0,1,6].map(i=>rows[i].name).sort());
    assert.equal((await finding.inputValue()).trim(),single);
    assert.equal(await next.inputValue(),action);
    assert.equal(await decision.inputValue(),'Hold');
    await finding.fill('Compare the panel');
    await cite(0);
    const [panelRef]=references(await finding.inputValue());
    assert(panelRef);
    await finding.fill('Compare the panel '+panelRef+' with the saved search ');
    await cite(1);
    const both=(await finding.inputValue()).trim();
    const refs=references(both);
    assert.equal(refs.length,2);
    assert.notEqual(refs[1],panelRef);
    assert.equal(both.replace(/\s+/g,' '),'Compare the panel '+panelRef+' with the saved search '+refs[1]);
    const attributed='The earlier analyst reported two revisions '+panelRef;
    const wording=page.getByTestId('attribution-review');
    await finding.fill(attributed);
    await review.click();
    await wording.getByRole('button',{name:/earlier analyst reported/}).click();
    assert.equal(await finding.evaluate(el=>document.activeElement===el&&el.value.slice(el.selectionStart,el.selectionEnd)),'earlier analyst reported');
    assert.equal(await finding.inputValue(),attributed);
    assert((await preview.innerText()).includes(attributed));
    const readCount=reads.length;
    const overclaim='The theory relies on a planned migration '+panelRef+'. Rae had no other billing grant '+refs[1]+'.';
    await finding.fill(overclaim);
    await review.click();
    const evidenceLines=wording.getByTestId('attribution-source');
    assert.equal(await evidenceLines.count(),2);
    assert((await evidenceLines.filter({hasText:permission}).innerText()).includes(refs[1]));
    assert((await evidenceLines.filter({hasText:calendar}).innerText()).includes(panelRef));
    await wording.getByRole('button',{name:/no other billing grant/}).click();
    assert.equal(await finding.evaluate(el=>el.value.slice(el.selectionStart,el.selectionEnd)),'no other billing grant');
    assert((await preview.innerText()).includes(overclaim));
    await finding.fill('The calendar shows a plan '+panelRef+'. Rae had no other read grant for billing at cutoff '+refs[1]+'.');
    await review.click();
    assert.equal(await wording.count(),0);
    const proposed='Obtain the bound Billing revision. Compare IDs with the job completion record.';
    await next.fill(proposed);
    await review.click();
    for(const phrase of ['bound Billing revision','Compare IDs with the job completion record']) {
        await wording.getByRole('button',{name:'Review “'+phrase+'”'}).click();
        assert.equal(await next.evaluate(el=>document.activeElement===el&&el.value.slice(el.selectionStart,el.selectionEnd)),phrase);
    }
    assert.equal(await next.inputValue(),proposed);
    assert.equal(await decision.inputValue(),'Hold');
    assert.equal(await evidenceLines.count(),0);
    assert((await preview.innerText()).includes(proposed));
    await finding.fill('Access denied '+panelRef+'. This explains the omission.');
    await next.fill('Compare the earlier definition.');
    await review.click();
    for(const [input,phrase] of [[finding,'explains the omission'],[next,'Compare the earlier definition']]) {
        await wording.getByRole('button',{name:'Review “'+phrase+'”'}).click();
        assert.equal(await input.evaluate(el=>document.activeElement===el&&el.value.slice(el.selectionStart,el.selectionEnd)),phrase);
    }
    assert.equal(await evidenceLines.count(),0);
    await finding.fill('Access denied '+panelRef+'. This could explain the omission.');
    await next.fill(action);
    await review.click();
    assert.equal(await wording.count(),0);
    assert.equal(reads.length,readCount);
    await finding.fill(both);
    await review.click();
    assert.equal(await wording.count(),0);
    const text=await preview.innerText();
    for(const detail of [both,action,'Hold']) assert(text.includes(detail),detail);
    const sources=await notes.innerText();
    await checkAssessment('What does the calculation include?','Disputed');
    assert.match(sources,/Lab west/);
    for(const [i,file] of rows.entries()) {
        assert.equal(sources.includes(file.name),i<2,file.name);
        assert(!text.includes(file.name),file.name);
    }
    await assessment.selectOption('gap');
    assert.equal(await rail.getByTestId('decision-progress').locator('[data-status="gap"]').innerText(),'1 gap');
    assert.equal(await preview.count(),0);
    assert.equal(await field('reconfirm').count(),0);
    await review.click();
    await checkAssessment('What does the calculation include?','Evidence gap');

    await clock(rail).fill('');
    assert.equal(await assessment.inputValue(),'');
    assert.equal(await preview.count(),0);
    assert.equal((await finding.inputValue()).trim(),both);
    assert.equal(await next.inputValue(),action);
    assert(await review.isDisabled());
    await field('reconfirm').click();
    await review.click();
    assert((await preview.innerText()).includes(both));
    assert.equal(await assessments.count(),0);
    assert.doesNotMatch(await notes.innerText(),/Evidence gap|Disputed|Earlier than cutoff|At cutoff/);
    assert.equal(await rail.getByTestId('source-stamp').filter({hasText:warnings}).count(),0);
    assert.equal(await together.getByTestId('source-stamp').filter({hasText:warnings}).count(),0);
    assert.equal(await rail.getByTestId('discovery-report-row').count(),rows.length);
    await button(rail,'Use briefing cutoff').click();
    for(const i of [0,1]) await checkStamp(together,i);
    assert.equal(await attribution(together.getByTestId('question-record')).count(),1,'Two archived definitions need only one reminder');
    assert.equal(await preview.count(),0);
    assert(await review.isDisabled());
    await button(together,'All saved runs').click();
    await listed.getByText('3 of 7 opened').waitFor();
    assert.equal((await listed.getByTestId('handoff-finding').inputValue()).trim(),both);
    assert.equal(await next.inputValue(),action);
    assert(await review.isDisabled());
    await field('reconfirm').click();
    await review.click();
    for(const detail of [both,action]) assert((await preview.innerText()).includes(detail),detail);
    for(const detail of ['Earlier than cutoff','At cutoff']) assert((await notes.innerText()).includes(detail),detail);
    await button(run(conflict),'2 files').click();
    assert.equal(await clock(run(conflict)).inputValue(),'');
    assert.equal(await run(conflict).getByTestId('source-stamp').filter({hasText:warnings}).count(),0);
    await run(conflict).getByTestId('handoff-toggle').click();
    assert.equal(await finding.inputValue(),'');
    assert.deepEqual(await offered(),[]);
    await decision.selectOption('Exclude');
    await finding.fill(both);
    await reject('finding'); // Previously valid references are unavailable in this unopened run.
    await button(listed,'7 files').click();
    assert.equal(await decision.inputValue(),'Hold');
    assert.equal((await finding.inputValue()).trim(),both);
    assert.equal(await next.inputValue(),action);
    assert.equal(catalogReads,initialCatalogReads);
    assert.deepEqual(reads,[rows[6].name,rows[0].name,rows[1].name]);

    // All files are visible and the suggestions make no judgment about required evidence.
    const offset=reads.length;
    await button(run(guided),'5 files').click();
    const directory=run(guided);
    const prompt=page.getByTestId('claim-prompt');
    const input=prompt.getByTestId('claim-input');
    const openSelected=prompt.getByTestId('claim-open');
    const cancel=prompt.getByTestId('claim-clear');
    const extraRow=(scope,name)=>scope.locator('[data-testid="discovery-report-row"][data-file="'+name+'"]');
    const checkClaim=(scope,name)=>scope.locator('[data-testid="claim-check"][data-name="'+name+'"]');
    const noSelection=async()=>{
        assert.equal(await prompt.count(),0);
        assert.equal(await page.getByTestId('claim-input').count(),0);
    };
    const selectRecord=async(scope,name)=>{
        const before=reads.length;
        const trigger=checkClaim(scope,name);
        await trigger.click();
        const row=extraRow(scope,name);
        const inline=scope.locator('[data-testid="claim-prompt"][data-name="'+name+'"]');
        const heading=inline.getByRole('heading');
        await heading.locator('bdi').waitFor();
        await heading.and(page.locator(':focus')).waitFor();
        assert.equal(await prompt.count(),1);
        assert.equal(await trigger.getAttribute('aria-expanded'),'true');
        assert.equal(await row.getAttribute('aria-expanded'),null);
        assert.equal(await inline.getAttribute('data-name'),name);
        const title=await heading.locator('bdi').innerText();
        assert([name,await row.locator('strong').innerText()].includes(title),title);
        assert.equal(await prompt.getAttribute('data-mode'),'ask');
        await prompt.locator('p').filter({hasText:/\S/}).first().waitFor();
        await prompt.locator('small').filter({hasText:/\S/}).first().waitFor();
        assert.equal(await input.inputValue(),'');
        assert.equal(await input.getAttribute('maxlength'),'400');
        assert.equal(await prompt.getByTestId('opened-check').count(),0);
        assert.equal(await prompt.getByTestId('claim-context').count(),0);
        assert(await openSelected.isEnabled());
        assert(await cancel.isEnabled());
        assert.equal(reads.length,before);
    };
    await noSelection();
    await directory.getByText('Suggested questions from filenames').waitFor();
    await directory.getByText('Other files · 3').waitFor();
    await extraRow(directory,bookmark).waitFor();
    assert.doesNotMatch(await directory.innerText(),/Optional corroboration/);
    await run(guided).getByTestId('read-question').click();
    await together.getByTestId('question-check').filter({hasText:'2 of 2 opened'}).waitFor();
    await together.getByText(migration,{exact:true}).waitFor();
    await noSelection();
    assert.equal(await draft.locator('textarea').count(),0);
    assert.equal(await rail.getByTestId('claim-assessment').inputValue(),'');
    assert.equal(await field('toggle').getAttribute('aria-expanded'),'false');
    await field('toggle').click();
    await draft.getByText(/Cite what you verified separately/).waitFor();
    assert.equal(await decision.inputValue(),'');
    assert.equal(await finding.inputValue(),'');
    assert.equal(await detail.inputValue(),'');
    assert.equal(await next.inputValue(),'');
    await unreviewed();
    assert.deepEqual(await offered(),[panel,search].sort());

    const check='Verify which exact bookmark worked for this caller.';
    const statement='The panel references a saved search.';
    const [panelId]=references(await chip(panel).innerText());
    const [searchId]=references(await chip(search).innerText());
    assert(panelId&&searchId&&panelId!==searchId);
    await decision.selectOption('Hold');
    await finding.fill(statement);
    await chip(panel).click();
    const authored=await finding.inputValue();
    assert.equal(authored.trim(),statement+' '+panelId);
    const followups=rail.getByTestId('reader-followups');
    const bookmarkSuggestion=scope=>scope.locator('[data-testid="followup-read"][data-name="'+bookmark+'"]');
    const readBookmark=bookmarkSuggestion(followups);
    const lookup=followups.getByTestId('followup-read');
    const questionText='Could the archive recover the original panel snapshot?';
    const migrationQuestion='Did D870 record a failed migration from Copper to Cedar in the archive?';
    const relayQuestion='Did T541 log a cobalt relay interruption on Thursday?';
    const openedMatch=async(scope,name,ref,quote)=>{
        const match=scope.getByTestId('opened-check').getByTestId('opened-match');
        await match.waitFor();
        assert.equal(await match.count(),1);
        assert.equal(await match.getAttribute('data-name'),name);
        assert.equal(await match.getAttribute('data-ref'),ref.slice(1,-1));
        assert.equal(await match.locator('blockquote').innerText(),quote);
        assert.equal(await scope.getByTestId('followup-read').count(),0);
        // The inline heading can identify the selected, still unread candidate.
        const text=await (scope===prompt?scope.getByTestId('opened-check'):scope).innerText();
        for(const unseen of [archive,bookmark,ui].filter(f=>!reads.includes(f)))
            assert(!text.includes(unseen),unseen);
    };
    const requests=[];
    page.on('request',req=>{
        if(!isWorkspacePoll(req)) requests.push(req.method()+' '+req.url());
    });
    assert.equal(await readBookmark.count(),0);
    // A literal hit in a grouped read takes precedence over the archive filename.
    await next.fill(questionText);
    assert.equal(await lookup.getAttribute('data-name'),archive);
    await next.fill(migrationQuestion);
    await openedMatch(followups,panel,panelId,migration);
    assert.equal(await next.inputValue(),migrationQuestion);
    assert.equal(await finding.inputValue(),authored);
    assert.equal(await rail.getByTestId('claim-assessment').inputValue(),'');
    // An opened source in a different run and an unread extra are both out of scope.
    for(const query of [history,relayQuestion]) {
        await next.fill(query);
        assert.equal(await followups.getByTestId('opened-match').count(),0);
        const text=await followups.innerText();
        for(const hidden of [rows[6].name,history,bookmark,relay]) assert(!text.includes(hidden),hidden);
    }
    assert.deepEqual(requests,[]);
    await next.fill('Verify the exact bound search and panel filters.');
    assert.equal(await lookup.count(),0);
    await next.fill('Which object has the same title?');
    assert.equal(await lookup.getAttribute('data-name'),ui);
    await next.fill(check);
    await readBookmark.waitFor();
    for(const name of [archive,bookmark]) await rail.locator('[data-file="'+name+'"]').waitFor();
    await button(rail,'All files').click();
    assert.equal(await rail.getByTestId('discovery-report-row').count(),records.length);
    await button(rail,'Group by question').click();
    await review.click();
    const expected='Hold — '+authored.trim()+'\nNext check — '+check;
    assert.equal(await preview.textContent(),expected);
    await checkpoint.waitFor();
    assert.deepEqual(references(await checkpoint.innerText()),[panelId]);
    assert.deepEqual(reads.slice(offset),[panel,search]);

    // Supporting detail is optional. Each authored claim needs its own evidence.
    const editRow=async(row,target)=>{
        await checkpoint.getByTestId('checkpoint-edit-'+row).click();
        await draft.locator('textarea[data-testid="handoff-'+target+'"]:focus').waitFor();
    };
    await editRow('decision','finding');
    await editRow('next','next');
    assert.equal(await preview.textContent(),expected);
    await editRow('unknown','unknown');
    const unknown=field('unknown');
    await unknown.fill('The effective time is unknown.');
    await unreviewed();
    await reject('unknown');
    await unknown.focus();
    await chip(search).click();
    await review.click();
    assert.equal(await preview.textContent(),'Hold — '+authored.trim()+
        '\nStill unknown — The effective time is unknown. '+searchId+'\nNext check — '+check);
    assert.deepEqual(references(await checkpoint.getByTestId('checkpoint-unknown').innerText()),[searchId]);
    // Review moves focus on the next frame. Let it land before Playwright
    // selects the text and sends Delete, then verify the edit took effect.
    await checkpoint.and(page.locator(':focus')).waitFor();
    await unknown.clear();
    assert.equal(await unknown.inputValue(),'');
    await preview.waitFor({state:'detached'});
    await unreviewed();
    assert.deepEqual(reads.slice(offset),[panel,search]);
    const explanation='  The saved search defines the filter.';
    await detail.fill(explanation);
    await unreviewed();
    await reject('detail');
    await detail.fill(explanation+' [Unknown999]');
    await reject('detail');
    await detail.fill(explanation);
    await chip(search).click();
    const support=await detail.inputValue();
    assert.equal(support.trim(),explanation.trim()+' '+searchId);
    assert.equal(await finding.inputValue(),authored);
    assert.equal(await next.inputValue(),check);
    await finding.fill(statement);
    await reject('finding'); // Detail cannot provide the finding's citation.
    await finding.clear();
    assert.equal(await finding.inputValue(),'');
    await reject('finding'); // Nor can it replace the finding.
    await finding.fill(authored);
    await next.clear();
    assert.equal(await finding.inputValue(),authored);
    assert.equal(await next.inputValue(),'');
    await reject('next'); // A cited detail cannot resolve a Hold.
    assert.equal(await field('errors').innerText(),'Name the check that would resolve the hold.');
    await next.fill(check);
    await chip(panel).click();
    const resolution=await next.inputValue();
    assert.equal(resolution.trim(),check+' '+panelId);

    const reviewed=async()=>{
        await review.click();
        assert.equal(await preview.textContent(),'Hold — '+authored.trim()+
            '\nSupporting detail — '+support.trim()+'\nNext check — '+resolution.trim());
        for(const [row,id] of [['decision',panelId],['detail',searchId],['next',panelId]]) {
            const section=checkpoint.getByTestId('checkpoint-'+row);
            await section.waitFor();
            assert.deepEqual(references(await section.innerText()),[id],row);
        }
        assert((await notes.innerText()).includes(search));
        assert(!(await notes.innerText()).includes(bookmark),'Opening a suggestion does not cite it');
    };
    await reviewed();
    await editRow('detail','detail');
    assert.deepEqual(reads.slice(offset),[panel,search]);

    // Only the separate claim action prepares a question. It never fetches a
    // file, exposes unseen evidence or changes the reviewed handoff.
    const approvedText=await preview.textContent();
    const privateText='pending-claim-7d3094';
    const sent=[];
    // Check every request for private text, including routine polls.
    page.on('request',req=>{
        if(JSON.stringify([req.url(),req.headers(),req.postData()]).includes(privateText)) sent.push(true);
    });
    const checkPrivate=async()=>{
        assert.deepEqual(sent,[]);
        assert.equal(await page.evaluate(s=>JSON.stringify([localStorage,sessionStorage,location.href]).includes(s),privateText),false);
    };
    const followBookmark=async scope=>{
        const more=scope.locator('.d4-source-questions > details');
        await noSelection();
        assert(await more.evaluate(el=>el.open));
        await selectRecord(scope,bookmark);
        assert((await prompt.getByTestId('selection-next').textContent()).includes(resolution.trim()));
        assert.deepEqual(await offered(),[panel,search].sort());
        assert.equal(await preview.textContent(),approvedText);
        assert.equal(await next.inputValue(),resolution);
    };
    await followBookmark(rail);
    await input.fill(relayQuestion);
    assert.equal(await prompt.getByTestId('opened-match').count(),0);
    assert(!(await prompt.innerText()).includes(relay));
    await input.fill(privateText);
    await checkPrivate();
    await selectRecord(rail,archive);
    await input.fill(questionText+' '+privateText);
    await selectRecord(rail,bookmark);
    await input.press('Escape');
    await noSelection();
    assert(await checkClaim(rail,bookmark).evaluate(el=>document.activeElement===el));
    await selectRecord(rail,bookmark);
    await cancel.click();
    await noSelection();
    assert.equal(await preview.textContent(),approvedText);
    assert.deepEqual(requests,[]);
    await button(together,'All saved runs').click();
    await followBookmark(directory);
    await input.fill(privateText);
    await selectRecord(directory,ui);
    await input.fill(privateText);
    await selectRecord(directory,bookmark);
    await checkPrivate();
    assert.equal(await preview.textContent(),approvedText);
    assert.deepEqual(reads.slice(offset),[panel,search]);

    // The follow-up itself opens in one action, even when Other files is collapsed.
    await directory.getByText('Other files · 3').click();
    await prompt.waitFor({state:'detached'});
    await noSelection();
    await extraRow(directory,bookmark).waitFor({state:'hidden'});
    await bookmarkSuggestion(directory).click();
    await page.getByText(bookmarkBody,{exact:true}).waitFor();
    await rail.getByText('3 of 5 opened').waitFor();
    await noSelection();
    assert.deepEqual(reads.slice(offset),[panel,search,bookmark]);
    assert.equal(await readBookmark.count(),0);
    const preserved=async()=>{
        await unreviewed();
        assert.equal(await finding.inputValue(),authored);
        assert.equal(await detail.inputValue(),support);
        assert.equal(await next.inputValue(),resolution);
        assert.equal(await decision.inputValue(),'Hold');
    };
    await preserved();
    assert.equal(await field('reconfirm').count(),0);
    assert.deepEqual(await offered(),[panel,search,bookmark].sort());
    await reviewed();

    // A question can surface lines from grouped and individual reads.
    const afterOpen=requests.length;
    await selectRecord(rail,archive);
    await input.fill(migrationQuestion);
    await openedMatch(prompt,panel,panelId,migration);
    assert(await openSelected.isEnabled());
    assert.equal(await rail.locator('[data-check="match"]').count(),0);
    for(const extra of [archive,bookmark,ui]) {
        await extraRow(rail,extra).waitFor();
        assert(await extraRow(rail,extra).isEnabled());
    }
    // The same question can locate a line only after an explicit single-file read.
    const [bookmarkId]=references(await chip(bookmark).innerText());
    await input.fill(relayQuestion);
    await openedMatch(prompt,bookmark,bookmarkId,relay);
    assert.equal(await preview.textContent(),approvedText);
    assert.equal(await next.inputValue(),resolution);
    assert(!(await notes.innerText()).includes(bookmark));
    await cancel.click();
    await noSelection();
    assert.deepEqual(requests.slice(afterOpen),[]);
    await selectRecord(rail,archive);
    await input.fill('  \n ');
    assert.equal(await prompt.getAttribute('data-mode'),'ask');
    assert(await openSelected.isEnabled());
    await input.fill(questionText+' '+privateText);
    assert.equal(await prompt.getAttribute('data-mode'),'claim');
    await checkPrivate();
    assert(await openSelected.isEnabled());
    assert.equal(await preview.textContent(),approvedText);
    assert.deepEqual(reads.slice(offset),[panel,search,bookmark]);
    await clock(rail).fill('');
    await noSelection();
    await preserved();
    assert(await review.isDisabled());
    await field('reconfirm').click();
    await unreviewed();
    await page.getByTestId('finding-limits').getByText(/Which path was tested/).waitFor();
    await reviewed();
    // Opening the bookmark alone should not attach a warning to unrelated citations.
    assert.equal(await checkpoint.getByTestId('scope-prompt').count(),0);
    assert.equal(catalogReads,initialCatalogReads);
    assert.deepEqual(reads.slice(offset),[panel,search,bookmark]);

    // The previous selection and its question expired with the cutoff.
    await selectRecord(rail,archive);
    await input.fill(questionText+' '+privateText);
    assert.equal(await prompt.getAttribute('data-mode'),'claim');
    assert.equal(await preview.textContent(),approvedText);
    assert.deepEqual(reads.slice(offset),[panel,search,bookmark]);
    await openSelected.click();
    await page.getByText('Synthetic source · '+archive,{exact:true}).waitFor();
    await rail.getByText('4 of 5 opened').waitFor();
    await noSelection();
    await checkPrivate();
    await preserved();
    assert.deepEqual(reads.slice(offset),[panel,search,bookmark,archive]);

    // Reopening a seen record remains direct. The finder in All files mode
    // discards the private question on both cancellation and a run change.
    await extraRow(rail,bookmark).click();
    await page.getByText(bookmarkBody,{exact:true}).waitFor();
    await noSelection();
    await button(page,'All saved runs').click();
    await button(directory,'All files').click();
    await noSelection();
    await selectRecord(directory,ui);
    await input.fill(privateText);
    await cancel.click();
    await noSelection();
    await selectRecord(directory,ui);
    await input.fill(privateText);
    await button(run(conflict),'2 files').click();
    await noSelection();
    await button(directory,'5 files').click();
    await button(directory,'All files').click();
    await noSelection();
    await selectRecord(directory,ui);
    await preserved();
    assert.deepEqual(reads.slice(offset),[panel,search,bookmark,archive,bookmark]);
    await extraRow(directory,ui).click();
    await page.getByText('Synthetic source · '+ui,{exact:true}).waitFor();
    await rail.getByText('5 of 5 opened').waitFor();
    await noSelection();
    await preserved();
    // Returning to a run restores the briefing cutoff. The draft was
    // reviewed with a cleared deadline, so explicitly recheck its scope.
    assert.equal(await clock(rail).inputValue(),'2026-12-21T16:00');
    assert(await review.isDisabled());
    await field('reconfirm').click();
    await reviewed();
    await checkPrivate();
    assert.equal(await preview.textContent(),approvedText);
    for(const name of [archive,ui]) assert(!(await notes.innerText()).includes(name));
    assert.equal(catalogReads,initialCatalogReads);
    assert.deepEqual(reads.slice(offset),[panel,search,bookmark,archive,bookmark,ui]);

    // One opened record is enough for a provisional finding, even with a
    // second suggested record and another file still unread.
    const beforeProvisional=reads.length;
    const [definition,,extra]=provisionalFiles.map(file=>file.name);
    const investigation=run(provisionalRun);
    const provisional=draft.getByTestId('provisional-finding');
    const local=name=>provisional.getByTestId('provisional-'+name);
    const answer=local('finding-input'),limit=local('unknown'),saved=local('text');
    const currentInRail=()=>page.waitForFunction(()=>{
        const rail=document.querySelector('.d4-source-rail');
        const box=rail?.getBoundingClientRect();
        const row=rail?.querySelector('[aria-current=true]')?.getBoundingClientRect();
        return row?.height>0&&row.top>=box.top&&row.bottom<=box.bottom;
    });
    await button(page,'All saved runs').click();
    await button(investigation,'3 files').click();
    assert.equal(await provisional.count(),0);
    await investigation.locator('[data-file="'+definition+'"]').click();
    await rail.getByText('1 of 3 opened').waitFor();
    await currentInRail();
    assert.equal(await provisional.count(),0);
    const provisionalToggle=draft.getByTestId('provisional-toggle');
    await provisionalToggle.click();
    assert.equal(await provisionalToggle.getAttribute('aria-expanded'),'true');
    assert.deepEqual(reads.slice(beforeProvisional),[definition]);
    assert.equal(await local('decision').inputValue(),'');
    assert.equal(await answer.inputValue(),'');
    assert.deepEqual(await local('cite').evaluateAll(chips=>chips.map(c=>c.dataset.name)),[definition]);
    const invalid=async()=>{
        await local('save').click();
        await local('errors').filter({hasText:/\S/}).waitFor();
        assert.equal(await saved.count(),0);
        await unreviewed();
    };
    const observation='Panel names a search.';
    const gap='The effective filter is unknown.';
    await local('decision').selectOption('Hold');
    await answer.fill(observation);
    await invalid();
    await answer.fill(observation+' [P35] [S78]'); // Listed but unopened.
    await invalid();
    await answer.fill(observation);
    await local('cite').click();
    const findingText=observation+' [P35]';
    assert.equal((await answer.inputValue()).trim(),findingText);
    await limit.fill(gap);
    await invalid();
    await limit.focus();
    await local('cite').click();
    const gapText=gap+' [P35]';
    assert.equal((await limit.inputValue()).trim(),gapText);
    await local('save').click();
    const held='Hold — '+findingText+'\nStill unknown — '+gapText;
    assert.equal(await saved.textContent(),held);
    assert.equal(await answer.count(),0);
    assert.equal(await field('toggle').getAttribute('aria-expanded'),'false');
    await button(provisional,'Continue to handoff').click();
    await next.and(page.locator(':focus')).waitFor();
    await unreviewed();
    assert.equal(await decision.inputValue(),'Hold');
    assert.equal((await finding.inputValue()).trim(),findingText);
    assert.equal((await unknown.inputValue()).trim(),gapText);
    assert.equal(await next.inputValue(),'');
    await reject('next'); // Hold still needs a next check at handoff review.
    await field('toggle').click();
    await local('edit').click();
    await answer.and(page.locator(':focus')).waitFor();
    assert.equal((await answer.inputValue()).trim(),findingText);
    const followup='Check the original bookmark.';
    await local('next').fill(followup);
    await local('save').click();
    const revised=held+'\nNext check — '+followup;
    assert.equal(await saved.textContent(),revised);
    await button(page,'All saved runs').click();
    await button(run(conflict),'2 files').click();
    assert.equal(await saved.count(),0);
    await button(investigation,'3 files').click();
    assert.equal(await saved.textContent(),revised);
    await selectRecord(investigation,extra);
    assert.equal(await saved.textContent(),revised);
    assert.deepEqual(reads.slice(beforeProvisional),[definition]);
    await cancel.click();
    await extraRow(investigation,extra).click();
    await rail.getByText('2 of 3 opened').waitFor();
    assert.equal(await saved.textContent(),revised);
    await local('prompt').getByRole('status').filter({hasText:/Evidence changed/}).waitFor();
    await currentInRail();
    await field('toggle').click();
    await unreviewed();
    assert.equal((await next.inputValue()).trim(),followup);
    await decision.selectOption('Exclude');
    await review.click();
    assert.equal(await preview.textContent(),revised.replace(/^Hold/,'Exclude'));
    assert.deepEqual(references(await checkpoint.innerText()),['[P35]','[P35]']);
    assert.deepEqual(reads.slice(beforeProvisional),[definition,extra]);

    // Draft and optional claim must agree on scope without fetching any candidate.
    const [core,east,guest,localCatalog]=scopeFiles;
    const beforeScope=reads.length;
    const scoped=run(scopeRun);
    await button(page,'All saved runs').click();
    await button(scoped,'4 files').click();
    await scoped.locator('[data-file="'+core.name+'"]').click();
    await rail.getByText('1 of 4 opened').waitFor();
    await field('toggle').click();
    const catalogCheck='Check the catalog for a replacement';
    await next.fill(catalogCheck);
    assert.equal(await lookup.getAttribute('data-name'),localCatalog.name);
    const purpose=async(container,file)=>{
        const element=container.getByTestId(container===prompt?'selection-purpose':'source-purpose');
        await element.waitFor();
        const text=await element.innerText();
        assert((await container.innerText()).includes(file.observation.source_scope),file.name);
        assert.match(text,/functional|equivalent|replacement|successor/i);
        assert.equal(text.includes('Different scope'),file!==localCatalog,text);
    };
    await selectRecord(rail,localCatalog.name);
    await purpose(prompt,localCatalog);
    await cancel.click();
    for(const file of [east,guest,localCatalog]) {
        const row=extraRow(rail,file.name);
        await purpose(row,file);
        await row.getByTestId('source-stamp').filter({hasText:'At cutoff'}).waitFor();
    }
    for(const file of [east,guest]) {
        await selectRecord(rail,file.name);
        await purpose(prompt,file);
        await input.fill(catalogCheck);
        await purpose(prompt,file);
        assert.equal(await rail.locator('[data-check="match"]').getAttribute('data-file'),localCatalog.name);
        assert.equal(await lookup.getAttribute('data-name'),localCatalog.name);
        await cancel.click();
    }
    assert.deepEqual(reads.slice(beforeScope),[core.name]);
    assert.deepEqual(await offered(),[core.name]);
    // Cross-scope context remains accessible one record at a time by explicit choice.
    const requested=[core.name];
    for(const file of [east,guest,localCatalog]) {
        await extraRow(rail,file.name).click();
        requested.push(file.name);
        await rail.getByText(requested.length+' of 4 opened').waitFor();
        await page.getByText('Synthetic source · '+file.name,{exact:true}).waitFor();
        await currentInRail();
        await noSelection();
        assert.deepEqual(reads.slice(beforeScope),requested);
        assert.equal(await next.inputValue(),catalogCheck);
    }

    // The ledger is uncontested. Two corrections disagree, only one has
    // a reported collection limit, and each record has its own observation.
    const beforeCorrections=reads.length;
    await button(page,'All saved runs').click();
    await button(run(correctionRun),'3 files').click();
    await run(correctionRun).getByTestId('read-question').click();
    await together.getByTestId('question-check').filter({hasText:'3 of 3 opened'}).waitFor();
    const questionTitle='What do the saved files show?';
    const rate=rail.getByRole('combobox',{name:'Assess this question · '+questionTitle});
    await rate.selectOption('disputed');
    await field('toggle').click();
    assert.deepEqual(references(await draft.getByTestId('finding-limits').innerText()),['[C3]']);
    await decision.selectOption('Hold');
    await finding.fill('Corrections disagree [C2, C3].');
    await detail.fill('Ledger lists 50 [L1].');
    await next.fill('Verify Copper ledger total.');
    const authoredCorrection='Hold — Corrections disagree [C2, C3].\nSupporting detail — Ledger lists 50 [L1].\nNext check — Verify Copper ledger total.';
    for(const [option,status] of [['disputed','Disputed'],['supported','Supported']]) {
        if(option!=='disputed') await rate.selectOption(option);
        await unreviewed();
        const excerpt=followups.getByTestId('opened-match');
        assert.equal(await excerpt.getAttribute('data-ref'),'L1');
        assert.doesNotMatch(await excerpt.innerText(),/disputed|supported|limits/i);
        await review.click();
        await checkAssessment(questionTitle,status);
        assert.equal(await preview.textContent(),authoredCorrection);
        const chips=row=>checkpoint.getByTestId('checkpoint-'+row).locator('span').allInnerTexts();
        assert.deepEqual(await chips('detail'),['[L1]']);
        assert.deepEqual(await chips('decision'),['[C2]','[C3] Limits · After cutoff']);
        assert.equal(await notes.locator('.d4-handoff-source').count(),3);
        for(const [i,file] of corrections.entries()) {
            const record=notes.locator('.d4-handoff-source').filter({hasText:file.name});
            assert.match(await record.getByTestId('source-stamp').innerText(),examples[i][2]);
            assert.equal((await record.innerText()).includes('1 limit found'),i===2);
        }
    }
    assert.deepEqual(reads.slice(beforeCorrections).sort(),corrections.map(f=>f.name).sort());
    assert.equal(catalogReads,initialCatalogReads);
    await page.close();
    console.log('Conflicting UTC dates, provisional findings, cited handoffs, cutoff resets and scope-aware additional reads passed');
}
