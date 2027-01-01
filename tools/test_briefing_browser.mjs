// A single synthetic report in the compiled shell. No live server or credentials.
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {chromium} from 'playwright';
import {auditContrast} from './browser_contrast.mjs';

const origin='https://discovery.invalid';
const assets=new URL('../src/static/',import.meta.url);
const timestamp='20261126_103000';
const filename='v2_intelligence_blueprint_'+timestamp+'.json';
const fixture=JSON.parse(execFileSync(process.env.FRONTEND_BUILD_PYTHON||'python',['-B','-c',`
from tests.test_briefing_environment import sample
from discovery.briefing_apps import application_investigation
from tests.test_briefing_dependencies import example, dependency_trace
from discovery.briefing_environment import environment_briefing
import json
source=sample()
for section, data in example().items():
    source.setdefault(section,{}).update(data)
graph=source["object_dependencies"]
for i in range(8):
    graph["objects"].append(dict(graph["objects"][0],object_id=f"{i+10:064x}",name=f"Order volume {i+1}"))
graph["sources"]["views"]["verified"]+=8
apps=['web_store','delivery','platform_metrics','legacy_console']
traces={a:dependency_trace(source,app=a) for a in apps}
traces.update({str(i):dependency_trace(source,node=i) for i in range(len(graph['objects']))})
source['overview'].update(server_roles=['search_head','indexer'])
source['overview']['knowledge_object_counts']={'views':13,'saved_searches':1,'macros':1,'lookups':0,'data_models':0}
source['overview']['total_knowledge_objects']=15
print(json.dumps(dict(environment=environment_briefing(source),traces=traces,
    apps={name:application_investigation(source,name,for_reader=True) for name in apps})))
`],{cwd:fileURLToPath(new URL('../',import.meta.url)),encoding:'utf8'}));
const browser=await chromium.launch({args:['--disable-background-networking']});
try {
    for(const theme of ['light','dark']) {
        const context=await browser.newContext({offline:true,serviceWorkers:'block',colorScheme:theme,viewport:{width:1450,height:970}});
        const errors=[];
        await context.route('**/*',route=>{
            const url=new URL(route.request().url());
            if(url.origin===origin&&(url.pathname==='/'||url.pathname.startsWith('/static/'))) {
                const file=new URL(url.pathname==='/'?'index.html':url.pathname.slice('/static/'.length),assets);
                return route.fulfill({path:fileURLToPath(file)});
            }
            errors.push(url.href);
            return route.abort();
        });
        const page=await context.newPage();
        page.on('pageerror',error=>errors.push(error.message));
        page.setDefaultTimeout(5000);
        await page.addInitScript(({fixture,filename,timestamp,theme})=>{
            localStorage.setItem('dt4sms_theme_preference',theme);
            window.calls=[];
            window.fetch=async (path,opts={})=>{
                const workspace={scope_key:'example',scope_label:'Demo',storage_key:'example'};
                if(path==='/connection-info')return Response.json({status:'partial',mcp:{configured:true,profile_name:'Synthetic demo',host:'splunk.example.test'},workspace});
                if(path==='/api/auth/status')return Response.json({auth_enabled:false});
                if(path==='/api/incognito/status')return Response.json({state:{active:true}});
                if(path==='/reports'){
                    const runs=window.newRun?[timestamp,window.newRun]:[timestamp];
                    return Response.json({reports:runs.map(t=>({name:filename.replace(timestamp,t),type:'json',size:128})),
                        sessions:runs.map(timestamp=>({timestamp}))});
                }
                if(path.startsWith('/api/discovery/briefing/dependencies?')){
                    const q=new URL(path,location.origin).searchParams;
                    if(q.get('revision')!=='r1'||opts.headers.get('X-Discovery-Workspace')!=='example')return Response.json({},{status:409});
                    const trace=fixture.traces[q.get('app')||q.get('node')];
                    return Response.json({...trace,timestamp:q.get('timestamp'),workspace:window.stale?'wrong':'example',revision:'r1'});
                }
                if(path.startsWith('/api/discovery/briefing?')){
                    const q=new URL(path,location.origin).searchParams;
                    window.calls.push([q.get('timestamp'),q.get('app'),q.get('revision'),opts.headers.get('X-Discovery-Workspace')]);
                    return Response.json({...fixture.environment,timestamp:q.get('timestamp'),workspace:window.invalid?'unrelated':'example',
                        revision:'r1',applications:fixture.apps[q.get('app')||'web_store']});
                }
                if(path.startsWith('/api/discovery/compare/')||path==='/chat'||path==='/chat/stream')window.calls.push('unexpected');
                return Response.json({});
            };
        },{fixture,filename,timestamp,theme});
        await page.goto(origin+'/?ui=4');
        const main=page.locator('#d4-main');
        const button=name=>main.getByRole('button',{name,exact:true});
        const layout=async screen=>{
            for(const width of [1450,768,375]) {
                await page.setViewportSize({width,height:970});
                if(screen==='dependencies'&&width===1450){
                    await page.setViewportSize({width,height:1160});
                    await page.evaluate(()=>document.activeElement.blur());
                }
                const result=await page.evaluate(auditContrast,'#d4-main');
                assert(result.checked>0);
                assert.deepEqual(result.failures,[]);
                assert.deepEqual(result.small,[]);
                assert(await main.evaluate(el=>el.scrollWidth<=el.clientWidth+1));
                if(process.env.BRIEFING_SCREENSHOTS && width===1450 && theme==='light')
                    await page.screenshot({path:'docs/screenshots/discovery-41-'+screen+'.png'});
            }
            await page.setViewportSize({width:1450,height:970});
        };
        await main.locator('.d4-environment').waitFor();
        assert.equal(await main.locator('[data-section]').count(),7);
        await layout('environment');
        await button('What changed?').click();
        await main.getByText(/Save a second report/).waitFor();
        await button('What depends on this?').click();
        await main.locator('.d4-app-investigation').waitFor();
        const trace=main.locator('.d4-trace');
        const dir=name=>trace.locator('button[data-direction="'+name+'"]');
        const hit=label=>trace.locator('.d4-trace-hits>button').filter({hasText:label}).first();
        const find=trace.getByLabel('Find an object across apps');
        const heading=name=>trace.getByRole('heading',{name,exact:true});
        await heading('Dependency paths · web_store').waitFor();
        await layout('applications');
        assert.match(await trace.innerText(),/Shipment delays/);
        await dir('cross').click();
        assert.equal(await trace.locator('.d4-trace-line').count(),1);
        await dir('internal').click();
        await trace.getByRole('button',{name:'Next',exact:true}).click();
        const savedPage=await trace.locator('.d4-pages span').innerText();
        assert.match(savedPage,/6–10/);
        await trace.locator('.d4-trace-node>button').first().click();
        await button('Back to trace').click();
        assert.equal(await trace.locator('.d4-pages span').innerText(),savedPage);
        await dir('gaps').click();
        assert.match(await trace.innerText(),/Not visible to this caller/);
        await find.fill('Shipment');
        await hit('Shipment delays').click();
        await heading('Shipment delays').waitFor();
        assert.match(await trace.innerText(),/calling app/);
        assert.doesNotMatch(await trace.innerText(),/recent_orders/);
        await trace.locator('.d4-trace-node>button').first().click();
        await heading('Order failures').waitFor();
        await dir('outgoing').click();
        assert.match(await trace.innerText(),/Inferred by name/);
        await trace.locator('.d4-trace-node>button').first().click();
        await heading('recent_orders').waitFor();
        const filter=trace.getByLabel('Filter dependency paths');
        await filter.fill('Order failures');
        assert.equal(await trace.locator('.d4-trace-line').count(),3);
        assert.equal(await trace.locator('[data-relation=alert]').count(),1);
        assert.equal(await trace.locator('[data-relation=binding]').count(),1);
        assert.equal(await trace.locator('[data-relation=name]').count(),3);
        assert.doesNotMatch(await trace.innerText(),/Shipment delays/);
        await main.evaluate(el=>el.scrollTop=0);
        await layout('dependencies');
        await button('Ask in Chat').click();
        const traceDraft=page.getByLabel('Chat message input');
        await traceDraft.waitFor();
        assert.equal(await traceDraft.inputValue(),'What depends on macro "recent_orders" in app "web_store"?');
        assert.equal(await page.getByTestId('chat-report-source').inputValue(),timestamp);
        await traceDraft.fill('');
        await page.locator('#d4-chat-toggle').click();
        await trace.getByLabel('Object type').selectOption('alerts');
        await hit('Order failures').focus();
        await page.keyboard.press('Enter');
        await heading('Order failures').waitFor();
        assert.match(await trace.innerText(),/Settings on/);
        await button('Return to web_store').click();
        await heading('Dependency paths · web_store').waitFor();
        await main.getByText(/Views bound to saved searches/).click();
        await main.getByRole('button',{name:'delivery · Shipment delays'}).waitFor();
        const select=main.getByLabel('Application',{exact:true});
        await select.selectOption('delivery');
        await main.getByRole('heading',{name:'delivery',exact:true}).waitFor();
        await page.evaluate(()=>{window.invalid=true;});
        await select.selectOption('web_store');
        await main.getByRole('alert').waitFor();
        assert(!(await main.innerText()).includes('Order health'));
        await page.evaluate(()=>{window.invalid=false;});
        await button('Retry selection').click();
        await main.getByRole('heading',{name:'Web store · web_store',exact:true}).waitFor();
        assert.deepEqual(await page.evaluate(()=>window.calls),[null,'delivery','web_store','web_store'].map(app=>
            [timestamp,app,app?'r1':null,'example']));
        await page.setViewportSize({width:1450,height:960});
        await button('Ask in Chat').click();
        const draft=page.getByLabel('Chat message input');
        await draft.waitFor();
        assert.equal(await draft.inputValue(),'What depends on app "web_store"?');
        const followup='20261203_103000';
        await page.evaluate(stamp=>{window.newRun=stamp;},followup);
        await page.getByRole('button',{name:'Refresh evidence',exact:true}).click();
        const picker=page.getByRole('combobox',{name:'Briefing report',exact:true});
        await picker.locator('option[value="'+followup+'"]').waitFor({state:'attached'});
        assert.equal(await picker.inputValue(),timestamp);
        await picker.selectOption(followup);
        await button('Review Chat draft').click();
        assert.equal(await draft.inputValue(),'What depends on app "web_store"?');
        assert.equal(await page.getByTestId('chat-report-source').inputValue(),timestamp);
        assert(!(await page.evaluate(()=>window.calls)).includes('unexpected'));
        await page.locator('#d4-chat-toggle').click();
        await trace.waitFor();
        await page.evaluate(()=>{window.stale=true;});
        await trace.locator('.d4-trace-node [title]').first().click();
        await main.getByRole('alert').waitFor();
        assert.equal(await trace.count(),0);
        assert.deepEqual(errors,[]);
        await context.close();
    }
    console.log('One-report Briefing, multi-hop paths, alerts, revision checks, app bindings, isolation, retry, contrast and responsive layouts passed.');
} finally {await browser.close();}
