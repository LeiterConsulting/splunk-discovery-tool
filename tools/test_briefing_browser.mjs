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
from tests.test_briefing_apps import obj, report, application_investigation
from discovery.briefing_environment import environment_briefing
import json
source=sample()
key="b"*64
source.update(report([
    obj("views","Order latency",refs=[["saved_searches","Orders by region"]],bindings={"Orders by region":key}),
    obj("views","Checkout status",inspected=False,reason="shared_panel"),
    obj("saved_searches","Orders by region",object_id=key,refs=[["index","orders"]]),
    obj("macros","web_events",refs=[["index","web"]]),
    obj("views","Delivery times",app="other",refs=[["saved_searches","Orders by region"]],bindings={"Orders by region":key}),
]))
source['environment_profile']['installed_apps']['items'][0].update(name='other',label='Delivery',version='2.1')
source['overview'].update(server_roles=['search_head','indexer'], total_apps=2)
source['overview']['knowledge_object_counts']={'views':3,'saved_searches':1,'macros':1,'lookups':0,'data_models':0}
source['overview']['total_knowledge_objects']=5
print(json.dumps(dict(environment=environment_briefing(source),apps={name:application_investigation(source,name,for_reader=True)
    for name in ('shop','other')})))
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
                if(path.startsWith('/api/discovery/briefing?')){
                    const q=new URL(path,location.origin).searchParams;
                    window.calls.push([q.get('timestamp'),q.get('app'),q.get('revision'),opts.headers.get('X-Discovery-Workspace')]);
                    return Response.json({...fixture.environment,timestamp:q.get('timestamp'),workspace:window.invalid?'unrelated':'example',
                        revision:'r1',applications:fixture.apps[q.get('app')||'shop']});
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
        await layout('applications');
        await main.getByText(/Views bound to saved searches/).click();
        await main.getByRole('button',{name:'other · Delivery times'}).waitFor();
        const select=main.getByLabel('Application',{exact:true});
        await select.selectOption('other');
        await main.getByRole('heading',{name:'Delivery · other'}).waitFor();
        await page.evaluate(()=>{window.invalid=true;});
        await select.selectOption('shop');
        await main.getByRole('alert').waitFor();
        assert(!(await main.innerText()).includes('Order latency'));
        await page.evaluate(()=>{window.invalid=false;});
        await button('Retry selection').click();
        await main.getByRole('heading',{name:'Web store · shop'}).waitFor();
        assert.deepEqual(await page.evaluate(()=>window.calls),[null,'other','shop','shop'].map(app=>
            [timestamp,app,app?'r1':null,'example']));
        await page.setViewportSize({width:1450,height:960});
        await button('Ask in Chat').click();
        const draft=page.getByLabel('Chat message input');
        await draft.waitFor();
        assert.equal(await draft.inputValue(),'What depends on app "shop"?');
        const followup='20261203_103000';
        await page.evaluate(stamp=>{window.newRun=stamp;},followup);
        await page.getByRole('button',{name:'Refresh evidence',exact:true}).click();
        const picker=page.getByRole('combobox',{name:'Briefing report',exact:true});
        await picker.locator('option[value="'+followup+'"]').waitFor({state:'attached'});
        assert.equal(await picker.inputValue(),timestamp);
        await picker.selectOption(followup);
        await button('Review Chat draft').click();
        assert.equal(await draft.inputValue(),'What depends on app "shop"?');
        assert.equal(await page.getByTestId('chat-report-source').inputValue(),timestamp);
        assert(!(await page.evaluate(()=>window.calls)).includes('unexpected'));
        assert.deepEqual(errors,[]);
        await context.close();
    }
    console.log('One-report Briefing, app bindings, isolation, retry, contrast and responsive layouts passed.');
} finally {await browser.close();}
