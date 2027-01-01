// Exercise the compiled comparison with synthetic registered reports. All requests stay offline.
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {chromium} from 'playwright';
import {auditContrast} from './browser_contrast.mjs';

const origin='https://discovery.invalid';
const root=new URL('../',import.meta.url);
const assets=new URL('src/static/',root);
const sample=JSON.parse(execFileSync(process.env.FRONTEND_BUILD_PYTHON||'python',['-B','-c',`
from tests.test_briefing_changes import compare_environment,fixture
from discovery.briefing_environment import environment_briefing
from discovery.briefing_apps import application_investigation
import json
a,b=fixture(),fixture(True)
data=compare_environment(a,b)
a["object_dependencies"]["sources"]["alerts"].pop("policy")
for i in range(18):
    a['environment_profile']['installed_apps']['items'].append(dict(name=f'app_{i}',version='1.0'))
a['overview']['total_apps']=a['discovery_step_status']['installed_apps']['rows']=22
print(json.dumps(dict(env=dict(**environment_briefing(b),applications=application_investigation(b)),
    data=data,older=compare_environment(a,b))))
`],{cwd:fileURLToPath(root),encoding:'utf8'}));
const browser=await chromium.launch({args:['--disable-background-networking']});
try {
    for(const theme of ['light','dark']) {
        const ctx=await browser.newContext({offline:true,serviceWorkers:'block',colorScheme:theme,viewport:{width:1460,height:1010}});
        const errors=[];
        await ctx.route('**/*',r=>{
            const url=new URL(r.request().url());
            if(url.origin===origin&&(url.pathname==='/'||url.pathname.startsWith('/static/')))
                return r.fulfill({path:fileURLToPath(new URL(url.pathname==='/'?'index.html':url.pathname.slice(8),assets))});
            errors.push(url.href); return r.abort();
        });
        const page=await ctx.newPage();
        page.setDefaultTimeout(5000);
        page.on('pageerror',e=>errors.push(e.message));
        const stamps=['20261218_141500','20261211_141500','20261204_141500'];
        await page.addInitScript(({sample,theme,stamps})=>{
            localStorage.setItem('dt4sms_theme_preference',theme);
            window.observed=[];
            window.fetch=async (path,opts={})=>{
                const workspace={scope_key:'shop',scope_label:'Web store',storage_key:'shop'};
                if(path==='/connection-info')return Response.json({status:'partial',mcp:{configured:true,profile_name:'Synthetic demo',host:'splunk.example.test'},workspace});
                if(path==='/api/auth/status')return Response.json({auth_enabled:false});
                if(path==='/api/incognito/status')return Response.json({state:{active:true}});
                if(path==='/reports')return Response.json({reports:stamps.map(t=>({name:'v2_intelligence_blueprint_'+t+'.json',type:'json',size:256})),
                        sessions:stamps.map(timestamp=>({timestamp}))});
                const q=new URL(path,location.origin).searchParams;
                if(path.startsWith('/api/discovery/briefing?')) return Response.json({...sample.env,timestamp:q.get('timestamp'),workspace:'shop',revision:'a'.repeat(64)});
                if(path.startsWith('/api/discovery/compare/environment?')){
                    const pair=[q.get('first'),q.get('second')];
                    const revisions=['a'.repeat(64),'b'.repeat(64)];
                    window.observed.push([pair,opts.headers.get('X-Discovery-Workspace'),q.get('earlier_revision'),q.get('later_revision')]);
                    if(q.has('earlier_revision'))return Response.json({pair,revisions:['d'.repeat(64),revisions[1]],workspace:'shop'});
                    return Response.json({...(pair.includes(stamps[2])?sample.older:sample.data),pair,revisions,
                        workspace:window.wrong?'different':'shop'});
                }
                if(path.startsWith('/api/discovery/compare/')||path.startsWith('/reports/')||path==='/chat'||path==='/chat/stream')window.observed.push('unexpected');
                return Response.json({});
            };
        },{sample,theme,stamps});
        await page.goto(origin+'/?ui=4');
        const main=page.locator('#d4-main');
        const button=name=>main.getByRole('button',{name,exact:true});
        const category=k=>main.locator('[data-category="'+k+'"]');
        const panel=main.locator('.d4-change-records');
        await main.locator('.d4-environment').waitFor();
        await button('What changed?').focus();
        await page.keyboard.press('Enter');
        await panel.waitFor();
        assert.deepEqual(await page.evaluate(()=>window.observed),[[[stamps[1],stamps[0]],'shop',null,null]]);
        assert.equal(await panel.getAttribute('data-kind'),'apps');
        assert.equal(await panel.locator('[data-state="changed"]').count(),1);
        assert.equal(await panel.locator('[data-state="coverage"]').count(),1);
        for(const width of [1460,768,375]) {
            await page.setViewportSize({width,height:1010});
            for(const k of ['apps','views','saved_searches','platform','macros','alerts']) {
                await category(k).click();
                assert.equal(await panel.locator('[data-state="changed"]').count(),1);
                if(k==='views')assert.equal(await panel.locator('[data-state="coverage"]').count(),2);
                assert(await main.evaluate(el=>el.scrollWidth<=el.clientWidth+1));
                if(k==='apps'||k==='views') {
                    const audit=await page.evaluate(auditContrast,'#d4-main');
                    assert(audit.checked>0);
                    assert.deepEqual(audit.failures,[]);
                    assert.deepEqual(audit.small,[]);
                }
                if(process.env.CHANGES_SCREENSHOTS&&theme==='light'&&width===1460&&k==='apps')
                    await page.screenshot({path:'docs/screenshots/discovery-41-changes.png'});
            }
        }
        await page.setViewportSize({width:1460,height:1010});
        await category('views').click();
        await button('Coverage gaps 2').click();
        await main.getByLabel('Find a comparison record').fill('order');
        assert.equal(await panel.locator('article').count(),1);
        assert.match(await panel.innerText(),/Saved-search bindings/);
        await main.locator('.d4-changes').getByText('Engineering brief',{exact:true}).click();
        assert.match(await main.locator('.d4-changes .d4-engineering').innerText(),/2.1 → 2.2/);
        await button('Ask in Chat').click();
        const draft=page.getByLabel('Chat message input');
        await draft.waitFor();
        assert.equal(await draft.inputValue(),'Compare environment changes between these reports');
        assert.equal(await page.getByTestId('chat-report-source').inputValue(),stamps[1]);
        assert.equal(await page.getByTestId('chat-report-compare').inputValue(),stamps[0]);
        await draft.fill('Keep this draft');
        await page.locator('#d4-chat-toggle').click();
        await page.locator('.d4-scope>button').click();
        await page.locator('.d4-pick select').first().selectOption(stamps[2]);
        await button('Earlier only 19').click();
        await button('Next').click();
        await main.getByText('9–16 of 19',{exact:true}).waitFor();
        await category('alerts').click();
        assert.match(await panel.innerText(),/Comparison unavailable/);
        assert.doesNotMatch(await panel.innerText(),/Changed 0/);
        await button('Review Chat draft').click();
        await draft.waitFor();
        assert.equal(await draft.inputValue(),'Keep this draft');
        assert.equal(await page.getByTestId('chat-report-source').inputValue(),stamps[1]);
        await page.locator('#d4-chat-toggle').click();
        await category('apps').click();
        await panel.locator('article [title]').first().click();
        await main.getByRole('alert').waitFor();
        assert(!(await main.innerText()).includes('web_store'));
        assert.deepEqual((await page.evaluate(()=>window.observed)).at(-1).slice(2),['a'.repeat(64),'b'.repeat(64)]);
        await page.evaluate(()=>{window.wrong=true;});
        await button('Refresh comparison').click();
        await page.waitForFunction(()=>window.observed.length>=4);
        await main.getByRole('alert').waitFor();
        assert(!(await main.innerText()).includes('web_store'));
        await page.evaluate(()=>{window.wrong=false;});
        await button('Refresh comparison').click();
        await panel.waitFor();
        assert(!(await page.evaluate(()=>window.observed)).includes('unexpected'));
        assert.deepEqual(errors,[]);
        await ctx.close();
    }
    console.log('Environment comparison, keyboard, two reports, six categories, gaps, pagination, Chat drafts, stale evidence, contrast and mobile layouts passed.');
} finally {await browser.close();}
