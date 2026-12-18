// Full app with an isolated local workspace. No MCP server or AI provider is required.
import assert from 'node:assert/strict';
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
try {
    const sample = {
        generated_at:'2026-12-17T13:15:00',
        discovery_step_status:{'analytics:recent_index_activity':{status:'ok'},'knowledge_objects:views':{status:'ok'}},
        discovery_metrics:{freshness:{status:'measured',stale_indexes:['billing']}},
        finding_ledger:[
            {kind:'knowledge_object',data:{name:'Payments overview',app:'Commerce',ko_type:'views','eai:data':'<query>`payments`</query>'}},
            {kind:'knowledge_object',data:{name:'payments',app:'Commerce',ko_type:'macros',definition:'index=billing'}},
            {kind:'knowledge_object',data:{name:'Login rate',app:'Security',ko_type:'saved_searches',search:'index=auth'}},
            {kind:'knowledge_object',data:{name:'Payment alerts',app:'Commerce',ko_type:'saved_searches',disabled:'0',search:'index=billing'}},
            {kind:'analytics',data:{analytics_id:'recent_index_activity',data:{recent_event_counts:{auth:352}}}},
        ]
    };
    await mkdir(path.join(temp,'output'),{recursive:true});
    await writeFile(path.join(temp,'output','v2_intelligence_blueprint_20261217_131500.json'),JSON.stringify(sample));
    for(let n=0;n<100;++n) {
        if(server.exitCode!==null) throw Error('Discovery exited before startup');
        if(await fetch(url+'/connection-info').then(r=>r.ok).catch(()=>false)) break;
        await delay(250);
    }
    browser = await chromium.launch({headless:true});
    page = await browser.newPage({viewport:{width:1380,height:960}});
    page.setDefaultTimeout(10000);
    page.on('pageerror',e=>errors.push(String(e)));
    page.on('dialog',d=>d.accept());
    const sent = [];
    page.on('request', r=>{if(/\/(?:chat(?:\/stream)?|start-discovery|api\/dashboards\/create)$/.test(r.url())) sent.push(r.url());});
    const button = name => page.getByRole('button',{name,exact:true});
    const work = page.getByTestId('workbench');
    const open = async () => {
        await page.goto(url);
        const welcome = page.getByTestId('welcome-splash-modal');
        await welcome.waitFor({timeout:1800}).catch(()=>{});
        if(await welcome.isVisible()) await welcome.getByRole('button',{name:'Get Started'}).click();
        await page.getByTestId('workspace-tab-investigate').click();
        await work.getByText('Inferred · billing via payments').waitFor();
    };
    await open();
    await work.getByRole('button',{name:/billing · Quiet · 3 references/}).click();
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
    await modules.getByLabel('Module',{exact:true}).selectOption('index-impact');
    await button('Use investigation filters').click();
    await button('Run module').click();
    const result = page.getByTestId('module-result');
    await result.getByText(/Review the latest quiet window/).waitFor();
    await modules.getByText('My recent module runs · 1').waitFor();
    await shot('module');
    await modules.getByText('Author and manage local modules').click();
    await button('Copy selection into editor').click();
    const source = modules.getByLabel('Module JSON');
    const def = JSON.parse(await source.inputValue());
    await source.fill(JSON.stringify({...def,shell:'unsupported'}));
    await button('Validate and test').click();
    await modules.getByRole('alert').filter({hasText:'shell'}).waitFor();
    for(const version of ['1.0.0','1.1.0']) {
        def.metadata.version=version;
        await source.fill(JSON.stringify(def,null,2));
        await button('Validate and test').click();
        await button('Publish reviewed version').click();
        await modules.getByText('Published in this workspace.').waitFor();
    }
    await button('Activate 1.0.0').click();
    await modules.getByText('local-index-impact · 1.0.0',{exact:true}).waitFor();
    await button('Disable module').click();
    await modules.getByText('local-index-impact · Disabled').waitFor();
    await source.fill(await readFile(path.join(root,'docs/examples/quiet-index-consumers.json'),'utf8'));
    await button('Validate and test').click();
    await button('Publish reviewed version').click();
    await modules.getByText('quiet-index-consumers · 1.0.0',{exact:true}).waitFor();
    await modules.getByLabel('Module',{exact:true}).selectOption('quiet-index-consumers');
    await button('Use investigation filters').click();
    await button('Run module').click();
    await result.getByText(/Payment alerts/).waitFor();
    assert.equal(await result.getByText(/Payments overview/).count(),0);
    await modules.getByText('Author and manage local modules').click();
    await page.setViewportSize({width:390,height:844});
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
                await modules.getByLabel('Module',{exact:true}).selectOption('index-impact');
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
    assert.deepEqual(sent,[]);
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
    await rm(temp,{recursive:true,force:true});
}
