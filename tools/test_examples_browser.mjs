// Exercise a single local HTML file with no server, application credentials or network.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';
import { auditContrast } from './browser_contrast.mjs';
import { checkInvestigations } from './check_investigation_examples.mjs';

const fixture = new URL('../examples/fixtures/web-traffic/', import.meta.url);
const staticDir = new URL('../src/static/', import.meta.url);
const guide = new URL('show-how-it-works.html', staticDir);
const read = async name => (await readFile(new URL(name, fixture), 'utf8')).replaceAll('\r\n', '\n');
const manifest = JSON.parse(await read('manifest.json'));
const expected = JSON.parse(await read(manifest.expected));
const request = JSON.parse(await read(manifest.inputs.request));
const browser = await chromium.launch({args: ['--disable-background-networking', '--host-resolver-rules=MAP * ~NOTFOUND']});
const errors = [];

// The guide may share an origin with Discovery. Fail even when a read is
// caught by the guide or a reload would otherwise hide a storage access.
async function guardGuide(context) {
  context.on('weberror', error => errors.push(error.error().message));
  context.on('console', message => {
    if (message.type() === 'error' && message.text().startsWith('Guide isolation:')) errors.push(message.text());
  });
  await context.addInitScript(() => {
    if (!location.pathname.endsWith('/show-how-it-works.html')) return;
    for (const name of ['localStorage', 'sessionStorage', 'indexedDB', 'caches', 'cookie']) {
      const reject = () => {
        console.error('Guide isolation: ' + name);
        throw new Error('Unexpected guide access to ' + name);
      };
      Object.defineProperty(name === 'cookie' ? document : window, name, {get: reject, set: reject});
    }
    window.addEventListener('securitypolicyviolation', event => console.error('Guide isolation: ' + event.violatedDirective));
  });
}

async function checkLayout(page, selector) {
  const result = await page.evaluate(auditContrast, selector);
  assert(result.checked > 0);
  assert.deepEqual(result.failures, []);
  assert.deepEqual(result.small, []);
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'Horizontal overflow');
}

async function walkthrough() {
  const context = await browser.newContext({offline: true, serviceWorkers: 'block', colorScheme: 'light'});
  context.on('request', req => {
    if (req.url().split('#')[0] !== guide.href) errors.push(req.url());
  });
  await guardGuide(context);
  const page = await context.newPage();
  page.setDefaultTimeout(4000);
  page.on('console', message => {
    if (message.type() === 'error') errors.push(message.text());
  });
  // No system clipboard interaction. Verify the exact text the button would write.
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', {value: {
      async writeText(text) { window.lastCopy = text; },
    }});
  });
  const text = selector => page.locator(selector).textContent();
  const click = selector => page.locator(selector).click();
  const step = async name => {
    await page.locator(`section[data-workflow="${name}"]`).waitFor();
    assert.equal(await text('h1'), manifest.workflows[name]);
    assert.equal(await page.locator('nav [aria-current]').getAttribute('href'), '#' + name);
    assert.equal(await page.locator('section:visible').count(), 1);
    const help = page.locator(name === 'investigate' ? '#mcp-help' : 'section:visible details');
    await help.locator('summary').click();
    assert(await help.locator('p').first().isVisible());
    const lesson = {discover: /Model Context Protocol/, investigate: /splunk_run_query/, create: /Constellation/};
    assert.match(await help.locator('p').first().textContent(), lesson[name]);
    await help.locator('summary').click();
  };
  const inspect = async (name, value) => {
    const entry = page.locator(`section:visible [data-file="${name}"]`);
    await entry.click();
    assert.equal(await page.locator('dialog select').inputValue(), name);
    const data = await text('#file');
    if (name === 'events') assert.equal(data, value);
    else assert.deepEqual(JSON.parse(data), value);
    await click('[data-copy="file"]');
    assert.equal(await page.evaluate(() => window.lastCopy), data);
    await page.keyboard.press('Escape');
    assert(await entry.evaluate(el => document.activeElement === el));
  };

  await page.goto(guide.href);
  assert.match(await text('#isolation'), /developer examples.*signed-in Discovery workspace/);
  const inspectCode = async match => {
    await click('#reuse');
    assert.equal(await page.locator('dialog select').inputValue(), 'code');
    assert.match(await text('#file'), match);
    await page.keyboard.press('Escape');
  };
  const ids = await page.locator('[id]').evaluateAll(nodes => nodes.map(node => node.id));
  assert.equal(new Set(ids).size, ids.length, 'All element IDs must be unique');
  await step('discover');
  await inspectCode(/graph = recipe\(4\)/);
  assert.equal(await text('#app'), 'App · demo');
  assert.match(await text('#snapshot'), /2026-01-01 11:00 UTC/);
  assert.equal(await text('#index'), expected.discover.index);
  assert.equal(await text('#object-name'), 'Web health');
  assert.equal(await text('#object-code'), '<search ref="Error watch"/>');
  for (const id of ['#direct', '#via']) {
    await click(id);
    assert.equal(await text('#relationship'), 'Direct reference');
    assert.match(await text('#object-code'), /^index=web_demo /);
  }
  await page.locator('#dashboard').press('Enter');
  assert.match(await text('#object-path'), /Error watch/);
  await page.keyboard.press('ArrowRight');
  assert.equal(await text('#object-name'), 'Error watch');
  await page.keyboard.press('End');
  assert.equal(await text('#object-name'), 'Web health');
  await inspect('report', JSON.parse(await read(manifest.inputs.report)));
  await page.goto(guide.href + '#discover/impact');
  await page.locator('#impact-title:focus').waitFor();
  assert.equal(await page.locator('#impact-list > div').count(), 5);
  assert.match(await text('#impact-list'), /Daily errors.*Macro “web_source” → web_demo.*Owner · Unknown/);
  await click('#impact summary');
  await page.getByText(/Unsent note/).waitFor();
  await click('#impact [data-file="impact"]');
  assert.equal(JSON.parse(await text('#file')).object_dependencies.objects.length, 6);
  await page.keyboard.press('Escape');
  await click('#impact summary');
  await click('nav a[href="#discover"]');

  await click('#next');
  await step('investigate');
  await inspectCode(/check = recipe\(2\)/);
  await click('#compare-limit');
  assert.match(await text('#coverage'), /Incomplete · 2 of 3/);
  assert.match(await text('#finding'), /60 of 120/);
  await click('#compare-limit');
  assert.equal(await page.locator('#variation').inputValue(), 'service');
  await checkInvestigations(page, () => checkLayout(page));
  await page.goBack();
  await page.locator('#examples [aria-current][href="#investigate/hidden-outage"]').waitFor();
  await page.reload();
  assert.equal(await text('#examples [aria-current]'), 'Was the feed down?');
  assert.match(await text('section:visible'), /simulation treats each batch as visible as soon as it is indexed/);
  assert.equal(await text('#claim'), '“We saw traffic today, so the feed ran all day.”');
  await click('#back');
  await page.locator('#examples [aria-current][href="#investigate/changing-count"]').waitFor();
  await click('#next');
  await page.locator('#examples [aria-current][href="#investigate/hidden-outage"]').waitFor();
  await click('nav a[href="#investigate"]');
  await step('investigate');
  await click('[data-copy="spl"]');
  assert.equal(await page.evaluate(() => window.lastCopy), request.params.arguments.query);
  for (const row of [...expected.investigate.rows, expected.investigate]) {
    const service = row.service || 'All services';
    await page.getByRole('button', {name: service, exact: true}).click();
    assert.equal(await text('#service-name'), service);
    assert.equal(await page.locator('#events i').count(), row.requests);
    assert.equal(await page.locator('#events .failure').count(), row.failures);
    assert.equal(await text('#calculation'), `${row.failures} ${row.failures === 1 ? 'failure' : 'failures'} ÷ ${row.requests} requests = ${100 * row.failures / row.requests}%`);
  }
  await inspect('events', await read(manifest.inputs.events));
  await inspect('request', request);
  await inspect('response', JSON.parse(await read(manifest.inputs.response)));
  await click('#search-help summary');
  await page.locator('#variation').focus();
  await page.keyboard.press('c');
  assert.equal(await page.locator('#variation').inputValue(), 'rate');
  assert.match(await text('#commands'), /failure_pct/);
  await page.keyboard.press('Tab');
  assert.equal(await page.locator('#window input:focus').inputValue(), 'hour');
  for (const [key, value] of [['ArrowRight', 'first'], ['ArrowRight', 'last'], ['ArrowLeft', 'first']]) {
    await page.keyboard.press(key);
    assert.equal(await page.locator('#window input:checked').inputValue(), value);
    assert.equal(await page.locator('#events .failure').count(), value === 'first' ? 5 : 4);
  }
  const original = request.params.arguments;
  for (const [window, offset, duration, counts] of [
    ['hour', 0, 3600, [4, 1, 1, 3]], ['first', 0, 1800, [4, 1]], ['last', 1800, 1800, [1, 3]],
  ]) {
    await page.locator('#window input[value="' + window + '"]').check();
    for (const mode of ['rate', 'time', 'service', 'limited']) {
      await page.locator('#variation').selectOption(mode);
      const limited = mode === 'limited';
      const total = limited ? duration / 60 : duration / 30;
      const failures = limited ? {hour: 3, first: 1, last: 2}[window] : counts.reduce((x,y) => x + y);
      assert.equal(await page.locator('#events i').count(), total);
      assert.equal(await page.locator('#events .failure').count(), failures);
      assert.match(await text('#coverage'), limited ? /^Incomplete · 2 of 3/ : /^Complete example/);
      assert.equal((await text('tfoot button')) === 'Subtotal', limited);
      assert.equal(await page.locator('tbody tr').count(), mode === 'time' ? counts.length : limited ? 2 : 3);
      const query = await text('#spl');
      await click('[data-copy="spl"]');
      assert.equal(await page.evaluate(() => window.lastCopy), query);
      const pair = {};
      for (const name of ['request', 'response']) {
        await click(`[data-workflow="investigate"] [data-file="${name}"]`);
        pair[name] = JSON.parse(await text('#file'));
        await page.keyboard.press('Escape');
      }
      assert.equal(pair.request.id, pair.response.id);
      assert.deepEqual(pair.request.params.arguments, {
        query, earliest_time: String(+original.earliest_time + offset),
        latest_time: String(+original.earliest_time + offset + duration), row_limit: limited ? 2 : 100,
      });
      const records = pair.response.result.structuredContent.results;
      const grouping = await text('#grouping');
      assert.match(grouping, /calculates each rate locally/);
      assert.equal(grouping.includes('failure_pct'), mode === 'rate');
      assert.equal(Boolean(pair.response.result.structuredContent.truncated), limited);
      assert.equal(records.reduce((sum, r) => sum + r.requests, 0), total);
      assert.equal(records.reduce((sum, r) => sum + r.failures, 0), failures);
      if (mode === 'time') assert.deepEqual(records.map(r => r.failures), counts);
      for (const [i, record] of records.entries()) {
        const row = page.locator('tbody tr').nth(i);
        await row.locator('button').click();
        assert.equal(await page.locator('#events i').count(), record.requests);
        assert.equal(await page.locator('#events .failure').count(), record.failures);
        if (mode === 'rate') assert.equal(await row.locator('td').last().textContent(), record.failure_pct + '%');
      }
    }
  }
  // A dashboard always uses the original, complete hour. Back retains the experiment.
  await click('#next');
  await step('create');
  assert.match(await text('section:visible'), /runs no panel searches/);
  const authoring = await text('section:visible details');
  assert.match(authoring, /optional Inspect tool/);
  assert.match(authoring, /any available links/);
  await inspect('request', request);
  await click('#back');
  await page.locator('[data-workflow="investigate"]').waitFor();
  assert.match(await text('#coverage'), /^Incomplete/);
  await page.locator('#variation').selectOption('service');
  await page.locator('#window input[value="hour"]').check();
  await page.evaluate(() => { navigator.clipboard.writeText = async () => { throw new Error('Unavailable'); }; });
  await click('[data-copy="spl"]');
  assert.equal(await page.evaluate(() => getSelection().toString()), request.params.arguments.query);
  await page.reload();
  await step('investigate');

  await click('#next');
  await step('create');
  const panels = page.locator('#panels button');
  assert.equal(await panels.count(), 4);
  await inspectCode(/run\(load_example\(BUNDLE\)\)/);
  assert.match(await text('#preview-window'), /10:00 – 11:00 UTC · 3 service rows · web-traffic-1/);
  assert.equal(await text('#progress'), '0 of 4 reviewed');
  await panels.first().press('ArrowRight');
  assert.equal(await text('#panel-title'), expected.create.panels[1].title);
  await page.keyboard.press('Home');
  assert.equal(await text('#panel-title'), expected.create.panels[0].title);
  for (const [index, panel] of expected.create.panels.entries()) {
    const button = panels.nth(index);
    await button.click();
    assert.equal(await text('#panel-title'), panel.title);
    assert(await page.locator('#read-brief').isHidden());
    await click('#review-panel');
    assert.equal(await text('#progress'), (index + 1) + ' of 4 reviewed');
    if (panel.type === 'single') {
      assert.equal(Number(await button.locator('strong').textContent()), panel.value);
      assert((await text('#formula')).endsWith('= ' + panel.value));
    } else {
      const displayed = await button.locator(':scope > span').evaluateAll(lines =>
        Object.fromEntries(lines.map(line => [line.firstChild.textContent, parseFloat(line.lastChild.textContent)])));
      assert.deepEqual(displayed, panel.values);
    }
  }
  assert.match(await text('#formula'), /checkout\s+6 ÷ 60 = 10%/);
  await click('#read-brief');
  assert.equal(await page.locator('dialog select').inputValue(), 'brief');
  const brief = await text('#file');
  assert(brief.includes(request.params.arguments.query));
  assert.match(brief, /web-traffic-1.*10:00 – 11:00 UTC/);
  assert.match(brief, /Overall failure rate · 7.5%/);
  for (const panel of expected.create.panels) assert(brief.includes(panel.title));
  await page.keyboard.press('Escape');
  await click('#review-panel');
  assert(await page.locator('#read-brief').isHidden());
  await click('#browse');
  assert.equal(await page.locator('dialog option[value="brief"]').count(), 0);
  await page.keyboard.press('Escape');
  await inspect('panels', expected.create.panels);
  await inspect('request', request);
  await inspect('response', JSON.parse(await read(manifest.inputs.response)));
  await click('#back');
  await step('investigate');
  await page.goBack();
  await step('create');
  await click('#next');
  await step('discover');

  for (const width of [1280, 768, 390, 320]) {
    await page.setViewportSize({width, height: 800});
    for (const theme of ['light', 'dark']) {
      if (await page.locator('html').getAttribute('data-theme') !== theme) await click('#theme');
      for (const name of Object.keys(manifest.workflows)) {
        await click(`nav a[href="#${name}"]`);
        await step(name);
        await checkLayout(page);
        if (name === 'investigate') {
          for (const mode of ['time', 'limited', 'rate', 'service']) {
            await page.locator('#variation').selectOption(mode);
            await checkLayout(page);
          }
          for (const link of await page.locator('#examples a').all()) {
            await link.click();
            await page.locator('#examples [aria-current][href="' + await link.getAttribute('href') + '"]').waitFor();
            if (await page.locator('#checks').isVisible()) {
              await click('#evidence-actions [data-file="activity"]');
              await checkLayout(page,'dialog');
              assert(await page.locator('#batch-scroll').evaluate(el=>el.scrollWidth <= el.clientWidth));
              assert(await page.locator('dialog').evaluate(el=>el.scrollWidth <= el.clientWidth));
              await page.keyboard.press('Escape');
              let initialPosition;
              for (const check of await page.locator('#checks button').all()) {
                await check.click();
                const position = await page.locator('#evidence-actions button, .share-check button').evaluateAll(nodes =>
                  nodes.map(el => [el.offsetLeft, el.offsetTop, el.offsetWidth, el.offsetHeight]));
                if (!initialPosition) initialPosition = position;
                assert.deepEqual(position, initialPosition);
                assert(await page.locator('.hours span > *').evaluateAll(cells => cells.every(el =>
                  el.offsetHeight <= Math.ceil(parseFloat(getComputedStyle(el).lineHeight)))));
                await checkLayout(page);
              }
              await click('#raw-comparison summary');
              await checkLayout(page);
              await click('#raw-comparison summary');
              await click('#choices button:first-child');
              await checkLayout(page);
            }
          }
        }
      }
      await click('#browse');
      for (const [key, filename] of Object.entries({...manifest.inputs, manifest: 'manifest.json', results: manifest.expected})) {
        await page.locator('dialog select').selectOption(key);
        assert.equal(await text('#file'), await read(filename));
      }
      await page.locator('dialog select').selectOption('license');
      assert.match(await text('#file'), /^MIT License/);
      await checkLayout(page, 'dialog');
      await click('#close');
    }
  }
  await page.goto(guide.href + '#investigate/changing-count/bogus');
  await page.locator('#check-warning').waitFor();
  assert.equal(await text('#checks [aria-pressed=true]'), '1. First count');
  await page.locator('#checks button').nth(1).click();
  assert(await page.locator('#check-warning').isHidden());
  await page.evaluate(() => { navigator.clipboard.writeText = async () => {throw new Error('denied')}; });
  await click('[data-copy="check-note"]');
  const manual = page.locator('#manual-copy');
  await manual.waitFor();
  assert.match(await manual.inputValue(), /show-how-it-works\.html#investigate\/changing-count\/repeat\n/);
  assert(!/file:|\/Users\/|\/home\//.test(await manual.inputValue()));
  assert(await manual.evaluate(el=>el.selectionStart===0 && el.selectionEnd===el.value.length));
  await click('#retry');
  assert(await manual.isHidden());
  await click('#evidence-actions [data-file="activity"]');
  await click('[data-copy="file"]');
  const csv = page.locator('#manual-csv');
  assert(await csv.isVisible());
  assert.equal(await csv.evaluate(el=>el.value.slice(el.selectionStart,el.selectionEnd)),await text('#file'));
  await page.keyboard.press('Escape');
  await page.goto(guide.href + '#unknown');
  await step('discover');
  await context.close();
}

// Serve the actual compiled shell from memory at a reserved origin. Intercept all
// application reads before they reach the network, including the chat response.
async function entryPoints() {
  const origin = 'https://discovery.invalid';
  const context = await browser.newContext({offline: true, serviceWorkers: 'block'});
  await guardGuide(context);
  await context.route('**/*', async route => {
    const url = new URL(route.request().url());
    if (url.origin === origin && (url.pathname === '/' || url.pathname.startsWith('/static/'))) {
      const file = new URL(url.pathname === '/' ? 'index.html' : url.pathname.slice('/static/'.length), staticDir);
      return route.fulfill({path: fileURLToPath(file)});
    }
    errors.push(url.href);
    return route.abort();
  });
  const page = await context.newPage();
  page.setDefaultTimeout(5000);
  await page.addInitScript(query => {
    const name = 'v2_operator_runbook_20260101_110000.md';
    const proposal = {
      proposal_id: 'synthetic', connection_label: 'Private workspace',
      brief: {title: 'Private plan', source: {kind: 'spl', query}, pages: [{name: 'Summary', panels: ['Traffic']}]},
    };
    window.imports = [];
    window.runs = [];
    Object.defineProperty(navigator, 'clipboard', {value:{writeText:async text => { window.lastCopy = text; }}});
    window.fetch = async (path, options) => {
      if (path === '/connection-info' && window.workspaceChanged) return Response.json({mcp:{configured:true}, workspace:{
        scope_key:'another-workspace', scope_label:'New workspace', storage_key:'other-account',
      }});
      if (path === '/connection-info') return Response.json({status:'partial', mcp:{configured:true}, workspace: {
        scope_key: 'test-workspace', scope_label: 'Private workspace', storage_key: 'demo',
      }});
      if (path === '/api/auth/status') return Response.json({auth_enabled:false});
      if (path === '/api/incognito/status') {
        if (location.hash === '#unknown') return Response.json({}, {status:503});
        return Response.json({state: {active: location.hash === '#private'}});
      }
      if (path === '/api/dashboards/status') return Response.json({can_create: true});
      if (path === '/api/capabilities/rag/assets/import/text') {
        window.imports.push(JSON.parse(options.body).attributes);
        return Response.json({details: {asset: {asset_id: 'sample'}}});
      }
      if (path === '/reports') return Response.json({
        reports: [{name, type: 'markdown', size: 32},
          {name: 'v2_intelligence_blueprint_20260101_110000.json', type: 'json', size: 32}],
        sessions: [{timestamp:'20260101_110000'}],
      });
      if (path === '/reports/' + name) return Response.json({name, type: 'markdown', content: 'Private report'});
      if (path === '/api/capabilities') return Response.json({capabilities: {
        splunk_dashboards: {installed: true, enabled: true},
        splunk_deeplink_tools: {installed:true, enabled:true, resolved_web_base_url:'https://splunk.invalid', health_status:'ready'},
      }});
      if (path === '/api/dashboards/propose') return Response.json({proposal});
      if (path === '/api/chat/handoff') {
        const {masked, context, check, first_check, note} = JSON.parse(options.body);
        if (options.headers.get('X-Discovery-Workspace') !== 'test-workspace' ||
            context !== 'ranking-proof' || check !== 'second-proof' || first_check !== 'first-proof') throw Error('unbound handoff');
        if (!masked && window.privateNow) return Response.json({detail:'Masking required'}, {status:409});
        return Response.json({content:(masked ? 'Masked' : 'Internal link') + (note ? ' ' + note : '') + (window.revised || ''),
          links:masked ? 0 : 1, masked, private: !!window.privateNow});
      }
      if (path === '/api/chat/index-sizes') {
        if (options.headers.get('X-Discovery-Workspace') !== 'test-workspace' || options.body) throw Error('unbound inventory');
        window.runs.push({inventory:true});
        return Response.json({storage:'inventory',tool:'splunk_get_indexes',observed:1797778892,
          rows:[{index:'a',currentDBSizeMB:100},{index:'federated:b',currentDBSizeMB:0}],
          columns:['index','currentDBSizeMB'],received:2,federated:1});
      }
      if (path === '/api/chat/run-spl') {
        const body = JSON.parse(options.body);
        if (options.headers.get('X-Discovery-Workspace') !== 'test-workspace') throw Error('unbound run');
        window.runs.push(body);
        if (window.cardFixture==='wait') {
          await new Promise(resolve=>options.signal.addEventListener('abort',resolve,{once:true}));
          throw new Error('stopped');
        }
        if (window.cardFixture==='unconfirmed') throw new Error('reply lost');
        if (window.cardFixture==='offsets') return Response.json({
          tool:'splunk_run_query',query:body.query,earliest:'1797811200',latest:'1797814800',
          observed:1797814800,columns:['_time','events'],received:3,
          rows:[{_time:'2026-12-20T19:12:00.000-05:00',events:42},
            {_time:'2026-12-21T05:41:00+05:30',events:37},{_time:Date.UTC(2026,11,21,0,13),events:50}],
        });
        if (body.query.startsWith('| dbinspect')) return Response.json({
          storage:'buckets',tool:'splunk_run_query',query:body.query,earliest:'1797777992',latest:'1797778892',
          rows:[{index:'b',sizeOnDiskMB:25},{index:'a',sizeOnDiskMB:5}],columns:['index','sizeOnDiskMB'],received:2});
        if (window.switchDuringSearch) {
          window.workspaceChanged = true;
          await new Promise(resolve => options.signal.addEventListener('abort',()=>{
            window.stoppedOldRun = true;
            resolve();
          },{once:true}));
        }
        if (window.wideResult) return Response.json({
          tool:'splunk_run_query',query:body.query,earliest:'1797775292',latest:'1797778892',
          columns:['source'],rows:[{source:'a very long category '.repeat(18)}],received:1,
        });
        return Response.json({
          tool:'splunk_run_query',query:body.query, earliest:'1797775292',latest:'1797778892',
          columns:['_time','events','label'],received:61,partial:window.runs.length>1,
          rows:Array.from({length:61},(_,i)=>({_time:1797775292+60*i,events:100+i,label:'card-only-field-'+i})),
        });
      }
      if (path === '/api/chat/index-check') {
        const body = JSON.parse(options.body);
        if (options.headers.get('X-Discovery-Workspace') !== 'test-workspace' || body.context !== 'test-ranking' ||
            body.earliest !== '1797775292' || body.latest !== '1797778892' || body.query) throw Error('unbound check');
        const {index, earliest, latest} = body;
        if (!index) return Response.json({indexes: ['_internal', 'empty', 'partial', 'zero', 'error']});
        if (index === 'error') return Response.json({detail:'Check access and retry.'}, {status:502});
        const receipt = index === '_internal' ? (window.checked ? 'second-proof' : 'first-proof') : 'unrelated';
        window.checked = index === '_internal';
        return Response.json({index, earliest, latest, query: '| tstats count as event_count where index=' + index,
          state: ['empty', 'partial'].includes(index) ? index : 'returned', in_ranking: false,
          event_count: index === '_internal' ? '1234' : '0', handoff_context:receipt, private: 'exclude-me'});
      }
      if (path === '/chat/stream') {
        const text = JSON.parse(options.body).message;
        if (text === 'Two time series') {
          const query='search index=web earliest=-1h | timechart span=1m count';
          const block=['```spl',query,'```'].join('\n');
          const data={response:['First',block,'Second',block].join('\n'),spl_in_text:query};
          return new Response('data: '+JSON.stringify({type:'response',data})+'\n\n',{headers:{'Content-Type':'text/event-stream'}});
        }
        if (text === 'Largest index now') {
          const query='| dbinspect index=*\n| stats sum(sizeOnDiskMB) as sizeOnDiskMB by index\n| sort 0 - sizeOnDiskMB\n| head 10';
          const data={response:['Check storage','```spl',query,'```','```spl','| dbinspect index=*','```',
            '```spl','| metadata type=hosts','```'].join('\n')};
          return new Response('data: '+JSON.stringify({type:'response',data})+'\n\n',{headers:{'Content-Type':'text/event-stream'}});
        }
        if (text.startsWith('Newest event') || text.startsWith('Compare the last')) {
          const q = 'search index=_introspection earliest=0\n| sort 0 - _time\n| head 1';
          const data = {response: ['Newest event', '```spl', q, '```', 'Other examples',
            '```spl', 'index=web earliest=0 latest=now | stats count', '```',
            '```spl', 'index=web earliest=-1h | stats count', '```',
            '```spl', 'index=web earliest=0 earliest=-1h | stats count', '```',
            'Traffic', '```spl', 'index=web | timechart span=5m count', '```',
            'Over the last hour', '```spl', 'index=web | stats count', '```',
            'Over the past 24 hours', '```spl', 'index=web | stats count by host', '```',
            'Other', '```spl', 'index=web | head 1', '```'].join('\n'), spl_in_text:q};
          return new Response('data: ' + JSON.stringify({type:'response',data}) + '\n\n',{headers:{'Content-Type':'text/event-stream'}});
        }
        const sample = '| tstats count where index=* by index | sort - count | head 25';
        const step = (state, earliest) => ({
          tool: 'splunk_run_query', query: sample, state, rows: state === 'empty' ? 0 : 3,
          bounds: {earliest_time: earliest, latest_time: 'now', unrelated: 'exclude-me'},
          payload: 'exclude-me',
        });
        const reply = {type: 'response', data: text !== 'Plan a dashboard' ? {
          response: 'Grouped counts ' + text, spl_query: sample,
          ranking_context: text === 'fixed' ? 'test-ranking' : undefined,
          handoff_context: text === 'fixed' ? 'ranking-proof' : undefined,
          search_evidence_steps: text === 'pair' ? [step('partial', '-24h'), step('returned', '-7d')] :
            text === 'fixed' ? [{...step('returned', '-1h'), rolling_start: '-1h', requested_windows: ['-1h'],
              bounds: {earliest_time:'1797775292', latest_time:'1797778892'}}] :
            text === 'legacy' ? [] : [step(text, '-7d')],
          visualization_spec: {chart_type: text === 'pair' ? 'line' : 'bar', x_field: 'index', y_field: 'count',
            point_count: text === 'returned' ? 8 : text === 'pair' ? 12 : 3,
            category_count: text === 'returned' ? 10 : undefined, total_row_count: 24,
            points: Array.from({length:text === 'returned' ? 8 : text === 'pair' ? 12 : 3}, (_, i) =>
              ({label: String.fromCharCode(97+i), value: i + 1}))},
        } : {
          response: 'Review the outline.', dashboard_proposal: proposal, spl_query: query,
          tool_calls: [{args: {query, earliest_time: 'proposed-only'}}],
          search_evidence: {tool: 'run_splunk_query', state: 'at_limit', rows: 2,
            bounds: {earliest: '-1h', latest: 'now', count: 2}},
        }};
        return new Response('data: ' + JSON.stringify(reply) + '\n\n', {headers: {'Content-Type': 'text/event-stream'}});
      }
      if (path === '/api/modules/workbench') return Response.json({history: [], warnings: [], suggestions: [], indexes: [], apps: []});
      if (path === '/api/modules/workbench/cases') return Response.json({cases: []});
      return Response.json({});
    };
  }, request.params.arguments.query);
  await page.goto(origin);
  const open = async (source, expectedStep) => {
    const link = source.getByRole('link', {name: /Show How It Works/});
    assert.equal(await link.getAttribute('href'), '/static/show-how-it-works.html#' + expectedStep);
    const [opened] = await Promise.all([page.waitForEvent('popup'), link.click()]);
    await opened.waitForSelector('h1');
    assert.equal(await opened.locator('h1').textContent(), manifest.workflows[expectedStep]);
    assert(await opened.evaluate(() => !window.opener && !document.referrer));
    assert.equal(opened.url(), origin + '/static/show-how-it-works.html#' + expectedStep);
    assert.deepEqual(await opened.evaluate(() => performance.getEntriesByType('resource').map(r => r.name)), []);
    assert(!(await opened.content()).includes('Private workspace'));
    await opened.close();
  };
  await open(page, 'discover');
  await page.getByTestId('workspace-tab-discovery').click();
  await open(page.getByTestId('discovery-status-card'), 'discover');
  await page.getByTestId('discovery-report-row').first().click();
  await page.getByTestId('report-create-dashboard').click();
  await open(page.getByTestId('report-dashboard'), 'create');
  await page.getByTestId('workspace-tab-investigate').click();
  await open(page.getByTestId('workbench'), 'investigate');
  await page.getByRole('button', {name: 'Open chat', exact: true}).click();
  await page.getByLabel('Chat message input').fill('Plan a dashboard');
  await page.getByRole('button', {name: 'Send chat message'}).click();
  await open(page.getByTestId('chat-dashboard'), 'create');
  await page.getByRole('button', {name: 'Search that ran', exact: true}).first().click();
  const evidence = page.getByTestId('chat-search-evidence');
  await evidence.locator('summary').click();
  const facts = await evidence.textContent();
  for (const value of ['run_splunk_query', 'earliest', '-1h', 'count', '2 rows', 'reached the row limit']) {
    assert(facts.includes(value));
  }
  assert(!facts.includes('proposed-only'));
  await open(evidence, 'investigate');

  // Exercise identical charts with different evidence, first on arrival and then after restoration.
  const ask = async text => {
    await page.getByLabel('Chat message input').fill(text);
    await page.getByRole('button', {name: 'Send chat message'}).click();
    await page.getByTestId('chat-reply-markdown').getByText('Grouped counts ' + text, {exact: true}).waitFor();
  };
  const invite = page.getByTestId('chat-dashboard-opportunity');
  const checks = [
    ['partial', 'Incomplete results'], ['at_limit', 'reached the row limit'], ['unconfirmed', 'Evidence unavailable'],
    ['empty', 'No rows returned'], ['legacy', 'Evidence unavailable'], ['pair', 'Search 2'],
  ];
  const checkWarnings = async () => {
    for (const [text, warning] of checks) {
      const bubble = page.locator('[data-chat-message-id]').filter({hasText: 'Grouped counts ' + text});
      assert((await bubble.getByTestId('chat-search-coverage').innerText()).includes(warning), text);
      assert.equal(await bubble.getByTestId('chat-dashboard-opportunity').count(), 0);
    }
  };
  for (const [text] of checks) await ask(text);
  await checkWarnings();
  assert.equal(await invite.count(), 0);
  await ask('returned');
  await invite.waitFor();
  const checkCounts = async () => {
    for (const [question, label] of [['returned','8 of 10'], ['pair','12 of 24'], ['at_limit','3 shown']]) {
      const bubble = page.locator('[data-chat-message-id]').filter({hasText:'Grouped counts ' + question});
      const chart = bubble.getByRole('button', {name:'Chart · ' + label, exact:true});
      assert.equal(await chart.getAttribute('aria-expanded'), 'false');
      const sidebar = page.getByTestId('chat-turn').filter({has:page.getByText(question, {exact:true})});
      assert.equal(await sidebar.getByText('Chart · ' + label, {exact:true}).count(), 1);
    }
  };
  await checkCounts();
  assert.equal(await invite.count(), 1);
  assert(!await page.evaluate(() => JSON.stringify(localStorage).includes('exclude-me')));
  await page.reload();
  await page.getByRole('button', {name: 'Resume chat', exact: true}).click();
  await invite.waitFor();
  await checkCounts();
  await checkWarnings();
  await invite.getByRole('button').click();
  const draft = await page.getByLabel('Chat message input').inputValue();
  assert(draft.includes('Full coverage is unconfirmed'));
  assert(draft.includes('-7d to now') && draft.includes('| tstats count where index=* by index | sort - count | head 25'));
  const pair = page.locator('[data-chat-message-id]').filter({hasText: 'Grouped counts pair'});
  await pair.getByRole('button', {name: 'Searches (2)'}).click();
  const steps = pair.getByTestId('chat-search-step');
  assert.equal(await steps.count(), 2);
  for (const [i, start] of ['-24h', '-7d'].entries()) {
    assert((await steps.nth(i).innerText()).includes(start + ' to now'));
    await steps.nth(i).getByRole('button', {name: 'Save to Library'}).click();
    const saved = await page.evaluate(() => window.imports.at(-1));
    assert.equal(saved.origin_kind, 'chat_search');
    assert.equal(saved.earliest, start);
    assert.equal(saved.latest, 'now');
    assert.equal(saved.spl_query, '| tstats count where index=* by index | sort - count | head 25');
  }
  const limited = page.locator('[data-chat-message-id]').filter({hasText: 'Grouped counts at_limit'});
  await limited.getByRole('button', {name: 'Chart · 3 shown', exact: true}).click();
  await limited.getByTestId('visualization-preview-bar-data-box').first().click();
  const dialog = page.getByRole('dialog', {name: 'Visualization point details'});
  assert((await dialog.innerText()).includes('reached the row limit'));
  await dialog.getByRole('button', {name: 'Save to Library'}).click();
  assert.equal(await page.evaluate(() => window.imports.at(-1).earliest), '-7d');
  await dialog.getByRole('button', {name: 'Use in Chat'}).click();
  const reused = await page.getByLabel('Chat message input').inputValue();
  assert(reused.includes('reached the row limit') && reused.includes('-7d to now'));
  await dialog.getByTestId('visualization-preview-bar-selection-close').click();
  await ask('fixed');
  const fixed = page.locator('[data-chat-message-id]').filter({hasText: 'Grouped counts fixed'});
  const picker = fixed.getByTestId('index-check');
  assert.equal(await page.getByTestId('index-check').count(), 1);
  const run = picker.getByRole('button', {name: 'Count in original window'});
  const result = picker.getByTestId('index-check-result');
  for (const [name, label] of [['empty','No count returned'], ['partial','Incomplete count'], ['zero','0 events measured']]) {
    await picker.getByText('Check another index').click();
    await picker.getByLabel('Enabled event index').selectOption(name);
    await run.click();
    await result.getByText(name + ' · ' + label).waitFor();
    if (name !== 'zero') assert(!(await result.innerText()).includes('0 events'));
  }
  await picker.getByText('Check another index').click();
  await picker.getByLabel('Enabled event index').selectOption('error');
  await run.click();
  await picker.getByRole('alert').filter({hasText: 'Check access and retry.'}).waitFor();
  const filter = picker.getByLabel('Search indexes');
  await filter.fill('intern');
  assert(await run.isDisabled());
  await picker.getByRole('button', {name:'Use _internal', exact:true}).click();
  await picker.getByText('Selected · _internal').waitFor();
  assert(await run.isEnabled());
  await picker.getByText('| tstats count as event_count where index=_internal', {exact:true}).waitFor();
  await run.click();
  await result.getByText('Open direct check in Splunk').waitFor();
  await result.getByText(/_internal · 1,234 events measured/).waitFor();
  await picker.getByText('Check another index').click();
  await picker.getByLabel('Enabled event index').selectOption('_internal');
  await run.click();
  await result.getByText(/first and latest direct checks/).waitFor();
  const source = page.getByTestId('chat-report-source');
  await source.selectOption('20260101_110000');
  assert.equal(await page.getByTestId('chat-handoff').count(), 0);
  assert.equal(await picker.getByRole('button').count(), 0);
  await result.getByText(/_internal · 1,234 events measured/).waitFor();
  await source.selectOption('');
  await picker.getByText('Check another index').waitFor();
  assert(!await page.evaluate(() => JSON.stringify(localStorage).includes('exclude-me')));
  const checkReplay = async () => {
    assert.match(await result.innerText(), /Absent from the original ranking/);
    assert.match(await result.innerText(), /Private workspace.*14:01:32.*15:01:32 UTC/);
    assert.match(await fixed.getByTestId('chat-search-coverage').innerText(), /Original 1h.*14:01:32.*15:01:32 UTC/);
    await fixed.getByRole('button', {name:'Search that ran'}).click();
    await fixed.getByRole('button', {name:'Open original in Splunk'}).waitFor();
    await fixed.getByRole('button', {name:'Rerun last 1h in Splunk'}).waitFor();
    assert(!((await fixed.innerText()).includes('Different window requested')));
  };
  await checkReplay();
  const card = fixed.getByTestId('chat-search-step');
  const flip = card.getByTestId('inline-result');
  const modal = page.getByTestId('expanded-result');
  const runs = () => page.evaluate(() => window.runs);
  assert.deepEqual(await runs(), []);
  await card.getByRole('button',{name:'Replay original window'}).click();
  await flip.getByRole('button',{name:/Line · Suggested/}).waitFor();
  const totals=page.getByTestId('chat-search-totals');
  assert.match(await totals.innerText(),/recorded search.*1 manual run/);
  assert.match(await card.getByTestId('card-activity').innerText(),/Replay · Complete · .* UTC/);
  assert.equal(await flip.locator('polyline').evaluate(el=>el.points.length),61);
  const expand = flip.getByRole('button',{name:'Expand to inspect 61 points'});
  await expand.click();
  assert.equal(await modal.getByRole('slider').getAttribute('aria-valuemax'),'61');
  await modal.getByRole('slider').press('ArrowLeft');
  assert.equal(await modal.getByRole('slider').getAttribute('aria-valuenow'),'60');
  await modal.getByRole('button',{name:'Bar'}).click();
  assert.equal(await modal.getByTestId('spl-bar').count(),61);
  const rect = await modal.getByTestId('spl-bar').first().boundingBox();
  assert(rect.width>0 && rect.height>0);
  await modal.getByRole('button',{name:'Table'}).click();
  await modal.getByRole('button',{name:/events/}).click();
  await modal.getByRole('button',{name:'Next'}).click();
  await modal.getByText('26–50 of 61').waitFor();
  await modal.getByLabel('Filter returned rows').fill('card-only-field-40');
  await modal.getByText('1 matching · 61 rows returned').waitFor();
  await page.keyboard.press('Escape');
  await modal.waitFor({state:'detached'});
  assert.equal(await flip.getByLabel('Filter returned rows').inputValue(),'card-only-field-40');
  await flip.getByRole('button',{name:'Show SPL'}).click();
  await card.getByRole('button',{name:'Show result'}).click();
  await flip.getByRole('cell',{name:'card-only-field-40'}).waitFor();
  assert.deepEqual(await runs(),[{query:'| tstats count where index=* by index | sort - count | head 25',
    earliest:'1797775292',latest:'1797778892'}]);
  await flip.getByRole('button',{name:'Show SPL'}).click();
  await card.getByRole('button',{name:'Run now'}).click();
  await flip.getByTestId('spl-coverage').waitFor();
  assert.match(await totals.innerText(),/2 manual runs/);
  assert.match(await card.getByTestId('card-activity').innerText(),/Run now · Limited/);
  assert.equal((await runs()).length,2);
  assert.equal((await runs())[1].earliest,'-1h');
  assert.equal((await runs())[1].latest,'now');
  assert(!await page.evaluate(() => JSON.stringify([localStorage,sessionStorage]).includes('card-only-field')));
  await flip.getByRole('button',{name:'Show SPL'}).click();
  await page.evaluate(()=>{window.wideResult=true;});
  await card.getByRole('button',{name:'Run now'}).click();
  await flip.getByRole('button',{name:'Expand table'}).click();
  const value = modal.getByRole('cell').locator('div');
  assert(await value.evaluate(el=>el.clientWidth>=el.scrollWidth-1 && el.clientHeight>=el.scrollHeight-1));
  await modal.getByRole('button',{name:'Close expanded result'}).click();
  await flip.getByRole('button',{name:'Show SPL'}).click();
  assert.equal((await runs()).length,3);
  const handoff = page.getByTestId('chat-handoff');
  const review = page.getByRole('dialog', {name:'Shift handoff'});
  const preview = review.getByTestId('handoff-preview');
  const copy = review.getByRole('button', {name:'Copy handoff'});
  const note = review.getByLabel('Operator note', {exact:false});
  assert.equal(await handoff.count(), 1);
  await handoff.click();
  assert.equal(await preview.innerText(), 'Masked');
  assert.equal(await page.evaluate(() => window.lastCopy), undefined);
  await note.fill('Private question');
  assert.equal(await copy.count(), 0);
  await review.getByText('Update preview').click();
  assert.equal(await preview.innerText(), 'Masked Private question');
  await page.evaluate(() => { window.revised = ' refreshed'; });
  await copy.click();
  await review.getByText(/The preview changed/).waitFor();
  assert.equal(await page.evaluate(() => window.lastCopy), undefined);
  await copy.click();
  await review.getByText('Handoff copied.').waitFor();
  assert.equal(await page.evaluate(() => window.lastCopy), await preview.textContent());
  await review.getByRole('checkbox').uncheck();
  await preview.filter({hasText:'Internal link'}).waitFor();
  await page.evaluate(() => { window.privateNow = true; });
  await copy.click();
  await review.getByText('Masking required').waitFor();
  assert.equal(await page.evaluate(() => window.lastCopy), 'Masked Private question refreshed');
  assert.equal(await preview.count(), 0);
  await page.keyboard.press('Escape');
  await review.waitFor({state:'hidden'});
  assert(!await page.evaluate(() => JSON.stringify(localStorage).includes('Private question')));
  await page.reload();
  await page.getByRole('button', {name:'Open chat',exact:true}).click();
  await checkReplay();
  await handoff.click();
  assert.equal(await note.inputValue(), '');
  assert.equal(await preview.innerText(), 'Masked');
  await review.getByRole('button', {name:'Close'}).click();
  await fixed.getByRole('button', {name:'Save to Library'}).click();
  const original = await page.evaluate(() => window.imports.at(-1));
  assert.deepEqual([original.earliest, original.latest], ['1797775292', '1797778892']);
  await page.getByLabel('Chat message input').fill('Newest event');
  await page.getByRole('button',{name:'Send chat message'}).click();
  const suggestions = page.getByTestId('chat-spl-card');
  const newest = suggestions.first();
  const newestRun = newest.getByRole('button',{name:'Run now'});
  await newestRun.waitFor();
  assert(await newestRun.isEnabled());
  assert.equal(await newest.getByLabel('Live search window').inputValue(),'-30d');
  assert.equal(await suggestions.nth(1).getByLabel('Live search window').inputValue(),'-30d');
  assert.equal(await suggestions.nth(2).getByLabel('Live search window').inputValue(),'-1h');
  assert.equal(await suggestions.nth(3).getByRole('button',{name:'Run now'}).count(),0);
  assert.equal(await suggestions.nth(4).getByLabel('Live search window').inputValue(),'-6h');
  assert.equal(await suggestions.nth(5).getByLabel('Live search window').inputValue(),'-1h');
  assert.equal(await suggestions.nth(6).getByLabel('Live search window').inputValue(),'-24h');
  assert.equal(await suggestions.nth(7).getByLabel('Live search window').inputValue(),'-24h');
  assert((await newest.getByTestId('spl-all-time').innerText()).includes('Last 30d'));
  const order = newest.getByRole('checkbox',{name:/newest-first/});
  assert(await order.isChecked());
  const fast = 'search index=_introspection | head 1';
  await newest.getByText(fast,{exact:true}).waitFor();
  assert.deepEqual(await runs(),[]);
  await newestRun.click();
  await newest.getByRole('button',{name:'Show SPL'}).click();
  assert.deepEqual(await runs(),[{query:fast,earliest:'-30d',latest:'now'}]);
  await order.uncheck();
  await newestRun.click();
  await newest.getByRole('button',{name:'Show SPL'}).click();
  const exact = 'search index=_introspection earliest=0\n| sort 0 - _time\n| head 1';
  assert.equal(await newest.locator('pre').first().textContent(),exact);
  assert.deepEqual((await runs())[1],{query:exact,earliest:'-30d',latest:'now'});
  const askWindow = async text => {
    const answers = page.getByTestId('chat-reply-markdown');
    const next = await answers.count();
    await page.getByLabel('Chat message input').fill(text);
    await page.getByRole('button',{name:'Send chat message'}).click();
    const cards = answers.nth(next).getByTestId('chat-spl-card');
    await cards.first().waitFor();
    return cards;
  };
  const specific = await askWindow('Newest event in the past 90 minutes');
  const picker90 = specific.first().getByLabel('Live search window');
  assert.equal(await picker90.inputValue(),'-90m');
  assert.equal(await specific.nth(2).getByLabel('Live search window').inputValue(),'-1h');
  await picker90.selectOption('-15m');
  const compare = await askWindow('Compare the last hour and the last 24 hours');
  assert.equal(await compare.first().getByLabel('Live search window').inputValue(),'');
  assert(await compare.first().getByRole('button',{name:'Run now'}).isDisabled());
  assert.equal(await compare.nth(5).getByLabel('Live search window').inputValue(),'-1h');
  assert.equal(await compare.nth(6).getByLabel('Live search window').inputValue(),'-24h');
  assert.equal(await picker90.inputValue(),'-15m');
  assert.equal((await runs()).length,2);
  const storageCards = await askWindow('Largest index now');
  const storage = storageCards.first();
  const bucket = storage.getByTestId('inline-result');
  assert.equal(await storageCards.getByTestId('spl-unavailable').count(),2);
  assert.equal(await storageCards.getByRole('button',{name:'Run now'}).count(),1);
  const storageQuery = await storage.locator('pre').textContent();
  const storageWindow = storage.getByLabel('Live search window');
  assert.equal(await storageWindow.inputValue(),'-30d');
  await storageWindow.selectOption('-15m');
  await storage.getByRole('button',{name:'Run now'}).click();
  await bucket.getByText(/Whole bucket sizes/).waitFor();
  assert.deepEqual((await runs())[2],{query:storageQuery,earliest:'-15m',latest:'now'});
  await bucket.getByRole('button',{name:'Show SPL'}).click();
  await storage.getByRole('button',{name:'Check total index sizes'}).click();
  await bucket.getByText(/Visible inventory only/).waitFor();
  assert.match(await totals.innerText(),/3 manual runs · 1 inventory check/);
  const storageStatus=await storage.getByTestId('card-activity').innerText();
  assert.match(storageStatus,/Run now · Complete/);
  assert.match(storageStatus,/Inventory · Complete/);
  await bucket.getByText(/1 federated entry/).waitFor();
  await bucket.getByRole('button',{name:'Expand',exact:true}).click();
  await modal.getByRole('button',{name:'Table'}).click();
  assert.equal(await modal.locator('tbody tr').first().locator('td').first().textContent(),'a');
  assert.equal(await modal.getByText('Search sent to Splunk').count(),0);
  await modal.getByRole('button',{name:'Close expanded result'}).click();
  await bucket.getByRole('button',{name:'Show SPL'}).click();
  assert.equal(await storageWindow.inputValue(),'-15m');
  assert.equal((await runs()).length,4);
  assert.deepEqual((await runs())[3],{inventory:true});
  const twins=await askWindow('Two time series');
  const turn=page.getByTestId('chat-turn').filter({hasText:'Two time series'});
  const entries=turn.getByTestId('chat-card-status');
  assert.equal(await entries.count(),2);
  assert.doesNotMatch(await turn.innerText(),/Not run/);
  const fixture=v=>page.evaluate(value=>{window.cardFixture=value;},v);
  const startTwin=i=>twins.nth(i).getByRole('button',{name:'Run now',exact:true}).click();
  await fixture('offsets');
  await startTwin(1);
  const second=twins.nth(1).getByTestId('inline-result');
  await second.getByRole('button',{name:/^Expand/}).click();
  assert.match(await entries.nth(1).innerText(),/Run now · Complete/);
  assert.equal(await entries.first().getByTestId('card-activity').count(),0);
  await modal.getByRole('slider').press('ArrowLeft');
  assert.match(await modal.getByRole('slider').getAttribute('aria-valuetext'),/2026-12-21 00:12:00 UTC · 42/);
  await modal.getByRole('button',{name:'Table'}).click();
  const timeHeader=modal.getByRole('button',{name:/_time \(UTC\)/});
  await timeHeader.click();
  assert.match(await modal.locator('tbody tr').first().innerText(),/00:11:00 UTC/);
  const clockFilter=modal.getByLabel('Filter returned rows');
  for(const [value,count] of [['00:12',42],['00:11 UTC',37],['2026-12-21 00:12:00 UTC',42],['00:13',50]]) {
    await clockFilter.fill(value);
    assert.equal(await modal.locator('tbody tr').count(),1);
    assert.equal(await modal.locator('tbody td').last().textContent(),String(count));
  }
  await clockFilter.fill('00:12');
  await modal.getByText('2026-12-21 00:12:00 UTC',{exact:true}).click();
  await modal.getByText(/Source · 2026-12-20T19:12:00.000-05:00/).waitFor();
  await clockFilter.fill('05:00');
  await modal.getByText(/No rows match this filter/).waitFor();
  await modal.getByRole('button',{name:'Clear filter'}).click();
  await modal.getByRole('button',{name:'Close expanded result'}).click();
  await entries.first().click();
  assert.equal((await runs()).length,5);
  await fixture('wait');
  await startTwin(0);
  assert.match(await entries.first().innerText(),/Running/);
  await twins.first().getByRole('button',{name:'Stop waiting'}).click();
  assert.match(await entries.first().innerText(),/Unconfirmed/);
  await twins.first().getByRole('button',{name:'Show SPL'}).click();
  await fixture('unconfirmed');
  await startTwin(0);
  await twins.first().getByRole('alert').waitFor();
  assert.match(await entries.first().innerText(),/Unconfirmed/);
  assert.match(await entries.nth(1).innerText(),/Complete/);
  assert.match(await totals.innerText(),/4 manual runs/);
  assert.equal((await runs()).length,7);
  assert(!await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage]).includes('19:12:00.000-05:00')));
  await page.reload();
  await page.getByRole('button', {name:'Open chat',exact:true}).click();
  await entries.first().waitFor();
  assert.doesNotMatch(await totals.innerText(),/manual run|inventory check/);
  assert.doesNotMatch(await turn.innerText(),/Not run|Complete|Unconfirmed/);
  assert.equal(await page.getByTestId('card-activity').count(),0);
  assert.deepEqual(await runs(),[]);
  await checkReplay();
  await page.evaluate(() => {window.switchDuringSearch=true;});
  await card.getByRole('button',{name:'Run now'}).click();
  await page.waitForFunction(()=>window.stoppedOldRun,undefined,{timeout:10000});
  assert.equal((await runs()).length,1);
  assert.equal(await page.getByTestId('spl-run-face').count(),0);
  assert(!await page.evaluate(() => document.body.innerText.includes('card-only-field')));
  await page.goto(origin + '/#unknown');
  await page.reload();
  const retryPrivacy = page.getByRole('button', {name:'Incognito unknown · Retry'});
  await retryPrivacy.waitFor();
  assert.equal(await page.getByTestId('resume-work').count(), 0);
  await page.evaluate(() => history.replaceState(null, '', '/'));
  await retryPrivacy.click();
  await page.getByRole('button', {name:'Resume chat',exact:true}).waitFor();
  await page.goto(origin + '/#private');
  await page.reload();
  await page.getByRole('button', {name:'Incognito on', exact:true}).waitFor();
  assert.equal(await page.getByTestId('resume-work').count(), 0);
  console.log('Chat coverage passed before and after reload, with two distinct library payloads and one eligible dashboard.');
  await context.close();
}

try {
  await walkthrough();
  await entryPoints();
  assert.deepEqual(errors, []);
  console.log('Offline walkthrough passed. Three workflows, 12 variations, 10 checks across three challenges, four widths, light and dark, six app links, no external requests.');
} finally {
  await browser.close();
}
