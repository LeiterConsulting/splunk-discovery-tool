// Shared by the offline walkthrough and qualification against a served guide.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

export async function checkInvestigations(page, inspectLayout = async () => {}) {
  const text = selector => page.locator(selector).textContent();
  const click = selector => page.locator(selector).click();
  const inspect = async key => {
    await click('section:visible [data-file="' + key + '"]');
    assert.equal(await page.locator('dialog select').inputValue(), key);
    const file = await text('#file');
    await page.keyboard.press('Escape');
    return key === 'activity' ? file : JSON.parse(file);
  };
  const counts = {};
  for (const slug of ['missing-index', 'changing-count', 'hidden-outage']) {
    const folder = new URL('../examples/fixtures/' + slug + '/', import.meta.url);
    const read = async name => (await readFile(new URL(name, folder), 'utf8')).replaceAll('\r\n', '\n');
    const manifest = JSON.parse(await read('manifest.json'));
    const lesson = JSON.parse(await read(manifest.inputs.lesson));
    const expected = JSON.parse(await read(manifest.expected)).investigate;
    const link = page.getByRole('link', {name:manifest.title, exact:true}).first();
    await link.click();
    await page.getByRole('heading', {name:manifest.workflows.investigate}).waitFor();
    assert.equal(await text('#claim'), lesson.claim);
    assert.equal(await text('#explanation'), '');
    assert.equal(await text('#examples [aria-current]'), manifest.title);
    assert.equal(await page.locator('nav [aria-current]').getAttribute('href'), '#investigate');
    assert.equal(await page.locator('section:visible').count(), 1);
    await click('#choices button:first-child');
    assert.match(await text('#explanation'), /seen 1 of/);
    await click('#review-check');
    assert.equal(await text('#case-note'), lesson.checks[1].note);
    assert.equal(await text('#explanation'), '');
    await click('#retry');
    const csv = await read(manifest.inputs.activity);
    await click('#evidence-actions [data-file="activity"]');
    const batches = page.locator('#batches tbody tr');
    const lines = csv.trimEnd().split('\n').slice(1);
    assert.equal(await batches.count(),lines.length);
    for (const [i, line] of lines.entries()) {
      const [index,event,indexed,count] = line.split(',');
      const row = batches.nth(i);
      assert.equal(await row.locator('th').textContent(),index);
      assert.equal(await row.locator('td:last-child').evaluate(td=>td.firstChild.textContent),count);
      assert.deepEqual(await row.locator('code').allTextContents(),[event,indexed]);
      const iso = [event,indexed].map(value=>new Date(Number(value)*1000).toISOString());
      assert.deepEqual(await row.locator('time').evaluateAll(nodes=>nodes.map(t=>t.dateTime)),iso);
      assert.deepEqual(await row.locator('time').allTextContents(),iso.map(s=>s.slice(0,19).replace('T',' ')+' UTC'));
    }
    assert(await page.locator('#file').isHidden());
    await click('[data-copy="file"]');
    assert.equal(await page.evaluate(()=>window.lastCopy),csv);
    await click('#toggle-csv');
    assert(await page.locator('#file').isVisible());
    assert.equal(await text('#file'),csv);
    await page.locator('dialog select').selectOption('request');
    assert(await page.locator('#batches').isHidden());
    await page.locator('dialog select').selectOption('activity');
    assert(await page.locator('#file').isHidden());
    await page.keyboard.press('Escape');
    await click('#browse');
    assert.match(await text('#source'), new RegExp('fixtures/' + slug + '/'));
    await page.locator('#next-file').press('Enter');
    assert.equal(await page.locator('dialog select').inputValue(),'response');
    assert.equal(await text('#file-position'),'2 of 8');
    assert.equal(JSON.parse(await text('#file')).id,slug+'-'+lesson.checks[0].id);
    await page.locator('#previous-file').press('Space');
    assert.equal(await page.locator('dialog select').inputValue(),'request');
    await page.locator('#previous-file').press('Enter');
    assert.match(await text('#file'),/^MIT License/);
    await page.locator('dialog select').selectOption('bundle');
    const bundle = JSON.parse(await text('#file'));
    assert.deepEqual(bundle.manifest, manifest);
    assert.deepEqual(bundle.expected.investigate, expected);
    assert.deepEqual(bundle.inputs.lesson, lesson);
    assert.equal(bundle.exchanges.length, lesson.checks.length);
    await page.locator('dialog select').selectOption('license');
    assert.match(await text('#file'), /^MIT License/);
    await click('#close');
    const checkButtons = page.locator('#checks button');
    await checkButtons.first().press('ArrowRight');
    assert.equal(await text('#case-note'), lesson.checks[1].note);
    await page.keyboard.press('End');
    assert.equal(await text('#case-note'), lesson.checks.at(-1).note);
    await page.keyboard.press('Home');
    assert.equal(await text('#case-note'), lesson.checks[0].note);
    for (const [i, check] of lesson.checks.entries()) {
      await page.locator('#checks button').nth(i).press('Enter');
      assert.equal(await text('#checks [aria-pressed=true]'), (i + 1) + '. ' + check.label);
      assert.equal(await text('#case-note'), check.note);
      const request = await inspect('request');
      const response = await inspect('response');
      assert.equal(request.id, slug + '-' + check.id);
      assert.equal(response.id, request.id);
      assert.deepEqual(request, bundle.exchanges[i].request);
      assert.deepEqual(response, bundle.exchanges[i].response);
      assert.deepEqual(response.result.structuredContent, {status_code:200, ...expected.checks[check.id]});
      assert.equal(await text('#case-spl'), request.params.arguments.query);
      await click('[data-copy="case-spl"]');
      assert.equal(await page.evaluate(() => window.lastCopy), request.params.arguments.query);
      const when = new Date(bundle.exchanges[i].observed_at * 1000).toISOString().slice(0,16).replace('T',' ');
      assert.equal(await text('#observed'), when + ' UTC');
      const fragment = '#investigate/' + slug + '/' + check.id;
      assert.equal(new URL(page.url()).hash, fragment);
      const url = new URL(page.url());
      const target = (url.protocol === 'file:' ? 'show-how-it-works.html' : url.origin + url.pathname) + fragment;
      await click('[data-copy="check-link"]');
      assert.equal(await page.evaluate(() => window.lastCopy), target);
      await click('[data-copy="check-note"]');
      const handoff = await page.evaluate(() => window.lastCopy);
      assert(handoff.startsWith('Synthetic exercise · ' + manifest.title + ' · ' + check.label + '\n' + target + '\n'));
      assert(handoff.includes('SPL · ' + request.params.arguments.query + '\n'));
      assert(handoff.includes('Observed · ' + when + ' UTC'));
      assert(handoff.includes('Window · ' + await text('#case-window') + ' (end excluded)'));
      assert(handoff.includes('MCP · ' + request.id + ' · Row limit ' + request.params.arguments.row_limit));
      assert(!handoff.includes(lesson.interpretation));
      assert.equal(await page.locator('#observation .paired').count(), i ? 7 : 0);
      const compared = i ? [bundle.exchanges[0],bundle.exchanges[i]] : [bundle.exchanges[i]];
      const raw = await page.locator('#exchanges pre').allTextContents();
      assert.deepEqual(raw.map(s=>JSON.parse(s)),[...compared.map(e=>e.request),...compared.map(e=>e.response)]);
      if (i) {
        const a = bundle.exchanges[0], b = bundle.exchanges[i];
        const fields = ['Result','Window','Observed','SPL','MCP limit','Coverage'];
        const values = e => {
          const q = e.request.params.arguments;
          const {results, truncated, total_rows} = e.response.result.structuredContent;
          return [results,[q.earliest_time,q.latest_time],e.observed_at,q.query,q.row_limit,[results.length,truncated,total_rows]];
        };
        const differences = fields.filter((_,j)=>JSON.stringify(values(a)[j]) !== JSON.stringify(values(b)[j]));
        assert.deepEqual(await page.locator('#observation b > small').evaluateAll(nodes=>nodes.map(n=>n.parentNode.firstChild.textContent)),differences);
      }
      if (check.id === 'limited') {
        assert.match(handoff, /Incomplete · 6 of 23/);
        assert.match(await text('#returned'), /Incomplete · 6 of 23/);
        assert.equal(await page.locator('.hours .unknown').count(), 18);
        assert.equal(await page.locator('.hours .missing').count(), 0);
      }
      if (check.id === 'hourly') assert.equal(await text('.hours .missing'), '14—');
      if (check.id === 'gap') assert.equal(await text('#measures'), '0 matching events');
      if (check.id === 'repeat') assert.match(await text('#measures'), /120 matching events.*\+2 since 11:01/);
      if (check.id === 'rank') assert.doesNotMatch(await text('#returned'), /Incomplete/);
      await inspectLayout(slug, check.id);
    }
    for (const choice of lesson.choices.filter(c => c.id !== expected.answer)) {
      await page.getByRole('button', {name:choice.label}).click();
      assert.equal(await text('#explanation p'), choice.hint);
    }
    await page.getByRole('button', {name:lesson.choices.find(c => c.id === expected.answer).label}).click();
    assert.deepEqual(await page.locator('#explanation p').allTextContents(), [lesson.interpretation, lesson.next_check]);
    await inspectLayout(slug, 'answer');
    await click('#retry');
    assert.equal(await text('#explanation'), '');
    assert.equal(await page.locator('#choices [aria-pressed=true]').count(), 0);
    assert.equal(await text('#case-note'), lesson.checks[0].note);
    const baseline = page.locator('#baseline button');
    assert.match(await text('#comparison-hint'), /Showing one check/);
    await baseline.first().press('ArrowRight');
    assert(await page.locator('#comparison-hint').isHidden());
    await page.locator('#choices button').first().click();
    assert.match(await text('#explanation'), /seen 2 of/);
    await click('#retry');
    await baseline.first().press('ArrowRight');
    assert.equal(await text('#baseline [aria-pressed=true]'),lesson.checks[1].label);
    assert.equal(await text('#observation > div:first-child strong:nth-child(2)'),lesson.checks[1].label);
    await click('#raw-comparison summary');
    await inspectLayout(slug, 'raw');
    const pinned = await page.locator('#exchanges').evaluate(el=>{
      el.scrollTop = el.scrollHeight;
      return el.scrollTop > 0 && Math.abs(el.firstElementChild.getBoundingClientRect().top - el.getBoundingClientRect().top) < 2;
    });
    assert(pinned);
    await checkButtons.last().click();
    assert.equal(await page.locator('#exchanges').evaluate(el=>el.scrollTop),0);
    assert.equal(await text('#observation > div:first-child strong:nth-child(2)'),lesson.checks[1].label);
    await baseline.last().click();
    assert.equal(await page.locator('#observation .paired').count(),0);
    await baseline.last().press('Home');
    assert.equal(await page.locator('#observation .paired').count(),7);
    await page.reload();
    assert.equal(await text('#checks [aria-pressed=true]'),lesson.checks.length+'. '+lesson.checks.at(-1).label);
    assert.equal(await text('#baseline [aria-pressed=true]'),lesson.checks[0].label);
    assert.equal(await text('#examples [aria-current]'),manifest.title);
    assert.equal(await text('#explanation'),'');
    counts[slug] = lesson.checks.length;
  }
  await click('#examples a[href="#investigate"]');
  await page.locator('section[data-workflow="investigate"]').waitFor();
  await click('#browse');
  assert.equal(await page.locator('dialog select option[value=bundle]').count(), 0);
  await click('#close');
  return counts;
}
