// Run only from tools/check_plugin.py against its own isolated Discovery and synthetic gateway.
import assert from 'node:assert/strict';
import {chromium} from 'playwright';

const [, , origin, stage] = process.argv;
assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/);
const info = await (await fetch(origin + '/connection-info')).json();
assert.equal(info.workspace.scope_label, 'Synthetic · fixture.invalid');
const browser = await chromium.launch();
const page = await browser.newPage({viewport: {width: 1400, height: 900}});
await page.addInitScript(() => Object.defineProperty(navigator, 'clipboard', {
    value: {writeText: async text => {window.lastPluginCopy = text;}}
}));
const errors = [];
page.setDefaultTimeout(8000);
page.on('pageerror', e => errors.push(String(e)));
await page.route('**/*', route => route.request().url().startsWith(origin + '/') ? route.continue() : route.abort());
await page.addInitScript(() => localStorage.setItem('dt4sms_welcome_splash_dismissed_v1', '1'));
const nav = name => page.locator('.d4-rail').getByRole('button',{name,exact:true}).click();
const ui = name => page.getByTestId('plugin-' + name);
const controls = page.getByTestId('capability-actions-m26_14_advisor');
const action = name => controls.locator('[data-capability-action="' + name + '"]').click();
const open = page.getByRole('button', {name:'Open M-26-14',exact:true});
try {
    await page.goto(origin + '/?ui=4');
    await nav('Capabilities');
    await controls.waitFor({state:'attached'});
    if (stage === 'absent') {
        await ui('lifecycle').waitFor();
        assert.match(await ui('lifecycle').innerText(), /installation package is missing/);
        assert.equal(await controls.getByRole('button').count(),0);
    }
    if (stage === 'install' || stage === 'reinstall') {
        await action('install');
        await action('enable');
        await ui('open').waitFor();
    } else if (stage === 'remove') {
        await action('disable');
        await action('uninstall');
        await controls.locator('[data-capability-action="uninstall"]').waitFor({state:'detached'});
    }
    await nav(stage === 'install' ? 'Investigate' : 'Modules');
    if (stage === 'install' || stage === 'reinstall') {
        await open.click();
        await ui('compare').click();
        await ui('comparison').waitFor();
        assert.equal(await ui('evidence-area').count(),5);
        assert(!/readiness score|readiness estimate/i.test(await ui('workspace').innerText()));
        const packs = await ui('validation-pack').locator('option').evaluateAll(options => options.map(o => o.value));
        assert.equal(packs.length,8);
        assert.equal(await ui('start').count(),8);
        await ui('start').last().click();
        assert.equal(await ui('validation-pack').inputValue(),packs.at(-1));
        for (const pack of packs) {
            await ui('validation-pack').selectOption(pack);
            assert.equal(await ui('investigation').count(),0);
            if (await ui('window-unit').isVisible()) {
                await ui('window-unit').selectOption('h');
                await ui('window-value').fill('1');
                if (pack === packs.at(-1)) await ui('cadence').fill('5');
            }
            assert(await ui('run-validation').isDisabled());
            await ui('confirm').check();
            const response = page.waitForResponse(r => r.url().endsWith('/m26-14/validate'));
            await ui('run-validation').click();
            await ui('validation-result').waitFor();
            const validation = await (await response).json();
            const {tag, fields, query} = validation.native_review;
            const values = fields.map(k => validation.result.rows[0][k] ?? '-');
            const columns = validation.pack.verification.columns;
            const code = (...row) => [tag, ...row, validation.result.rows[0].observed_at_epoch,
                ...columns.map((c, i) => c.type === 'time' ? '-' : i ? 0 : row[0])].join('/');
            assert.equal(await ui('native-query').textContent(),query);
            assert.notEqual(query,validation.query);
            await ui('review-code').fill('old/' + values.join('/'));
            await ui('native-confirm').check();
            assert.equal(await ui('native-result').getAttribute('data-state'),'unverified');
            if (validation.pack.kind === 'events') {
                await ui('review-code').fill(code(values[0],Number(values[1])+1,...values.slice(2)));
                await ui('native-confirm').check();
                assert.match(await ui('native-result').innerText(), /time range differs/);
            }
            await ui('review-code').fill(code(56, ...values.slice(1)));
            await ui('native-confirm').check();
            assert.equal(await ui('native-result').getAttribute('data-state'),'different');
            if (columns.some(c => c.part)) {
                const altered = code(...values).split('/');
                const partIndex = altered.length - columns.length + columns.findIndex(c => c.part);
                altered[partIndex] = String(Number(altered[partIndex]) + 1);
                await ui('review-code').fill(altered.join('/'));
                await ui('native-confirm').check();
                assert.match(await ui('native-result').innerText(), /inconsistent/);
                assert.equal(await ui('breakdown').count(),0);
            }
            await ui('review-code').fill(code(...values));
            assert.equal(await ui('native-result').getAttribute('data-state'),'unverified');
            await ui('native-confirm').check();
            assert.equal(await ui('native-result').getAttribute('data-state'),'match');
            assert(!/two observations/.test(await ui('history').textContent()));
            assert.match(await ui('history').textContent(),/same Discovery reading/);
            for (const c of columns) assert((await ui('breakdown').innerText()).includes(c.label));
            assert.match(await ui('decision').innerText(),/Supporting evidence/);
            for (const [i] of validation.pack.investigation.requirements.entries()) {
                await page.getByLabel('Evidence ' + (i+1) + ' review').selectOption('Supported');
                assert.match(await ui('decision').innerText(),/Supporting evidence/);
                await page.getByLabel('Evidence ' + (i+1) + ' record ID').fill('TEST-' + i);
            }
            assert.equal(await ui('decision').innerText(),'Ready for owner review');
            assert(await ui('close').isDisabled());
            await page.getByLabel('Reason and next action').fill('Counts | owner');
            assert.equal(await page.getByLabel('Reason and next action').inputValue(),'');
            assert(await ui('close').isDisabled());
            await page.getByLabel('Reason and next action').fill('Synthetic case only');
            await ui('close').check();
            assert.match(await ui('decision').innerText(),/Sample closed/);
            await ui('close').uncheck();
            await page.getByLabel('Evidence 1 review').selectOption('Unavailable');
            assert(await ui('close').isDisabled());
            await page.getByLabel('Evidence 1 review').selectOption('Confirmed absent');
            assert(await ui('close').isDisabled());
            await page.getByLabel('Evidence 1 review').selectOption('Conflicts');
            assert.match(await ui('decision').innerText(), /reconcile/);
            const brief = await ui('brief').textContent();
            assert(brief.includes(validation.pack.investigation.resolution));
            assert(brief.includes(columns[0].label));
            assert(brief.includes('Conflicts [TEST-0]'));
            assert(!brief.includes(tag));
            const result = await ui('validation-result').innerText();
            assert.match(result,/observed/i);
            assert.match(result,/Complete response/);
            assert.equal(await ui('validation-advisory').count(),0);
            assert(await ui('run-validation').isDisabled());
            if (pack === packs.at(-1)) {
                assert.equal(validation.result.summary.cadence_minutes,5);
                assert(await ui('replay').isDisabled());
                await ui('confirm-replay').check();
                const replay = page.waitForResponse(r => r.url().endsWith('/validate'));
                await ui('replay').click();
                const next = await (await replay).json();
                assert.equal(next.time_range.replayed,true);
                for (const key of ['earliest_epoch','latest_epoch']) assert.equal(next.time_range[key],validation.time_range[key]);
                assert.equal(next.result.summary.cadence_minutes,5);
                assert.notEqual(next.native_review.tag,tag);
                await ui('history').getByText('Same event window',{exact:false}).waitFor();
                assert.match(await ui('brief').textContent(),/Synthetic case only/);
                assert.equal(await ui('review-code').inputValue(),'');
                assert.equal(await ui('decision').innerText(),'Native comparison pending');
                assert.match(await ui('copy-group').textContent(),/8\/8/);
                await ui('copy-actions').click();
                const actions = await page.evaluate(() => window.lastPluginCopy);
                assert.match(actions,/Reviewer decisions by priority/);
                assert.match(actions,/Prior difference on file/);
                assert(!actions.includes(validation.query));
                assert(!actions.includes('review_code'));
                await ui('copy-group').click();
                const full = await page.evaluate(() => window.lastPluginCopy);
                assert.equal(full,await ui('combined').textContent());
                assert(full.includes(actions));
                assert(full.includes(validation.query));
                assert(full.indexOf(actions) < full.indexOf('Primary search'));
                assert.match(await ui('history').innerText(),/\.\d{6} UTC/);
                assert(await ui('replay').evaluate(el =>
                    !!(el.compareDocumentPosition(document.querySelector('[aria-label="Evidence 1 review"]')) &
                        Node.DOCUMENT_POSITION_FOLLOWING)));
                await page.route('**/m26-14/validate', route => route.fulfill({
                    status:504, json:{detail:'Synthetic timeout'}
                }), {times:1});
                await ui('confirm-replay').check();
                await ui('replay').click();
                await ui('validation-error').waitFor();
                assert.equal(await ui('validation-result').count(),0);
                assert(await ui('close').isDisabled());
                assert.match(await ui('combined').textContent(),/Synthetic case only/);
            }
        }
        await page.setViewportSize({width:390,height:844});
        await ui('workspace').waitFor();
        assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth+1));
    } else {
        await page.getByRole('button',{name:'Manage capabilities',exact:true}).waitFor();
        assert.equal(await open.count(),0);
        assert.equal((await page.request.get(origin+'/api/discovery/m26-14/profile')).status(),404);
        await nav('Chat');
        await nav('Report Library');
        const read = page.waitForResponse(r => r.url().endsWith('/reports/v2_intelligence_blueprint_20261021_090000.json'));
        await page.getByRole('button',{name:'Read findings', exact:true}).first().click();
        assert.equal((await (await read).json()).content.overview.total_hosts,11);
        await page.getByTestId('report-viewer-title').waitFor();
    }
    assert.deepEqual(errors,[]);
} catch(e) {
    console.error((await page.locator('body').innerText()).slice(-1400),errors);
    throw e;
} finally {
    await browser.close();
}
