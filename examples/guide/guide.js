// The walkthrough reads verified examples. No application state or network client.
const $ = selector => document.querySelector(selector);
const all = selector => [...document.querySelectorAll(selector)];
const {sources, snippets, events, results, cases, challenges, impact} = JSON.parse($('#example').textContent);
const manifest = JSON.parse(sources.manifest);
const report = JSON.parse(sources.report);
const {discover, investigate, create} = results;
const {rows} = investigate;
const text = (selector, value) => { $(selector).textContent = value; };
const element = (tag, value) => {
  const node = document.createElement(tag);
  if (value !== undefined) node.textContent = value;
  return node;
};
const select = (selector, active) => {
  for (const button of all(selector)) button.setAttribute('aria-pressed', button === active);
  // On compact screens the explanation follows the interactive graphic.
  const evidence = active.closest('section').querySelector('[aria-live]');
  if (active.isConnected && active.offsetWidth && matchMedia('(max-width: 910px)').matches) {
    requestAnimationFrame(() => evidence.scrollIntoView({block: 'nearest'}));
  }
};

// Trace the selected definition. The highlighted path is also described in text.
function buildMap() {
  const [dashboard] = discover.inferred;
  const names = {
    via: dashboard.via,
    direct: discover.direct.find(name => name !== dashboard.via),
    dashboard: dashboard.name,
  };
  text('#index', discover.index);
  text('#app', 'App · ' + report.finding_ledger[0].data.app);
  text('#snapshot', 'Report from ' + stamp(Date.parse(report.generated_at) / 1000) + ' UTC · Select a definition to inspect it.');
  text('#direct-count', `${discover.direct.length} direct references`);
  text('#inferred-count', `${discover.inferred.length} inferred reference`);
  for (const button of all('button.node')) {
    const name = names[button.id];
    const object = report.finding_ledger.find(entry => entry.data.name === name).data;
    const inferred = button.id === 'dashboard';
    button.querySelector('b').textContent = name;
    button.onclick = () => {
      select('button.node', button);
      $('.map').dataset.path = button.id;
      text('#relationship', inferred ? 'Inferred reference' : 'Direct reference');
      text('#object-name', name);
      text('#object-path', inferred
        ? `This dashboard calls ${dashboard.via}. That saved search reads the ${discover.index} index.`
        : `This saved search names ${discover.index} directly in its SPL.`);
      text('#object-code', inferred ? object['eai:data'].match(/<search [^>]+>/)[0] : object.search);
    };
  }
  $('#dashboard').click();
}

function buildImpact() {
  text('#impact-title', impact.question);
  const {answers, report} = impact;
  const [index] = report.discovered_inventory.indexes;
  for (const row of report.object_dependencies.objects) {
    if (row.kind === 'macros') continue;
    const path = !row.inspected ? 'Uninspected · dependency unknown'
      : answers.direct.includes(row.name) ? 'Direct → ' + index
      : (answers.macro.includes(row.name) ? 'Macro' : 'Saved search') + ' “' + row.refs[0][1] + '” → ' + index;
    const item = element('div');
    const title = element('div');
    title.append(element('b', row.name), element('small', (row.kind === 'views' ? 'Dashboard' : 'Saved search')
      + (row.disabled ? ' · Disabled' : ' · Enabled')));
    const facts = element('div', 'Owner · ' + (row.acl?.owner || 'Unknown'));
    facts.append(element('small', 'Run · ' + (row.last_execution_at
      ? row.last_execution_at.slice(0,16).replace('T',' ') + ' UTC' : 'Unknown')));
    item.append(title, element('span', path), facts);
    $('#impact-list').append(item);
  }
}

// Switch between precomputed examples. No executable query or arbitrary inputs.
const variation = () => $('#variation').value;
const caseKey = () => variation() + '-' + $('#window input:checked').value;
const utc = seconds => new Date(Number(seconds) * 1000).toISOString();
const clock = seconds => utc(seconds).slice(11, 16);
const pct = row => Number((100 * row.failures / row.requests).toFixed(2)) + '%';

function volumeCell(number, max) {
  const cell = element('td', number);
  const bar = element('span');
  bar.className = 'volume';
  bar.style.width = (max ? 100 * number / max : 0) + '%';
  cell.append(bar);
  return cell;
}

function buildSearch() {
  const mode = variation();
  const timed = mode === 'time';
  const {request, response, groups} = cases[caseKey()];
  const args = request.params.arguments;
  const records = response.result.structuredContent.results;
  const partial = records.length < groups;
  const inScope = events.filter(e => +e._time >= +args.earliest_time && +e._time < +args.latest_time);
  const matches = (event, row) => timed
    ? +event._time >= row._time && +event._time < row._time + 900
    : event.service === row.service;
  const total = {
    requests: records.reduce((n, r) => n + r.requests, 0),
    failures: records.reduce((n, r) => n + r.failures, 0),
  };
  const label = r => timed ? clock(r._time) : r.service;
  const commands = {
    service: 'stats groups events by service and returns one row for each service.',
    rate: 'After stats groups by service, eval divides failures by requests and rounds the percentage to two decimals. The response includes failure_pct.',
    time: 'bin rounds each timestamp down to the start of a 15-minute interval. stats groups by that time across all services.',
    limited: 'After stats groups by service, sort 0 orders all services alphabetically. The sample MCP request then limits the response to two rows.',
  };
  text('#commands', commands[mode]);
  text('#spl', args.query);
  text('#scope', `${utc(args.earliest_time).slice(0, 10)} · ${clock(args.earliest_time)}–${clock(args.latest_time)} UTC · ${args.row_limit} row limit`);
  text('#dimension', timed ? 'Start (UTC)' : 'Service');
  $('#coverage').classList.toggle('partial', partial);
  text('#coverage', partial
    ? `Incomplete · ${records.length} of ${groups} rows returned. The subtotal excludes missing services.`
    : `Complete example · ${inScope.length} requests grouped into ${groups} rows`);
  text('#exchange', partial
    ? `The sample response marks truncated as true. Compare total_rows (${groups}) with the ${records.length} rows in result.structuredContent.results.`
    : `The sample response contains ${records.length} rows under result.structuredContent.results. We can check coverage because the original ${inScope.length} events in this window produce ${groups} groups.`);
  const rateSource = mode === 'rate' ? ' The sample response also includes failure_pct.' : '';
  text('#grouping', `One mark represents one request. This page calculates each rate locally from the counts.${rateSource} The ${partial ? 'subtotal' : 'total'} uses the sums of both columns.`);
  const top = records.reduce((a, b) => a.failures > b.failures ? a : b);
  const leaders = records.filter(row => row.failures === top.failures).map(label);
  text('#finding', partial
    ? `These rows account for ${total.requests} of ${inScope.length} requests. The missing row could change which service has the most failures.`
    : `${leaders.join(' and ')}${timed ? ' UTC' : ''} ${leaders.length === 1 ? 'had the most failures' : 'tied for the most failures'} (${top.failures} of ${total.failures}${leaders.length > 1 ? ' each' : ''}).`);
  text('#next-check', partial
    ? 'Choose Group by service to recover the full result for this window.'
    : timed ? 'Compare the same window by service. These buckets show when failures occurred, but cannot establish a cause.'
      : 'Compare the two half hours. A busy service can have more failures even when its failure rate is lower.');
  text('#compare-limit', partial ? 'Restore all service rows' : 'Try a two-row limit');
  $('#compare-limit').onclick = () => {
    $('#variation').value = partial ? 'service' : 'limited';
    buildSearch();
    $('#coverage').scrollIntoView({block: 'nearest'});
  };
  $('tbody').replaceChildren();
  $('tfoot').replaceChildren();
  for (const row of [...records, total]) {
    const summary = row === total;
    const name = summary ? (partial ? 'Subtotal' : timed ? 'All intervals' : 'All services') : label(row);
    const tr = element('tr');
    const heading = element('th');
    heading.scope = 'row';
    const button = element('button', name);
    const show = () => {
      const filtered = inScope.filter(e => summary ? records.some(r => matches(e, r)) : matches(e, row));
      text('#service-name', timed && !summary ? `${name}–${clock(row._time + 900)} UTC` : name);
      text('#calculation', `${row.failures} ${row.failures === 1 ? 'failure' : 'failures'} ÷ ${row.requests} requests = ${pct(row)}`);
      $('#events').replaceChildren(...filtered.map(event => {
        const dot = element('i');
        dot.className = event.is_error === '1' ? 'failure' : 'success';
        return dot;
      }));
    };
    button.onclick = () => {
      show();
      select('table button', button);
    };
    button.setAttribute('aria-pressed', summary);
    if (summary) show();
    heading.append(button);
    tr.append(heading, volumeCell(row.requests, total.requests), volumeCell(row.failures, total.failures), element('td', pct(row)));
    $(summary ? 'tfoot' : 'tbody').append(tr);
  }
  updateQuestion();
}

const reviewed = new Set();
const sourceRequest = JSON.parse(sources.request);
function shiftBrief() {
  const args = sourceRequest.params.arguments;
  return [
    'Web service health · Synthetic shift brief · Preview only',
    'Source · ' + sourceRequest.id + ' · ' + windowText(args) + ' (end excluded)',
    'SPL · ' + args.query,
    rows.length + ' service rows · ' + args.row_limit + ' row limit',
    ...create.panels.map(panel => panel.title + ' · ' + (panel.value ??
      Object.entries(panel.values).map(([key, value]) => key + ' ' + value).join(', '))),
    'Overall failure rate · ' + pct(investigate) + ' across all requests',
    'Next check · Compare both half hours before drawing conclusions about timing.',
    'This sample cannot establish a cause. No search was dispatched or dashboard saved.',
  ].join('\n');
}

function buildDashboard() {
  text('#preview-window', windowText(sourceRequest.params.arguments) + ' · ' + rows.length + ' service rows · ' + sourceRequest.id);
  const control = $('#review-panel');
  function showReview(index) {
    const done = reviewed.size === create.panels.length;
    text('#progress', reviewed.size + ' of ' + create.panels.length + ' reviewed');
    text('#review-hint', done ? 'All four calculations marked. Read the brief before copying it.'
      : 'Check the calculation against the source, then mark this panel reviewed.');
    control.setAttribute('aria-pressed', reviewed.has(index));
    control.textContent = reviewed.has(index) ? 'Undo panel review' : 'Mark panel reviewed';
    $('#read-brief').hidden = !done;
  }
  const explanations = [
    'Sum the request counts. Counting the grouped rows would count services instead.',
    'Add the per-service failure counts to get the total number of failed requests.',
    'Each bar uses the failure count already returned for that service.',
    'Divide each service’s failures by its own request count. The overall rate uses total failures divided by total requests.',
  ];
  for (const [index, panel] of create.panels.entries()) {
    const button = element('button');
    button.append(element('b', panel.title));
    let formula;
    if (panel.type === 'single') {
      const field = index === 0 ? 'requests' : 'failures';
      formula = `${rows.map(row => row[field]).join(' + ')} = ${panel.value}`;
      button.append(element('strong', panel.value));
    } else {
      const rate = index === 3;
      const max = Math.max(...Object.values(panel.values));
      const calculations = [];
      for (const [service, value] of Object.entries(panel.values)) {
        const row = rows.find(item => item.service === service);
        const line = element('span');
        const bar = element('i');
        bar.style.width = `${100 * value / max}%`;
        const track = element('span');
        track.append(bar);
        line.append(element('span', service), track, element('b', rate ? `${value}%` : value));
        button.append(line);
        calculations.push(rate ? `${service}  ${row.failures} ÷ ${row.requests} = ${value}%` : `${service}  ${row.failures} failures`);
      }
      formula = calculations.join('\n');
    }
    button.onclick = () => {
      select('#panels button', button);
      text('#panel-title', panel.title);
      text('#panel-description', explanations[index]);
      text('#formula', formula);
      showReview(index);
      control.onclick = () => {
        if (reviewed.has(index)) reviewed.delete(index);
        else reviewed.add(index);
        button.classList.toggle('reviewed', reviewed.has(index));
        if (reviewed.has(index)) button.setAttribute('aria-description', 'Reviewed');
        else button.removeAttribute('aria-description');
        showReview(index);
      };
    };
    $('#panels').append(button);
  }
  $('#panels button').click();
}

// Use only the named examples for navigation. A fragment never becomes a file path.
const challengeIds = Object.keys(challenges);
const caseHash = id => '#investigate/' + id;
const challenge = () => challenges[challengeIds.find(id =>
  location.hash === caseHash(id) || location.hash.startsWith(caseHash(id) + '/'))];
const stamp = time => utc(time).slice(0, 16).replace('T', ' ');
let checkIndex = 0;

function checkLink() {
  const {manifest, exchanges} = challenge();
  const fragment = caseHash(manifest.id) + '/' + exchanges[checkIndex].id;
  // Never copy a local directory, user info or query parameters into a handoff.
  return (/^https?:$/.test(location.protocol) ? location.origin + location.pathname : 'show-how-it-works.html') + fragment;
}

function windowText({earliest_time, latest_time}) {
  const end = utc(earliest_time).slice(0, 10) === utc(latest_time).slice(0, 10)
    ? clock(latest_time) : stamp(latest_time);
  return stamp(earliest_time) + ' – ' + end + ' UTC';
}

function coverage({results, truncated, total_rows}) {
  return truncated ? 'Incomplete · ' + results.length + ' of ' + total_rows + ' rows'
    : results.length + (results.length === 1 ? ' row returned' : ' rows returned');
}

function checkNote() {
  const {manifest, inputs, exchanges} = challenge();
  const {request, response, observed_at} = exchanges[checkIndex];
  const args = request.params.arguments;
  const data = response.result.structuredContent;
  const records = data.results.map(row => {
    if ('_time' in row) return stamp(row._time) + ' UTC · ' + row.event_count;
    if ('index' in row) return row.index + ' · ' + row.count;
    return 'late_events' in row ? row.late_events + ' late arrivals' : row.event_count + ' events';
  });
  return [
    'Synthetic exercise · ' + manifest.title + ' · ' + inputs.lesson.checks[checkIndex].label,
    checkLink(),
    'Claim to check · ' + inputs.lesson.claim,
    'Window · ' + windowText(args) + ' (end excluded)',
    'Observed · ' + stamp(observed_at) + ' UTC',
    'SPL · ' + args.query,
    'MCP · ' + request.id + ' · Row limit ' + args.row_limit + ' · ' + coverage(data),
    ...records,
  ].join('\n');
}

function measure(exchange, item) {
  const {earliest_time, latest_time} = exchange.request.params.arguments;
  const {results: records, truncated} = exchange.response.result.structuredContent;
  const measures = element('div');
  measures.className = 'measures';
  if ('_time' in records[0]) {
    const hours = new Map(records.map(row => [row._time, row.event_count]));
    const grid = element('div');
    grid.className = 'hours';
    for (let t = +earliest_time; t < +latest_time; t += 3600) {
      const hour = element('span');
      const value = hours.get(t);
      hour.append(element('small', clock(t).slice(0, 2)), element('b', value ?? (truncated ? '?' : '—')));
      if (value === undefined) hour.className = truncated ? 'unknown' : 'missing';
      grid.append(hour);
    }
    measures.append(element('small', 'Hour (UTC) / events · ' + (truncated ? '? unknown' : '— no group')), grid);
  } else if ('index' in records[0]) {
    for (const record of records) {
      const line = element('div');
      line.className = 'rank';
      const bar = element('i');
      bar.style.width = 100 * record.count / records[0].count + '%';
      line.append(element('span', record.index), bar, element('b', record.count));
      measures.append(line);
    }
  } else {
    const [field, value] = Object.entries(records[0])[0];
    measures.append(element('strong', value.toLocaleString('en-US')), field === 'late_events' ? ' late arrivals' : ' matching events');
    if (exchange.id === 'repeat') {
      const first = item.exchanges[0].response.result.structuredContent.results[0].event_count;
      measures.append(element('div', '+' + (value - first) + ' since ' + clock(item.exchanges[0].observed_at) + ' UTC (' + first + ' events)'));
    }
  }
  return measures;
}

// Rows stay aligned when the SPL wraps or a response is incomplete.
function showCheck(index, baseline) {
  checkIndex = index;
  const item = challenge();
  const {inputs, exchanges} = item;
  const pair = baseline >= 0 && baseline !== index;
  const columns = (pair ? [baseline, index] : [index]).map(i => ({
    label: inputs.lesson.checks[i].label, exchange: exchanges[i],
    args: exchanges[i].request.params.arguments, data: exchanges[i].response.result.structuredContent,
  }));
  all('#checks button').forEach((button, i) => button.setAttribute('aria-pressed', i === index));
  all('#baseline button').forEach(button => button.setAttribute('aria-pressed', Number(button.value) === baseline));
  const grid = $('#observation');
  const raw = $('#exchanges');
  grid.replaceChildren();
  raw.replaceChildren();
  raw.scrollTop = 0;
  $('#manual-copy').hidden = true;
  $('#raw-comparison summary').textContent = (pair ? 'Compare' : 'View') + ' raw MCP requests and responses';

  function row(label, id, value, display = value, target = grid) {
    const line = element('div');
    line.className = 'compare-line' + (pair ? ' paired' : '');
    const title = element('b', label);
    if (pair && value && JSON.stringify(value(columns[0])) !== JSON.stringify(value(columns[1]))) {
      title.append(element('small', 'Changed'));
    }
    line.append(title);
    columns.forEach((column, i) => {
      const data = display(column);
      const cell = data instanceof Node ? data : element('span', data);
      if (i === columns.length - 1 && id) cell.id = id;
      line.append(cell);
    });
    target.append(line);
  }
  const headings = (target) => row('Check', '', null, c => element('strong', c.label), target);
  headings(grid);
  row('Result', 'measures', c => c.data.results, c => measure(c.exchange, item));
  row('Window', 'case-window', c => windowText(c.args));
  row('Observed', 'observed', c => stamp(c.exchange.observed_at) + ' UTC');
  row('SPL', 'case-spl', c => c.args.query, c => element('pre', c.args.query));
  row('MCP limit', '', c => c.args.row_limit);
  row('Coverage', 'returned', c => coverage(c.data), c => {
    const entry = element('span', coverage(c.data));
    if (c.data.truncated) entry.className = 'partial';
    return entry;
  });
  text('#case-note', inputs.lesson.checks[index].note);
  headings(raw);
  for (const part of ['request', 'response']) {
    row(part === 'request' ? 'Request' : 'Response', '', null,
      c => element('pre', JSON.stringify(c.exchange[part], null, 2)), raw);
  }
}

function buildChallenge() {
  const {manifest, inputs: {lesson}, expected} = challenge();
  const base = caseHash(manifest.id);
  const initial = location.hash === base ? 0 :
    lesson.checks.findIndex(check => location.hash === base + '/' + check.id);
  const warning = $('#check-warning');
  let baseline = 0;
  const reviewed = new Set();
  const explanation = $('#explanation');
  const review = $('#review-check');
  function displayEvidence(index) {
    reviewed.add(index);
    if (baseline >= 0) reviewed.add(baseline);
    const hint = $('#comparison-hint');
    hint.hidden = index !== baseline;
    hint.textContent = hint.hidden ? '' : 'Showing one check. Choose a different check above to compare it with ' + lesson.checks[index].label + '.';
    review.hidden = true;
    explanation.replaceChildren();
    for (const option of all('#choices button')) option.setAttribute('aria-pressed', 'false');
    showCheck(index, baseline);
  }
  function compareButton(label, value) {
    const button = element('button', label);
    button.value = value;
    button.onclick = () => {
      baseline = value;
      displayEvidence(checkIndex);
    };
    return button;
  }
  $('#baseline').replaceChildren(element('b', 'Compare with'),
    ...lesson.checks.map((check, i) => compareButton(check.label, i)), compareButton('None', -1));
  const inspect = (index, updateLink = true) => {
    warning.hidden = true;
    if (updateLink) history.replaceState(null, '', base + '/' + lesson.checks[index].id);
    displayEvidence(index);
  };
  text('#claim', lesson.claim);
  $('#checks').replaceChildren(...lesson.checks.map((check, index) => {
    const button = element('button', (index + 1) + '. ' + check.label);
    button.onclick = () => inspect(index);
    return button;
  }));
  $('#choices').replaceChildren(...lesson.choices.map(choice => {
    const button = element('button', choice.label);
    button.onclick = () => {
      for (const option of all('#choices button')) option.setAttribute('aria-pressed', option === button);
      const pending = lesson.checks.findIndex((_, i) => !reviewed.has(i));
      if (pending !== -1) {
        explanation.classList.remove('correct');
        explanation.replaceChildren(element('b', 'Compare the remaining evidence'),
          element('p', 'You’ve seen ' + reviewed.size + ' of ' + lesson.checks.length + ' checks. Try this conclusion again after comparing them.'));
        review.hidden = false;
        review.textContent = 'Review · ' + lesson.checks[pending].label;
        review.onclick = () => {
          inspect(pending);
          all('#checks button')[pending].focus();
        };
        review.scrollIntoView({block: 'nearest'});
        return;
      }
      const correct = choice.id === expected.investigate.answer;
      explanation.classList.toggle('correct', correct);
      explanation.replaceChildren(element('b', correct ? 'Supported by the evidence' : 'Check again'),
        element('p', correct ? lesson.interpretation : choice.hint));
      if (correct) explanation.append(element('b', 'Next check'), element('p', lesson.next_check));
      explanation.scrollIntoView({block: 'nearest'});
    };
    return button;
  }));
  const reset = (index, updateLink) => {
    reviewed.clear();
    baseline = 0;
    inspect(index, updateLink);
    for (const details of all('[data-workflow="challenge"] details')) details.open = false;
  };
  $('#retry').onclick = () => {
    reset(0, true);
    $('#checks button').focus();
  };
  reset(Math.max(0, initial), false);
  if (initial < 0) {
    warning.textContent = 'This check link is unavailable. Showing the first check in this example.';
    warning.hidden = false;
  }
}

function showBatches(rows) {
  const timeCell = (seconds, label) => {
    const cell = element('td');
    const iso = utc(seconds);
    const time = element('time', iso.slice(0, 19).replace('T', ' ') + ' UTC');
    time.dateTime = iso;
    cell.append(element('b', label), time, element('code', seconds));
    return cell;
  };
  $('#batches tbody').replaceChildren(...rows.map(batch => {
    const row = element('tr');
    const index = element('th', batch.index);
    index.scope = 'row';
    const total = element('td', batch.events);
    total.append(element('b', batch.events === '1' ? ' event' : ' events'));
    row.append(index, timeCell(batch._time, 'Event time'), timeCell(batch._indextime, 'Indexed at'), total);
    return row;
  }));
  $('#batch-scroll').scrollTop = 0;
}

function showCSV(visible) {
  $('#manual-csv').hidden = true;
  $('#file').hidden = !visible;
  $('#toggle-csv').setAttribute('aria-expanded', String(visible));
  text('#toggle-csv', visible ? 'Hide original CSV' : 'Show original CSV');
}

function buildInspector() {
  const dialog = $('dialog');
  const picker = $('dialog select');
  function moveFile(delta) {
    picker.selectedIndex = (picker.selectedIndex + delta + picker.length) % picker.length;
    picker.onchange();
  }
  $('#previous-file').onclick = () => moveFile(-1);
  $('#next-file').onclick = () => moveFile(1);
  $('#toggle-csv').onclick = () => showCSV($('#file').hidden && $('#manual-csv').hidden);
  const files = {
    ...manifest.inputs,
    panels: 'Panel JSON',
    results: manifest.expected,
    manifest: 'manifest.json',
    impact: 'Potential impact · report.json',
    license: 'MIT license',
  };
  const source = `examples/fixtures/${manifest.id}/ · v${manifest.version} · Synthetic data`;
  const caseFiles = {
    request: 'MCP request', response: 'MCP response', activity: 'activity.csv', lesson: 'lesson.json',
    manifest: 'manifest.json', results: 'expected-results.json', bundle: 'Full example JSON', license: 'MIT license',
  };
  picker.onchange = () => {
    text('#file-position', (picker.selectedIndex + 1) + ' of ' + picker.length);
    $('#file').scrollTop = 0;
    const item = challenge();
    const batches = item && picker.value === 'activity';
    $('#batches').hidden = !batches;
    $('#file').hidden = false;
    text('#copy-file-label', batches ? 'Copy CSV' : 'Copy');
    if (batches) {
      showBatches(item.inputs.activity);
      showCSV(false);
    }
    if (item) {
      const exchange = item.exchanges[checkIndex];
      const contents = {
        request: exchange.request, response: exchange.response, activity: item.activityCSV,
        lesson: item.inputs.lesson, manifest: item.manifest, results: item.expected, bundle: item, license: sources.license,
      };
      const file = contents[picker.value];
      text('#source', 'examples/fixtures/' + item.manifest.id + '/ · v' + item.manifest.version
        + ' · Synthetic data · ' + item.inputs.lesson.checks[checkIndex].label);
      text('#file', typeof file === 'string' ? file : JSON.stringify(file, null, 2));
      return;
    }
    if (picker.value === 'impact') {
      text('#source', 'examples/fixtures/potential-impact/ · Synthetic data');
      text('#file', JSON.stringify(impact.report, null, 2));
      return;
    }
    if (picker.value === 'code') {
      text('#source', 'Python 3.11+ · Save beside examples/ in the checkout or matching MIT kit. Run with Python using only the standard library.');
      text('#file', snippets[current()]);
      return;
    }
    if (picker.value === 'brief') {
      text('#source', 'Four panels marked reviewed in this tab · Synthetic preview · Nothing sent');
      text('#file', shiftBrief());
      return;
    }
    const selected = picker.value.startsWith('selected-');
    const generated = selected ? cases[caseKey()][picker.value.slice(9)] : create.panels;
    text('#source', selected ? 'Generated example · ' + $('#scope').textContent : source);
    text('#file', selected || picker.value === 'panels' ? JSON.stringify(generated, null, 2) : sources[picker.value]);
  };
  for (const button of all('[data-file], #browse')) {
    button.setAttribute('aria-haspopup', 'dialog');
    button.onclick = () => {
      const item = challenge();
      picker.replaceChildren();
      for (const [key, name] of Object.entries(item ? caseFiles : files)) picker.add(new Option(name, key));
      if (!item) {
        for (const file of ['request', 'response']) picker.add(new Option('Selected example · ' + file, 'selected-' + file));
        picker.add(new Option('Python · ' + current(), 'code'));
        if (current() === 'create' && reviewed.size === create.panels.length) {
          picker.add(new Option('Shift brief · Preview', 'brief'));
        }
      }
      const key = button.dataset.file || (location.hash === '#discover/impact' ? 'impact'
        : {discover: 'report', investigate: 'request', create: 'panels'}[current()]);
      const variant = !item && current() === 'investigate' && caseKey() !== 'service-hour';
      picker.value = variant && ['request', 'response'].includes(key) ? 'selected-' + key : key;
      picker.onchange();
      dialog.showModal();
    };
  }
  $('#close').onclick = () => dialog.close();
  let timeout;
  for (const button of all('[data-copy]')) {
    button.onclick = async () => {
      const key = button.dataset.copy;
      const share = key === 'check-link' || key === 'check-note';
      const source = share ? $('#manual-copy') : document.getElementById(key);
      if (share) {
        source.value = key === 'check-link' ? checkLink() : checkNote();
        source.hidden = true;
      }
      const status = $('#feedback');
      (dialog.open ? dialog : document.body).append(status);
      clearTimeout(timeout);
      try {
        await navigator.clipboard.writeText(share ? source.value : source.textContent);
        status.textContent = share && location.protocol === 'file:' ?
          'Copied with a relative link. Share the guide file separately.' : 'Copied to clipboard';
      } catch {
        if (share) {
          source.hidden = false;
          source.focus();
          source.select();
        } else if (key === 'file' && !$('#batches').hidden) {
          // A selection in a preformatted block can drop the CSV's final newline.
          const manual = $('#manual-csv');
          showCSV(true);
          source.hidden = true;
          manual.value = source.textContent;
          manual.hidden = false;
          manual.focus();
          manual.select();
        } else {
          const range = document.createRange();
          range.selectNodeContents(source);
          getSelection().removeAllRanges();
          getSelection().addRange(range);
        }
        status.textContent = 'Text selected. Use your device’s Copy command.';
      }
      timeout = setTimeout(() => { status.textContent = ''; }, 3000);
    };
  }
}

const steps = all('nav a').map(link => link.hash.slice(1));
const current = () => challenge() ? 'investigate' : steps.find(id => location.hash === '#' + id) || steps[0];
function updateQuestion() {
  const item = challenge();
  const step = current();
  const [role, task] = item ? ['Analyst', 'Compare the checks before deciding what the evidence supports.'] : {
    discover: ['App owner', 'Before changing Error watch, trace its source and find the dashboard that calls it.'],
    investigate: ['On call', {
      service: 'Select checkout to compare its failure rate with the other services. Then try a two-row limit.',
      limited: 'Compare the subtotal with the full service list. Which service is missing?',
      rate: 'Compare failures and failure rates. Does the busiest service always have the highest rate?',
      time: 'Select an interval and compare its failures with the other 15-minute groups.',
    }[variation()]],
    create: ['Shift lead', 'Select each panel, check its calculation and mark it reviewed to prepare a shift brief.'],
  }[step];
  text('#topic', role);
  text('#task', task);
  if (item) return text('h1', item.manifest.workflows.investigate);
  let question = manifest.workflows[step];
  if (step === 'investigate' && caseKey() !== 'service-hour') {
    question = {
      service: 'Which services returned errors in this window?',
      rate: 'How often did each service fail?',
      time: 'When did the most requests fail?',
      limited: 'Can I trust a result that hits the row limit?',
    }[variation()];
  }
  text('h1', question);
}
function showStep() {
  const step = current();
  const position = steps.indexOf(step);
  for (const link of all('nav a')) {
    if (link.hash === '#' + step) link.setAttribute('aria-current', 'step');
    else link.removeAttribute('aria-current');
  }
  const item = challenge();
  $('#impact').hidden = step !== 'discover';
  if (location.hash === '#discover/impact') {
    requestAnimationFrame(() => {
      $('#impact-title').focus({preventScroll:true});
      $('#impact').scrollIntoView({block:'start'});
    });
  }
  $('#examples').hidden = step !== 'investigate';
  for (const link of all('#examples a')) {
    if (link.hash === (item ? caseHash(item.manifest.id) : location.hash)) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  for (const section of all('section')) section.hidden = section.dataset.workflow !== (item ? 'challenge' : step);
  $('#reuse').hidden = Boolean(item);
  if (item) buildChallenge();
  text('#step', `${position + 1} of ${steps.length}`);
  updateQuestion();
  document.title = `${step[0].toUpperCase() + step.slice(1)} · Show How It Works · Splunk Discovery Tool`;
  $('#back').hidden = position === 0;
  if (position > 0) {
    $('#back').href = '#' + steps[position - 1];
    text('#back span', position === 1 ? 'Discover' : 'Investigate');
  }
  $('#next').href = '#' + steps[(position + 1) % steps.length];
  text('#next span', ['Investigate traffic', 'Preview dashboard', 'Back to Discover'][position]);
  if (item) {
    document.title = item.manifest.title + ' · Show How It Works · Splunk Discovery Tool';
    const links = all('#examples a');
    const active = links.indexOf($('#examples [aria-current]'));
    $('#back').href = links[active - 1].hash;
    text('#back span', links[active - 1].textContent);
    if (links[active + 1]) {
      $('#next').href = links[active + 1].hash;
      text('#next span', links[active + 1].textContent);
    } else {
      text('#next span', 'Web traffic dashboard');
    }
  }
}

function theme(dark) {
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
  const label = dark ? 'Use light theme' : 'Use dark theme';
  $('#theme').setAttribute('aria-label', label);
  $('#theme').title = label;
}
theme(matchMedia('(prefers-color-scheme: dark)').matches);
$('#theme').onclick = () => theme(document.documentElement.dataset.theme !== 'dark');
buildMap();
buildImpact();
$('#variation').onchange = $('#window').onchange = buildSearch;
// Limit shortcuts to the focused group. Native Tab, Enter and Space still work.
for (const selector of ['.map', '#checks', '#baseline', '#panels']) {
  $(selector).addEventListener('keydown', event => {
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const buttons = all(selector + ' button');
    const index = buttons.indexOf(event.target);
    if (index < 0) return;
    const last = buttons.length - 1;
    const next = {ArrowLeft: index - 1, ArrowUp: index - 1, ArrowRight: index + 1,
      ArrowDown: index + 1, Home: 0, End: last}[event.key];
    if (!Number.isInteger(next)) return;
    event.preventDefault();
    const target = buttons[(next + buttons.length) % buttons.length];
    target.focus();
    target.click();
  });
}
buildSearch();
buildDashboard();
for (const id of challengeIds) {
  const link = element('a', challenges[id].manifest.title);
  link.className = 'button';
  link.href = '#investigate/' + id;
  $('#examples').append(link);
}
buildInspector();
showStep();
window.addEventListener('hashchange', () => {
  $('dialog').close();
  showStep();
  $('h1').focus({preventScroll: true});
  window.scrollTo(0, 0);
});
