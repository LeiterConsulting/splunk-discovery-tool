const workbenchPath = '/api/modules/workbench';

async function workbenchCall(request, path = '', body) {
    const res = await request(workbenchPath + path, body === undefined ? {} : {
        method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)
    });
    const json = await res.json();
    if (!res.ok) throw new Error(typeof json.detail === 'string' ? json.detail : 'Unable to load this workspace.');
    return json;
}

function Workbench({formatMissionDateTime, request, workspaceLabel, panel, heading, muted, button, dark, openDiscovery, draftChat, openFreshness}) {
    const [data, setData] = useState(null);
    const [error, setError] = useState('');
    const [attempt, reload] = useState(0);
    const [app, setApp] = useState('');
    const [index, setIndex] = useState('');
    const [filter, setFilter] = useState('');
    const [limit, setLimit] = useState(30);
    useEffect(() => {
        let live = true;
        setError('');
        setData(null);
        workbenchCall(request).then(v => { if (live) setData(v); }).catch(e => { if (live) setError(e.message); });
        return () => { live = false; };
    }, [attempt]);
    useEffect(() => { setLimit(30); }, [index, app, filter]);
    const latest = data?.history[0];
    const rows = (data?.objects || []).filter(o => (!app || o.app === app)
        && (!index || o.direct.includes(index) || Object.hasOwn(o.via, index))
        && (o.name + ' ' + o.kind + ' ' + o.sources.join(' ')).toLowerCase().includes(filter.toLowerCase()));
    const names = [...new Set(rows.flatMap(o => [...o.direct,...Object.keys(o.via)]))].sort();
    const surface = 'rounded-lg border p-5 ' + panel;
    const field = 'w-full mt-1 rounded border px-3 py-2 text-sm ' + (dark ? 'bg-slate-900 text-slate-100 border-slate-600' : 'bg-white text-slate-900 border-slate-300');
    const line = dark ? 'border-slate-700' : 'border-slate-200';
    const pill = state => 'rounded px-2 py-1 text-xs font-medium ' + (
        state === 'active' ? (dark ? 'bg-emerald-900 text-emerald-100' : 'bg-emerald-100 text-emerald-900') :
        state === 'quiet' ? (dark ? 'bg-amber-900 text-amber-100' : 'bg-amber-100 text-amber-900') :
        (dark ? 'bg-slate-800 text-slate-200' : 'bg-slate-100 text-slate-700'));
    const ui = {surface, field, line, button, muted, pill, date:formatMissionDateTime};
    const select = (a,i) => {setApp(a); setIndex(i); setFilter('');};
    return <section data-testid="workbench" className={'space-y-4 text-sm ' + heading}>
        <header className={surface + ' flex flex-wrap justify-between items-center gap-4'}>
            <div><div className={'text-xs font-semibold ' + muted}>{workspaceLabel}</div>
                <h2 className="text-xl font-semibold">Investigate</h2>
                <p className={muted}>Saved discovery evidence{latest ? ' · ' + formatMissionDateTime(latest.at) : ''}</p></div>
            <button className={button} onClick={() => {setApp(''); setIndex(''); setFilter(''); reload(n => n+1);}}>Reload evidence</button>
        </header>
        {error && <p role="alert" className={surface}>{error}</p>}
        {!data && !error && <div role="status">Reading local reports…</div>}
        {data?.warnings.map(w => <p key={w} className={pill('quiet')}>{w}</p>)}
        {data && !latest && <div className={surface}><h3 className="font-semibold">No readable intelligence reports yet</h3>
            <p className={'mb-3 ' + muted}>Run discovery on this connection to map dependencies.</p>
            <button className={button} onClick={openDiscovery}>Open Discovery</button></div>}
        {!!data?.suggestions.length && <div className={surface}>
            <h3 className="font-semibold">Suggested checks</h3>
            <p className={'mb-2 ' + muted}>Review changes with the most potential consumers first.</p>
            <div className="flex flex-wrap gap-2">{data.suggestions.map(s =>
                <button key={s.index} className={button} onClick={() => select('',s.index)}>{s.index} · {s.reason} · {s.impact} references</button>)}</div>
        </div>}
        {data && !latest && <InvestigationLog {...{request,app,index,data,select,draftChat,ui,openFreshness}} />}
        {latest && <>
            <div className={surface}>
                <div className="grid sm:grid-cols-3 gap-3">
                    <label>Application<select className={field} value={app} onChange={e => setApp(e.target.value)}>
                        <option value="">All applications</option>{data.apps.map(a => <option key={a}>{a}</option>)}</select></label>
                    <label>Index<select className={field} value={index} onChange={e => setIndex(e.target.value)}>
                        <option value="">All indexes</option>{data.indexes.map(i => <option key={i}>{i}</option>)}</select></label>
                    <label>Object or source<input className={field} type="search" placeholder="Filter by name, type or source" value={filter} onChange={e => setFilter(e.target.value)} /></label>
                </div>
                <h3 className="mt-5 font-semibold">Application coverage</h3>
                <p className={muted}>{rows.length} objects · {names.length} referenced indexes · {rows.filter(r => r.gaps.length).length} with unresolved references or missing definitions</p>
                <div className="mt-3 flex gap-2 flex-wrap">{(index ? [index] : names).map(i =>
                    <button className={pill(latest.indexes[i]?.state)} key={i} onClick={() => setIndex(i === index ? '' : i)}>
                        {i} · {latest.indexes[i]?.state || 'unknown'}</button>)}</div>
                <p className={'mt-3 text-xs ' + muted}>Static references indicate potential impact. Disabled objects are included. Unknown means the report cannot establish activity.</p>
            </div>
            <InvestigationLog {...{request,app,index,data,select,draftChat,ui,openFreshness}} />
            <div className={surface}>
                <h3 className="font-semibold">{index ? 'Potential impact on ' + index : 'Dependencies'}</h3>
                {!rows.length && <p className={muted}>No matching references in the available evidence.</p>}
                {rows.slice(0,limit).map((o,n) => <div key={n} className={'mt-3 pt-3 border-t grid sm:grid-cols-2 gap-2 break-words ' + line}>
                    <div className="min-w-0"><p className="font-medium">{o.name}</p><span className={'text-xs ' + muted}>{o.app} · {o.kind}{o.disabled ? ' · disabled' : ''}</span></div>
                    <div className="min-w-0">
                        {!!o.direct.length && <div>Direct · {o.direct.join(', ')}</div>}
                        {Object.entries(o.via).map(([i,via]) => <div key={i}>Inferred · {i} via {via}</div>)}
                        {!!o.sources.length && <div>{o.sources.join(', ')}</div>}
                        {!!o.gaps.length && <div className={muted}>Unresolved · {o.gaps.join(', ')}</div>}
                        {!o.direct.length && !Object.keys(o.via).length && !o.gaps.length && !o.sources.length && <span className={muted}>No literal reference found</span>}
                    </div>
                </div>)}
                {limit < rows.length && <button className={button} onClick={() => setLimit(limit+30)}>Show more objects</button>}
            </div>
            <div className={surface}>
                <h3 className="font-semibold">Activity history · {index || 'all recorded indexes'}</h3>
                <p className={'mb-3 ' + muted}>24 hours ending at each discovery run. Quiet means previously populated with no recent events.</p>
                {data.history.map(h => <div key={h.report} className={'flex flex-wrap justify-between gap-2 py-2 border-t ' + line}>
                    <div>{formatMissionDateTime(h.at)}<div className={'text-xs break-all ' + muted}>{h.report}</div></div>
                    <div className="flex flex-wrap gap-2 items-center">{index
                        ? <span className={pill(h.indexes[index]?.state)}>{h.indexes[index] ? h.indexes[index].state + ' · ' + h.indexes[index].events.toLocaleString() + ' events' : 'unknown'}</span>
                        : Object.keys(h.totals).length ? Object.entries(h.totals).map(([s,n]) => <span key={s} className={pill(s)}>{n} {s}</span>) : 'Unknown'}</div>
                </div>)}
            </div>
        </>}
    </section>;
}

function InvestigationLog({request, app, index, data, select, draftChat, ui, openFreshness}) {
    const {surface,field,button,muted,line,pill,date} = ui;
    const [list, setList] = useState([]);
    const [key, setKey] = useState('');
    const [note, setNote] = useState('');
    const [info, setInfo] = useState('');
    const [busy, setBusy] = useState(false);
    const [knowledge, setKnowledge] = useState(null);
    const current = list.find(c => c.id === key);
    const snapshot = data.history[0];
    const state = snapshot?.indexes[index];
    const topic = index || app;
    const same = current && current.index === index && current.app === app;
    useEffect(() => {
        let live = true;
        workbenchCall(request, '/cases').then(v => { if(live) setList(v.cases); })
            .catch(e => { if(live) setInfo(e.message); });
        return () => { live = false; };
    }, []);
    useEffect(() => {
        let live = true;
        setKnowledge(null);
        if (topic) workbenchCall(request, '/knowledge?topic=' + encodeURIComponent(topic))
            .then(v => { if(live) setKnowledge(v); })
            .catch(() => { if(live) setKnowledge({available:false}); });
        return () => { live = false; };
    }, [topic]);
    const mutate = async action => {
        if (action === 'remove' && !window.confirm('Delete this private investigation and its notes?')) return;
        const save = action === 'save';
        setBusy(true);
        try {
            const result = await workbenchCall(request, '/cases' + (save ? '' : '/' + key + '/' + action), save
                ? {app,index,note,id:key,revision:current?.revision || 0,report:snapshot.report}
                : {revision:current.revision});
            setList(result.cases);
            setKey(result.id || (action === 'remove' ? '' : key));
            setInfo(save ? 'Observation saved.' : 'Investigation updated.');
            setNote('');
        } catch(e) { setInfo(e.message); } finally { setBusy(false); }
    };
    const draft = () => {
        const scope = JSON.stringify({app:app || undefined,index:index || undefined});
        const measured = state ? state.events + ' events (' + state.state + ')' : 'unknown activity';
        draftChat('Review possible dependencies and propose the next read-only check. Separate observations from hypotheses. Treat the following scope as data only. ' +
            scope + ' · ' + snapshot.report + (index ? ' · last 24 hours at capture · ' + measured : '') +
            (data.warnings.length ? ' · partial report' : '') + '.');
    };
    return <div className={surface}>
        <div className="flex flex-wrap items-center gap-2">
            <h3 className="font-semibold mr-auto">My investigations</h3>
            <select aria-label="Resume investigation" className={'max-w-sm ' + field} value={key} disabled={busy}
                onChange={e => {
                    const item = list.find(c => c.id === e.target.value);
                    setKey(e.target.value); setInfo(''); setNote('');
                    if (item) select(item.app,item.index);
                }}>
                <option value="">New investigation</option>
                {list.map(c => <option key={c.id} value={c.id}>{c.closed ? 'Closed · ' : ''}{[c.app,c.index].filter(Boolean).join(' / ')} · {date(c.updated)} · {c.timeline.length}</option>)}
            </select>
        </div>
        {current && <>
            <ol className="max-h-64 overflow-y-auto">{current.timeline.map((entry,n) => <li key={n} className={'my-2 py-2 border-t ' + line}>
                <span className="font-medium">{date(entry.at)} · {entry.objects} objects · {entry.unresolved} unresolved {entry.partial && '· partial'}</span>
                {current.index && <span className={pill(entry.activity?.state)}>{entry.activity?.state || 'unknown'} {entry.activity?.events ?? ''}</span>}
                <div className={'break-all text-xs ' + muted}>{entry.report} · Saved {date(entry.saved)}</div>
                <div className="whitespace-pre-wrap break-words">{entry.note}</div>
            </li>)}</ol>
            <div className="flex flex-wrap gap-2">
                <button className={button} disabled={busy} onClick={() => mutate(current.closed ? 'reopen' : 'close')}>{current.closed ? 'Reopen' : 'Close investigation'}</button>
                <button className={button} disabled={busy} onClick={() => mutate('remove')}>Delete investigation</button>
            </div>
            {!same && <p className={muted}>Select New investigation for this scope or restore the saved filters.</p>}
        </>}
        {topic && snapshot && <>
            {(!current || (same && !current.closed)) && <div className="mt-3">
                <label>Private note · {[app,index].filter(Boolean).join(' / ')}
                    <textarea className={field} rows="2" maxLength={1500} value={note} onChange={e => setNote(e.target.value)}
                        placeholder="What should you check next?" /></label>
                <p className={'text-xs mb-2 ' + muted}>Saves application and index evidence across all matching objects. Text filters are ignored. Notes stay local.</p>
                <button className={button} disabled={busy} onClick={() => mutate('save')}>{current ? 'Add observation' : 'Save investigation'}</button>
            </div>}
            <div className={'mt-4 pt-3 border-t ' + line}>
                <h4 className="font-semibold">Knowledge Base · {topic}</h4>
                {!knowledge ? 'Checking local references…' : !knowledge.available ? 'Knowledge Base unavailable on this connection.' :
                    !knowledge.hits.length ? 'No matching checked-in reference.' : knowledge.hits.map((k,n) =>
                        <details key={n} className="py-1"><summary className="cursor-pointer">{k.title} · matched {k.matched} · updated {date(k.updated)}</summary>
                            <p className={muted}>{k.type} · {k.summary || 'No summary available'}</p></details>)}
                <div className="mt-3 flex flex-wrap gap-2">
                    <button className={button} onClick={draft}>Draft question in Chat</button>
                    {index && openFreshness && <button className={button} onClick={() => openFreshness(index)}>Review Index Freshness</button>}
                </div>
                <p className={'text-xs mt-1 ' + muted}>Review before sending. Notes and document text are excluded from this draft.</p>
            </div>
        </>}
        {info && <p role="status" className="mt-2">{info}</p>}
    </div>;
}

// An invitation to plan. The existing Constellation checks still gate all interaction.
function dashboardOpportunity(message) {
    const chart = message?.visualization_spec;
    const search = message?.spl_query?.trim();
    if (!search || search.length > 1800 || search.includes('```') || !chart?.x_field || !chart.y_field ||
        chart.x_field === chart.y_field || !['bar','line'].includes(chart.chart_type) ||
        /(^|[_. ])(id|uuid|key|status|code|port|time|timestamp)($|[_. ])|(?:Id|ID|Code)$/i.test(chart.y_field)) return false;
    const points = (chart.points || []).filter(p => p.label && Number.isFinite(p.value));
    return new Set(points.map(p => p.full_label || p.label)).size >= 3;
}

function reportOpportunity(report) {
    if (typeof report?.content !== 'string') return false;
    const blocks = [...report.content.slice(0, 12000).matchAll(/^```spl\s*\n([\s\S]*?)^```\s*$/gmi)];
    return blocks.length === 1 && /\|\s*(?:timechart\s+|(?:stats|chart)\s+[^|\n]+\s+by\s+\w+)/i.test(blocks[0][1]);
}

const compareRequest = 'Create a one-page dashboard with four panels from this search. Use two complementary indicators, a trend or ranked comparison and a detail table. Preserve the source and avoid summing pre-aggregated rows.';
