const workbenchPath = '/api/modules/workbench';

async function workbenchCall(request, path = '', body) {
    const res = await request(workbenchPath + path, body === undefined ? {} : {
        method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)
    });
    const json = await res.json();
    if (!res.ok) throw new Error(typeof json.detail === 'string' ? json.detail : 'Unable to load this workspace.');
    return json;
}

function Workbench({formatMissionDateTime, request, workspaceLabel, panel, heading, muted, button, dark, openDiscovery}) {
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
