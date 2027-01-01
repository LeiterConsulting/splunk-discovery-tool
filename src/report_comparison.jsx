function eventLabel(n) {
    return Math.abs(n) === 1 ? 'event' : 'events';
}

function replaySides(sources, row) {
    return sources.flatMap((s,i) => s.window && !s.untyped && (i ? row.later : row.earlier) != null
        ? [i ? 'later' : 'earlier'] : []);
}

// Read both registered snapshots again on every open. The dialog keeps no report contents in storage.
function SavedActivityDialog({integrated=false, stamps, initial, request, workspace, close, openReport, ask, dark, button, muted, reports, opened, environment}) {
    const dialog = React.useRef(null);
    const [pair, setPair] = React.useState(initial);
    const [view,switchView]=React.useState('overview');
    const changeView=name=>{
        switchView(name);
        if(dialog.current) dialog.current.scrollTop=0;
    };
    const [result, setResult] = React.useState(null);
    const [error, setError] = React.useState('');
    const [attempt, retry] = React.useState(0);
    const [a, b] = pair;
    const valid = !!a && !!b && a !== b && stamps.includes(a) && stamps.includes(b);
    const field = 'min-w-0 rounded-lg border p-2 ' + (dark ? 'bg-gray-900 text-gray-100 border-gray-500' : 'bg-white text-gray-900 border-gray-400');
    const control = 'rounded-lg px-3 py-2 border font-medium ' + button;
    React.useEffect(() => {
        const el = dialog.current;
        el.showModal();
        return () => el.close();
    }, []);
    React.useEffect(() => {
        if (!valid) return;
        const controller = new AbortController();
        const url = '/api/discovery/compare/activity?' + new URLSearchParams({first:a, second:b});
        (async () => {
            try {
                const response = await request(url, {signal:controller.signal, cache:'no-store'});
                if (!response.ok) throw Error();
                const body = await response.json();
                if (body.sources.map(s => s.timestamp).join() !== [a,b].sort().join()) throw Error();
                if (!controller.signal.aborted) setResult(body);
            } catch {
                if (!controller.signal.aborted) setError('Could not verify both reports on this connection. Check your choices or refresh the library.');
            }
        })();
        return () => controller.abort();
    }, [a, b, valid, attempt]);
    const read = next => {changeView("overview"); setError(''); setResult(null); setPair(next);};
    return <dialog ref={dialog} aria-labelledby="compare-reports-title" data-testid="activity-comparison"
        onCancel={e => {e.preventDefault(); close(pair);}}
        className={'m-auto w-full max-w-4xl max-h-[92vh] overflow-y-auto rounded-xl p-0 shadow-xl text-sm backdrop:bg-black/50 ' +
            (dark ? 'bg-gray-800 text-gray-100' : 'bg-white text-gray-900')}>
        <header className={'sticky top-0 z-10 flex items-center gap-3 px-4 py-3 border-b ' +
            (dark ? 'bg-gray-800 border-gray-600' : 'bg-white border-gray-200')}>
            <div className="min-w-0 flex-1"><h2 id="compare-reports-title" className="text-lg font-semibold">Compare reports</h2>
                <p className={'break-words ' + muted}>{workspace} · Saved reports</p></div>
            <button type="button" className={control} onClick={() => close(pair)}>Close</button>
        </header>
        {integrated && result && valid && <DiscoveryFour.SwitchBar label="Comparison view" current={view} choose={changeView}
            items={[['overview','Overview','grid'],...(result.shared?[['indexes','Index evidence','database']]:[]),['sources','Verify sources','book']]}/>}
        <div className="p-4 space-y-4">
            <div hidden={view!=='overview'} className="grid gap-3 sm:grid-cols-2">
                {pair.map((stamp,i) => <label key={i} className="grid gap-1 font-medium min-w-0">
                    {i ? 'Second report' : 'First report'}
                    <select data-testid={'pair-' + i} className={field} value={stamp}
                        onChange={e => read(i ? [a,e.target.value] : [e.target.value,b])}>
                        <option value="">Choose a discovery run</option>
                        {stamp && !stamps.includes(stamp) && <option value={stamp} disabled>Unavailable</option>}
                        {stamps.map(t => <option key={t} value={t} disabled={t === pair[1-i]}>{chatReportLabel(t)}</option>)}
                    </select>
                </label>)}
            </div>
            <p hidden={view!=='overview'} className={muted}>Run times use the Discovery server’s local clock when saved. Exact search windows are shown in UTC.</p>
            {view!=='overview' && <div className="d4-pair-label">
                {[a,b].sort().map((stamp,i)=><span key={stamp}>{i?'Later':'Earlier'} · {chatReportLabel(stamp)}</span>)}
                <button className="d4-link" onClick={()=>changeView('overview')}>Change reports</button>
            </div>}
            {integrated && valid && view==='overview' && environment &&
                <button type="button" className={control} onClick={() => {close(pair);environment(pair);}}>
                    Compare apps, versions and objects in Briefing
                </button>}
            {integrated && valid && result && !error &&
                <DiscoveryFour.PairNotice {...{pair,reports,opened}} open={file=>{close(pair);openReport(file);}}/>}
            {!valid ? <p className={muted}>Choose two different runs in either order. Compare 24-hour index activity using the same indexes in both reports.</p>
                : error ? <p role="alert">{error} <button type="button" className={control}
                    onClick={() => {setError(''); retry(n => n+1);}}>Retry</button></p>
                : !result ? <p role="status">Checking both activity records…</p>
                : <ActivityEvidence data={result} {...{field,control,dark,muted,request,integrated,view,changeView}}
                    openReport={file => {close(pair); openReport(file);}}
                    ask={ask && (() => {close(pair); ask(...pair);})}/>}
        </div>
    </dialog>;
}

function ActivityEvidence({data, integrated, view, changeView, field, control, muted, dark, openReport, ask, request}) {
    const {sources, shared, rows} = data;
    const [query, search] = React.useState('');
    const [exact, requireExact] = React.useState(false);
    const [filter, choose] = React.useState('all');
    const [page, setPage] = React.useState(0);
    const [expanded, expand] = React.useState(null);
    const records = React.useRef(null);
    React.useLayoutEffect(() => {
        const row = records.current;
        if (!row || (integrated && view!=='indexes')) return;
        const parent = row.closest('dialog');
        const box = parent.getBoundingClientRect();
        const top = box.top + parent.querySelector('header').offsetHeight + 8;
        const rect = row.getBoundingClientRect();
        if (rect.bottom > box.bottom || rect.top < top) {
            parent.scrollTop += rect.top - top - Math.min(row.previousElementSibling.offsetHeight,
                Math.max(0,box.bottom - top - rect.height - 8));
        }
    }, [expanded,view]);
    const [sort, setSort] = React.useState('activity');
    const delta = row => row.earlier == null || row.later == null ? null : row.later - row.earlier;
    const legacy = sources.some(s => s.untyped);
    const overlap = sources.every(s => s.window) && Math.min(...sources.map(s => s.window[1])) > Math.max(...sources.map(s => s.window[0]));
    const names = {events_earlier:legacy ? 'Events only earlier' : 'Active → quiet', events_later:legacy ? 'Events only later' : 'Quiet → active', volume:'Event count changed',
        same:'Same count', unknown:'Count change unknown', earlier_only:'Earlier only', later_only:'Later only'};
    const order = Object.keys(names);
    const byState = React.useMemo(() => {
        const groups = Object.fromEntries(order.map(k => [k, []]));
        rows.forEach(row => groups[row.state==='same' && delta(row)===null?'unknown':row.state].push(row));
        groups.volume.sort((a,b) => Math.abs(delta(b)) - Math.abs(delta(a)));
        return {all:Object.values(groups).flat(), ...groups};
    }, [rows]);
    const term = query.trim().toLowerCase();
    const visible = byState[filter].filter(row => {
        if (!term) return true;
        if (!exact) return row.name.toLowerCase().includes(term);
        return integrated ? row.name === query.trim() : row.name.toLowerCase() === term;
    });
    if (sort !== 'activity') visible.sort((a,b) => {
        const x = delta(a), y = delta(b);
        if (x == null || y == null) return Number(x == null) - Number(y == null);
        return sort === 'drop' ? x-y : y-x;
    });
    const switches = byState.events_earlier.length + byState.events_later.length;
    const positive = shared?.checked ? shared.active[0] - byState.events_earlier.length : 0;
    const increases = byState.volume.filter(r => delta(r) > 0).length;
    const net = byState.volume.reduce((sum,r) => sum + delta(r),0);
    const num = n => n == null ? 'Count unknown' : n.toLocaleString('en-US');
    const line = dark ? 'border-gray-600' : 'border-gray-200';
    const tint = dark ? 'bg-indigo-950 text-indigo-100' : 'bg-indigo-50 text-indigo-950';
    const count = (active,total) => active + ' of ' + total + ' active (' + (100*active/total).toFixed(2) + '%)';
    const windowLabel = w => w ? w.map(t => new Date(1000*t).toISOString().slice(0,19).replace('T',' ')).join(' – ') + ' UTC'
        : 'Reported 24 hours · exact bounds unavailable';
    const describe = n => n == null ? 'count unknown' : num(n) + ' ' + eventLabel(n);
    const headline = !shared ? 'Index activity could not be verified in both reports'
        : !shared.checked ? 'No indexes were checked in both runs'
        : switches ? (switches === 1 ? 'One shared index changed activity' : switches + ' shared indexes changed activity')
        : shared.active[0] ? 'The same indexes reported events in both checks' : 'No shared indexes reported events in either check';
    return <>
        <section hidden={view!=='overview'} role="status" className={'rounded-xl p-4 space-y-1 ' + tint}>
            <h3 className="text-lg font-semibold">{headline}</h3>
            {!!shared?.checked && <>
                <p>Of {shared.checked} indexes checked twice, <strong>{shared.active[0]} reported activity earlier and {shared.active[1]} later.</strong>
                    {switches > 0 && <> {byState.events_earlier.length} {legacy ? 'reported events only earlier' : 'went quiet'} · {byState.events_later.length} {legacy ? 'only later' : 'became active'}.</>}</p>
                {byState.all.slice(0, Math.min(switches, 3)).map(row =>
                    <p key={row.name} className="break-all font-semibold">{row.name} · {describe(row.earlier)} → {describe(row.later)}</p>)}
                {positive > 0 && <p>Positive counts in both reports · {positive} total · {increases} up · {byState.volume.length-increases} down · {positive-byState.volume.length} unchanged.
                    {' '}Net change across these indexes only · <strong>{net > 0 ? '+' : ''}{num(net)} {eventLabel(net)}</strong>.</p>}
            </>}
            {shared && <p data-testid="pair-coverage">Coverage · {shared.only[0]} checked only earlier, {shared.only[1]} only later.
                {!!(shared.only[0]+shared.only[1]) && (shared.checked && !switches
                    ? ' Any change in the overall rate comes from the set of indexes checked.'
                    : ' Overall percentages cover different sets of indexes.')}</p>}
            <p>{!shared && 'Incomplete or inconsistent records prevent a reliable match. '}
                {legacy ? 'Older reports lack index types. A missing count cannot confirm a zero.' : 'Quiet means zero events observed in that window.'} These snapshots cannot establish a current outage.</p>
            <p>{DiscoveryFour.windowRelation(sources)}</p>
            {overlap && <p className="font-semibold">The recorded windows overlap. Some of the same events can contribute to both counts.</p>}
        </section>
        {integrated && view==='overview' && <div className="d4-spread">
            <button className="d4-link" onClick={()=>changeView('sources')}>How to verify these numbers</button>
            {shared && <button className="d4-button d4-confirm" onClick={()=>changeView('indexes')}>Explore {rows.length} indexes</button>}
        </div>}
        <div hidden={view==='indexes'} className="grid gap-3 sm:grid-cols-2">
            {sources.map((s,i) => <section key={s.timestamp} className={'border rounded-lg p-3 space-y-1 min-w-0 ' + line}>
                <h3 className="font-semibold">{i ? 'Later' : 'Earlier'} · {chatReportLabel(s.timestamp)}</h3>
                <p>All checked · {s.coverage}</p>
                <p className="font-semibold">Shared · {shared?.checked ? count(shared.active[i],shared.checked) : 'No comparison'}</p>
                <p className={muted}>Inventory · {s.inventory ?? 'unknown'} indexes　 Readiness · {s.readiness ?? 'unknown'}</p>
                <p className={muted}>24-hour volume · {s.volume_mb == null ? 'unknown' : num(s.volume_mb) + ' MB'}</p>
                <p className={muted}>{windowLabel(s.window)}</p>
                <button type="button" className="ui-link text-left underline" onClick={() => openReport(s.file)}>
                    Open {i ? 'later' : 'earlier'} report</button>
            </section>)}
        </div>
        {shared && <section hidden={integrated && view!=='indexes'} className="space-y-3">
            <div className="flex flex-wrap items-center gap-2">
                <h3 className="font-semibold mr-auto">Index evidence</h3>
                <input type="search" className={field + ' w-44 max-w-full'} placeholder="Find an index" aria-label="Find an index"
                    value={query} onChange={e => {search(e.target.value); setPage(0);}}/>
                <label className="inline-flex gap-1 items-center"><input type="checkbox" checked={exact}
                    onChange={e => {requireExact(e.target.checked); setPage(0);}}/>Exact name{integrated && exact && ' (case-sensitive)'}</label>
                <select aria-label="Filter index changes" value={filter} className={field + ' max-w-full'}
                    onChange={e => {choose(e.target.value); setPage(0);}}>
                    {['all', ...order].map(k => <option key={k} value={k}>{names[k] || 'All indexes'} ({byState[k].length})</option>)}
                </select>
                <select aria-label="Sort changes" className={field + ' max-w-full'} value={sort}
                    onChange={e => {setSort(e.target.value); setPage(0);}}>
                    <option value="activity">Activity changes first</option>
                    <option value="drop">Largest decrease first</option>
                    <option value="rise">Largest increase first</option>
                </select>
            </div>
            <p className={muted}>Choose <strong>Verify</strong> to see saved fields{data.context && ' and run a separate check in Splunk'}.</p>
            <div className="overflow-x-auto">
                <table className="w-full text-left tabular-nums table-fixed break-words" data-testid="pair-rows">
                    <thead><tr>{['Index','Earlier events','Later events','Change'].map(label =>
                        <th key={label} scope="col" className="p-2">{label}</th>)}</tr></thead>
                    <tbody>{visible.slice(page*10, page*10+10).map(row =>
                        <React.Fragment key={row.name}>
                        <tr className={'border-t ' + line}>
                            <th scope="row" className="p-2 break-all font-medium text-xs sm:text-sm">{row.name}
                                <button type="button" className="block underline ui-link py-1" aria-expanded={expanded === row.name}
                                    aria-label={(expanded === row.name ? 'Hide records for ' : 'Verify ') + row.name}
                                    onClick={() => expand(expanded === row.name ? null : row.name)}>
                                    {expanded === row.name ? 'Hide' : 'Verify'}</button>
                                {data.context && <span className={'block break-normal text-xs ' + muted}>
                                    {['New check only', 'One replay', 'Both replayable'][replaySides(sources,row).length]}</span>}</th>
                            {[0,1].map(i=><td className="p-2" key={i}>
                                {integrated && <span aria-hidden="true" className="d4-cell-title">
                                    {i?'Later':'Earlier'}{row.points?.[i]==null?' events':''}</span>}
                                {row.points?.[i]!=null ? num(row.points[i])+' metric points'
                                    : row.state===(i?'earlier_only':'later_only') ? 'Not checked' : num(i?row.later:row.earlier)}
                            </td>)}
                            <td className="p-2">{integrated && <span aria-hidden="true" className="d4-cell-title">Change</span>}
                                {row.state==='same'&&delta(row)===null ? names.unknown : names[row.state]}
                                {delta(row) != null && delta(row) !== 0 &&
                                    <div className="font-semibold">{delta(row) > 0 ? '+' : ''}{num(delta(row))} {eventLabel(delta(row))}</div>}</td>
                        </tr>
                        {expanded === row.name && <tr data-testid="pair-records" ref={records}><td colSpan={4} className={'rounded-lg p-3 ' + tint}>
                            <h4 className="font-semibold break-all">Saved records for {row.name}</h4>
                            <p>Only this index is shown. Fields come from the recent_index_activity ledger entry or the freshness summary where marked.</p>
                            <div className="grid gap-3 sm:grid-cols-2 mt-2">
                                {sources.map((s,i) => {
                                    const record = row.records[i], value = i ? row.later : row.earlier;
                                    return <div key={s.file} className="min-w-0 space-y-1">
                                        <strong>{i ? 'Later' : 'Earlier'} · {chatReportLabel(s.timestamp)}</strong>
                                        <p className="text-xs break-all">{s.file}</p>
                                        <p>{windowLabel(s.window)}</p>
                                        {row.points?.[i]!=null ? <p>Outside the event check. Separate recent_metric_points measurement · {num(row.points[i])} points.</p> :
                                        !record ? <p>Outside the event check. No verified event count.</p> : <>
                                            <p>{value == null ? 'Count change unknown. Index type unknown, zero unconfirmed.'
                                                : value === 0 ? 'Checked event index with zero events.' : num(value) + ' ' + eventLabel(value) + ' recorded.'}</p>
                                            <pre className="whitespace-pre-wrap break-all text-xs">{JSON.stringify(record,null,2)}</pre>
                                        </>}
                                    </div>;
                                })}
                            </div>
                            {data.context && <ActivityFollowup {...{data,row,control,request,windowLabel,num,dark}}/>}
                        </td></tr>}
                        </React.Fragment>)}</tbody>
                </table>
            </div>
            <div className="flex items-center flex-wrap gap-2">
                <span role="status" className={'mr-auto ' + muted}>{visible.length
                    ? (page*10+1) + '–' + Math.min(page*10+10,visible.length) + ' of ' + visible.length
                    : 'No matches for this filter'}</span>
                {visible.length > 10 && <>
                    <button type="button" className={control} disabled={!page} onClick={() => setPage(page-1)}>Previous</button>
                    <button type="button" className={control} disabled={page*10+10>=visible.length} onClick={() => setPage(page+1)}>Next</button>
                </>}
            </div>
            <p className={muted}>{legacy ? 'The table shows the event counts each report recorded.' : 'Only event indexes with a recorded check are compared.'} An index checked on just one side may have been outside the other run’s scope. Separate metric measurements and retained totals do not enter event deltas.</p>
        </section>}
        <details hidden={integrated && view!=='sources'} open={integrated && view==='sources'?true:undefined}
            className={'rounded-lg border p-3 ' + line}>
            <summary className="cursor-pointer font-semibold">How to verify the evidence</summary>
            <p className="mt-2">In each Full findings report, check the freshness totals and the recent index activity record in the findings ledger. A positive event count is active. A stale or empty entry counts as zero only when the index type is verified. An unchecked name has no event measurement.</p>
            {sources.map(s => <p className="mt-2 break-all" key={s.file}>{s.file} · {s.complete ? 'Activity counts reconciled' : 'Activity not verified'}</p>)}
        </details>
        {ask && <button type="button" className={control} onClick={ask}>Use both reports in Chat</button>}
    </>;
}

function ActivityFollowup({data,row,control,request,windowLabel,num,dark}) {
    const [busy, setBusy] = React.useState(false);
    const [result, update] = React.useState(null);
    const [error, warn] = React.useState('');
    const panel = React.useRef(null);
    const pending = React.useRef(null);
    React.useEffect(() => () => pending.current?.abort(), []);
    React.useLayoutEffect(() => {
        if (result || error) panel.current?.scrollIntoView({block:'nearest'});
    }, [result,error]);
    const [first,second] = data.sources;
    const replay = replaySides(data.sources,row);
    const run = async mode => {
        if (pending.current) return;
        const ctl = new AbortController();
        pending.current = ctl;
        setBusy(true); warn(''); update(null);
        try {
            const r = await request('/api/discovery/compare/check', {
                method:'POST', cache:'no-store', signal:ctl.signal, headers:{'Content-Type':'application/json'},
                body:JSON.stringify({first:first.timestamp,second:second.timestamp,index:row.name,mode,context:data.context})
            });
            const reply = await r.json();
            if (ctl.signal.aborted) return;
            if (r.ok && reply.index === row.name && reply.checks?.length) update(reply);
            else if ([400,409,503].includes(r.status) && typeof reply.detail === 'string') warn(reply.detail);
            else throw Error();
        } catch {
            if (!ctl.signal.aborted) warn('No result confirmed. Check your connection and Splunk jobs before trying again.');
        } finally {
            pending.current = null;
            if (!ctl.signal.aborted) setBusy(false);
        }
    };
    const last = result?.checks.at(-1);
    const metric = row.points?.[1]!=null;
    if (metric && !replay.length) return <p>Use a metric search to check points. Event checks cannot verify metric activity.</p>;
    return <section className={'rounded-lg p-3 mt-3 space-y-2 ' + (dark ? 'bg-gray-900 text-gray-100' : 'bg-white text-gray-900')}
        ref={panel} data-testid="activity-followup">
        <h4 className="font-semibold">Check in Splunk · {row.name}</h4>
        <p>{replay.length === 2 ? 'Replay starts with the later window. A different or unconfirmed count stops the check.'
            : replay.length ? 'Only the ' + replay[0] + ' count has a verified index type and exact window.'
            : 'No exact replay is available. The last 24 hours give a new observation and cannot verify either historical window.'}</p>
        <p>Checks access, then runs a read-only event count on this connection. The saved reports stay unchanged.</p>
        <div className="flex flex-wrap gap-2">
            {!!replay.length && <button type="button" disabled={busy} className={control} onClick={() => run('replay')}>
                {replay.length === 2 ? 'Replay both windows' : 'Replay ' + replay[0] + ' window'}</button>}
            {!metric && <button type="button" disabled={busy} className={control} onClick={() => run('current')}>Check last 24 hours</button>}
        </div>
        {busy && <p role="status">Checking this index through Splunk MCP…</p>}
        {error && <p role="alert">{error}</p>}
        {result && <div role="status" className="space-y-2" data-testid="followup-receipt">
            <strong>{last.state === 'current' ? 'New observation · separate from saved reports'
                : last.state === 'different' ? 'Replay differs from the saved count'
                : last.state === 'unconfirmed' ? 'Count unconfirmed · no conclusion'
                : result.checks.length === 2 ? 'Both saved counts reproduced' : 'One saved count reproduced'}</strong>
            {result.checks.map(c => <div key={c.side}>
                <p className="font-medium">{({earlier:'Earlier',later:'Later',current:'Current'})[c.side]} · {windowLabel(c.window)}</p>
                <p>{c.expected != null && 'Saved ' + num(c.expected) + ' · '}Splunk returned {c.observed == null ? 'no confirmed count' : num(c.observed) + ' ' + eventLabel(c.observed)}{c.reused && ' · Same window reused'}</p>
            </div>)}
            {result.planned > result.checks.length && <p>Stopped before the earlier window.</p>}
            {last.state === 'different' && <p>Check for late arrivals, retention or changes in visibility. This difference alone cannot explain the cause.</p>}
            <p>{result.searches} count {result.searches === 1 ? 'search' : 'searches'} attempted</p>
            <code className="block break-all">{result.query}</code>
        </div>}
    </section>;
}
