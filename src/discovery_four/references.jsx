function References({row, sources, revisions, workspace, request, open, go, setReferences}) {
    const [which,pick]=useState(1)
    const [reload,retry]=useState(0)
    const [page,turn]=useState(0)
    const [answer,receive]=useState(null)
    const source=sources[which]
    useEffect(()=>{
        const setAnswer=value=>{
            receive(value)
            setReferences(previous=>previous.map((ref,i)=>i===which?value:ref))
        }
        setAnswer({busy:true})
        const controller=new AbortController()
        const body={timestamp:source.timestamp,index:row.name,projection:'references'}
        request('/api/discovery/compare/record',{method:'POST',headers:{'Content-Type':'application/json'},
                signal:controller.signal,body:JSON.stringify(body)})
            .then(r=>{if(!r.ok) throw Error();return r.json()})
            .then(payload=>{
                if(controller.signal.aborted) return
                if(payload.index!==row.name || payload.workspace!==workspace || payload.timestamp!==source.timestamp ||
                        payload.file!==source.file || payload.revision!==revisions?.[which] || !Array.isArray(payload.matches)) {
                    setAnswer({error:'The returned scope differs from the selected report. Matches withheld.'})
                } else setAnswer(payload)
            }).catch(()=>{if(!controller.signal.aborted) setAnswer({error:'The selected report could not be reopened.'})})
        return ()=>controller.abort()
    },[which,reload])
    const select=i=>{receive(null);turn(0);pick(i);retry(n=>n+1)}
    const kind={saved_searches:'Saved search',views:'Dashboard',alerts:'Alert',macros:'Macro'}
    return <>
        <div className="d4-label">Static references · {row.name}</div>
        <h1>What could be affected?</h1>
        <p className="d4-intro">These paths come from saved definitions. They cannot establish execution, traffic or operational impact.</p>
        <section className="d4-card d4-section">
            <div className="d4-spread"><h2>Trace dependencies</h2>
                <div className="d4-switch">{sources.map((s,i)=><button key={i} aria-pressed={i===which}
                    onClick={()=>select(i)}>{when[i]} · {label(s.timestamp)}</button>)}</div>
            </div>
            <p>Requested · {source.file}</p>
            {!answer||answer.busy?<p role="status">Opening the dependency inventory…</p>:answer.error?
                <p role="alert">{answer.error} <Action onClick={()=>select(which)}>Retry</Action></p>:<>
                <button className="d4-link" onClick={()=>open(answer.file)}>Returned · {answer.file} <I n="out"/></button>
                {answer.state==='unavailable'?<p>No readable dependency inventory in this report.</p>:<>
                    {answer.views&&<>
                        <p>Static searches inspected in <b>{number(answer.views.inspected)} of {number(answer.views.listed)} views</b>.
                            {answer.views.unresolved!=null&&<> {number(answer.views.view_shell)} view shells, {number(answer.views.no_search)} other
                                definitions without a static search and <b>{number(answer.views.unresolved)} unresolved</b>.</>}</p>
                        {(answer.views.unresolved>0||Object.keys(answer.view_reasons||{}).length>0)&&<details>
                            <summary>Review dashboard coverage</summary>
                            <ul>{Object.entries(answer.view_reasons||{}).map(([reason,count])=>
                                <li key={reason}>{reason} · {number(count)}</li>)}</ul>
                            {answer.unresolved_views?.length>0&&<>
                                <b>Unresolved views in this report · {answer.unresolved_views.length} of {number(answer.views.unresolved)}</b>
                                <p>These views need review across the report. They may have no connection to this index.</p>
                                {answer.unresolved_views.map(view=><div className="d4-path" key={view.position}>
                                    <div><b>{view.name}</b><small>{view.app} · {view.reason}</small>
                                        <small>object_dependencies.objects[{view.position}]</small></div>
                                </div>)}
                            </>}
                            <p>A view can load searches at runtime. Check its panels and data sources in Splunk before ruling out a dependency.</p>
                        </details>}
                    </>}
                    {answer.searches_truncated&&<p>The saved search inventory reached a limit. Unlisted searches may also use this index.</p>}
                    <p>{answer.matches.length} visible matches. {answer.state==='partial'?'Coverage is incomplete. ':''}
                        {answer.omitted>0&&answer.omitted+' further matches omitted. '}Additional references may exist.</p>
                    {answer.matches.slice(page*10,page*10+10).map(m=><div className="d4-path" key={m.position}>
                        <span className="d4-tag d4-good">{row.name}</span><I n="arrow"/>
                        <span>{m.via?'Via '+m.via:'Direct reference'}</span><I n="arrow"/>
                        <div><b>{m.name}</b><small>{kind[m.kind]||m.kind} · {m.app}{m.disabled?' · disabled':''}
                            {m.gaps>0?' · unresolved references':''}</small>
                            <small>object_dependencies.objects[{m.position}]</small></div>
                    </div>)}
                    <Pages total={answer.matches.length} size={10} {...{page,turn}}/>
                </>}
            </>}
        </section>
        <div className="d4-spread"><Action onClick={()=>go('records')}>Review the counts</Action>
            <Action primary onClick={()=>go('handoff')}>Prepare handoff <I n="arrow"/></Action></div>
    </>
}
