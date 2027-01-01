// One comparison per selected pair. A missing report never falls back to the latest run.
const changeKinds=['apps','platform','views','saved_searches','macros','alerts']
const changeStates={changed:'Changed',earlier_only:'Earlier only',later_only:'Later only',coverage:'Coverage gaps',same:'Fields match'}
const changeNotes={
    apps:'Matches use exact installed app names. Compare reported versions and visibility. A missing name alone cannot prove an uninstall.',
    platform:'Compare the recorded Splunk version and build. Confirm which server answered before planning an upgrade.',
    views:'Splunk lists dashboards alongside other views. Compare disabled state, extracted references and verified saved-search bindings. Full definitions may differ.',
    saved_searches:'Compare disabled state and extracted references. A matching reference list cannot establish identical SPL.',
    macros:'Compare disabled state and extracted references. Check the original macro in Splunk for other edits.',
    alerts:'These are saved searches with alert indicators. Compare disabled state, scheduling and alert flags. Execution and firing history require separate evidence.'
}
const changeTotal=c=>c.changed+c.coverage+c.same
const gapCount=g=>g.counts.coverage+g.rows.filter(r=>r.state==='changed'&&r.gaps.length).length
const visibleComparison=g=>g.counts.changed+g.counts.same
function ChangeHeadline({groups}) {
    const changed=groups.filter(g=>g.counts.changed)
    const example=changed[0]?.rows[0]
    const field=example?.changes[0]
    if(!example)return <p><strong>{groups.some(visibleComparison)?'No differences confirmed in comparable fields.':'No comparable fields verified.'}</strong>
        {' '}Review coverage gaps and records seen in only one report before drawing conclusions.</p>
    return <p><strong>{example.name}</strong> · {field.field} changed from <strong>{field.before}</strong> to <strong>{field.after}</strong>.
        {' '}Check both records. A one-sided listing alone cannot prove creation or removal.</p>
}
function ChangeSources({paths,open,busy,title}) {
    return <div className="d4-change-links">
        {paths.map((path,i)=>path?<button type="button" key={i} className="d4-link" disabled={busy}
            title={path} aria-label={'Open '+when[i].toLowerCase()+' '+title} onClick={()=>open(i,path)}>
            <I n="file" size={14}/>{when[i]}
        </button>:<small key={i}>{when[i]} unavailable</small>)}
    </div>
}
function ChangeRecords({group,open,busy}) {
    const [filter,setFilter]=useState('')
    const [query,search]=useState('')
    const [page,turn]=useState(0)
    const {counts,rows,kind}=group
    const needle=query.trim().toLowerCase()
    const matches=rows.filter(r=>(!filter||r.state===filter||(filter==='coverage'&&r.state==='changed'&&r.gaps.length))&&
        (!needle||[r.app,r.name,...r.changes.flatMap(f=>[f.before,f.after])].some(s=>s.toLowerCase().includes(needle))))
    return <section className="d4-card d4-section d4-change-records" data-kind={kind} aria-label={group.label+' evidence'}>
        <div className="d4-spread">
            <h2>{group.label}</h2>
            <div className="d4-inline flex-wrap"><small>Report evidence</small>
                <ChangeSources {...{open,busy}} paths={group.paths} title={group.label+' source'}/></div>
        </div>
        <p>{changeNotes[kind]}</p>
        {group.reason?<p className="d4-gap-note" role="status"><b>Comparison unavailable.</b> {group.reason}</p>:<>
            <div className="d4-change-filters" role="group" aria-label="Filter comparison">
                {Object.entries({'':'All records',...changeStates}).map(([key,text])=>
                    <button type="button" key={key} aria-pressed={filter===key}
                        onClick={()=>{setFilter(key);turn(0)}}>{text} <strong>{number(key==='coverage'?gapCount(group):key?counts[key]:rows.length)}</strong></button>)}
            </div>
            {gapCount(group)>counts.coverage&&<small>A record with a confirmed change can also have gaps in other fields.</small>}
            <div className="d4-spread d4-change-find">
                <input aria-label="Find a comparison record" type="search" placeholder="Find an app, object or change" value={query}
                    onChange={e=>{search(e.target.value);turn(0)}}/>
                <small role="status">{number(matches.length)} {matches.length===1?'result':'results'} · {number(changeTotal(counts))} paired in total</small>
            </div>
            {!matches.length&&<p>{rows.length?'No matching records. Try another filter or search.':'Neither report lists records in this category.'}</p>}
            {matches.slice(page*8,page*8+8).map((r,i)=><article key={r.paths.join('|')} className="d4-change-row" data-state={r.state}>
                <div><strong>{r.name}</strong>{r.app&&<small>{r.app}</small>}
                    <span className="d4-change-state">{changeStates[r.state]}</span></div>
                <div>
                    {r.changes.map((f,n)=><div className="d4-field-change" key={n}>
                        <small>{f.field}</small>
                        <span><span className="sr-only">Earlier </span>{f.before}</span>
                        <I n="arrow" size={15}/><b><span className="sr-only">Later </span>{f.after}</b>
                    </div>)}
                    {r.versions&&!r.changes.some(f=>f.field==='Version')&&r.versions.some(Boolean)&&
                        <small>Version · {r.versions.map(v=>v||'Unknown').join(' → ')}</small>}
                    {r.state==='same'&&<small>Compared fields match in both records.</small>}
                    {r.gaps.map(gap=><small className="d4-change-gap" key={gap}>{gap}</small>)}
                </div>
                <ChangeSources {...{open,busy}} paths={r.paths} title={r.name+' record '+(page*8+i+1)}/>
            </article>)}
            <Pages total={matches.length} size={8} {...{page,turn}}/>
        </>}
    </section>
}
function ChangeBrief({groups,pair,workspaceName,open,busy}) {
    return <details className="d4-engineering">
        <summary>Engineering brief</summary>
        <article className="d4-card d4-section">
            <h2>{workspaceName} · Environment comparison</h2>
            <p>{pair.map(label).join(' → ')} · server time. Only visible fields were compared. Verify coverage and access before acting.</p>
            {groups.map(g=><section className="d4-change-summary" key={g.kind}>
                <strong>{g.label}</strong>
                {g.reason?<p>Unknown · {g.reason}</p>:<>
                    <p>{Object.keys(changeStates).map(s=>changeStates[s]+' '+number(s==='coverage'?gapCount(g):g.counts[s])).join(' · ')}</p>
                    {g.rows.filter(r=>r.changes.length).slice(0,3).map(r=><div key={r.paths.join('|')}>
                        <strong>{r.app&&r.app+' / '}{r.name}</strong> · {r.changes.map(f=>f.field+' '+f.before+' → '+f.after).join(' · ')}
                        {r.gaps.length>0&&<small> · Other fields need review</small>}
                        <ChangeSources {...{open,busy}} paths={r.paths} title={r.name+' evidence'}/>
                    </div>)}
                    {g.counts.changed>3&&<small>First three changes shown. Review the category for the complete list.</small>}
                </>}
                <small>{changeNotes[g.kind]}</small>
            </section>)}
            <p>One-sided records require verification. Ownership, permissions and collection limits can change what is visible. Alert candidates overlap saved searches.</p>
            {pair.map((stamp,i)=><small className="block" key={stamp}>{when[i]} · v2_intelligence_blueprint_{stamp}.json</small>)}
        </article>
    </details>
}

function EnvironmentChanges({pair,workspace,workspaceName,request,actions,refresh,active}) {
    const [data,receive]=useState(null)
    const [kind,select]=useState('')
    const [busy,pending]=useState(false)
    const [error,fail]=useState(false)
    const ongoing=useRef(null)
    const fetchPair=async (signal,versions)=>{
        const q=new URLSearchParams({first:pair[0],second:pair[1]})
        if(versions){q.set('earlier_revision',versions[0]);q.set('later_revision',versions[1])}
        const response=await request('/api/discovery/compare/environment?'+q,{signal,cache:'no-store'})
        if(!response.ok) throw Error()
        const v=await response.json()
        if(v.workspace!==workspace || !Array.isArray(v.pair)||v.pair.join()!==pair.join()||
           !Array.isArray(v.revisions)||v.revisions.length!==2||!v.revisions.every(s=>/^[a-f0-9]{64}$/.test(s))||
           (versions?v.revisions.join()!==versions.join():!Array.isArray(v.groups)||v.groups.length!==changeKinds.length||
               !v.groups.every((g,i)=>g.kind===changeKinds[i]&&Array.isArray(g.rows)&&g.counts&&Array.isArray(g.paths)))) throw Error()
        return v
    }
    useEffect(()=>{
        const controller=new AbortController()
        fetchPair(controller.signal).then(v=>{
            if(controller.signal.aborted)return
            select((v.groups.find(g=>g.counts.changed)||v.groups.find(g=>!g.reason)||v.groups[0]).kind)
            receive(v)
        }).catch(()=>{if(!controller.signal.aborted)fail(true)})
        return ()=>controller.abort()
    },[]) // Pair, connection and refresh are the mount key.
    useEffect(()=>{
        pending(false)
        return ()=>ongoing.current?.abort()
    },[active])
    const open=async (i,path)=>{
        if(busy||!active)return
        const controller=new AbortController()
        ongoing.current=controller
        pending(true)
        try{
            await fetchPair(controller.signal,data.revisions)
            if(!controller.signal.aborted) await actions.report('v2_intelligence_blueprint_'+pair[i]+'.json',briefPath(path),true)
        }catch{if(!controller.signal.aborted)fail(true)}
        finally{if(!controller.signal.aborted)pending(false)}
    }
    if(error)return <div className="d4-content"><p role="alert">Could not confirm both saved reports. Check the connection and dates, then refresh the comparison.</p>
        <Action onClick={refresh}>Refresh comparison</Action></div>
    if(!data)return <div className="d4-content" role="status">Checking the two saved inventories…</div>
    const group=data.groups.find(g=>g.kind===kind)
    return <div className="d4-content d4-changes">
        <div className="d4-spread">
            <h1>Environment changes</h1>
            <Action icon="chat" disabled={actions.busy||busy} onClick={()=>actions.askChanges(pair)}>
                {actions.hasUnsentMessage?'Review Chat draft':'Ask in Chat'}</Action>
        </div>
        <div className="d4-meta">{pair.map(label).join(' → ')} · server time</div>
        <ChangeHeadline groups={data.groups}/>
        <div className="d4-change-groups" role="group" aria-label="Environment categories">
            {data.groups.map(g=>{
                const c=g.counts
                const single=c.earlier_only+c.later_only
                const gaps=gapCount(g)
                return <button type="button" key={g.kind} aria-pressed={g.kind===kind} data-category={g.kind} onClick={()=>select(g.kind)}>
                    <strong>{g.label}</strong>
                    {g.reason?<small>Comparison unavailable</small>:<small>
                        {visibleComparison(g)?number(c.changed)+' changed':'No verified difference'} · {number(gaps)} {gaps===1?'gap':'gaps'}{single?' · '+number(single)+' one-sided':''}
                    </small>}
                </button>
            })}
        </div>
        {busy&&<p role="status">Checking both report revisions…</p>}
        <ChangeRecords key={kind} {...{group,open,busy}}/>
        <ChangeBrief groups={data.groups} {...{pair,workspaceName,open,busy}}/>
    </div>
}
