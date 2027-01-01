// All offsets are local to one report revision. Arrows always read from caller to target.
const traceKinds={views:'Dashboard or view',saved_searches:'Saved search',macros:'Macro',alerts:'Alert candidate'}
const traceLabels={binding:'Saved binding',name:'Inferred by name',alert:'Settings on'}
const traceStops={
    scope:'Some paths stop at an app boundary. A saved search can resolve nested references differently in the calling app.',
    depth:'The five-link limit was reached. Select an endpoint to inspect its own paths.',
    cycle:'A circular reference was found. The trace stops before repeating a record.',
    limit:'Only the first 1,200 paths are shown. Choose a single object to narrow the trace.'
}
const traceQuestion=o=>'What depends on '+(o.kind==='views'?'view':traceKinds[o.kind].toLowerCase())+
    ' '+JSON.stringify(o.name)+' in app '+JSON.stringify(o.app)+'?'

function TraceFind({nodes,visit}) {
    const [term,search]=useState('')
    const [kind,choose]=useState('')
    const [page,turn]=useState(0)
    const q=term.trim().toLowerCase()
    const rows=(q||kind)?nodes.filter(n=>(!kind||n.kind===kind)&&
        [n.name,n.app].some(v=>v.toLowerCase().includes(q))):[]
    return <div className="d4-trace-find">
        <div className="d4-inline flex-wrap">
            <input type="search" placeholder="Find an object across apps" aria-label="Find an object across apps"
                value={term} onChange={e=>{search(e.target.value);turn(0)}}/>
            <select aria-label="Object type" value={kind} onChange={e=>{choose(e.target.value);turn(0)}}>
                <option value="">All object types</option>
                {Object.entries(traceKinds).map(([k,v])=><option key={k} value={k}>{v}</option>)}
            </select>
            {(q||kind)&&<button className="d4-link" type="button" onClick={()=>{search('');choose('');turn(0)}}>Clear</button>}
        </div>
        {(q||kind)&&<div className="d4-trace-hits">
            <small role="status">{number(rows.length)} matches across all apps in this report</small>
            {rows.slice(page*6,page*6+6).map(n=><button type="button" key={n.id} onClick={()=>visit(n)}>
                <strong>{n.name}</strong><small>{n.app} · {traceKinds[n.kind]} · Record {n.id+1}</small>
            </button>)}
            <Pages total={rows.length} size={6} {...{page,turn}}/>
        </div>}
    </div>
}

function TraceCard({item,focus,visit,inspect,busy}) {
    return <div className="d4-trace-node" data-selected={focus===item.id} data-kind={item.kind}>
        <small>{traceKinds[item.kind]} · {item.app}</small>
        {focus===item.id?<strong>{item.name}</strong>:<button type="button" className="d4-link"
            aria-label={'Trace '+item.name+' in '+item.app+' · record '+(item.id+1)} onClick={()=>visit(item)}>
            {item.name}<I n="right" size={14}/></button>}
        <div className="d4-inline flex-wrap">
            <button className="d4-link" type="button" title={item.path} disabled={busy}
                aria-label={'Open record '+(item.id+1)+' for '+item.name} onClick={()=>inspect(item.path)}>
                <I n="file" size={14}/>Record {item.id+1}</button>
            {item.disabled===true&&<small>Disabled</small>}
            {item.gaps.length>0&&<small className="d4-trace-caution">Check coverage</small>}
        </div>
    </div>
}

function TraceResults({trace,visit,inspect,busy,view,update}) {
    const nodes=useMemo(()=>new Map(trace.nodes.map(n=>[n.id,n])),[trace])
    const target=nodes.get(trace.node)
    const {sets,options}=useMemo(()=>{
        const sets={incoming:[],outgoing:[],internal:[],gaps:[],cross:[]}
        const involved=new Set(target?[target.id]:trace.nodes.filter(n=>n.app===trace.app).map(n=>n.id))
        for(const p of trace.paths){
            sets[p.direction].push(p)
            p.nodes.forEach(id=>involved.add(id))
        }
        for(const id of involved)if(nodes.get(id).gaps.length)sets.gaps.push({nodes:[id],relations:[]})
        if(!target)for(const edge of trace.edges) {
            if(edge.relation==='binding'&&nodes.get(edge.source).app!==nodes.get(edge.target).app)
                sets.cross.push({nodes:[edge.source,edge.target],relations:['binding']})
        }
        const options=target?{incoming:'Paths to this object',outgoing:'Paths from this object',gaps:'Check coverage'}:
            {incoming:'Used by other apps',outgoing:'Uses other apps',internal:'Within this app',gaps:'Check coverage'}
        if(sets.cross.length)options.cross='All cross-app bindings'
        return {sets,options}
    },[trace,nodes,target])
    const active=view.tab||Object.keys(options).find(k=>k!=='cross'&&sets[k].length)||'gaps'
    const page=view.page||0
    const term=view.query||''
    const q=term.trim().toLowerCase()
    const matches=sets[active].filter(p=>!q||p.nodes.some(id=>{
        const n=nodes.get(id)
        return [n.app,n.name,traceKinds[n.kind],...n.gaps].some(v=>v.toLowerCase().includes(q))
    }))
    const pages=matches.slice(page*5,page*5+5)
    const label=active==='gaps'?'record to check':target?'path':'direct link'
    const plural=active==='gaps'?'records to check':label+'s'
    return <>
        <div className="d4-change-filters" role="group" aria-label="Dependency direction">
            {Object.entries(options).map(([k,label])=><button type="button" key={k} data-direction={k}
                aria-pressed={active===k} onClick={()=>update({tab:k,page:0,query:''})}>
                {label} <strong>{number(sets[k].length)}</strong></button>)}
        </div>
        {trace.unavailable.length>0&&<p className="d4-gap-note">Could not verify the inventory for {trace.unavailable.map(k=>traceKinds[k].toLowerCase()).join(', ')}.
            Check Companion coverage and caller access.</p>}
        {trace.stops.map(k=><p className="d4-gap-note" key={k}>{traceStops[k]}</p>)}
        {trace.limited&&!trace.stops.length&&!trace.unavailable.length&&<p className="d4-gap-note">Some objects or references could not be checked.</p>}
        {active==='cross'&&<p>All apps in this report. The saved binding verifies the search target. Check nested references in the calling app.</p>}
        <div className="d4-trace-tools">
            <small role="status">{number(matches.length)} {matches.length===1?label:plural}
                {target&&active!=='gaps'&&' · Shortest per endpoint'}{' '}{active!=='gaps'&&'· Arrows point to the referenced object'}</small>
            <input type="search" value={term} aria-label="Filter dependency paths" placeholder="Filter these results"
                onChange={e=>update({query:e.target.value,page:0})}/>
        </div>
        {!matches.length&&<p>{q?'No matches. Clear the filter to see all results.':active==='gaps'?
            'No unresolved records flagged here. Uncollected objects may still depend on this selection.':
            'No path resolved in this direction. Check access and definition coverage before ruling out dependencies.'}</p>}
        {pages.map(p=><article key={p.nodes.join('-')} className="d4-trace-line" data-direction={active}>
            <div className="d4-trace-chain">
                {p.nodes.map((id,i)=><React.Fragment key={id}>
                    {i>0&&<div className="d4-trace-join" data-relation={p.relations[i-1]}>
                        <small>{traceLabels[p.relations[i-1]]}</small><I n="arrow" size={19}/></div>}
                    <TraceCard item={nodes.get(id)} focus={trace.node} {...{visit,inspect,busy}}/>
                </React.Fragment>)}
            </div>
            {active==='gaps'&&nodes.get(p.nodes[0]).gaps.map((g,i)=><small key={i} className="d4-trace-caution">{g}</small>)}
        </article>)}
        <Pages total={matches.length} size={5} page={page} turn={page=>update({page})}/>
        <small className="d4-trace-note">A saved binding identifies a search. An inferred link uses a unique local name.
            Alert settings belong to the parent search. Verify execution and alert history in Splunk.</small>
    </>
}

function DependencyExplorer({data,workspace,request,actions,open,refresh,trail,setTrail}) {
    const [trace,show]=useState(null)
    const [error,fail]=useState(false)
    const [busy,checking]=useState(false)
    const heading=useRef(null)
    const check=useRef(null)
    const view=trail[trail.length-1]
    const app=data.applications.selected.name
    const stamp=data.timestamp
    const fetchTrace=async (signal,verify=false)=>{
        const q=new URLSearchParams({timestamp:stamp,revision:data.revision})
        if(view.id===null) q.set('app',app)
        else q.set('node',view.id)
        if(verify) q.set('check','true')
        const response=await request('/api/discovery/briefing/dependencies?'+q,{signal,cache:'no-store'})
        if(!response.ok)throw Error()
        const v=await response.json()
        if(v.workspace!==workspace||v.timestamp!==stamp||v.revision!==data.revision||v.node!==view.id||
            v.app!==(view.id===null?app:null))throw Error()
        if(!verify){
            const ids=new Set(v.nodes.map(n=>n.id))
            if(ids.size!==v.nodes.length||(view.id!==null&&!ids.has(view.id))||
               !v.nodes.every(n=>Number.isSafeInteger(n.id)&&n.id>=0&&n.path==='object_dependencies.objects['+n.id+']'&&
                   traceKinds[n.kind]&&Array.isArray(n.gaps))||
               !v.paths.every(p=>p.nodes.every(id=>ids.has(id))&&p.nodes.length===p.relations.length+1&&
                   p.relations.every(k=>traceLabels[k])))throw Error()
        }
        return v
    }
    useEffect(()=>{
        const controller=new AbortController()
        fetchTrace(controller.signal).then(v=>{
            if(!controller.signal.aborted)show(v)
        }).catch(()=>{if(!controller.signal.aborted)fail(true)})
        return ()=>{controller.abort();check.current?.abort()}
    },[]) // The parent remounts for every selection, workspace or revision change.
    useEffect(()=>{
        if(trace&&view.focus)heading.current?.focus()
    },[trace])
    const confirm=async action=>{
        if(busy)return
        const controller=new AbortController()
        check.current=controller
        checking(true)
        try{
            await fetchTrace(controller.signal,true)
            if(!controller.signal.aborted)await action()
        }catch{if(!controller.signal.aborted)fail(true)}
        finally{if(!controller.signal.aborted)checking(false)}
    }
    if(error)return <section className="d4-card d4-section"><p role="alert">Could not confirm this report and selection.
        Refresh the briefing before using these records.</p><Action onClick={refresh}>Refresh briefing</Action></section>
    if(!trace)return <p role="status">Tracing saved references…</p>
    const target=trace.nodes.find(n=>n.id===view.id)
    const visit=n=>setTrail([trail[0],...trail.slice(1).slice(-18),{id:n.id,focus:true}])
    const update=patch=>setTrail([...trail.slice(0,-1),{...view,...patch}])
    const inspect=path=>confirm(()=>open(path))
    const back=()=>setTrail([...trail.slice(0,-2),{...trail[trail.length-2],focus:true}])
    return <section className="d4-card d4-section d4-trace" aria-label="Dependency paths">
        <div className="d4-spread">
            <div>
                {target&&<small>{traceKinds[target.kind]} · {target.app} · Record {target.id+1}</small>}
                <h2 ref={heading} tabIndex={-1}>{target?target.name:'Dependency paths · '+app}</h2>
            </div>
            {target&&<div className="d4-inline flex-wrap">
                {trail.length>1&&<Action icon="left" onClick={back}>Back to trace</Action>}
                <Action icon="file" disabled={busy} onClick={()=>inspect(target.path)}>Open record</Action>
                <Action icon="chat" disabled={busy||actions.busy} onClick={()=>confirm(()=>actions.askReport(stamp,traceQuestion(target)))}>
                    {actions.hasUnsentMessage?'Review Chat draft':'Ask in Chat'}</Action>
            </div>}
        </div>
        {target?<p>Follow links between views, saved searches, macros and alert settings.
            {' '}<button type="button" className="d4-link" onClick={()=>setTrail([{id:null,focus:true}])}>Return to {app}</button></p>:
            <p>Select an object to follow its paths. Views include dashboards and other Splunk views.</p>}
        <TraceFind nodes={trace.nodes} visit={visit}/>
        {busy&&<small role="status">Verifying report revision…</small>}
        <TraceResults {...{trace,visit,inspect,busy,view,update}}/>
    </section>
}
