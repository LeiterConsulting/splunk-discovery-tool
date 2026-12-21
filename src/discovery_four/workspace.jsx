function Pair({pair,workspace,request,retry,actions,workspaceName,synthetic,screen,go,chat,showChat,expand,initialName}) {
    const [result,receive]=useState(null)
    const [name,select]=useState(initialName)
    const assistant=useRef(null)
    useEffect(()=>{
        const controller=new AbortController()
        const params=new URLSearchParams({first:pair[0],second:pair[1]})
        request('/api/discovery/compare/activity?'+params,{signal:controller.signal,cache:'no-store'})
            .then(r=>{if(!r.ok) throw Error();return r.json()})
            .then(p=>{
                const data=compareEvidence(p,workspace,pair)
                if(!controller.signal.aborted) receive({...data,sources:p.sources})
            }).catch(()=>{
                if(!controller.signal.aborted) receive({reason:'The selected records are unavailable. Check the connection and report access.'})
            })
        return ()=>controller.abort()
    },[]) // A new workspace, refresh or report pair mounts a fresh request.
    if(!result) return <div className="d4-content" role="status">Opening saved reports…</div>
    if(!result.ok) return <div className="d4-content"><h1>Comparison unavailable</h1>
        <p role="alert">{result.reason}</p><Action onClick={retry}>Retry</Action></div>
    const row=name?result.rows.find(r=>r.name===name):result.focus
    if (!row) return <div className="d4-content"><h1>Index unavailable</h1>
        <p>This handoff refers to an index outside both checks. Choose a different report pair.</p></div>
    const inspect=()=>go('records')
    const ask=question=>{
        showChat('side')
        if(question) assistant.current?.(question)
    }
    const shared={row,sources:result.sources,request,workspace,open:actions.report,ask,inspect}
    return <div className={'d4-body '+(chat?'d4-has-chat':'')}>
        <main hidden={chat==='full'} id="d4-main">
            <div className="d4-content">
                <div hidden={screen!=='brief'}>
                    <Comparison {...shared} data={result} current={row} review={()=>go('handoff')} trace={()=>go('map')}
                        select={r=>select(r.name)}/>
                </div>
                {screen==='map'&&<References key={row.name} {...shared} go={go}/>}
                <div hidden={screen==='brief'||screen==='map'}><Review key={row.name} {...shared}
                    {...{workspaceName,synthetic,go}} handoff={screen==='handoff'}/></div>
            </div>
        </main>
        <div hidden={!chat} className={'d4-panel '+(chat==='full'?'d4-full':'')}>
            <SavedChat key={row.name} {...shared} askRef={assistant} expanded={chat==='full'} expand={expand}
                close={()=>showChat('')}/>
        </div>
    </div>
}

// Reject ambiguous selectors instead of silently presenting a different finding.
function reviewTarget() {
    if (!location.hash.startsWith('#review?')) return null
    const params=new URLSearchParams(location.hash.slice(8))
    const names=params.getAll('index')
    return names.length===1 && names[0].trim() ? params : new URLSearchParams()
}

function Workspace({actions,stamps,workspace,workspaceName,synthetic,dark,request,active,identity,privacy}) {
    // Only the synthetic preview accepts a link. No notes, ratings or evidence are inherited.
    const [review,link]=useState(()=>synthetic ? reviewTarget() : null)
    const [selected,pick]=useState(()=>review?review.getAll('run'):null)
    const [screen,change]=useState(review?'records':'brief')
    const [menu,rail]=useState(false)
    const [chat,showChat]=useState('')
    const [revision,reload]=useState(0)
    const [picker,toggle]=useState(false)
    const page=useRef(null)
    const pair=selected||stamps.slice(0,2).reverse()
    const ready=pair.length===2 && pair[0]<pair[1] && pair.every(t=>stamps.includes(t))
    const go=to=>{
        rail(false);showChat('');change(to)
        requestAnimationFrame(()=>{
            const target=page.current?.querySelector('#d4-main')
            if(target) target.scrollTop=0
            if(to==='handoff') page.current?.querySelector('#d4-handoff')?.scrollIntoView({block:'start'})
        })
    }
    const retry=()=>{actions.refresh();reload(n=>n+1);go('brief')}
    useEffect(()=>{
        if (!synthetic || !active) return
        function reopen() {
            const next=reviewTarget()
            if (!next) return
            link(next);pick(next.getAll('run'));toggle(false);reload(n=>n+1);go('records')
        }
        window.addEventListener('hashchange',reopen)
        return ()=>window.removeEventListener('hashchange',reopen)
    },[synthetic,active])
    const openChat=()=>{rail(false);showChat('side')}
    const name={brief:'Briefing',records:'Supporting records',handoff:'Hand off',map:'Dependency map'}[screen]
    // Pin the first selection even if a later discovery arrives.
    useEffect(()=>{if(!selected&&ready) pick(pair)},[ready,selected])
    useEffect(()=>{
        if(!active) return
        const escape=e=>{if(e.key==='Escape'){rail(false);showChat('')}}
        window.addEventListener('keydown',escape)
        return ()=>window.removeEventListener('keydown',escape)
    },[active])
    const sections=[
        ['Explore',[['home','Briefing',()=>go('brief')],['chat','Chat',ready?openChat:actions.chat],
            ['flag','Findings',actions.findings],['map','Investigate',actions.investigate],['code','SPL Library',actions.spl]]],
        ['Library',[['scan','Discovery',actions.discovery],['book','Report Library',actions.library],
            ['layers','Knowledge Base',actions.knowledge],['grid','Dashboards',actions.dashboards]]],
        ['Tools',[['cube','Modules',actions.modules],['sliders','Capabilities',actions.capabilities],
            ['braces','How it works',actions.examples],['gear','Settings',actions.settings]]]
    ]
    return <div ref={page} hidden={!active} className={'d4 '+(dark?'d4-dark ':'')+(menu?'d4-open':'')}>
        {menu&&<button className="d4-veil" aria-label="Dismiss navigation" onClick={()=>rail(false)}/>}
        <aside className="d4-rail">
            <div className="d4-brand"><Mark/>Discovery <small>4.0</small></div>
            <button className="d4-workspace" onClick={()=>{rail(false);toggle(true)}}>
                <span className="d4-label">{synthetic?'Synthetic workspace':'Report workspace'}</span>
                <span className="d4-spread">{workspaceName}<I n="down"/></span>
            </button>
            <nav>{sections.map(([title,items])=><React.Fragment key={title}>
                <div className="d4-navlabel">{title}</div>
                {items.map(([icon,text,fn])=>fn&&<button key={text}
                    aria-current={text===(chat?'Chat':name)?'page':undefined}
                    onClick={()=>{rail(false);fn()}}><I n={icon}/>{text}</button>)}
            </React.Fragment>)}</nav>
            <button className="d4-account" aria-label="Open classic · 3.9" onClick={actions.classic}><span>{identity.slice(0,1).toUpperCase()}</span>
                <div><b>{identity}</b><small>Open classic · 3.9</small></div><I n="right"/></button>
        </aside>
        <div className="d4-stage">
            <header>
                <div className="d4-inline">
                    <button className="d4-hamburger" aria-label="Navigation" aria-expanded={menu} onClick={()=>rail(true)}><I n="menu"/></button>
                    {screen!=='brief'&&<button aria-label="Back to briefing" onClick={()=>go('brief')}><I n="left"/></button>}
                    <span className="d4-truncate">{workspaceName}</span><I n="right"/><b>{name}</b>
                </div>
                <div className="d4-inline">
                    <span className="d4-status"><I n="lock" size={15}/>{synthetic?'Synthetic · saved only':privacy}</span>
                    <button className="d4-link" onClick={ready?openChat:actions.chat}><I n="chat"/> Chat</button>
                    <Action icon="share" disabled={!ready} onClick={()=>go('handoff')}>Hand off</Action>
                </div>
            </header>
            <div className="d4-scope">
                <small className="d4-mobile-scope">{workspaceName} · {synthetic?'Synthetic · saved only':privacy}</small>
                <button aria-expanded={picker} onClick={()=>toggle(!picker)}><I n="book" size={16}/>
                    {ready?pair.map(label).join('  →  '):'Choose reports'} <I n="down" size={15}/></button>
                {picker&&<div className="d4-pick">
                    {when.map((t,i)=><label key={t}>{t} report<select value={pair[i]||''} onChange={e=>{
                        const next=pair.slice()
                        next[i]=e.target.value
                        pick(next.sort());go('brief')
                    }}><option value="" disabled>Choose…</option>
                    {pair[i]&&!stamps.includes(pair[i])&&<option disabled value={pair[i]}>Unavailable</option>}
                    {stamps.map(s=><option key={s} disabled={s===pair[1-i]} value={s}>{label(s)}</option>)}</select></label>)}
                    <Action onClick={retry}>Refresh evidence</Action>
                    <small>Run times use the server clock. Runs sort chronologically. Changing reports or refreshing clears this review.</small>
                </div>}
            </div>
            {ready?<Pair key={JSON.stringify([workspace,pair,revision])}
                initialName={review && pair.join()===review.getAll('run').join() ? review.get('index') : ''}
                {...{pair,workspace,request,retry,actions,workspaceName,synthetic,screen,go,chat,showChat}}
                expand={()=>showChat(chat==='full'?'side':'full')}/>:
            <main><div className="d4-content">
                <div className="d4-label">Saved discovery reports</div>
                <h1>{selected?'A selected report is unavailable':stamps.length?'Start with your first report':'Explore your Splunk environment'}</h1>
                <p className="d4-intro">{selected?'Choose another report pair. Your selection has not been replaced.':
                    'Compare two saved runs on this connection to see which indexes reported events and what changed.'}</p>
                <div className="d4-inline">
                    {stamps.length===1&&<Action primary onClick={()=>actions.report('v2_intelligence_blueprint_'+stamps[0]+'.json')}>Read the report</Action>}
                    <Action onClick={actions.discovery}>Open Discovery</Action><Action onClick={retry}>Refresh</Action>
                </div>
            </div></main>}
        </div>
    </div>
}
