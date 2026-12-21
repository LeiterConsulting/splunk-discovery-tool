function Pair({pair,workspace,request,retry,actions,workspaceName,synthetic,screen,go,independent,initialName}) {
    const [result,receive]=useState(null)
    const [name,select]=useState(initialName)

    useEffect(()=>{
        const controller=new AbortController()
        const params=new URLSearchParams({first:pair[0],second:pair[1]})
        request('/api/discovery/compare/activity?'+params,{signal:controller.signal,cache:'no-store'})
            .then(r=>{if(!r.ok) throw Error();return r.json()})
            .then(p=>{
                const data=compareEvidence(p,workspace,pair)
                if(!controller.signal.aborted) receive({...data,sources:p.sources,revisions:p.revisions,context:p.context})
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
    const ask=question=>actions.ask(pair,row,question)
    const shared={row,sources:result.sources,revisions:result.revisions,request,workspace,open:actions.report,ask,inspect}
    return <main id="d4-main">
            <div className="d4-content">
                <div hidden={screen!=='brief'}>
                    <Comparison {...shared} data={result} current={row} review={()=>go('handoff')} trace={()=>go('map')}
                        select={r=>{if(r.name!==row.name) actions.closeDock();select(r.name)}}/>
                </div>
                {screen==='map'&&<References key={row.name} {...shared} go={go}/>}
                <div hidden={screen==='brief'||screen==='map'}><Review visible={screen==='handoff'||screen==='records'} key={row.name} {...shared}
                    {...{workspaceName,synthetic,go,independent}} context={result.context} handoff={screen==='handoff'}/></div>
            </div>
        </main>
}

// Reject ambiguous selectors instead of silently presenting a different finding.
function reviewTarget() {
    if (!location.hash.startsWith('#review?')) return null
    const params=new URLSearchParams(location.hash.slice(8))
    const names=params.getAll('index')
    return names.length===1 && names[0].trim() ? params : new URLSearchParams()
}

function Workspace({actions,stamps,workspace,workspaceName,synthetic,dark,request,active,identity,privacy,slots,pageName,chatMode,tools,modules,summaryRuns,account}) {
    // Only the synthetic preview accepts a link. No notes, ratings or evidence are inherited.
    const [review,link]=useState(()=>synthetic ? reviewTarget() : null)
    const [resume,setResume]=useState(null)
    const [selected,pick]=useState(()=>review?review.getAll('run'):null)
    const [screen,change]=useState(review?'records':'brief')
    const [menu,rail]=useState(false)
    const home=pageName==='Briefing'
    const [revision,reload]=useState(0)
    const [picker,toggle]=useState(false)
    const page=useRef(null)
    const pair=selected||stamps.slice(0,2).reverse()
    const ready=pair.length===2 && pair[0]<pair[1] && pair.every(t=>stamps.includes(t))
    const go=to=>{
        rail(false);actions.brief();change(to)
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
            setResume(null);link(next);pick(next.getAll('run'));toggle(false);reload(n=>n+1);go('records')
        }
        window.addEventListener('hashchange',reopen)
        return ()=>window.removeEventListener('hashchange',reopen)
    },[synthetic,active])
    const openChat=()=>{rail(false);actions.chat(ready?pair:[])}
    const name=!home?pageName:{brief:'Briefing',records:'Supporting records',handoff:'Hand off',map:'Dependency map'}[screen]
    // Pin the first selection even if a later discovery arrives.
    useEffect(()=>{if(!selected&&ready) pick(pair)},[ready,selected])
    useEffect(()=>{
        if(!active) return
        const escape=e=>{if(e.key==='Escape'){rail(false);toggle(false)}}
        window.addEventListener('keydown',escape)
        return ()=>window.removeEventListener('keydown',escape)
    },[active])
    useEffect(()=>{
        if(!home) toggle(false)
        if(page.current) page.current.querySelector('.d4-panels').scrollTop=0
    },[pageName])
    const sections=[
        ['Explore',[['home','Briefing',()=>go('brief')],['chat','Chat',openChat],['grid','Overview',actions.overview],
            ['flag','Findings',actions.findings],['map','Investigate',actions.investigate],
            ['clock','Decisions',actions.decisions],['code','SPL Library',actions.spl]]],
        ['Library',[['scan','Discovery',actions.discovery],['book','Report Library',actions.library],
            ['file','Summaries',actions.summaries],['layers','Knowledge Base',actions.knowledge],['grid','Dashboards',actions.dashboards]]],
        ['Tools',[['cube','Modules',actions.modules],['sliders','Capabilities',actions.capabilities],
            ['braces','How it works',actions.examples],['gear','Settings',actions.settings]]]
    ]
    return <div ref={page} hidden={!active} className={'d4 '+(synthetic?'d4-synthetic ':'')+(dark?'d4-dark ':'')+(menu?'d4-open':'')}>
        {menu&&<button className="d4-veil" aria-label="Dismiss navigation" onClick={()=>rail(false)}/>}
        <aside className="d4-rail">
            <div className="d4-brand"><Mark/>Discovery <small>4.0</small></div>
            <button className="d4-workspace" onClick={()=>{
                if(synthetic){go('brief');toggle(true);return}
                rail(false);actions.closeDock();actions.connections()
            }}>
                <span className="d4-label">{synthetic?'Synthetic workspace':'Connections'}</span>
                <span className="d4-spread">{synthetic?workspaceName:actions.profile||workspaceName||'Set up MCP'}<I n={synthetic?'down':'right'}/></span>
                {!synthetic&&actions.host&&<small>{actions.host}</small>}
            </button>
            <nav>{sections.map(([title,items])=><React.Fragment key={title}>
                <div className="d4-navlabel">{title}</div>
                {items.map(([icon,text,fn])=>fn&&<button key={text}
                    aria-current={text===(home?'Briefing':name)?'page':undefined}
                    onClick={()=>{rail(false);if(text!=='Chat') actions.closeDock();fn()}}><I n={icon}/>{text}</button>)}
            </React.Fragment>)}</nav>
            <button className="d4-account" aria-label="Open classic · 3.9" onClick={actions.classic}><span>{identity.slice(0,1).toUpperCase()}</span>
                <div><b>{identity}</b><small>Open classic · 3.9</small></div><I n="right"/></button>
        </aside>
        <div className="d4-stage">
            <header>
                <div className="d4-inline">
                    <button className="d4-hamburger" aria-label="Navigation" aria-expanded={menu} onClick={()=>rail(true)}><I n="menu"/></button>
                    {(!home||screen!=='brief')&&<button aria-label="Back to briefing" onClick={()=>go('brief')}><I n="left"/></button>}
                    <span className="d4-truncate">{workspaceName}</span><I n="right"/><b>{name}</b>
                </div>
                <div className="d4-inline">
                    {synthetic&&<span className="d4-status"><I n="lock" size={15}/> Synthetic · saved only</span>}
                    {account}
                    {chatMode!=='full'&&<button className="d4-link" aria-label="Open Chat" onClick={openChat}><I n="chat"/> Chat</button>}
                    <Action icon="share" disabled={!ready} onClick={()=>go('handoff')}>Hand off</Action>
                </div>
            </header>
            <div className="d4-scope" hidden={!home}>
                <small className="d4-mobile-scope">{workspaceName} · {synthetic?'Synthetic · saved only':privacy}</small>
                <button aria-expanded={picker} onClick={()=>toggle(!picker)}><I n="book" size={16}/>
                    {ready?pair.map(label).join('  →  '):'Choose reports'} <I n="down" size={15}/></button>
                {picker&&<div className="d4-pick">
                    {when.map((t,i)=><label key={t}>{t} report<select value={pair[i]||''} onChange={e=>{
                        const next=pair.slice()
                        next[i]=e.target.value
                        setResume(null);pick(next.sort());go('brief')
                    }}><option value="" disabled>Choose…</option>
                    {pair[i]&&!stamps.includes(pair[i])&&<option disabled value={pair[i]}>Unavailable</option>}
                    {stamps.map(s=><option key={s} disabled={s===pair[1-i]} value={s}>{label(s)}</option>)}</select></label>)}
                    <Action onClick={retry}>Refresh evidence</Action>
                    <small>Run times use the server clock. Runs sort chronologically. Save your decision before changing reports or refreshing.</small>
                </div>}
            </div>
            <div className="d4-body">
            <div className="d4-investigation" hidden={!home}>
            {ready?<Pair key={JSON.stringify([workspace,pair,revision])}
                initialName={resume || (review && pair.join()===review.getAll('run').join() ? review.get('index') : '')}
                {...{pair,workspace,request,retry,actions,workspaceName,synthetic,screen,go}}
                independent={!!review && pair.join()===review.getAll('run').join()}/>:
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
            <div className="d4-panels" hidden={home||chatMode==='full'}>
                {pageName!=='Summary'&&<div className="d4-panel-title"><div className="d4-label">{workspaceName}</div>
                    <h1>{pageName}</h1>{synthetic&&<small>Synthetic workspace · live services are unavailable</small>}
                </div>}
                {tools==='decisions4'&&<Decisions {...{request,workspace,stamps}} open={target=>{
                    link(null);setResume(target.index);pick([target.earlier,target.later])
                    reload(n=>n+1);go('records')
                }}/>}
                {tools==='connections4'&&!synthetic&&<Connections {...{request,workspace,actions,privacy,stamps}}/>}
                {tools && !['decisions4','connections4'].includes(tools) && <Destinations key={tools} {...{tools,actions,modules,summaryRuns,stamps,synthetic,request}}/>}
                <div ref={slots.panels} className="d4-embedded"/>
            </div>
            <div hidden={!chatMode} ref={slots.chat} className={'d4-embedded d4-conversation '+(chatMode==='full'?'d4-expanded':'')}/>
            </div>
        </div>
    </div>
}

function Destinations({tools,modules,summaryRuns,stamps,actions,synthetic,request}) {
    const [term,filter]=useState('')
    const [page,turn]=useState(0)
    const runs=stamps.filter(s=>label(s).includes(term.trim())||s.includes(term.trim()))
    const examples=[
        ['Discover','Look for gaps in synthetic web traffic and inspect what was collected.'],
        ['Investigate','Follow a suspected change back to the search window and test the explanation.'],
        ['Create','Turn verified evidence into a dashboard outline and inspect the panel searches.'],
    ]
    return <section className="d4-launch">
        {tools==='modules4'&&<>
            <div className="d4-spread"><p>Installed workspaces available to your account.</p>
                <Action onClick={actions.capabilities}>Manage capabilities</Action></div>
            {modules.map(item=><article className="d4-card d4-section" key={item.id}>
                <h2>{item.label}</h2><p>{item.description}</p>
                <Action onClick={item.open}>Open {item.label} <I n="arrow"/></Action>
            </article>)}
            {!modules.length&&<p>No optional modules are active. Review capabilities for availability and access.</p>}
            {actions.investigate&&<article className="d4-card d4-section"><h2>Investigation workbench</h2>
                <p>Review saved discovery evidence and work with reusable module definitions.</p>
                <Action onClick={actions.investigate}>Open Investigate</Action></article>}
        </>}
        {tools==='summaries4'&&<>
            <div className="d4-spread"><p>Choose the discovery run you want to review.</p>
                <input type="search" aria-label="Find a run" placeholder="Filter by date" value={term}
                    onChange={e=>{filter(e.target.value);turn(0)}}/></div>
            {!runs.length&&<p>No matching reports in this workspace.</p>}
            {runs.slice(page*10,page*10+10).map(stamp=>{
                const run=summaryRuns.find(s=>s.timestamp===stamp)
                const saved=!!(run?.hasSummary||run?.has_summary)
                return <article className="d4-card d4-section d4-spread" key={stamp}>
                    <div><h2>{label(stamp)}</h2><small>{saved?'Saved summary':'No saved summary'}</small></div>
                    <div className="d4-inline"><Action onClick={()=>actions.report('v2_intelligence_blueprint_'+stamp+'.json')}>Read report</Action>
                        {(saved||!synthetic)&&<Action primary onClick={()=>actions.summary(stamp,{hasSummary:saved})}>
                            {saved?'Open summary':'Review generation options'}</Action>}</div>
                </article>
            })}
            <Pages total={runs.length} size={10} {...{page,turn}}/>
        </>}
        {tools==='dashboards4'&&!synthetic&&<DashboardStart {...{actions,request}}/>}
        {tools==='dashboards4'&&synthetic&&<>
            <article className="d4-card d4-section"><div className="d4-label">Splunk Dashboard Studio</div>
                <h2>Plan a dashboard with Constellation</h2>
                <p>{actions.canAuthor?'Open a report or a live Chat result, inspect the source and review the outline before creating a dashboard.':
                    'Authoring is unavailable on this connection. Check the capability and privacy settings, or explore a synthetic four-panel plan.'}</p>
                <div className="d4-inline"><Action onClick={actions.dashboardDetails}>Dashboard capability</Action>
                    <Action onClick={actions.library}>Browse reports</Action>
                    <a href="/static/show-how-it-works.html#create" target="_blank" rel="noreferrer">View example ↗</a></div>
            </article>
        </>}
        {tools==='examples4'&&<>
            <p>Explore an independent synthetic example. Each lesson opens in its own tab with the original data and reusable files.</p>
            {examples.map(([title,description],i)=><article className="d4-card d4-section" key={title}>
                <div className="d4-label">Example 0{i+1}</div><h2>{title}</h2><p>{description}</p>
                <a href={'/static/show-how-it-works.html#'+title.toLowerCase()} target="_blank" rel="noreferrer">Open {title} ↗</a>
            </article>)}
        </>}
    </section>
}

// Report dates and artifacts come from the caller's current catalog.
function ReportFinder({stamps,open,ask,busy}) {
    const [term,filter]=useState('')
    const [page,turn]=useState(0)
    const runs=stamps.filter(s=>label(s).includes(term.trim())||s.includes(term.trim()))
    return <section className="d4-finder">
        <div className="d4-spread"><h2>Saved discoveries</h2>
            <input type="search" value={term} placeholder="Filter by date" aria-label="Find saved discoveries"
                onChange={e=>{filter(e.target.value);turn(0)}}/></div>
        <p>Read a run’s full findings or ask Chat about that saved report alone.</p>
        {runs.slice(page*8,page*8+8).map((stamp,i)=><article key={stamp} className="d4-spread">
            <div><small>{!page&&!i&&stamp===stamps[0]?'Most recent':'Discovery run'}</small>
                <h3>{label(stamp)}</h3></div>
            <div className="d4-inline">
                <Action onClick={()=>open('v2_intelligence_blueprint_'+stamp+'.json')}>Read findings</Action>
                <Action icon="chat" primary disabled={busy} onClick={()=>ask(stamp)}>Ask Chat</Action>
            </div>
        </article>)}
        {!runs.length&&<p>No saved discovery matches this date.</p>}
        <Pages total={runs.length} size={8} {...{page,turn}}/>
    </section>
}
