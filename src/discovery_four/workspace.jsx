function Pair({pair,workspace,request,retry,actions,workspaceName,synthetic,screen,go,independent,initialName,preferred,onFocus}) {
    const [result,receive]=useState(null)
    const [name,select]=useState(initialName)
    const [editing,onEditing]=useState(false)
    const [question,setQuestion]=useState('')
    const [references,setReferences]=useState([null,null])

    useEffect(()=>{
        const controller=new AbortController()
        const params=new URLSearchParams({first:pair[0],second:pair[1]})
        request('/api/discovery/compare/activity?'+params,{signal:controller.signal,cache:'no-store'})
            .then(r=>{if(!r.ok) throw Error();return r.json()})
            .then(p=>{
                const data=compareEvidence(p,workspace,pair)
                if(controller.signal.aborted) return
                const keep=preferred && !initialName && data.ok
                const available=keep && data.rows.some(r=>r.name===preferred)
                if(available) select(preferred)
                receive({...data,sources:p.sources,revisions:p.revisions,context:p.context,missing:keep&&!available})
            }).catch(()=>{
                if(!controller.signal.aborted) receive({reason:'The selected records are unavailable. Check the connection and report access.'})
            })
        return ()=>controller.abort()
    },[]) // A new workspace, refresh or report pair mounts a fresh request.
    const row=result?.ok?(name?result.rows.find(r=>r.name===name):result.focus):null
    const [trace,setTrace]=useState(false)
    useEffect(()=>{if(screen==='map') setTrace(true)},[screen])
    useEffect(()=>{
        if(row) onFocus({editing,available:result.rows.map(r=>r.name),index:row.name,selected:!!name,question,timing:windowRelation(result.sources)})
        return ()=>onFocus(null)
    },[row,question,editing])
    React.useImperativeHandle(actions.investigation,()=>row?{
        pair,index:row.name,workspace,revisions:result.revisions,
        inspect:()=>go('records'),
        reviewIndex:index=>{
            if(editing || !result.rows.some(r=>r.name===index)) return
            actions.closeDock();setTrace(false);setQuestion('');setReferences([null,null]);select(index);go('records')
        },
        ask:text=>setQuestion(q=>q||text.slice(0,1600))
    }:null)
    if(!result) return <div className="d4-content" role="status">Opening saved reports…</div>
    if(!result.ok) return <div className="d4-content"><h1>Comparison unavailable</h1>
        <p role="alert">{result.reason}</p><Action onClick={retry}>Retry</Action></div>
    if (!row) return <div className="d4-content"><h1>Index unavailable</h1>
        <p>This handoff refers to an index outside both checks. Choose a different report pair.</p></div>
    const inspect=()=>go('records')
    const ask=(text,challenge=false)=>{
        const sent=actions.ask(pair,row,text)
        if(sent!==false && text && !challenge && !question) setQuestion(text)
        return sent
    }
    const shared={row,sources:result.sources,revisions:result.revisions,request,workspace,open:actions.report,ask,inspect,question,setQuestion,references,setReferences}
    return <main id="d4-main">
            <div className="d4-content">
                <div hidden={screen!=='brief'}>
                    {result.missing && !name && <p role="status">{preferred} is outside this pair. Showing {row.name} instead.</p>}
                    <Comparison {...shared} data={result} current={row} review={()=>go('handoff')} trace={()=>go('map')}
                        select={r=>{if(r.name!==row.name) {actions.closeDock();setTrace(false);setQuestion("");setReferences([null,null]);select(r.name)}}}/>
                </div>
                <div hidden={screen!=='map'}>{(trace||screen==='map')&&<References key={row.name} {...shared} go={go}/>}</div>
                <div hidden={screen==='brief'||screen==='map'}><Review onEditing={onEditing} visible={screen==='handoff'||screen==='records'} key={row.name} {...shared}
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

function Workspace({selection,modulePage,reading,openingReport,actions,stamps,workspace,workspaceName,synthetic,dark,request,active,identity,privacy,slots,pageName,chatMode,tools,modules,summaryRuns,account}) {
    // Only the synthetic preview accepts a link. No notes, ratings or evidence are inherited.
    const [review,link]=useState(()=>synthetic ? reviewTarget() : null)
    const [resume,setResume]=useState(null)
    const [preferred,prefer]=useState('')
    const [selected,pick]=useState(()=>review?review.getAll('run'):null)
    const [screen,change]=useState(review?'records':'brief')
    const [menu,rail]=useState(false)
    const home=pageName==='Briefing'
    const [revision,reload]=useState(0)
    const [picker,toggle]=useState(false)
    const page=useRef(null)
    const [focus,onFocus]=useState(null)
    const positions=useRef({})
    const pair=selected||stamps.slice(0,2).reverse()
    const ready=pair.length===2 && pair[0]<pair[1] && pair.every(t=>stamps.includes(t))
    const go=to=>{
        const previous=page.current?.querySelector('#d4-main')
        if(previous && home) positions.current[screen]=previous.scrollTop
        rail(false);actions.brief();change(to)
        requestAnimationFrame(()=>{
            const target=page.current?.querySelector('#d4-main')
            if(target) target.scrollTop=positions.current[to]||0
            if(to==='handoff') page.current?.querySelector('#d4-handoff')?.scrollIntoView({block:'start'})
        })
    }
    const retry=()=>{actions.refresh();reload(n=>n+1);go('brief')}
    useEffect(()=>{
        if (!synthetic || !active) return
        function reopen() {
            const next=reviewTarget()
            if (!next) return
            setResume(null);prefer('');link(next);pick(next.getAll('run'));toggle(false);reload(n=>n+1);go('records')
        }
        window.addEventListener('hashchange',reopen)
        return ()=>window.removeEventListener('hashchange',reopen)
    },[synthetic,active])
    useEffect(()=>{positions.current={}},[workspace,pair.join(),revision,focus?.index])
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
    const [target,chooseTarget]=useState(null)
    const selectedRuns=selection?.reports?.filter(Boolean) || (selection?.report?.match(/\d{8}_\d{6}/g)||[])
    const scopeTitle=selection && [selection.origin,selection.app,selection.index,...selectedRuns.map(label)].filter(Boolean).join(' · ')
    const handoffIdentity=JSON.stringify([workspace,pair,focus?.index,scopeTitle])
    const cannotBegin=focus?.editing?'Save the unsaved briefing decision before switching investigations.':
        selection?.pending?'Apply the pending index selection first.':
        selection?.app?'The briefing covers all applications. Clear the application filter to compare one index.':
        !selection?.index?'Choose two reports and a specific index in Briefing to review a new case.':
        !selectedRuns.length || selectedRuns.join()!==pair.slice(-selectedRuns.length).join()?
            'This report selection differs from the briefing. Choose the matching report pair in Briefing.':
        !focus?.available.includes(selection.index)?'This index is outside both saved checks. Choose a pair that includes it.':
        selection.index===focus.index?'The briefing uses this index and an additional earlier report.':''
    const canBegin=!cannotBegin
    const needsChoice=!!selection && !(selectedRuns.join()===pair.join() && selection.index===focus?.index)
    const sections=[
        ['Explore',[['home','Briefing',()=>go('brief')],['chat','Chat',openChat],['grid','Overview',actions.overview],
            ['flag','Findings',actions.findings],['map','Investigate',actions.investigate],
            ['clock','Decisions',actions.decisions],['code','SPL Library',actions.spl]]],
        ['Library',[['scan','Discovery',actions.discovery],['book','Report Library',actions.library],
            ['file','Summaries',actions.summaries],['layers','Knowledge Base',actions.knowledge],['grid','Dashboards',actions.dashboards]]],
        ['Tools',[['cube','Modules',actions.modules],['sliders','Capabilities',actions.capabilities],
            ['braces','How it works',actions.examples],['gear','Settings',actions.settings]]]
    ]
    // Browser entries contain an opaque ordinal only. Never replay forms, actions or requests.
    const visits=useRef({id:null,routes:new Map(),next:0,back:false})
    const route=home?'brief/'+screen:reading?'reader':name
    const routeTo=useRef(null)
    routeTo.current=({route:dest,file,stamp})=>{
        if(dest==='Summary'){actions.resumeSummary(stamp);return}
        if(dest==='Report Library'){actions.listRuns();return}
        if(dest==='reader'){
            if(file && actions.available(file) && actions.currentFile!==file) actions.report(file)
            else if(file && actions.currentFile===file) actions.library()
            else actions.listRuns()
            return
        }
        if(dest.startsWith('brief/')) {go(dest.slice(6));return}
        const action=sections.flatMap(([,items])=>items).find(([,text])=>text===dest)?.[2]
        if(action && dest!=='Settings'){actions.closeDock();action()}
        else go('brief')
    }
    useEffect(()=>{
        if(!active) return
        const log=visits.current
        log.id=crypto.randomUUID?.()||String(performance.timeOrigin+performance.now());log.routes.clear();log.next=0;log.back=false
        const back=e=>{
            const spot=e.state?.discovery
            if(!spot||spot.id!==log.id||!log.routes.has(spot.n)||location.hash) return
            log.back=true
            routeTo.current(log.routes.get(spot.n))
            requestAnimationFrame(()=>{log.back=false})
        }
        window.addEventListener('popstate',back)
        return ()=>window.removeEventListener('popstate',back)
    },[active,workspace,identity])
    useEffect(()=>{
        // Following a citation passes through an empty library while the record loads.
        // Back should return to the citing page in one step.
        if(!active || location.hash || openingReport) return
        const log=visits.current
        if(log.back){log.back=false;return}
        const n=log.next++
        log.routes.set(n,{route:modulePage?'Modules':route,
            file:reading?selection?.report:null,stamp:name==='Summary'?selectedRuns[0]:null})
        history[n?'pushState':'replaceState']({...history.state,discovery:{id:log.id,n}},'')
    },[active,workspace,identity,route,openingReport])
    return <div ref={page} hidden={!active} className={'d4 '+(synthetic?'d4-synthetic ':'')+(dark?'d4-dark ':'')+(menu?'d4-open':'')}>
        {target===handoffIdentity && focus && <ConfirmAction title="Which investigation are you handing off?"
            description={<>
                <p>Current selection · {scopeTitle}{!selectedRuns.length && ' · no saved pair selected'}</p>
                <p>Briefing · <strong>{focus.index}</strong> · {pair.map(label).join(' → ')} · {workspaceName}</p>
                {canBegin ? <Action onClick={()=>{chooseTarget(null);actions.investigation.current?.reviewIndex(selection.index)}}>
                    Review {selection.index} against this pair</Action> :
                    <p>{cannotBegin}</p>}
            </>} confirm={'Preview briefing · '+focus.index} onConfirm={()=>{chooseTarget(null);go('handoff')}} onCancel={()=>chooseTarget(null)}/>}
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
                    aria-current={text===(home?'Briefing':modulePage?'Modules':name==='Summary'?'Summaries':name)?'page':undefined}
                    onClick={()=>{rail(false);if(text!=='Chat') actions.closeDock();fn()}}><I n={icon}/>{text}</button>)}
            </React.Fragment>)}</nav>
            <button className="d4-account" aria-label="Appearance settings" onClick={()=>{rail(false);actions.appearance()}}>
                <span>{identity.slice(0,1).toUpperCase()}</span>
                <div><b>{identity}</b><small>Appearance</small></div><I n="right"/></button>
        </aside>
        <div className="d4-stage">
            <header>
                <div className="d4-inline">
                    <button className="d4-hamburger" aria-label="Navigation" aria-expanded={menu} onClick={()=>rail(true)}><I n="menu"/></button>
                    {(!home||screen!=='brief')&&<button className="d4-parent-button" aria-label={modulePage?'Back to modules':'Back to briefing'} onClick={()=>modulePage?actions.modules():go('brief')}><I n="left"/><span className="d4-parent">{modulePage?'Modules':'Briefing'} /</span></button>}
                    <b>{name}</b>
                </div>
                <div className="d4-inline">
                    {synthetic&&<span className="d4-status"><I n="lock" size={15}/> Synthetic · saved only</span>}
                    {account}
                    {chatMode!=='full'&&<button className="d4-link" aria-label="Open Chat" onClick={openChat}><I n="chat"/> Chat</button>}
                    <Action icon="share" disabled={!ready||!focus} onClick={()=>needsChoice?chooseTarget(handoffIdentity):go('handoff')}>{!home || needsChoice?'Hand off briefing':'Hand off'}</Action>
                </div>
            </header>
            {ready&&focus&&<div className="d4-case">
                <button type="button" title="Return to the current investigation" onClick={()=>go(home?'records':screen)}>
                    <I n="book"/><b>{focus.index}</b>
                    <span>{home?focus.question||'View supporting records':'Return to investigation · '+(focus.question||pair.map(label).join(' → '))}</span>
                </button>
                <small>{focus.timing}</small>
            </div>}
            <div className="d4-scope" hidden={!home}>
                <small className="d4-mobile-scope">{workspaceName} · {synthetic?'Synthetic · saved only':privacy}</small>
                <button aria-expanded={picker} onClick={()=>toggle(!picker)}><I n="book" size={16}/>
                    {ready?pair.map(label).join('  →  '):'Choose reports'} <I n="down" size={15}/></button>
                {picker&&<div className="d4-pick">
                    {when.map((t,i)=><label key={t}>{t} report<select value={pair[i]||''} onChange={e=>{
                        const next=pair.slice()
                        next[i]=e.target.value
                        prefer(focus?.selected?focus.index:'')
                        setResume(null);link(null);pick(next.sort());go('brief')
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
                preferred={preferred} initialName={resume || (review && pair.join()===review.getAll('run').join() ? review.get('index') : '')}
                {...{pair,workspace,request,retry,actions,workspaceName,synthetic,screen,go,onFocus}}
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
            <div className="d4-panels" data-page={pageName} hidden={home||chatMode==='full'}>
                {pageName!=='Summary'&&<PageHeading name={pageName} {...{workspaceName,synthetic}}>{actions.toolbar}</PageHeading>}
                {tools==='decisions4'&&<Decisions {...{request,workspace,stamps}} open={target=>{
                    link(null);prefer('');setResume(target.index);pick([target.earlier,target.later])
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
            {actions.investigate&&<article className="d4-card d4-section"><h2>Investigation modules</h2>
                <p>Run approved workflows on saved evidence. Administrators can build, test and publish local versions.</p>
                <div className="d4-inline"><Action primary icon="cube" onClick={actions.moduleLibrary}>Open module library</Action>
                    <Action onClick={actions.investigate}>Open Investigate</Action></div></article>}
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
                        <Action onClick={()=>actions.tailor(stamp)}>Tailor summary</Action>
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
            <p>Each example opens in its own tab with the original data and reusable files.</p>
            {examples.map(([title,description],i)=><article className="d4-card d4-section" key={title}>
                <div className="d4-label">Example 0{i+1}</div><h2>{title}</h2><p>{description}</p>
                <a href={'/static/show-how-it-works.html#'+title.toLowerCase()} target="_blank" rel="noreferrer">Open {title} ↗</a>
            </article>)}
        </>}
    </section>
}

// Report dates and artifacts come from the caller's current catalog.
function ReportFinder({stamps,groups,open,ask,busy,summary,tailor,compare,view,update,display,synthetic,side=false}) {
    const {term='',expanded=''}=view
    const query=term.trim().toLowerCase()
    const runs=groups.filter(({timestamp:t,reports})=>t.includes(query) ||
        (t!=='other'&&label(t).includes(query)) || reports.some(r=>r.name.toLowerCase().includes(query)))
    const page=Math.min(view.page||0,Math.max(0,Math.ceil(runs.length/8)-1))
    const turn=n=>update({...view,page:n})
    const kinds=[
        ['v2_intelligence_blueprint_', 'Structured evidence'],
        ['v2_operator_runbook_', 'Operator actions'],
        ['v2_developer_handoff_', 'Engineering handoff'],
        ['v2_insights_brief_', 'Leadership brief'],
        ['v2_ai_summary_', 'Model interpretation']
    ]
    return <section className="d4-finder" aria-labelledby="report-library-heading">
        <div className="d4-spread"><h2 id="report-library-heading">Saved discoveries</h2>{compare}</div>
        <div className="d4-spread">
            <input type="search" value={term} placeholder="Filter by date or filename" aria-label="Find saved discoveries"
                onChange={e=>update({term:e.target.value,page:0,expanded:''})}/>
            <small role="status">{runs.length} of {groups.length} groups · server time</small>
        </div>
        {!side&&<p>Read the collected evidence, check what the summary inferred or ask a question limited to one run.</p>}
        {runs.slice(page*8,page*8+8).map(({timestamp:stamp,reports,hasSummary})=>{
            const ready=stamps.includes(stamp)
            const visible=expanded===stamp||(!expanded&&(side||groups.length===1)&&stamp===runs[0]?.timestamp)
            const file='v2_intelligence_blueprint_'+stamp+'.json'
            const available=reports.some(r=>r.name===file)
            const saved=reports.some(r=>r.name==='v2_ai_summary_'+stamp+'.json')
            return <article key={stamp} data-run={stamp}>
                <div className="d4-spread">
                    <div><small>{stamp===stamps[0]?'Most recent findings · ':''}{saved?'Saved summary':hasSummary?'Legacy summary in files':'No saved summary'}</small>
                        <h3>{stamp==='other'?'Other reports':label(stamp)}</h3></div>
                    <div className="d4-inline">
                        {available&&<Action onClick={()=>open(file)}>Read findings</Action>}
                        {ready&&!side&&<Action onClick={()=>tailor(stamp)}>Tailor summary</Action>}
                        {(saved || ready&&!synthetic)&&<Action onClick={()=>summary(stamp,{hasSummary:saved})}>
                            {saved?'View summary':'Review generation options'}</Action>}
                        {ready&&<Action icon="chat" primary disabled={busy} onClick={()=>ask(stamp)}>Ask Chat</Action>}
                        <Action aria-expanded={visible} onClick={()=>update({...view,expanded:visible?'-':stamp})}>
                            {reports.length} {reports.length===1?'file':'files'} <I n={visible?'up':'down'}/></Action>
                    </div>
                </div>
                {visible&&<div className="d4-products">{reports.map(r=>
                    <button type="button" key={r.name} data-testid="discovery-report-row" onClick={()=>open(r.name)}>
                        <strong>{kinds.find(([prefix])=>r.name.startsWith(prefix))?.[1]||display(r.name)}</strong>
                        <span>{r.name}</span>
                    </button>)}</div>}
            </article>
        })}
        {!runs.length&&<p>No saved discovery matches this filter.</p>}
        <Pages total={runs.length} size={8} {...{page,turn}}/>
    </section>
}
