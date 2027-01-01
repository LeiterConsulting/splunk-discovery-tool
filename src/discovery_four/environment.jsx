// One saved report is enough. The index comparison owns its own pair and decision draft.
function BriefingQuestions({mode,choose,canCompare}) {
    return <div className="d4-questions" role="group" aria-label="Explore saved reports">
        {[
            ['environment','grid','What did I inherit?','Environment and coverage'],
            ['applications','map','What depends on this?','Apps, searches and paths'],
            ['changes','clock','What changed?',canCompare?'Environment and activity':'Needs two reports']
        ].map(([key,icon,title,detail])=><button key={key} type="button" aria-label={title}
            aria-pressed={mode===key} onClick={()=>choose(key)}>
            <I n={icon} size={21}/><span><b>{title}</b><small>{detail}</small></span>
        </button>)}
    </div>
}

const sectionIcons={platform:'cube',data:'database',activity:'clock',objects:'layers',dependencies:'map',alerts:'flag',coverage:'scan'}
const objectNames={views:'Views',saved_searches:'Saved searches',macros:'Macros',lookups:'Lookups',data_models:'Data models'}
const inspectionNames={full:'Fully inspected',partial:'Partial inspection',unknown:'Inspection unconfirmed',metadata:'Listing only'}
const briefPath=path=>path.replace(/\[(\d+)\]/g,'.$1').split('.')

function BriefingSources({paths,open}) {
    return <div className="d4-fact-links">
        {paths.length?paths.map(path=><button key={path} type="button" className="d4-link" onClick={()=>open(path)}>
            <I n="file" size={14}/>{path}
        </button>):<small>No supporting field was saved for this value.</small>}
    </div>
}

function BriefingFacts({section,open,explore}) {
    return <section className="d4-card d4-facts" data-section={section.id} tabIndex={-1} aria-label={section.title}>
        <h2 className="d4-inline"><I n={sectionIcons[section.id]}/>{section.title}</h2>
        {section.facts.map(fact=><details key={fact.label}>
            <summary><span>{fact.label}</span><b>{fact.value}
                {fact.limited&&fact.value!=='Unknown'&&<small>Limited coverage</small>}</b><I n="down" size={14}/></summary>
            <BriefingSources paths={fact.paths} open={open}/>
        </details>)}
        <small>{section.note}</small>
        {['platform','dependencies'].includes(section.id)&&<button type="button" className="d4-link" onClick={explore}>
            {section.id==='platform'?'Explore applications':'Inspect app coverage'} <I n="arrow" size={16}/>
        </button>}
    </section>
}

function EnvironmentOverview({data,open,explore}) {
    const focus=id=>{
        const node=document.querySelector('.d4-environment [data-section="'+id+'"]')
        node?.focus({preventScroll:true})
        node?.scrollIntoView({block:'nearest'})
    }
    return <div className="d4-environment">
        <p className="d4-intro">Select a fact to inspect its source. <strong>≥</strong> means at least that many.
            Unknown values and incomplete checks need verification.</p>
        <div className="d4-fact-grid">
            {data.sections.slice(0,1).map(section=><BriefingFacts key={section.id} {...{section,open,explore}}/>)}
            <section className="d4-card d4-facts d4-checks">
                <h2 className="d4-inline"><I n="search"/>What deserves attention?</h2>
                <small>Suggested checks based on this report</small>
                {data.applications.mixed_count>0&&<button type="button" onClick={explore}>
                    <span>Review {number(data.applications.mixed_count)} installed {data.applications.mixed_count===1?'app':'apps'} with a mix of inspected and unverified views.</span><I n="arrow" size={16}/>
                </button>}
                {data.attention.map(item=><button key={item.section} onClick={()=>focus(item.section)} type="button">
                    <span>{item.text}</span><I n="arrow" size={16}/>
                </button>)}
                {!data.applications.mixed_count&&!data.attention.length&&<p>Check collection coverage against the scope you need before relying on these figures.</p>}
            </section>
            {data.sections.slice(1).map(section=><BriefingFacts key={section.id} {...{section,open,explore}}/>)}
        </div>
    </div>
}

function ApplicationRecords({app,open,visit}) {
    const [filter,choose]=useState('')
    const [query,search]=useState('')
    const [page,turn]=useState(0)
    const rows=app.objects.filter(o=>(!filter||filter===o.kind||
        (filter==='gaps'&&(o.gaps||['unknown','partial'].includes(o.inspection))))&&
        [o.name,...o.direct,...Object.keys(o.via),...Object.values(o.via)].some(v=>v.toLowerCase().includes(query.trim().toLowerCase())))
    return <>
        {app.consumers.length>0&&<details className="d4-engineering">
            <summary>Views bound to saved searches in this app · {app.consumers.length===100?'First 100':app.consumers.length}</summary>
            <small>Both records come from the same caller scope. A saved binding does not prove the view ran.</small>
            {app.consumers.map((link,i)=><div key={i} className="d4-application-record">
                <button className="d4-link" onClick={()=>open(link.view_path)}>{link.app||'Unknown app'} · {link.view}</button>
                <button className="d4-link" onClick={()=>open(link.search_path)}>Uses {link.search}<I n="right" size={14}/></button>
            </div>)}
        </details>}
        <div className="d4-app-counts">
            {Object.entries(app.counts).map(([kind,c])=><div key={kind}>
                <strong>{objectNames[kind]}</strong>
                <div>{c.listed===0?'No rows recorded':c.inspected==null?number(c.listed)+' listed':
                    number(c.inspected)+' of '+number(c.listed)+' fully inspected'}</div>
            </div>)}
        </div>
        <small>These counts cover matching rows in the dependency inventory. A view can be a dashboard or another type of view.</small>
        <div className="d4-spread d4-record-filter">
            <h3>Supporting records · {number(rows.length)}</h3>
            <div className="d4-inline flex-wrap">
                <input type="search" aria-label="Find object or index" placeholder="Find object or index" value={query}
                    onChange={e=>{search(e.target.value);turn(0)}}/>
                <select aria-label="Filter application records" value={filter} onChange={e=>{choose(e.target.value);turn(0)}}>
                    <option value="">All records</option><option value="gaps">Check coverage</option>
                    {Object.entries(objectNames).map(([k,v])=><option key={k} value={k}>{v}</option>)}
                </select>
            </div>
        </div>
        {app.truncated&&<p role="status">Limited sample. Filters apply to the displayed records and references. Open the report for the full saved list.</p>}
        {!rows.length&&<p>{app.objects.length?'No matches. Clear the filters or check the report.':
            'No matching objects were recorded. Check app visibility and collection scope before concluding this app has no consumers.'}</p>}
        {rows.slice(page*8,page*8+8).map(row=><article key={row.path} className="d4-application-record">
            <div><small>{objectNames[row.kind]}</small>
                <button className="d4-link" type="button" onClick={()=>open(row.path)}>{row.name}<I n="right" size={14}/></button>
                <small>{row.note||inspectionNames[row.inspection]}</small>
                {traceKinds[row.kind]&&<button className="d4-link" type="button" aria-label={'Trace paths for '+row.name}
                    onClick={()=>visit(Number(briefPath(row.path).pop()))}><I n="map" size={14}/>Trace paths</button>}
            </div>
            <div>
                {row.direct.length>0&&<div>Direct index reference · <b>{row.direct.join(', ')}</b></div>}
                {Object.entries(row.via).map(([index,via])=><div key={index}>Inferred via {via} → <b>{index}</b></div>)}
                {!row.direct.length&&!Object.keys(row.via).length&&<span>No index reference shown</span>}
                {row.gaps===null?<small>Reference check unavailable</small>:row.gaps>0&&<small>Unresolved checks · {row.gaps}</small>}
            </div>
        </article>)}
        <Pages total={rows.length} size={8} {...{page,turn}}/>
    </>
}

function ApplicationInvestigation({inventory,app,choose,pending,open,children,focused,visit}) {
    const [term,filter]=useState('')
    const [mixed,limit]=useState(false)
    const matches=inventory.apps.filter(a=>(!mixed||a.installed&&a.mixed)&&
        [a.name,a.label,a.version||''].some(v=>v.toLowerCase().includes(term.trim().toLowerCase())))
    return <section className="d4-app-investigation">
        {!focused&&inventory.apps.some(a=>a.installed)&&<p>Of the installed names recorded here, <strong>{number(inventory.versioned)}</strong> have a version
            {' '}and <strong>{number(inventory.matched)}</strong> match an object namespace. A missing match cannot establish that an app is unused.</p>}
        <div className="d4-app-filters" hidden={focused}>
            <label>Find an application<input type="search" placeholder="Name, label or version" value={term}
                onChange={e=>filter(e.target.value)}/></label>
            <label>Application<select value={app?.name||''} aria-label="Application" onChange={e=>choose(e.target.value)}>
                {!app&&<option disabled value="">Choose an application</option>}
                {app&&!matches.some(a=>a.name===app.name)&&<option value={app.name}>{app.name} · current selection</option>}
                {matches.map(a=><option key={a.name} value={a.name}>{a.name}{a.version?' · '+a.version:''}{!a.installed?' · namespace only':''}</option>)}
            </select></label>
            <label className="d4-inline"><input type="checkbox" checked={mixed} onChange={e=>limit(e.target.checked)}/>
                Mixed view coverage ({number(inventory.mixed_count)})</label>
        </div>
        <small hidden={focused} role="status">{matches.length} matching names · {inventory.unassigned} object rows without a usable app.
            {inventory.truncated?' The list is capped.':''} {inventory.limited?'Coverage is incomplete or unverified.':''}</small>
        {pending?<p role="status">Opening application records…</p>:!app?<p>No usable app names were recorded. Check the installation and dependency listings in the report.</p>:
        <>{children}{!focused&&<article className="d4-card d4-section">
            <div className="d4-spread"><h2>{app.label}{app.label!==app.name?' · '+app.name:''}</h2>
                {app.path&&<button type="button" className="d4-link" onClick={()=>open(app.path)}>View source <I n="right" size={15}/></button>}</div>
            <p>{app.installed?'Installed app listing · '+(app.version?'Version '+app.version:'Version unknown'):'Object namespace only · installation unconfirmed'}
                {app.mixed&&' · Some views have full inspection evidence and others do not.'}</p>
            {!app.consumers.length&&<small>No view binding to a saved search in this app was verified. Other dependencies may exist.</small>}
            <ApplicationRecords key={app.name} {...{app,open,visit}}/>
        </article>}</>}
    </section>
}

// A brief is a local reading aid. Keep it tied to the same dated source and
// let the reader inspect the record before sharing any identifying details.
function EngineeringBrief({data,app,open,workspaceName}) {
    const records=app?app.objects:[]
    const example=records.find(row=>row.direct.length||Object.keys(row.via).length)
    const gap=records.find(row=>row!==example&&(row.gaps||['partial','unknown'].includes(row.inspection)))
    return <details className="d4-engineering">
        <summary>Engineering brief</summary>
        <article className="d4-card d4-section">
            <h2>{workspaceName} · {app?.name||'Environment'}</h2>
            <p>Saved run · {label(data.timestamp)} · server time. Scope follows the collecting caller.</p>
            {app?<><p>{app.installed?'Installed app name recorded':'Object namespace only'} · {app.version||'Version unknown'}.
                {' '}Matching rows by name do not prove ownership or use.</p>
                {app.path&&<BriefingSources paths={[app.path]} open={open}/>}
                {Object.entries(app.counts).map(([key,c])=><div key={key}>{objectNames[key]} · {c.listed?c.listed+' listed':'No rows recorded'}
                    {c.listed>0&&c.inspected!=null&&' · '+c.inspected+' fully inspected'}</div>)}
                {(data.partial||data.applications.limited)&&<p>Coverage is incomplete or unverified. Missing rows cannot rule out a dependency.</p>}
                {data.sections.find(s=>s.id==='dependencies')?.facts.some(f=>f.paths.includes('object_dependencies.objects'))&&
                    <BriefingSources paths={['object_dependencies.objects']} open={open}/>}
                {[example,gap].filter(Boolean).map(row=><div key={row.path}>
                    <p>{row.name} · {inspectionNames[row.inspection]}
                        {row.direct.length>0&&' · direct index references '+row.direct.join(', ')}
                        {Object.entries(row.via).map(([name,via])=>' · possible reference to '+name+' via '+via)}</p>
                    <BriefingSources paths={[row.path]} open={open}/>
                </div>)}
                <p>Check unresolved definitions and actual use in Splunk before changing this app. Unlisted objects may still depend on it.</p>
            </>:data.sections.map(section=><div key={section.id}>
                <strong>{section.title}</strong>
                <p>{section.facts.map(f=>f.label+' '+f.value+(f.limited&&f.value!=='Unknown'?' (limited)':'')).join(' · ')}</p>
                <small>{section.note}</small>
                <BriefingSources paths={[...new Set(section.facts.flatMap(f=>f.paths))]} open={open}/>
            </div>)}
            <small>Source · v2_intelligence_blueprint_{data.timestamp}.json · Review private details before sharing.</small>
        </article>
    </details>
}

function SavedBriefing({mode,stamp,actions,workspace,workspaceName,request,explore,refresh}) {
    const [data,show]=useState(null)
    const [wanted,select]=useState('')
    const [trail,setTrail]=useState([{id:null}])
    const [problem,fail]=useState('')
    const [attempt,retry]=useState(0)
    useEffect(()=>{
        const controller=new AbortController()
        const query=new URLSearchParams({timestamp:stamp})
        if(wanted) {
            query.set('app',wanted)
            query.set('revision',data.revision)
        }
        request('/api/discovery/briefing?'+query,{signal:controller.signal,cache:'no-store'})
            .then(async response=>{
                if(!response.ok) throw Error()
                const value=await response.json()
                if(controller.signal.aborted) return
                if(value.workspace!==workspace||value.timestamp!==stamp||!value.revision||
                    !Array.isArray(value.sections)||!Array.isArray(value.applications?.apps)||
                    (wanted&&(value.revision!==data.revision||value.applications.selected?.name!==wanted))) throw Error()
                show(value)
            }).catch(()=>{if(!controller.signal.aborted) fail('Could not verify this selection. Refresh the briefing or choose another report.')})
        return ()=>controller.abort()
    },[wanted,attempt]) // Keyed by workspace, report and refresh. Never substitute a different report.
    const open=path=>actions.report('v2_intelligence_blueprint_'+stamp+'.json',path?briefPath(path):[],true)
    if(problem) return <section className="d4-content">
        <p role="alert">{problem}</p><Action onClick={()=>{fail('');retry(n=>n+1)}}>Retry selection</Action>
        <Action onClick={refresh}>Refresh briefing</Action>
    </section>
    if(!data) return <p role="status" className="d4-content">Reading saved evidence…</p>
    const investigating=mode==='applications'
    const app=investigating?data.applications.selected:null
    const choose=name=>{setTrail([{id:null}]);select(name)}
    const focused=investigating&&trail.length>1
    const pending=investigating&&!!wanted&&wanted!==app?.name
    return <div className="d4-content d4-single">
        <div className="d4-label">Saved report · {label(stamp)} · server time</div>
        <div className="d4-spread">
            <h1>{investigating?'Application dependencies':'Your Splunk environment'}</h1>
            <div className="d4-inline flex-wrap">
                <Action icon="file" onClick={()=>open()}>Read the report</Action>
                {!focused&&<Action icon="chat" disabled={actions.busy||pending}
                    onClick={()=>actions.askReport(stamp,app?'What depends on app '+JSON.stringify(app.name)+'?':'Inventory')}>
                    {actions.hasUnsentMessage?'Review Chat draft':'Ask in Chat'}</Action>}
            </div>
        </div>
        {actions.hasUnsentMessage&&<small>Finish or clear your Chat draft before asking about this report. Its existing source stays selected.</small>}
        <div hidden={investigating}><EnvironmentOverview {...{data,open,explore}}/></div>
        <div hidden={!investigating}><ApplicationInvestigation inventory={data.applications}
            app={data.applications.selected} pending={pending} visit={id=>setTrail([{id:null},{id,focus:true}])} {...{choose,open,focused}}>
            {investigating&&app&&!pending&&<DependencyExplorer key={JSON.stringify([app.name,data.revision,trail.length,trail[trail.length-1].id])}
                {...{data,workspace,request,actions,open,refresh,trail,setTrail}}/>}
        </ApplicationInvestigation></div>
        {!pending&&!focused&&<EngineeringBrief key={JSON.stringify([mode,app?.name])} {...{data,app,open,workspaceName}}/>}
    </div>
}
