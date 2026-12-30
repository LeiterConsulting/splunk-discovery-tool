// Presentational pieces only. Callers provide the actions, scope and selected source.
const destinations = {
    Overview: ['Explore', 'What the latest discovery found and where to look next.'],
    Findings: ['Explore', 'Review coverage gaps, investigations and the records behind them.'],
    Investigate: ['Explore', 'Trace dependencies and test a question against saved evidence.'],
    Decisions: ['Explore', 'Reopen a decision with the report pair and evidence that supported it.'],
    'SPL Library': ['Explore', 'Revisit saved searches for this connection and bring them into Chat.'],
    Discovery: ['Library', 'Collect a snapshot of this environment and follow the run through each stage.'],
    'Report Library': ['Library', 'Read the findings from one run or put two reports side by side.'],
    Summaries: ['Library', 'Open an existing summary or start from its underlying report.'],
    'Knowledge Base': ['Library', 'Choose which documents, reports and saved searches Chat can draw on.'],
    Dashboards: ['Library', 'Turn an investigation into a dashboard you can refine in Splunk.'],
    Modules: ['Tools', 'Open a focused workflow with the evidence and permissions available here.'],
    Capabilities: ['Tools', 'Choose which optional tools Discovery can use.'],
    Connections: ['Workspace', 'Review the current Splunk connection and the tools it offers.'],
    'How it works': ['Tools', 'Explore synthetic data, inspect the MCP exchange and reuse the examples.'],
}
function PageHeading({name,workspaceName,synthetic,children}) {
    const [section,intro]=destinations[name]||['Modules','']
    return <header className="d4-panel-title">
        <div className="d4-label">{section} <span>/</span> {workspaceName}</div>
        <div className="d4-spread">
            <h1>{name}</h1>
            {children&&<div className="d4-toolbar">{children}</div>}
        </div>
        {intro&&<p>{synthetic&&name==='Discovery'?'Explore a sample dashboard or read the saved evidence.':intro}</p>}
        {synthetic&&<small className="d4-example-note">Synthetic workspace · live services are unavailable</small>}
    </header>
}

function ConversationTitle({source,compare,missing,synthetic}) {
    const scope=missing?'Source unavailable':compare?'Two saved reports':source?'One saved report':
        synthetic?'Choose a saved report':'Latest + live'
    return <div className="d4-chat-title">
        <I n="chat" size={21}/><h2 id="chat-modal-title">Chat</h2>
        <span className={missing?'d4-tag':'d4-tag d4-good'}>{scope}</span>
    </div>
}

function ConversationStart({pair,saved,synthetic,missing,children}) {
    const title=missing?'Choose an available report':pair?'What changed?':saved?'What does this report show?':
        synthetic?'Choose a saved discovery':'What do you want to investigate?'
    return <section className="d4-start">
        <div className="d4-label"><Mark/>{pair?'Compare saved discoveries':saved?'Explore this discovery report':
            synthetic?'Synthetic example':'Ask about your Splunk environment'}</div>
        <h3>{title}</h3>
        <p>{missing?'Your previous selection is unavailable on this connection. Select a source to continue.':
            pair?'Compare the two saved windows, check coverage and open either source. Live searches are off.':
            saved?'Answers cite this report alone. Choose a second run to compare, or change the source to check live data.':
            synthetic?'Select a report to work with the example data. Live tools are off.':
            'Start with a question about Splunk. Use a saved report for a historical answer or keep live tools available to check a finding.'}</p>
        {!missing&&<div className="d4-starters">{children}</div>}
    </section>
}

function ThemeChoice({value,label,selected,onPick}) {
    return <button type="button" data-testid={'settings-theme-option-'+value} aria-pressed={selected}
        className={'d4-swatch d4-swatch-'+value} onClick={()=>onPick(value)}>
        <span className="d4-swatch-demo" aria-hidden="true"><i/><i/><i/></span>
        <span>{label}{selected&&<I n="tick" size={16}/>}</span>
    </button>
}

function PreferencesMenu({tabs,active,select}) {
    const icons={connections:'sliders',users:'grid',access:'lock',appearance:'spark',troubleshoot:'scan',packages:'cube'}
    return <nav className="d4-preferences" aria-label="Settings sections">
        {tabs.map(tab=><button key={tab.id} type="button" data-testid={'settings-tab-'+tab.id}
            aria-pressed={active===tab.id} onClick={()=>select(tab.id)}><I n={icons[tab.id]}/>{tab.label}</button>)}
    </nav>
}


// Read only the selected branch. Every label retains a route back to the exact stored field.
const fieldTitle=key=>key.replaceAll('_',' ').trim().replace(/^./,s=>s.toUpperCase())||'Unnamed field'
const nested=value=>value!==null&&typeof value==='object'
const valueLabel=value=>nested(value)
    ? countFields(Array.isArray(value)?value.length:Object.keys(value).length, Array.isArray(value)?'item':'field')
    : JSON.stringify(value)
const countFields=(n,unit)=>n.toLocaleString()+' '+unit+(n===1?'':'s')

function ReportSections({value,initial=[],brief}) {
    const [raw,setRaw]=useState(false)
    const [query,setQuery]=useState('')
    const [path,visit]=useState(()=>initial.every((k,i)=>Object.hasOwn(
        initial.slice(0,i).reduce((v,p)=>v?.[p],value)||{},k)) ? initial : [])
    useEffect(()=>{
        if(initial.length) document.getElementById('d4-field-title')?.focus()
    },[])
    // Keep each branch's place while drilling down or checking the full source.
    const [positions,setPositions]=useState({})
    const keys=React.useMemo(()=>nested(value)&&!Array.isArray(value)?Object.keys(value):[],[value])
    if(!keys.length) return <div className="d4-record"><pre>{JSON.stringify(value,null,2)}</pre></div>
    const matches=keys.filter(k=>(k+' '+fieldTitle(k)).toLowerCase().includes(query.trim().toLowerCase()))
    const current=matches.includes(path[0])?path:matches.length?[matches[0]]:[]
    const focus=next=>{
        visit(next)
        requestAnimationFrame(()=>document.getElementById('d4-field-title')?.focus())
    }
    const branch=JSON.stringify(current)
    return <section className="d4-record" aria-label="Saved report content">
        {brief?.length>0 && <section className="d4-evidence-brief" aria-label="Evidence brief">
            <div className="d4-label">Evidence brief · computed from this file</div>
            {brief.map(row=><article key={row.title}>
                <strong>{row.title}</strong>
                <div><p>{row.text}</p>
                    <div className="d4-inline">{row.paths.map(path=><button key={path.join('.')} type="button" className="d4-link"
                        onClick={()=>{setQuery('');setRaw(false);focus(path)}}>
                        {fieldTitle(path.at(-1))} <I n="right" size={13}/>
                    </button>)}</div>
                </div>
            </article>)}
        </section>}
        <div className="d4-spread">
            <h3>{raw?'Full JSON':'Report sections'}</h3>
            <button type="button" className="d4-link" onClick={()=>setRaw(!raw)}>
                <I n={raw?'layers':'braces'} size={17}/>{raw?'Browse sections':'View full JSON'}
            </button>
        </div>
        {raw?<pre>{JSON.stringify(value,null,2)}</pre>:<div className="d4-reader">
            <nav className="d4-sections" aria-label="Report sections">
                <input type="search" aria-label="Filter section names" placeholder="Filter section names"
                    value={query} onChange={e=>setQuery(e.target.value)}/>
                <small role="status">{matches.length} of {keys.length} sections</small>
                <div>{matches.map(key=><div key={key} className="d4-record-section">
                    <button type="button" aria-current={current[0]===key?'true':undefined} title={key} onClick={()=>focus([key])}>
                        <span>{fieldTitle(key)}</span><I n="right" size={15}/>
                    </button>
                </div>)}</div>
            </nav>
            {current.length?<FieldReader key={branch} path={current} go={focus} position={positions[branch]}
                onPosition={next=>setPositions(old=>({...old,[branch]:next}))}
                value={current.reduce((data,key)=>data[key],value)}/>:
                <p>No section names match. Clear the filter or search the full JSON.</p>}
        </div>}
    </section>
}

function FieldReader({path,go,value,position,onPosition}) {
    const {page=0,term=''}=position||{}
    const turn=n=>onPosition({page:n,term})
    const [raw,showRaw]=useState(false)
    const array=Array.isArray(value)
    const fields=React.useMemo(()=>nested(value)?Object.keys(value):[],[value])
    const needle=term.trim().toLowerCase()
    const itemName=v=>array&&nested(v)?[v.title,v.name,v.app,v.index].find(t=>typeof t==='string'&&t.length>0):null
    const matches=needle?fields.filter(k=>[k,array?'Item '+(Number(k)+1):fieldTitle(k),nested(value[k])?(itemName(value[k])||''):String(value[k])]
        .some(t=>t.toLowerCase().includes(needle))):fields
    const start=10*page, end=Math.min(matches.length,start+10)
    const name=path.at(-1)
    const pointer='/'+path.map(k=>k.replaceAll('~','~0').replaceAll('/','~1')).join('/')
    return <article className="d4-report-fields">
        {path.length>1&&<div className="d4-crumbs">
            {path.slice(0,-1).map((k,i)=><button type="button" key={i} onClick={()=>go(path.slice(0,i+1))}>
                {fieldTitle(k)} <I n="right" size={14}/></button>)}
        </div>}
        <div className="d4-spread">
            <h3 id="d4-field-title" tabIndex={-1}>{fieldTitle(name)}</h3>
            <button className="d4-link" aria-pressed={raw} onClick={()=>showRaw(!raw)}><I n="braces" size={16}/>{raw?'Read fields':'Section JSON'}</button>
        </div>
        <code className="d4-pointer">{pointer}</code>
        {raw||!nested(value)?<pre>{JSON.stringify(value,null,2)}</pre>:!fields.length?
            <p className="d4-hint">This {array?'list':'object'} is empty in the saved report. No activity conclusion follows from this alone.</p>:<>
            {fields.length>10&&<input type="search" placeholder="Filter these fields or values" aria-label="Filter these fields or values"
                value={term} onChange={e=>onPosition({term:e.target.value,page:0})}/>}
            <dl>{matches.slice(start,end).map(k=>{
                const v=value[k]
                const label=array?'Item '+(Number(k)+1):fieldTitle(k)
                const preview=itemName(v)
                return <div key={k}><dt>{label}<small>{array?'['+k+']':k}</small></dt>
                    <dd>{nested(v)?<button type="button" className="d4-link" aria-label={'Open '+label+(preview?' · '+preview:'')} onClick={()=>go([...path,k])}>
                        {preview&&<span>{preview}</span>} {valueLabel(v)} <I n="right" size={16}/>
                    </button>:<span>{valueLabel(v)}</span>}</dd>
                </div>
            })}</dl>
            <div className="d4-spread d4-pager"><small role="status">{matches.length?
                (start+1)+'–'+end+' of '+countFields(matches.length,array?'item':'field'):'No matches at this level'}</small>
                {matches.length>10&&<div className="d4-inline">
                    <button className="d4-button" disabled={!page} onClick={()=>turn(page-1)}>Previous</button>
                    <button className="d4-button" disabled={end>=matches.length} onClick={()=>turn(page+1)}>Next</button>
                </div>}
            </div>
        </>}
    </article>
}
