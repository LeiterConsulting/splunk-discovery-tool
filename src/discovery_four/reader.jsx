// The navigator owns presentation only. Opening a file always goes through the
// application's scoped report handler. Its badges describe inspection, never truth.
function SourceQuestions({files,open,display,opened,current,pending,filter=''}) {
    const {questions,more}=readerQuestions(files)
    const [all,showAll]=useState(false)
    const [expanded,expand]=useState(false)
    const matchingExtra=!!filter && more.some(r=>r.name.toLowerCase().includes(filter))
    const extraSelected=more.some(r=>r.name===(pending||current))
    useEffect(()=>{if(extraSelected||matchingExtra) expand(true)},[extraSelected,matchingExtra])
    const seen=r=>opened?.get(readerRevision(r))
    const inspected=files.filter(seen).length
    const rows=list=><div className="d4-products">{list.map(r=>{
        const status=seen(r)
        const active=current===r.name
        return <button key={r.name} type="button" data-testid="discovery-report-row"
            data-file={r.name} title={r.name} aria-current={active?'true':undefined}
            onClick={()=>open(r.name)}>
            <strong>{display(r.name)}</strong>
            {(all||filter)&&<span className="d4-source-name">{r.name}</span>}
            <span className="d4-file-meta">{r.name.split('.').pop().toUpperCase()}
                {pending===r.name?' · Opening…':active?' · Reading':status?' · Opened':''}
                {status?.gaps>0&&<b> · {status.gaps} {status.gaps===1?'limit':'limits'}</b>}</span>
        </button>
    })}</div>
    return <section className="d4-source-questions" data-testid="source-questions" aria-label="Evidence sources">
        <div className="d4-spread">
            <small role="status">{inspected} of {files.length} opened</small>
            <button type="button" className="d4-link" onClick={()=>showAll(!all)}>{all?'Group by question':'All files'}</button>
        </div>
        {all ? rows(files) : <>
            <small>Suggested by filename · Check the scope inside each source.</small>
            {questions.map(q=><section className="d4-question" key={q.id}>
                <h4>{q.title}</h4>
                <small>{q.hint}</small>
                {rows(q.files)}
            </section>)}
            {more.length>0&&<details open={expanded} onToggle={e=>expand(e.currentTarget.open)}>
                <summary>More sources · {more.length}</summary>
                <small>Check a separate claim, another scope or a conflicting account.</small>
                {rows(more)}
            </details>}
        </>}
    </section>
}

function SourceRail({group,opened,display,open,current,pending}) {
    const ref=useRef(null)
    const [expanded,expand]=useState(false)
    useEffect(()=>{
        const box=ref.current
        const active=box?.querySelector('[aria-current=true]')
        if(!active||!box.clientHeight) return
        const {top,bottom}=active.getBoundingClientRect()
        const bounds=box.getBoundingClientRect()
        if(top<bounds.top||bottom>bounds.bottom) box.scrollTop+=top-bounds.top-30
    },[current,expanded])
    return <aside className="d4-source-rail" aria-label="Sources for this run" ref={ref}>
        <button type="button" className="d4-source-toggle" aria-expanded={expanded}
            onClick={()=>expand(!expanded)}>
            <I n="book" size={16}/>{expanded?'Close sources':'Review sources'} · {group.reports.length}
            <I n={expanded?'up':'down'} size={15}/>
        </button>
        <div className={expanded?'':'d4-source-compact'}>
            <div className="d4-label"><I n="book" size={15}/> Evidence reader</div>
            <h3>{group.timestamp==='other'?'Undated files · verify each run':label(group.timestamp)}</h3>
            <SourceQuestions {...{opened,display,current,pending}} open={file=>{expand(false);open(file)}} files={group.reports}/>
        </div>
    </aside>
}

function ReaderGaps({gaps}) {
    if(!gaps.length) return null
    return <section className="d4-reader-gaps" data-testid="reader-gaps" aria-label="Evidence limits">
        <h3><I n="flag" size={16}/> Limits in this file</h3>
        {gaps.map(g=><div key={g.title}><strong>{g.title}</strong> · {g.detail} <span>{g.next}</span></div>)}
    </section>
}
