// The navigator owns presentation only. Opening a file always goes through the
// application's scoped report handler. Its badges describe inspection, never truth.
function HistoryNotice({files,opened,display,open,current}) {
    const history=readerHistory(files,opened)
    if(!history || (current && !history.changes.some(f=>f.name===current))) return null
    if(!history.prior.length) return current ? <div role="status" className="d4-baseline">
        <strong>Check the historical baseline</strong> No earlier file is identifiable by name here. Locate the original run before attributing a change.
    </div> : null
    if(!history.unopened.length) return null
    return <div role="status" className="d4-baseline" data-testid="history-notice">
        <strong>{history.prior.length===1?'Historical baseline unopened':'Earlier files still unopened'}</strong>
        Check and cite the earlier record alongside the comparison. Verify what it actually captured.
        {history.unopened.map(file=>open ?
            <button className="d4-link" key={file.name} type="button" onClick={()=>open(file.name)}>Open {display(file.name)}</button> :
            <span key={file.name}>{display(file.name)}</span>)}
    </div>
}

function QuestionCheck({question,opened}) {
    const {count,total,limited,next}=readerCheck(question,opened)
    return <div className="d4-question-check" data-testid="question-check">
        <strong>{count} of {total} opened{limited>0&&<span> · {limited} with limits</span>}</strong>
        <div>{question.hint}</div>
        {next}
    </div>
}

function SourceStamp({file,cutoff}) {
    if(!file) return null
    const {scope,time,warning}=readerProvenance(file,cutoff)
    return <span className="d4-source-stamp" data-testid="source-stamp">
        <bdi>{scope}</bdi> · {time}
        {warning&&<b> · {warning}</b>}
    </span>
}

function RecordCheck({files,opened,current,cutoff}) {
    const {questions}=readerQuestions(files)
    const q=questions.find(q=>q.files.some(f=>f.name===current))
    return <div className="d4-record-check" data-testid="record-check">
        <SourceStamp file={files.find(f=>f.name===current)} cutoff={cutoff}/>
        {q ? <><strong>{q.title}</strong><QuestionCheck question={q} opened={opened}/></> :
            <>Corroboration · Which claim does this confirm or contradict? Compare the caller, object and time.</>}
    </div>
}

function PairNotice({pair,reports,opened,open}) {
    const baseline=readerPairBaseline(pair,reports,opened)
    if(!baseline) return null
    const {file,stamp}=baseline
    return <div role="status" className="d4-baseline" data-testid="pair-baseline">
        <strong>{file?'Earlier report unopened in this tab':'Earlier report unavailable in this library'}</strong>
        {label(stamp)} · {file?'Check the original scope, window and collection limits before citing a change.':'Check the connection and refresh the library before citing a change.'}
        {file && <button type="button" className="d4-link" onClick={()=>open(file.name)}>Inspect baseline</button>}
    </div>
}

function SourceQuestions({files,open,display,opened,current,pending,review,filter='',stamp,view,update}) {
    const {questions,more}=readerQuestions(files)
    // The finder and reader rail mount separately. Only the current run shares list choices.
    const choices=view.sourceList?.stamp===stamp?view.sourceList:null
    const {all=false,expanded=false,cutoff=''}=choices||{}
    const choose=patch=>update(v=>({...v,sourceList:{
        ...(v.sourceList?.stamp===stamp?v.sourceList:{stamp}),...patch
    }}))
    const matchingExtra=!!filter && more.some(r=>r.name.toLowerCase().includes(filter))
    const extraSelected=more.some(r=>r.name===(pending||current))
    useEffect(()=>{
        if(extraSelected||matchingExtra) {
            if(!expanded) choose({expanded:true})
        } else if(view.sourceList&&!choices) choose({expanded:false})
    },[stamp,extraSelected,matchingExtra])
    const original=files.find(r=>/^v2_intelligence_blueprint_/.test(r.name))
    const summary=files.find(r=>/^v2_ai_summary_/.test(r.name))
    const paired=original&&summary&&[original,summary]
    const seen=r=>opened?.get(readerRevision(r))
    const inspected=files.filter(seen).length
    const additional=new Set(more)
    const rows=list=><div className="d4-products">{list.map(r=>{
        const status=seen(r)
        const active=current===r.name
        return <button key={r.name} type="button" data-testid="discovery-report-row"
            data-file={r.name} title={r.name} aria-current={active?'true':undefined}
            onClick={()=>open(r.name)}>
            <strong>{display(r.name)}</strong>
            <SourceStamp file={r} cutoff={cutoff}/>
            {additional.has(r)&&<span className="d4-file-purpose">{readerPurpose(r)}</span>}
            {(all||filter)&&<span className="d4-source-name">{r.name}</span>}
            <span className="d4-file-meta">{r.name.split('.').pop().toUpperCase()}
                {pending===r.name?' · Opening…':active?' · Reading':status?' · Opened':''}
                {status?.gaps>0&&<b> · {status.gaps} {status.gaps===1?'limit':'limits'}</b>}</span>
        </button>
    })}</div>
    return <section className="d4-source-questions" data-testid="source-questions" aria-label="Evidence sources">
        <div className="d4-spread">
            <small role="status">{inspected} of {files.length} opened</small>
            <button type="button" className="d4-link" onClick={()=>choose({all:!all})}>{all?'Group by question':'All files'}</button>
        </div>
        {files.some(f=>f.observation?.start)&&<label className="d4-reader-cutoff">
            Compare with cutoff (UTC)
            <input type="datetime-local" value={cutoff} onChange={e=>choose({cutoff:e.target.value})}/>
            {cutoff&&<small>Only dated records are compared. All files remain available.</small>}
        </label>}
        {review && !current && <HistoryNotice {...{files,opened,display}}/>}
        {all ? rows(files) : <>
            <div className="d4-evidence-route">
                <strong>Decision evidence</strong>
                <small>Check the facts your decision depends on. A documented gap and a way to resolve it can justify a hold.</small>
                <small>Suggestions use filenames. Opening a file records inspection only.</small>
            </div>
            {review && paired && readerBundle(paired) &&
                <button type="button" className="d4-pair-action" onClick={()=>review({files:paired,
                    title:'Does the summary match the findings?',hint:'Compare claims with measurements from the same run. Check units, definitions and coverage.'})}>
                    <I n="layers" size={15}/> Compare findings and summary · 2 files
                </button>}
            {questions.map(q=><section className="d4-question" key={q.id}>
                <h4>{q.title}</h4>
                <QuestionCheck question={q} opened={opened}/>
                {review && readerBundle(q.files) &&
                    <button type="button" data-testid="read-question" className="d4-pair-action"
                        aria-label={'Read '+q.files.length+' sources together · '+q.title} onClick={()=>review(q)}>
                        <I n="layers" size={15}/> Read together · {q.files.length} files
                    </button>}
                {rows(q.files)}
            </section>)}
            {more.length>0&&<details open={expanded} onToggle={e=>{
                const open=e.currentTarget.open
                if(open!==expanded) choose({expanded:open})
            }}>
                <summary>More sources for other claims · {more.length}
                    <small>Optional corroboration · Check a specific contradiction or missing fact that could change your decision.</small>
                </summary>
                <small>Suggested uses are based on filenames. Check the record before citing it.</small>
                {rows(more)}
            </details>}
        </>}
    </section>
}

function SourceRail({group,opened,display,open,current,pending,review,view,update}) {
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
            <SourceQuestions stamp={group.timestamp} {...{opened,display,current,pending,view,update}} review={group.timestamp==='other'?null:
                q=>{expand(false);review(q)}} open={file=>{expand(false);open(file)}} files={group.reports}/>
        </div>
    </aside>
}

function ReaderGaps({gaps,file}) {
    if(!gaps.length) return null
    return <section className="d4-reader-gaps" data-testid="reader-gaps" aria-label="Evidence limits">
        <h3><I n="flag" size={16}/> Limits in this file</h3>
        <bdi className="d4-limit-file">{file}</bdi>
        {gaps.map(g=><div key={g.title}><strong>{g.title}</strong> · {g.detail} <span>{g.next}</span></div>)}
    </section>
}

// A group is an explicit request for each named source. Keep failed reads
// visible alongside successes. No automatic retry, saved bodies or inferred verdict.
function QuestionReview({question,display,open,back,cutoff}) {
    const heading=useRef(null)
    const checked=new Map()
    question.results.forEach((item,i)=>{
        if(!item.failed) checked.set(readerRevision(question.files[i]),{gaps:item.gaps.length})
    })
    useEffect(()=>{heading.current?.focus()},[question.title])
    return <section aria-label="Read together" className="d4-together d4-card d4-section">
        <button type="button" className="d4-link" onClick={back}><I n="left" size={16}/> All saved runs</button>
        <h2 ref={heading} tabIndex={-1}>{question.title}</h2>
        <QuestionCheck question={question} opened={checked}/>
        {question.files.map((file,i)=>{
            const item=question.results[i]
            return <article data-testid="question-record" data-file={file.name} key={file.name}>
                <div className="d4-spread">
                    <h3>{display(file.name)}</h3>
                    <button className="d4-link" type="button" onClick={()=>open(file.name)}>
                        {item?.failed?'Retry separately':'Open separately'} <I n="right" size={14}/>
                    </button>
                </div>
                <small>{file.name}</small>
                <SourceStamp file={file} cutoff={cutoff}/>
                {!item ? <p role="status">Opening source…</p> : item.failed ?
                    <p className="d4-reader-gaps" role="alert">Source unavailable. Check the file and access before relying on this comparison. <bdi className="d4-limit-file">{file.name}</bdi></p> :
                    <>
                        <ReaderGaps gaps={item.gaps} file={file.name}/>
                        {item.body.type==='json'?
                            <QuestionJson body={item.body}/>:
                            <pre>{item.body.content}</pre>}
                    </>}
            </article>
        })}
    </section>
}

function QuestionJson({body}) {
    const summary=body.content?.ai_summary
    const brief=Array.isArray(body.evidence_brief)?body.evidence_brief.filter(r=>typeof r?.text==='string'):[]
    const complete=<pre>{JSON.stringify(body.content,null,2)}</pre>
    if(!brief.length && typeof summary!=='string') return complete
    return <>
        {brief.map((r,i)=><p key={i}><strong>{typeof r.title==='string'?r.title:'Finding'}</strong> · {r.text}</p>)}
        {typeof summary==='string'&&<pre>{summary}</pre>}
        <details><summary>Complete JSON</summary>{complete}</details>
    </>
}
