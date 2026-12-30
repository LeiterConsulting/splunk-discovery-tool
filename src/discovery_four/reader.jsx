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

function QuestionCheck({question,opened,countsOnly=false}) {
    const {count,total,limited,next}=readerCheck(question,opened)
    return <div className="d4-question-check" data-testid="question-check">
        <strong>{count} of {total} opened{limited>0&&<span> · {limited} with limits</span>}</strong>
        {!countsOnly&&<> · {next||question.hint}</>}
    </div>
}

function HistoricalAttribution() {
    return <div className="d4-attribution" data-testid="historical-attribution">
        <strong>Check attribution</strong> · A matching revision shows what it contained.
        An earlier author’s source remains unknown without a citation or audit trail.
        Check the binding at the time to verify the active definition.
    </div>
}

function SourceStamp({file,cutoff}) {
    if(!file) return null
    const {scope,time,warning}=readerProvenance(file,cutoff)
    return <span className="d4-source-stamp" data-testid="source-stamp">
        <bdi>{scope}</bdi> · {time}
        {cutoff&&<b> · {warning||'Cannot compare'}</b>}
    </span>
}

function RecordCheck({files,opened,current,cutoff}) {
    const {questions}=readerQuestions(files)
    const file=files.find(f=>f.name===current)
    const q=questions.find(q=>q.files.some(f=>f.name===current))
    const history=file&&readerHistorical(file)
    return <div className="d4-record-check" data-testid="record-check">
        <SourceStamp file={file} cutoff={cutoff}/>
        {q ? <><strong>Suggested by filename · {q.title}</strong> <QuestionCheck question={q} opened={opened} countsOnly/></> :
            file&&readerGuidance(file,cutoff,readerScope(questions.map(q=>({q})))).purpose}
        {(history||['definition','context','files'].includes(q?.id))&&<HistoricalAttribution/>}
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

function CutoffControl({files,deadline,choose}) {
    const {value,brief,conflict}=deadline
    if(!brief&&!conflict&&!files.some(f=>f.observation?.start)) return null
    const change=cutoff=>choose({cutoff,basedOn:brief,marks:{}})
    const unknown=value?files.filter(f=>!readerProvenance(f,value).warning).length:0
    return <div className="d4-reader-cutoff">
        <label>Compare with cutoff (UTC)
            <input type="datetime-local" value={value} onChange={e=>change(e.target.value)}/>
        </label>
        {brief&&<button type="button" className="d4-link" onClick={()=>change(null)} disabled={value===brief}>
            Use briefing cutoff</button>}
        <small>{conflict&&<b>Briefing times disagree or are incomplete. Choose a cutoff. </b>}
            {brief&&<b>Briefing · {brief.replace('T',' ')} UTC{value===brief?' applied':''}. </b>}
            Compares observation times only. Check effective dates in the records.
            {unknown>0&&<b> Cannot compare {unknown} of {files.length} without a dated observation.</b>}
        </small>
    </div>
}

function DecisionProgress({counts}) {
    return <div className="d4-evidence-route" data-testid="decision-progress">
        <strong>Suggested questions from filenames</strong>
        <div role="status" className="d4-review-totals">
            {Object.entries({pending:'with unopened files',unrated:'unassessed',supported:'supported',gap:counts.gap===1?'gap':'gaps',disputed:'disputed'})
                .map(([key,label])=>counts[key]>0?<span key={key} data-status={key}>{counts[key]} {label}</span>:null)}
        </div>
        <small>{counts.disputed?'Explain what would resolve the conflict.':
            counts.gap?'Cite the limit and name the missing check.':
            'Opening a file does not establish support.'}</small>
    </div>
}

function ClaimAssessment({question,assessment,mark}) {
    if(!assessment) return null
    return <label className="d4-claim-mark">Your assessment
        <select data-testid="claim-assessment" aria-label={'Your assessment · '+question.title}
            value={assessment.value} onChange={e=>mark(e.target.value)}>
            <option value="">Unassessed</option>
            <option value="supported">Supported</option>
            <option value="gap">Evidence gap</option>
            <option value="disputed">Disputed</option>
        </select>
    </label>
}

function OpenedCheck({review}) {
    if(!review?.matches.length) return null
    return <div className="d4-opened-check" data-testid="opened-check" data-defer={String(review.defer)}>
        <strong>Check what you already opened</strong>
        {review.matches.map(({ref,file,line,scope,time,warning,gaps,mark})=>
            <div key={ref} data-testid="opened-match" data-name={file.name} data-ref={ref}>
                <strong>[{ref}] {file.name}</strong>
                <blockquote dir="auto">{line}</blockquote>
                <span>{scope} · {time}{warning&&' · '+warning}</span>
                {gaps>0&&<span>Limits reported · {gaps}</span>}
                {['gap','disputed'].includes(mark)&&<span>{mark==='gap'?'Marked as a gap':'Marked disputed'}</span>}
            </div>)}
        <span>Matching words can also contradict a claim. Check the source, timing and limits.</span>
    </div>
}

function ClaimPrompt({check,change,heading,display,read,cancel,cutoff}) {
    const {text,mode,lead,selected,review,context}=check
    const {scope,warning}=readerProvenance(selected,cutoff)
    const timing=!cutoff?'':!warning?'Observation date unknown. Verify the effective time.':
        warning==='After cutoff'||warning==='Spans cutoff'?
            warning+' · Look for an explicit record of the earlier state.':''
    const hint=review?.defer?'If the opened passage settles it, keep your finding. What remains uncertain?':
        mode==='claim'&&!lead&&check.outside?'No matching suggestion fits the source scope and cutoff.':
        mode==='claim'&&!lead?'No clear filename match. Check that this source can answer the question.':
        mode==='claim'&&lead?.file!==selected?
            (lead.seen?'Another filename matches an opened record · ':'Another possible filename match · ')+lead.file.name:
        'Which unresolved claim could change your decision, explanation or next step?'
    React.useLayoutEffect(()=>{
        heading.current?.focus({preventScroll:true})
        heading.current?.parentElement?.scrollIntoView({block:'nearest'})
    },[selected.name])
    return <div className="d4-claim-prompt" data-testid="claim-prompt" data-mode={mode} data-name={selected.name}
        onKeyDown={e=>{if(e.key==='Escape'&&!e.nativeEvent.isComposing){e.stopPropagation();e.preventDefault();cancel()}}}>
        <h4 ref={heading} tabIndex={-1}>Check a claim · <bdi>{display(selected.name)}</bdi></h4>
        <OpenedCheck review={review}/>
        {context.question&&<p><strong>{context.question}</strong></p>}
        {context.next&&mode==='ask'&&<p data-testid="selection-next">Your next check · {context.next}</p>}
        <p>Source · <bdi>{scope}</bdi></p>
        <p data-testid="selection-purpose" data-context-only={context.contextOnly}>{context.purpose}</p>
        {timing&&<p className="d4-selection-time">{timing}</p>}
        {context.refs&&<p>Related records already open · {context.refs}</p>}
        <p aria-live="polite">{hint}</p>
        <textarea data-testid="claim-input" rows={2} maxLength={400}
            autoComplete="off" spellCheck={false} aria-label="Unresolved claim for the next record"
            placeholder="Optional · Check a claim against opened records"
            value={text} onChange={e=>change({name:selected.name,text:e.target.value})}/>
        <div className="d4-selection-actions">
            <button type="button" data-testid="claim-open" onClick={()=>read(selected)}>Open selected record</button>
            <button type="button" data-testid="claim-clear" onClick={cancel}>Keep reviewing</button>
        </div>
        <small>This checks opened excerpts and filename suggestions. Your question stays in this view.</small>
    </div>
}

function SourceQuestions({files,open,display,opened,current,pending,review,filter='',stamp,view,update}) {
    const {questions,more}=readerQuestions(files)
    // The finder and reader rail mount separately. Only the current run shares list choices.
    const choices=view.sourceList?.stamp===stamp?view.sourceList:null
    const {all=false,expanded=true,marks={}}=choices||{}
    const deadline=readerCutoff(files,choices)
    const cutoff=deadline.value
    const {items,counts}=readerProgress(questions,opened,cutoff,marks)
    const choose=patch=>update(v=>{
        const selected=v.sourceList?.stamp===stamp?v.sourceList:{stamp}
        const draft=v.handoffs?.[stamp]
        const refresh=draft&&('cutoff' in patch||patch.marks)
        const reset=refresh&&draft.cutoff!=null&&'cutoff' in patch
        const handoffs=refresh?{...v.handoffs,[stamp]:{...draft,reviewed:null,
            invalidated:reset||draft.invalidated}}:v.handoffs
        return {...v,handoffs,sourceList:{...selected,...patch}}
    })
    const matchingExtra=!!filter && more.some(r=>r.name.toLowerCase().includes(filter))
    const extraSelected=more.some(r=>r.name===(pending||current))
    useEffect(()=>{
        if(extraSelected||matchingExtra) {
            if(!expanded) choose({expanded:true})
        } else if(view.sourceList&&!choices) choose({expanded:true})
    },[stamp,extraSelected,matchingExtra])
    const original=files.find(r=>/^v2_intelligence_blueprint_/.test(r.name))
    const summary=files.find(r=>/^v2_ai_summary_/.test(r.name))
    const paired=original&&summary&&[original,summary]
    const seen=r=>opened?.get(readerRevision(r))
    const inspected=files.filter(seen).length
    const additional=new Set(more)
    // A pending question never enters a draft, request, URL or shared store.
    // Discard a prepared choice if evidence changes beneath it.
    const heading=useRef(null)
    const trigger=useRef(null)
    const [intent,change]=useState({})
    const canCheck=stamp!=='other'&&more.length>0
    const scope=canCheck?JSON.stringify([stamp,cutoff,filter,files.map(f=>[readerRevision(f),!!seen(f)])]):''
    const sources=readerReferences(files,opened,items)
    const reference=readerScope(items)
    const check=readerClaimCheck(intent.scope===scope?intent:{},more,opened,cutoff,sources,items,view.handoffs?.[stamp],reference)
    const prepare=patch=>change({...patch,scope})
    useEffect(()=>{change({})},[scope])
    const cancel=()=>{
        change({})
        if(trigger.current?.isConnected) trigger.current.focus()
    }
    const read=r=>{change({});open(r.name)}
    const select=(r,button)=>{
        trigger.current=button
        if(!expanded) choose({expanded:true})
        if(check.selected===r) heading.current?.focus()
        else prepare({name:r.name})
    }
    const rows=list=><div className="d4-products">
        {list.map(r=>{
        const status=seen(r)
        const active=current===r.name
        const guidance=additional.has(r)&&readerGuidance(r,cutoff,reference)
        const offerCheck=canCheck&&additional.has(r)&&!status
        return <React.Fragment key={r.name}>
        <div className="d4-file">
        <button type="button" data-testid="discovery-report-row"
            data-file={r.name} title={r.name} aria-current={active?'true':undefined}
            data-check={check.selected===r?'selected':check.lead?.file===r?'match':undefined}
            onClick={()=>read(r)}>
            <span className="d4-file-heading">
                <strong>{display(r.name)}</strong>
                <span className="d4-file-meta">{r.name.split('.').pop().toUpperCase()}
                    {pending===r.name?' · Opening…':active?' · Reading':status?' · Opened':''}
                    {status?.gaps>0&&<b> · {status.gaps} {status.gaps===1?'limit':'limits'}</b>}</span>
            </span>
            {check.lead?.file===r&&<small>Filename match · {status?'already opened':'check the scope'}</small>}
            <SourceStamp file={r} cutoff={cutoff}/>
            {guidance&&<span className="d4-file-purpose" data-testid="source-purpose" data-context-only={!guidance.eligible}>{guidance.purpose}</span>}
            {(all||filter)&&<span className="d4-source-name">{r.name}</span>}
        </button>
        {offerCheck&&<button type="button" data-testid="claim-check" data-name={r.name}
            aria-label={'Check a claim · '+display(r.name)} aria-expanded={check.selected===r}
            onClick={e=>select(r,e.currentTarget)}>Check a claim</button>}
        </div>
        {check.selected===r&&<ClaimPrompt change={prepare} {...{check,heading,display,read,cancel,cutoff}}/>}
        </React.Fragment>
    })}</div>
    return <section className="d4-source-questions" data-testid="source-questions" aria-label="Evidence sources">
        <div className="d4-spread">
            <small role="status">{inspected} of {files.length} opened</small>
            <button type="button" className="d4-link" onClick={()=>{change({});choose({all:!all})}}>{all?'Group by question':'All files'}</button>
        </div>
        <CutoffControl {...{files,deadline,choose}}/>
        {stamp!=='other'&&<ReaderHandoff {...{sources,opened,items,more,cutoff,stamp,view,update,open,pending}}/>}
        {review && !current && <HistoryNotice {...{files,opened,display}}/>}
        {all ? rows(files) : <>
            <DecisionProgress counts={counts}/>
            {review && paired && readerBundle(paired) &&
                <button type="button" className="d4-pair-action" onClick={()=>review({files:paired,
                    title:'Does the summary match the findings?',hint:'Compare claims with measurements from the same run. Check units, definitions and coverage.'})}>
                    <I n="layers" size={15}/> Compare findings and summary · 2 files
                </button>}
            {items.map(({q,assessment})=><section className="d4-question" key={q.id}>
                <div className="d4-spread">
                    <h4>{q.title}</h4>
                    {review && readerBundle(q.files) &&
                        <button type="button" data-testid="read-question" className="d4-pair-action"
                            aria-label={'Read '+q.files.length+' sources together · '+q.title} onClick={()=>review(q)}>
                            <I n="layers" size={15}/> Read together · {q.files.length} files
                        </button>}
                </div>
                <QuestionCheck question={q} opened={opened}/>
                {rows(q.files)}
                <ClaimAssessment question={q} assessment={assessment}
                    mark={value=>choose({marks:{...marks,[q.id]:{key:assessment.key,value}}})}/>
            </section>)}
            {more.length>0&&<details open={expanded} onToggle={e=>{
                const open=e.currentTarget.open
                if(open!==expanded) {
                    if(!open) change({})
                    choose({expanded:open})
                }
            }}>
                <summary>Other files · {more.length}</summary>
                {rows(more)}
            </details>}
        </>}
    </section>
}

function SourceRail({group,opened,display,open,current,pending,review,view,update}) {
    const ref=useRef(null)
    const [expanded,expand]=useState(false)
    React.useLayoutEffect(()=>{
        const box=ref.current
        if(box?.contains(document.activeElement)&&document.activeElement.closest('.d4-handoff,.d4-claim-prompt')) return
        const active=box?.querySelector('[aria-current=true]')
        if(!active||!active.offsetHeight) return
        // Keep the active row in view without moving past adjacent files.
        const {top,bottom}=active.getBoundingClientRect()
        const bounds=box.getBoundingClientRect()
        if(top<bounds.top||active.offsetHeight>box.clientHeight) box.scrollTop+=top-bounds.top-10
        else if(bottom>bounds.bottom) box.scrollTop+=bottom-bounds.bottom+10
    },[current,expanded,opened])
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

function DefinitionCoverage({coverage,citation}) {
    const {heading,facts,review}=coverage
    return <section className="d4-definition-coverage" data-testid="definition-coverage">
        <strong>{citation&&'['+citation+'] · '}{heading}</strong>
        <dl>{facts.map(([label,value])=><React.Fragment key={label}>
            <dt>{label}</dt><dd>{value}</dd>
        </React.Fragment>)}</dl>
        {citation&&<small>{review}</small>}
    </section>
}

function ReaderGaps({gaps,file}) {
    if(!gaps.length) return null
    return <section className="d4-reader-gaps" data-testid="reader-gaps" aria-label="Evidence limits">
        <h3><I n="flag" size={16}/> Limits in this file</h3>
        <bdi className="d4-limit-file">{file}</bdi>
        {gaps.map(g=><div key={g.title}><strong>{g.title}</strong> · {g.detail}
            {g.coverage&&<DefinitionCoverage coverage={g.coverage}/>} <span>{g.next}</span></div>)}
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
    const firstRead=question.files.find(f=>checked.has(readerRevision(f)))
    const explainOnce=['definition','context','files'].includes(question.id)&&
        !question.files.some(f=>readerHistorical(f)&&checked.has(readerRevision(f)))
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
                        {(readerHistorical(file)||(explainOnce&&file===firstRead))&&<HistoricalAttribution/>}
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
