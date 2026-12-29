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
        {cutoff&&<b> · {warning||'Cannot compare'}</b>}
    </span>
}

function RecordCheck({files,opened,current,cutoff}) {
    const {questions}=readerQuestions(files)
    const q=questions.find(q=>q.files.some(f=>f.name===current))
    return <div className="d4-record-check" data-testid="record-check">
        <SourceStamp file={files.find(f=>f.name===current)} cutoff={cutoff}/>
        {q ? <><strong>{q.title}</strong><QuestionCheck question={q} opened={opened}/></> :
            <>Corroboration · {readerPurpose({name:current})}</>}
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
            Labels observation times only. All files stay available. Check the effective date inside historical records.
            {unknown>0&&<b> Cannot compare {unknown} of {files.length} without a dated observation.</b>}
        </small>
    </div>
}

function DecisionProgress({counts}) {
    return <div className="d4-evidence-route" data-testid="decision-progress">
        <strong>Decision evidence</strong>
        <div role="status" className="d4-review-totals">
            {Object.entries({pending:'to inspect',unrated:'to assess',supported:'supported',gap:'gaps',disputed:'disputed'})
                .map(([key,label])=>counts[key]>0?<span key={key} data-status={key}>{counts[key]} {label}</span>:null)}
        </div>
        <small>{counts.disputed?'Resolve the conflict or explain what would distinguish the accounts.':
            counts.gap?'A documented gap can justify a hold. Cite the limit and name the missing check.':
            counts.pending?'Check the claims your action depends on. Suggestions come from filenames.':
            'Can the next shift verify the action, challenge the explanation and identify what remains unknown?'}</small>
        <small>Opening records tracks inspection only. Your assessments stay in this view and reset with a new run or cutoff.</small>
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

function ClaimPrompt({check,change,input,display,read,unread}) {
    const {text,mode,lead,selected,review}=check
    const ready=mode!=='ask'
    const hint=!unread?'All additional records have been opened. You can revisit them directly.':
        mode==='context'?'Choose one record for context. Check its scope before citing it.':
        mode==='ask'?'Name a fact that could change the action or challenge the explanation. If the evidence already answers it, review your finding.':
        review?.defer?'Can you cite the passage above? Open another record only for a remaining gap.':
        !lead?'No clear filename match. Choose a record only if it can test this claim.':
        lead.seen?'Already opened · '+lead.file.name+'. Check what it established before opening more.':
        'Possible match by filename · '+lead.file.name+'. Verify the scope and time.'
    return <div className="d4-claim-prompt" data-testid="claim-prompt" data-mode={mode} data-name={selected?.name||''}>
        <h4>{unread?'Which claim is still unresolved?':'Additional records'}</h4>
        <OpenedCheck review={review}/>
        <p aria-live="polite">{hint}</p>
        {unread&&<>
            {selected&&<bdi>{display(selected.name)}</bdi>}
            <textarea data-testid="claim-input" rows={2} maxLength={400} ref={input}
                autoComplete="off" spellCheck={false} aria-label="Unresolved claim for the next record"
                placeholder="What would this record confirm or rule out?"
                value={text} onChange={e=>change({name:selected?.name,text:e.target.value})}/>
            <div>
                {ready&&selected&&<button type="button" data-testid="claim-open"
                    onClick={()=>read(selected)}>Open selected record</button>}
                <button type="button" data-testid="claim-context" aria-pressed={mode==='context'}
                    onClick={()=>change({name:selected?.name,context:true})}>Browse one for context</button>
                {(selected||text||ready)&&<button type="button" data-testid="claim-clear" onClick={()=>change({})}>Clear</button>}
            </div>
            <small>Private to this view · Clears after one read. Your handoff stays separate.</small>
        </>}
    </div>
}

function SourceQuestions({files,open,display,opened,current,pending,review,filter='',stamp,view,update}) {
    const {questions,more}=readerQuestions(files)
    // The finder and reader rail mount separately. Only the current run shares list choices.
    const choices=view.sourceList?.stamp===stamp?view.sourceList:null
    const {all=false,expanded=false,marks={}}=choices||{}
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
        } else if(view.sourceList&&!choices) choose({expanded:false})
    },[stamp,extraSelected,matchingExtra])
    const original=files.find(r=>/^v2_intelligence_blueprint_/.test(r.name))
    const summary=files.find(r=>/^v2_ai_summary_/.test(r.name))
    const paired=original&&summary&&[original,summary]
    const seen=r=>opened?.get(readerRevision(r))
    const inspected=files.filter(seen).length
    const additional=new Set(more)
    // A pending question never enters a draft, request, URL or shared store.
    // Discard a prepared choice if evidence changes beneath it.
    const input=useRef(null)
    const [intent,change]=useState({})
    const canCheck=stamp!=='other'&&more.length>0
    const scope=canCheck?JSON.stringify([stamp,cutoff,files.map(f=>[readerRevision(f),!!seen(f)])]):''
    const sources=readerReferences(files,opened,items)
    const check=readerClaimCheck(intent.scope===scope?intent:{},more,opened,cutoff,sources)
    const prepare=patch=>change({...patch,scope})
    useEffect(()=>{change({})},[scope])
    const read=r=>{
        if(canCheck&&additional.has(r)&&!seen(r)&&check.mode==='ask'){
            prepare({name:r.name})
            input.current?.focus()
            return
        }
        change({})
        open(r.name)
    }
    const rows=list=><div className="d4-products">
        {canCheck&&(list===more||all)&&<ClaimPrompt check={check} change={prepare}
            unread={more.some(r=>!seen(r))} {...{input,display,read}}/>}
        {list.map(r=>{
        const status=seen(r)
        const active=current===r.name
        return <button key={r.name} type="button" data-testid="discovery-report-row"
            data-file={r.name} title={r.name} aria-current={active?'true':undefined}
            data-check={check.selected===r?'selected':check.lead?.file===r?'match':undefined}
            onClick={()=>read(r)}>
            <strong>{display(r.name)}</strong>
            {check.lead?.file===r&&<small>Filename match · {status?'already opened':'check the scope'}</small>}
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
                <h4>{q.title}</h4>
                <QuestionCheck question={q} opened={opened}/>
                {review && readerBundle(q.files) &&
                    <button type="button" data-testid="read-question" className="d4-pair-action"
                        aria-label={'Read '+q.files.length+' sources together · '+q.title} onClick={()=>review(q)}>
                        <I n="layers" size={15}/> Read together · {q.files.length} files
                    </button>}
                {rows(q.files)}
                <ClaimAssessment question={q} assessment={assessment}
                    mark={value=>choose({marks:{...marks,[q.id]:{key:assessment.key,value}}})}/>
            </section>)}
            {more.length>0&&<details open={expanded} onToggle={e=>{
                const open=e.currentTarget.open
                if(open!==expanded) choose({expanded:open})
            }}>
                <summary>More sources for other claims · {more.length}
                    <small>Optional corroboration · Test a claim or browse for context</small>
                </summary>
                {rows(more)}
            </details>}
        </>}
    </section>
}

function SourceRail({group,opened,display,open,current,pending,review,view,update}) {
    const ref=useRef(null)
    const [expanded,expand]=useState(false)
    const prompt=group.timestamp!=='other'&&!pending&&!view.handoffs?.[group.timestamp]?.finding?.trim()&&
        readerQuestions(group.reports).questions.every(q=>q.files.every(f=>opened?.has(readerRevision(f))))
    useEffect(()=>{
        const box=ref.current
        if(box?.contains(document.activeElement)&&document.activeElement.closest('.d4-handoff')) return
        const active=(prompt&&box?.querySelector('[data-testid=initial-finding]'))||
            box?.querySelector('[aria-current=true]')
        if(!active||!box.clientHeight) return
        const {top,bottom}=active.getBoundingClientRect()
        const bounds=box.getBoundingClientRect()
        if(top<bounds.top||bottom>bounds.bottom) box.scrollTop+=top-bounds.top-30
    },[current,expanded,prompt])
    return <aside className="d4-source-rail" aria-label="Sources for this run" ref={ref}>
        <button type="button" className="d4-source-toggle" aria-expanded={expanded}
            onClick={()=>expand(!expanded)}>
            <I n="book" size={16}/>{expanded?'Close sources':prompt?'Draft a finding or review sources':'Review sources'} · {group.reports.length}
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
