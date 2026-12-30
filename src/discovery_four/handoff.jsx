function ReaderFollowups({inquiry,cutoff,open,stale,ready}) {
    const {lead,unresolved,checking,review}=inquiry
    return <div className="d4-followups" data-testid="reader-followups">
        {stale&&<strong role="status">Evidence changed. Check your finding and review again.</strong>}
        {!ready&&unresolved.map(q=><div key={q.id}><b>Unresolved · {q.title}</b></div>)}
        <OpenedCheck review={review}/>
        {review?.defer?<small>Cite the record if it resolves your claim. Otherwise refine Next check.</small>:lead?<div>
            <strong>{review?.matches.length?'If a gap remains':checking?'Your next check':'Possible check'} · {lead.seen?'already opened':'filename match'}</strong>
            <p>{lead.hint}</p>
            {lead.seen?<small><bdi>{lead.file.name}</bdi> · Cite what it establishes or describe what is still unknown.</small>:
                <button type="button" data-testid="followup-read" data-name={lead.file.name}
                    onClick={()=>open(lead.file.name)}>
                    <span>Open <bdi>{lead.file.name}</bdi></span>
                    <SourceStamp file={lead.file} cutoff={cutoff}/>
                </button>}
        </div>:inquiry.outside?
            <small>No matching suggestion fits the source scope and cutoff. All files remain available.</small>:
            checking||unresolved.length?
            <small>No clear filename match. Name the evidence you still need. All files remain available.</small>:
            <small>Use Next check to look for a source.</small>}
    </div>
}

function ScopePrompts({prompts}) {
    return prompts.map(prompt=><p className="d4-attribution" data-testid="scope-prompt" key={prompt}>{prompt}</p>)
}

function EvidenceCheckpoint({section,roles,sources,assessments,cutoff,focus,records,draft,opened,items}) {
    const checks=readerAttributionChecks(draft,{sources,opened,cutoff,scope:readerScope(items)})
    const rows=[
        ['decision','Decision-critical evidence','finding','Could someone act on the finding alone? Include the reason and any missing evidence that blocks action.'],
        ['unknown','Still unknown','unknown',roles.unknown.size?'Check each limit against the scope of the cited record.':'Have you separated what you observed from what remains uncertain?'],
        ['detail','Supporting detail','detail',roles.detail.size?'Would the decision stand without this context?':'Optional. Leave out context that adds nothing to the handoff.'],
        ['next','Next check','next','Can you get a usable record? Say what to compare if you find it and what stays open otherwise.']
    ]
    return <section className="d4-checkpoint" data-testid="evidence-checkpoint" aria-label="Evidence review" ref={section} tabIndex={-1}>
        <strong>Evidence review</strong>
        {!!checks.length&&<div data-testid="attribution-review">
            <strong>Check the wording</strong>
            <small>Select a phrase to review a possible assumption. You decide whether to edit it.</small>
            {checks.map(({field,start,phrase,prompt,lines})=><div className="d4-attribution" key={prompt}>
                <strong>{{finding:'Finding',detail:'Supporting detail',unknown:'Still unknown',next:'Next check'}[field]}</strong>{' '}
                <button type="button" className="d4-link" onClick={()=>focus(field,start,phrase.length)}>
                    Review “<bdi>{phrase}</bdi>”
                </button> · {prompt}
                {lines?.map(({ref,line,scope,time})=><blockquote key={ref} data-testid="attribution-source">
                    <small>Compare with [{ref}] · <bdi>{scope}</bdi> · {time}</small>
                    <bdi>{line}</bdi>
                </blockquote>)}
            </div>)}
        </div>}
        <ScopePrompts prompts={readerScopePrompts(records)}/>
        {assessments.length>0&&<div className="d4-question-assessments" data-testid="question-assessments">
            <strong>Your question assessments</strong>
            {assessments.map(({id,title,value})=><div key={id}>
                {title} <b data-status={value}>{readerAssessmentLabels[value]}</b>
            </div>)}
        </div>}
        {[...new Set(Object.values(roles).flatMap(ids=>[...ids]))].map(id=>{
            const {coverage}=sources.get(id)
            return coverage&&<DefinitionCoverage key={id} coverage={coverage} citation={id}/>
        })}
        {rows.map(([role,title,field,hint])=><div className="d4-checkpoint-row" key={role} data-testid={'checkpoint-'+role}>
            <b>{title}</b>
            <button type="button" className="d4-link" data-testid={'checkpoint-edit-'+role}
                aria-label={'Edit '+title.toLowerCase()} onClick={()=>focus(field)}>Edit</button>
            {!!roles[role].size&&<div>{[...roles[role]].map(id=>{
                const {file,gaps}=sources.get(id)
                const {warning}=readerProvenance(file,cutoff)
                const risk=[gaps>0&&'Limits',
                    cutoff&&(!warning?'Date unavailable':['After cutoff','Spans cutoff'].includes(warning)&&warning)]
                    .filter(Boolean).join(' · ')
                return <span className={risk?'d4-checkpoint-risk':''} key={id}>[{id}]{risk?' '+risk:''}</span>
            })}</div>}
            <small>{hint}</small>
        </div>)}
    </section>
}

// The same scoped evidence as the review, visible before the analyst writes.
// Do not turn a collection limit into an authored conclusion or a search.
function FindingLimits({sources,items}) {
    const coverage=[...sources.values()].filter(s=>s.coverage)
    const location=items.some(({q,assessment})=>q.id==='location'&&assessment)
    const limited=[...sources.values()].filter(s=>s.gaps)
    const prompts=readerScopePrompts([...sources.values()])
    if(!limited.length&&!coverage.length&&!location&&!prompts.length) return null
    return <div className="d4-finding-limits" data-testid="finding-limits">
        <ScopePrompts prompts={prompts}/>
        {coverage.slice(0,2).map(s=><DefinitionCoverage key={s.ref} coverage={s.coverage} citation={s.ref}/>)}
        {coverage.length>2&&<small>{coverage.length-2} more records have definition coverage. Review the cited records below.</small>}
        {!coverage.length&&limited.length>0&&<small>Check the limits in {limited.slice(0,3).map(s=>'['+s.ref+']').join(', ')}{limited.length>3?' and '+(limited.length-3)+' more':''}. Which facts could these records leave unresolved?</small>}
        {location&&<small>Separate the observed path or file change from its cause. Is a working replacement verified for this caller?</small>}
    </div>
}

function ProvisionalFinding({draft,sources,cutoff,fields,edit,save,start,cite,target,setTarget,items}) {
    const {text,errors,saved,recheck,signature,firstInvalid}=readerProvisional(draft,sources,cutoff,items)
    const {finding='',decision='',unknown='',next=''}=draft
    const put=target==='detail'?'finding':target
    const commit=()=>{
        save({provisional:text?signature:null,provisionalAttempt:!text,reviewed:null,attempted:false})
        requestAnimationFrame(()=> (text?summary:fields[firstInvalid])?.current?.focus())
    }
    const summary=useRef(null)
    return <section data-testid="provisional-finding" aria-label="Provisional finding" className="d4-provisional">
        <div data-testid="provisional-prompt">
            <strong>Provisional finding</strong>
            {saved?<p role="status" ref={summary} tabIndex={-1}>{recheck?
                'Evidence changed. Does it change your finding?':'Saved in this tab · Awaiting handoff review'}</p>:
                <p>Cite what the records establish and name what could change the decision.</p>}
            {!saved&&<FindingLimits {...{sources,items}}/>}
        </div>
        {saved?<React.Fragment>
            <pre data-testid="provisional-text">{text}</pre>
            <div className="d4-selection-actions">
                <button type="button" data-testid="provisional-edit" onClick={()=>{
                    save({provisional:null})
                    requestAnimationFrame(()=>fields.finding.current?.focus())
                }}>Revise finding</button>
                <button type="button" onClick={start}>Continue to handoff</button>
            </div>
        </React.Fragment>:<React.Fragment>
            <label>Working decision
                <select ref={fields.decision} data-testid="provisional-decision" value={decision} onChange={e=>edit({decision:e.target.value})}>
                    <option value="">Choose an action</option>
                    {['Use','Exclude','Hold'].map(d=><option key={d}>{d}</option>)}
                </select>
            </label>
            <label>Finding
                <textarea data-testid="provisional-finding-input" ref={fields.finding} rows={2} value={finding}
                    placeholder="Cite the evidence for your action."
                    onFocus={()=>setTarget('finding')} onChange={e=>edit({finding:e.target.value})}/>
            </label>
            <label>Still unknown · optional
                <textarea data-testid="provisional-unknown" ref={fields.unknown} rows={1} value={unknown}
                    placeholder="Cite the limit that matters."
                    onFocus={()=>setTarget('unknown')} onChange={e=>edit({unknown:e.target.value})}/>
            </label>
            <label>Next check · optional
                <textarea data-testid="provisional-next" ref={fields.next} rows={1} value={next}
                    placeholder="What could change the action?"
                    onFocus={()=>setTarget('next')} onChange={e=>edit({next:e.target.value})}/>
            </label>
            <div className="d4-handoff-chips" aria-label="Cite opened records">
                {[...sources.values()].map(({ref,file})=>
                    <button type="button" key={ref} data-testid="provisional-cite" data-name={file.name}
                        title={file.name} aria-label={'Cite ['+ref+'] '+file.name+' in '+put}
                        onClick={()=>cite(ref,put)}>[{ref}]</button>)}
            </div>
            {draft.provisionalAttempt&&errors.length>0&&<div data-testid="provisional-errors" className="d4-handoff-alert" role="alert">
                {errors.map(error=><div key={error}>{error}</div>)}
            </div>}
            <button type="button" data-testid="provisional-save" className="d4-pair-action" onClick={commit}>Save provisional finding</button>
            <small>Optional · Private to this tab. You can keep reading or revise this in your handoff.</small>
        </React.Fragment>}
    </section>
}

// Drafts live alongside the scoped reader state. Review never fetches,
// publishes or automatically decides anything on behalf of the analyst.
function ReaderHandoff({sources,opened,items,more,cutoff,stamp,view,update,open,pending}) {
    const fields={decision:useRef(null),finding:useRef(null),unknown:useRef(null),detail:useRef(null),next:useRef(null)}
    const section=useRef(null)
    const citationCaret=useRef(null)
    const [target,setTarget]=useState('finding')
    const focus=(name,start,length)=>{
        const input=fields[name]?.current
        input?.focus()
        if(start!=null) input?.setSelectionRange(start,start+length)
    }
    const draft=view.handoffs?.[stamp]||{}
    const {expanded=false,decision='',finding='',unknown='',detail='',next=''}=draft
    const {text,records,roles,assessments,errors,signature,changed,pins,firstInvalid}=readerHandoff(draft,sources,cutoff,{items})
    const ready=!!text&&draft.reviewed===signature
    const inquiry=readerInquiry(items,more,opened,draft,cutoff,sources)
    const stale=!!draft.reviewed&&!ready
    const canDraft=!expanded&&sources.size>0&&!changed&&!stale&&!ready
    const provisionalOpen=canDraft&&!!draft.provisionalOpen
    const showChecks=!changed&&(stale||inquiry.checking||inquiry.unresolved.length>0)
    const save=patch=>update(v=>({...v,handoffs:{...v.handoffs,[stamp]:{...v.handoffs?.[stamp],...patch}}}))
    const start=()=>{
        save({expanded:true})
        requestAnimationFrame(()=>focus(firstInvalid||'finding'))
    }
    const edit=patch=>{
        const {pins}=readerHandoff({...draft,...patch},sources,cutoff)
        save({...patch,bindings:pins,cutoff:draft.cutoff??cutoff,attempted:false,reviewed:null,
            provisional:null,provisionalAttempt:false})
    }
    // Restore the insertion point with the committed edit. A later frame can
    // otherwise overwrite a new selection or steal focus from a source check.
    React.useLayoutEffect(()=>{
        const caret=citationCaret.current
        citationCaret.current=null
        if(caret?.input.isConnected&&caret.input.value===caret.value) {
            caret.input.focus()
            caret.input.setSelectionRange(caret.offset,caret.offset)
        }
    })
    const cite=(ref,name=target)=>{
        const input=fields[name].current
        const {selectionStart:start,selectionEnd:end}=input
        const left=input.value.slice(0,start),right=input.value.slice(end)
        const prefix=left+(/\S$/.test(left)?' ':'')+'['+ref+']'
        citationCaret.current={input,value:prefix+right,offset:prefix.length}
        edit({[name]:prefix+right})
    }
    const confirmScope=()=>{
        const bindings={...draft.bindings}
        for(const {file,ref,revision} of records) bindings[ref]={name:file.name,revision}
        save({bindings,cutoff,invalidated:false,attempted:false,reviewed:null,provisional:null,provisionalAttempt:false})
    }
    return <section className="d4-handoff" data-testid="reader-handoff" aria-label="Shift handoff">
        <button type="button" data-testid="handoff-toggle" aria-expanded={expanded}
            onClick={()=>save({expanded:!expanded})}>
            <span>Shift handoff</span>
            <small>{changed||stale?'Review changes':ready?'Reviewed':draft.provisional?'Provisional':finding||unknown||detail||decision||next?'Draft':'Start a draft'}</small>
            <I n={expanded?'up':'down'} size={15}/>
        </button>
        {canDraft&&<button type="button" data-testid="provisional-toggle" aria-expanded={provisionalOpen}
            onClick={()=>save({provisionalOpen:!provisionalOpen})}>
            {provisionalOpen?'Hide provisional finding':draft.provisional?'View provisional finding':'Draft a provisional finding'}
            <I n={provisionalOpen?'up':'down'} size={15}/>
        </button>}
        {provisionalOpen&&<ProvisionalFinding {...{draft,sources,cutoff,fields,edit,save,start,cite,target,setTarget,items}}/>}
        {expanded&&<div className="d4-handoff-body">
            <small>This run only · Private to this tab. Reloading or switching workspaces clears the draft.</small>
            <label>Decision
                <select ref={fields.decision} data-testid="handoff-decision" value={decision} onChange={e=>edit({decision:e.target.value})}>
                    <option value="">Choose an action</option>
                    {['Use','Exclude','Hold'].map(d=><option key={d}>{d}</option>)}
                </select>
            </label>
            <label>Finding · decision-critical evidence
                <small>What did the earlier account actually say? Cite what you verified separately. Name an actor or a reason only when the record identifies one.</small>
                <textarea data-testid="handoff-finding" rows={3} ref={fields.finding} value={finding}
                    placeholder="Explain the action. Challenge the preliminary explanation and cite each claim."
                    onFocus={()=>setTarget('finding')} onChange={e=>edit({finding:e.target.value})}/>
            </label>
            {!pending&&!changed&&!ready&&<FindingLimits {...{sources,items}}/>}
            <label>Still unknown · optional
                <textarea data-testid="handoff-unknown" rows={2} ref={fields.unknown} value={unknown}
                    placeholder="What can’t the evidence establish? Cite the record showing the limit."
                    onFocus={()=>setTarget('unknown')} onChange={e=>edit({unknown:e.target.value})}/>
            </label>
            <label>Supporting detail · optional
                <textarea data-testid="handoff-detail" rows={2} ref={fields.detail} value={detail}
                    placeholder="Add only useful context. Cite its source separately."
                    onFocus={()=>setTarget('detail')} onChange={e=>edit({detail:e.target.value})}/>
            </label>
            <label>Next check {decision==='Hold'?'· required':'· optional'}
                <textarea data-testid="handoff-next" rows={2} ref={fields.next} value={next}
                    placeholder="Where would you look? If you find the record, what would change your decision?"
                    onFocus={()=>setTarget('next')} onChange={e=>edit({next:e.target.value})}/>
            </label>
            <small>{sources.size?'Insert a reference into '+({finding:'Finding',unknown:'Still unknown',detail:'Supporting detail',next:'Next check'})[target]+' or type an ID in brackets.':'Open a record to cite it here.'}</small>
            {!!sources.size&&<div className="d4-handoff-chips">
                {[...sources.values()].map(({ref,file})=>
                    <button type="button" key={ref} data-testid="handoff-cite" data-name={file.name}
                        title={file.name} aria-label={'Cite ['+ref+'] '+file.name} onClick={()=>cite(ref)}>
                        [{ref}] <span>{file.name}</span>
                    </button>)}
            </div>}
            {changed&&<div className="d4-handoff-alert" role="alert">
                Evidence or cutoff changed. Check the references below and revise the finding if needed.
                <button type="button" data-testid="handoff-reconfirm" disabled={errors.length>0} className="d4-link" onClick={confirmScope}>
                    I checked the updated scope</button>
            </div>}
            <button type="button" data-testid="handoff-review" className="d4-pair-action" disabled={changed}
                onClick={()=>{
                    save({attempted:true,bindings:pins,reviewed:text?signature:null})
                    requestAnimationFrame(()=>text?section.current?.focus():focus(firstInvalid))
                }}>Review handoff</button>
            {(draft.attempted||changed)&&!!errors.length&&
                <div data-testid="handoff-errors" role="alert" className="d4-handoff-alert">
                    {errors.map(error=><div key={error}>{error}</div>)}
                </div>}
            {ready&&<EvidenceCheckpoint {...{section,roles,sources,assessments,cutoff,focus,records,draft,opened,items}}/>}
            {showChecks&&<ReaderFollowups {...{inquiry,cutoff,open,stale,ready}}/>}
            {ready&&<div aria-live="polite">
                <strong>Handoff preview</strong>
                <pre data-testid="handoff-text">{text}</pre>
                <small>References checked against opened records. Verify each claim yourself.</small>
            </div>}
            {(ready||changed)&&<div data-testid="handoff-sources">
                <strong>Cited records · {records.length}</strong>
                <small>{cutoff?'Cutoff · '+cutoff.replace('T',' ')+' UTC':'No cutoff applied'}</small>
                {records.map(({file,ref,gaps})=><div key={ref} className="d4-handoff-source">
                    <button type="button" className="d4-link" onClick={()=>open(file.name)}>[{ref}] <bdi>{file.name}</bdi></button>
                    <SourceStamp {...{file,cutoff}}/>
                    {gaps>0&&<small>{gaps} {gaps===1?'limit':'limits'} found in the record</small>}
                </div>)}
            </div>}
        </div>}
        {provisionalOpen&&showChecks&&<ReaderFollowups {...{inquiry,cutoff,open,stale}}/>}
    </section>
}
