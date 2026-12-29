function ReaderFollowups({inquiry,cutoff,open,stale}) {
    const {lead,unresolved,checking}=inquiry
    return <div className="d4-followups" data-testid="reader-followups">
        {stale&&<strong role="status">Evidence changed. Check your finding and review again.</strong>}
        {unresolved.map(q=><div key={q.id}><b>Unresolved · {q.title}</b> {q.hint}</div>)}
        {lead?<div>
            <strong>{checking?'Your next check':'Possible check'} · {lead.seen?'already opened':'filename match'}</strong>
            <p>{lead.hint}</p>
            {lead.seen?<small><bdi>{lead.file.name}</bdi> · Cite what it establishes or describe what is still unknown.</small>:
                <button type="button" data-testid="followup-read" data-name={lead.file.name}
                    onClick={()=>open(lead.file.name)}>
                    <span>Check <bdi>{lead.file.name}</bdi></span>
                    <SourceStamp file={lead.file} cutoff={cutoff}/>
                </button>}
        </div>:checking||unresolved.length?
            <small>No clear filename match. Name the evidence you still need. All files remain available.</small>:
            <small>If a fact could change the decision, name it in Next check to look for a matching source. Otherwise review the finding.</small>}
    </div>
}

// Drafts live alongside the scoped reader state. Review never fetches,
// publishes or automatically decides anything on behalf of the analyst.
function ReaderHandoff({files,opened,items,more,cutoff,stamp,view,update,open,pending}) {
    const editor=useRef(null)
    const draft=view.handoffs?.[stamp]||{}
    const {expanded=false,decision='',finding='',next=''}=draft
    const sources=readerReferences(files,opened,items)
    const {text,records,errors,signature,changed,pins}=readerHandoff(draft,sources,cutoff)
    const ready=!!text&&draft.reviewed===signature
    const inquiry=readerInquiry(items,more,opened,draft,cutoff)
    const stale=!!draft.reviewed&&!ready
    const prompt=inquiry.initial&&!pending&&!changed
    const showChecks=!changed&&(stale||inquiry.checking||inquiry.unresolved.length>0||!!finding.trim())
    const save=patch=>update(v=>({...v,handoffs:{...v.handoffs,[stamp]:{...v.handoffs?.[stamp],...patch}}}))
    const start=()=>{
        save({expanded:true})
        requestAnimationFrame(()=>editor.current?.focus())
    }
    const edit=patch=>{
        const {pins}=readerHandoff({...draft,...patch},sources,cutoff)
        save({...patch,bindings:pins,cutoff:draft.cutoff??cutoff,attempted:false,reviewed:null})
    }
    const cite=ref=>{
        const input=editor.current
        const {selectionStart:start,selectionEnd:end}=input
        const left=finding.slice(0,start),right=finding.slice(end)
        const prefix=left+(/\S$/.test(left)?' ':'')+'['+ref+']'
        edit({finding:prefix+right})
        requestAnimationFrame(()=>{
            if(input.isConnected) {
                input.focus()
                input.setSelectionRange(prefix.length,prefix.length)
            }
        })
    }
    const confirmScope=()=>{
        const bindings={...draft.bindings}
        for(const {file,ref,revision} of records) bindings[ref]={name:file.name,revision}
        save({bindings,cutoff,invalidated:false,attempted:false,reviewed:null})
    }
    const marks={supported:'Supported',gap:'Evidence gap',disputed:'Disputed'}
    return <section className="d4-handoff" data-testid="reader-handoff" aria-label="Shift handoff">
        <button type="button" data-testid="handoff-toggle" aria-expanded={expanded}
            onClick={()=>save({expanded:!expanded})}>
            <span>Shift handoff</span>
            <small>{changed||stale?'Review changes':ready?'Reviewed':finding||decision||next?'Draft':'Start a draft'}</small>
            <I n={expanded?'up':'down'} size={15}/>
        </button>
        {prompt&&<div className="d4-first-finding" data-testid="initial-finding">
            <strong role="status">Suggested records opened</strong>
            <p>Before opening more, draft an initial finding. Cite what supports the action and challenge the explanation. What unresolved fact could change it?</p>
            <button type="button" data-testid="start-finding" className="d4-pair-action"
                onClick={start}>Draft initial finding</button>
            <small>Use Next check to find a source for that fact. You can revise the draft.</small>
        </div>}
        {expanded&&<div className="d4-handoff-body">
            <small>This run only · Private to this tab. Reloading or switching workspaces clears the draft.</small>
            <label>Decision
                <select data-testid="handoff-decision" value={decision} onChange={e=>edit({decision:e.target.value})}>
                    <option value="">Choose an action</option>
                    {['Use','Exclude','Hold'].map(d=><option key={d}>{d}</option>)}
                </select>
            </label>
            <label>Finding and evidence
                <textarea data-testid="handoff-finding" rows={5} ref={editor} value={finding}
                    placeholder="Explain the action. Challenge the preliminary explanation and cite each claim."
                    onChange={e=>edit({finding:e.target.value})}/>
            </label>
            <small>{sources.size?'Insert a reference at the cursor or type its ID in brackets.':'Open a record to cite it here.'}</small>
            {!!sources.size&&<div className="d4-handoff-chips">
                {[...sources.values()].map(({ref,file})=>
                    <button type="button" key={ref} data-testid="handoff-cite" data-name={file.name}
                        title={file.name} aria-label={'Cite ['+ref+'] '+file.name} onClick={()=>cite(ref)}>
                        [{ref}] <span>{file.name}</span>
                    </button>)}
            </div>}
            <label>Next check {decision==='Hold'?'· required':'· optional'}
                <textarea data-testid="handoff-next" rows={2} value={next}
                    placeholder="Which fact could change your decision? Name the check or missing evidence."
                    onChange={e=>edit({next:e.target.value})}/>
            </label>
            {showChecks&&<ReaderFollowups {...{inquiry,cutoff,open,stale}}/>}
            {changed&&<div className="d4-handoff-alert" role="alert">
                Evidence or cutoff changed. Check the references below and revise the finding if needed.
                <button type="button" data-testid="handoff-reconfirm" disabled={errors.length>0} className="d4-link" onClick={confirmScope}>
                    I checked the updated scope</button>
            </div>}
            <button type="button" data-testid="handoff-review" className="d4-pair-action" disabled={changed}
                onClick={()=>save({attempted:true,bindings:pins,reviewed:text?signature:null})}>Review handoff</button>
            {(draft.attempted||changed)&&!!errors.length&&
                <div data-testid="handoff-errors" role="alert" className="d4-handoff-alert">
                    {errors.map(error=><div key={error}>{error}</div>)}
                </div>}
            {ready&&<div aria-live="polite">
                <strong>Handoff preview</strong>
                <pre data-testid="handoff-text">{text}</pre>
                <small>References checked against opened records. Verify each claim yourself.</small>
            </div>}
            {(ready||changed)&&<div data-testid="handoff-sources">
                <strong>Cited records · {records.length}</strong>
                <small>{cutoff?'Cutoff · '+cutoff.replace('T',' ')+' UTC':'No cutoff applied'}</small>
                {records.map(({file,ref,mark,gaps})=><div key={ref} className="d4-handoff-source">
                    <button type="button" className="d4-link" onClick={()=>open(file.name)}>[{ref}] <bdi>{file.name}</bdi></button>
                    <SourceStamp {...{file,cutoff}}/>
                    {gaps>0&&<small>{gaps} {gaps===1?'limit':'limits'} found in the record</small>}
                    {mark&&<small>Your assessment · {marks[mark]}</small>}
                </div>)}
            </div>}
        </div>}
        {!expanded&&showChecks&&<ReaderFollowups {...{inquiry,cutoff,open,stale}}/>}
    </section>
}
