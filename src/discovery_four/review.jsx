const outcomes = {
    waiting:'Not rechecked', busy:'Reopening report…', matched:'Saved count matches',
    unavailable:'Record unavailable', stale:'Earlier run returned', out_of_scope:'Different scope',
    incomplete:'Incomplete ledger', different_window:'Window mismatch', changed:'Saved record changed',
    metric:'Metric points match · outside event check', not_checked:'Outside this check', unknown:'Entry matches · count unknown',
}
const judgment = ['Supported','Incomplete','Contradicted']
const actions = ['Keep monitoring','Pause pending verification','Escalate for review']
const openCheck = 'Confirm the index type, search access and exact search times. Repeat the original searches if the data is still available. A current count cannot fill a historical gap.'

// Entry from the header and the form follows the same incomplete field, including on a repeat visit.
function focusHandoff(root) {
    const preview=root?.querySelector('#d4-handoff')
    if(!preview||preview.closest('[hidden]')||document.activeElement?.closest('dialog,[role=dialog],.d4-pick')) return
    const target=root.querySelector('[aria-describedby="d4-handoff-needed"]')||preview
    if(target.matches(':disabled')) return
    target.focus({preventScroll:true})
    target.scrollIntoView({block:target===preview?'start':'center'})
}

function observationsForShift(claims,live,references) {
    const checks=live?.checks||[]
    const lines=claims.map((claim,i)=>{
        const check=checks.find(v=>v.i===i)
        const result=check
            ? (check.state==='different'?'COUNT DIFFERS':check.state==='matched'?'Count matches':'Count unconfirmed')+
                ' · saved '+number(claim.count)+' · Splunk '+(check.observed===null?'unknown':number(check.observed))+' · '+windowLabel(check.window)
            : !Number.isSafeInteger(claim.count)||claim.untyped||!claim.window?'Unavailable for this record'
            : live?.busy?'In progress':live?.error?'Unconfirmed · '+live.error:'Not run'
        return when[i]+' live · '+result
    })
    if(live?.at) lines.push('Replay received · '+live.at)
    if(live?.previousConflict) lines.push('Previous conflict · '+live.previousConflict)
    references.forEach((ref,i)=>{
        const views=ref?.views
        const label=!ref?'Not reviewed':ref.busy?'Opening…':ref.error||(
            ref.state==='unavailable'?'Unavailable':
            number(ref.matches.length+(ref.omitted||0))+' static matches · '+ref.state+
            (views?' · '+number(views.inspected)+' of '+number(views.listed)+' views inspected':'')+
            (ref.searches_truncated?' · search inventory truncated':'')+
            (ref.matches.length?' · examples '+ref.matches.slice(0,3).map(m=>(m.app+'/'+m.name).slice(0,140)).join(', '):''))
        lines.push(when[i]+' dependencies · '+label)
    })
    return lines.join('\n')
}

function handoffPreview({claims, audit, workspaceName, synthetic, row, decision, decisionState, note, link, question, observations, prior, next}) {
    const [heading,explanation]=describeIndex(row)
    const finding=row.name+' · '+heading
    const results=claims.map((claim,i)=>when[i]+' report · '+label(claim.timestamp)+' · '+countWithUnit(row,i))
    const timing='Report times use the server clock. '+windowRelation(claims)+'.'
    const details=[
        'Question · '+(question.trim()||'Did the recorded event count change for '+row.name+'?'),
        'Index · '+row.name,observations,
        ...(prior && prior!==observations?['Prior analyst observations · recheck independently',prior]:[]),
        'Static matches identify possible consumers. Execution and the original caller’s permissions remain unverified.', '',
        ...claims.flatMap((claim,i)=>{
            const check=audit[i]
            return [when[i]+' · '+countWithUnit(row,i),
                'Requested · '+claim.file+' · '+claim.index+' · '+windowLabel(claim.window),
                'Saved fields · '+JSON.stringify(savedFields(claim)),
                'Returned · '+(check?.returned||'No response recorded'),
                'Recheck · '+outcomes[check?.state||'waiting']+' · '+attemptSummary(check),
                'Analyst assessment · '+(check?.rating||'Unassessed'), '']
        })].join('\n')
    const text=['Discovery 4.1 · '+(synthetic?'Synthetic example':'Saved reports')+' · '+workspaceName,
        finding,explanation,...results,timing,'Next check · '+next,
        'Decision · '+(decision||'Unassessed'),'Journal · '+decisionState,'Analyst note · '+(note||'None'),'',details,
        ...(link ? ['Reopen independently on this computer while the local preview is running', link] : [])].join('\n')
    return {finding,explanation,results,timing,details,text}
}

function attemptSummary(check) {
    return check?.restored
        ? 'Restored from revision '+check.restored+' · no rechecks since reopening'
        : 'Recheck attempts · '+(check?.attempts||0)
}

function savedFields(claim) {
    return claim.metric_points!=null ? {recent_metric_points:{[claim.index]:claim.metric_points}} : claim.fields
}

function Claim({claim, row, i, audit, patch, request, open, workspaceName, guidance}) {
    const check = audit[i] || {}
    const state = check.state || 'waiting'
    const busy = state==='busy'
    const fileBreak=claim.file.indexOf(claim.timestamp)
    const controller = useRef(null)
    useEffect(()=>()=>controller.current?.abort(),[])
    async function verify() {
        if(controller.current || busy) return
        const current = new AbortController()
        controller.current=current
        patch(i,{state:'busy',restored:null,rating:'',returned:'',attempts:(check.attempts||0)+1})
        let payload
        try {
            const response = await request('/api/discovery/compare/record',{
                method:'POST', headers:{'Content-Type':'application/json'}, signal:current.signal,
                body:JSON.stringify({timestamp:claim.timestamp,index:claim.index})
            })
            if(response.ok) payload=await response.json()
        } catch { /* A failed read says nothing about the count. */ }
        controller.current=null
        if(current.signal.aborted) return
        const result=assessRecord(claim,payload)
        const returned=!payload?'No record received':payload.workspace!==claim.workspace?'Different workspace · details withheld':
            [workspaceName,payload.timestamp,payload.file,payload.index,windowLabel(payload.window),
             result==='metric' ? number(payload.metric_points)+' metric points' : payload.state==='present' ? (Number.isSafeInteger(payload.count)?number(payload.count)+' events':'Count unknown') : payload.state].join(' · ')
        patch(i,{state:result,returned})
    }
    return <section className="d4-card d4-section">
        <div className="d4-label">{when[i]} · {label(claim.timestamp)}</div>
        <h2>{countWithUnit(row,i)}</h2>
        <div className="d4-well"><div className="d4-label">Saved fields</div>
            <pre>{savedFields(claim)?JSON.stringify(savedFields(claim),null,2):'No entry for this index in this check.'}</pre></div>
        <button className="d4-link" aria-label={claim.file} onClick={()=>open(claim.file)}>
            <span>{claim.file.slice(0,fileBreak)}<wbr/>{claim.file.slice(fileBreak)}</span> <I n="out"/>
        </button>
        <p><b>Requested</b> · {workspaceName} · {claim.timestamp} · {claim.index} · {windowLabel(claim.window)}</p>
        <p><b>Returned</b> · {check.returned||'Reopen the registered file to check this record.'}</p>
        <small>{attemptSummary(check)}{!check.restored && ' · one saved record requested per attempt'}</small>
        <div className="d4-spread">
            <Action icon="search" aria-disabled={busy} aria-busy={busy} onClick={verify}>Recheck {when[i].toLowerCase()} record</Action>
            <span role="status" className={'d4-tag '+(state==='matched'?'d4-good':'')}>{outcomes[state]}</span>
        </div>
        <label>Support for the {when[i].toLowerCase()} event count
            <select value={check.rating||''} disabled={busy} aria-describedby={guidance?'d4-handoff-needed':undefined}
                onChange={e=>patch(i,{rating:e.target.value})}>
                <option value="">Your assessment…</option>{judgment.map(v=>
                    <option key={v} disabled={v==='Supported' && state!=='matched'}>{v}</option>)}
            </select></label>
        <small>Support requires a matching numeric count. A recheck clears this assessment.</small>
        {guidance}
    </section>
}

function Review({onEditing, sources, row, workspace, workspaceName, synthetic, request, open, go, ask, handoff, revisions, visible, independent, context, question, setQuestion, references}) {
    const [audit,setAudit]=useState([{},{}])
    const [decision,decide]=useState('')
    const [note,write]=useState('')
    const claims=sources.map((s,i)=>({...expectedRecord(workspace,s,row,i),revision:revisions?.[i]}))
    const patch=(i,delta)=>{
        // A read alone is temporary. Clearing a previous assessment does change the draft.
        if (Object.hasOwn(delta,'rating') && delta.rating!==(audit[i].rating||'')) edit(true)
        setAudit(prev=>prev.map((v,n)=>n===i?{...v,...delta}:v))
    }
    const params=new URLSearchParams(sources.map(s=>['run',s.timestamp]))
    params.set('index',row.name)
    const link=synthetic?location.origin+'/?ui=4#review?'+params:''
    const [live,setLive]=useState(null)
    const [prior,setPrior]=useState('')
    const observations=observationsForShift(claims,live,references)
    const difference=live?.checks?.some(v=>v.state==='different')
    const unsettled=difference || live?.previousConflict || prior.includes('COUNT DIFFERS')
    const next=unsettled?'Resolve the replay discrepancy. Compare ingestion times, retention and access over the original search times.':
        live?.checks?.length===2&&live.checks.every(v=>v.state==='matched')
            ?'Both counts reproduced. Check expected arrival cadence and dependency execution before assigning a cause.':openCheck
    const show=result=>{
        edit(true)
        setLive({...result,previousConflict:difference?observations.split('\n').filter(line=>line.includes('live · COUNT DIFFERS')).join(' / '):live?.previousConflict})
    }
    const needed=[
        ...audit.map((check,i)=>check.state==='busy'?'Finish the '+when[i].toLowerCase()+' recheck':
            !check.rating&&'Assess the '+when[i].toLowerCase()+' count'),
        !decision&&'Choose a decision', !note.trim()&&'Add a reason and next check'
    ]
    const first=needed.findIndex(Boolean)
    const ready=first===-1
    const remaining=needed.filter(Boolean).join(' · ')
    const guidance=i=>handoff&&i===first?<div className="d4-needed" role="status" id="d4-handoff-needed">
        <b>Still needed</b> · {remaining}</div>:null
    const [entries,setEntries]=useState([])
    const [pending,setPending]=useState(independent?'':'initial')
    const fields=useRef(null)
    const initialLoad=pending==='initial'
    useEffect(()=>{
        if(!handoff||initialLoad) return
        const frame=requestAnimationFrame(()=>focusHandoff(fields.current?.closest('main')))
        return ()=>cancelAnimationFrame(frame)
    },[handoff,initialLoad])
    const [error,fail]=useState('')
    const [dirty,edit]=useState(false)
    useEffect(()=>{onEditing(dirty)},[dirty,onEditing])
    const [changed,markChanged]=useState(false)
    const [blocked,block]=useState(false)
    const [conflict,resolve]=useState(null)
    const [version,setVersion]=useState(0)
    const target={earlier:sources[0].timestamp,later:sources[1].timestamp,index:row.name}
    const latest=entries[0]
    const sameEvidence=entry=>sameFields(entry.evidence,revisions)
    const authoring=ready && !live?.busy && !references.some(r=>r?.busy) && !pending && !blocked && !conflict && dirty &&
        !audit.some(v=>['changed','stale','different_window','out_of_scope'].includes(v.state))
    async function journal(method,signal) {
        const saving=method==='save'
        const older=method==='older'
        const compare=method==='compare'
        setPending(method)
        fail('')
        try {
            const body=saving?{...target,revision:version,evidence:revisions,
                ratings:audit.map(v=>v.rating),action:decision,note,question,
                observations:prior.includes('COUNT DIFFERS')&&!observations.includes('COUNT DIFFERS')
                    ?observations+'\nPrior COUNT DIFFERS · see previous revision for the observed counts.':observations}:target
            const path=saving?'save':older?'history?before='+entries.at(-1).revision:'history'
            const response=await request('/api/discovery/decisions/'+path,{
                method:'POST',headers:{'Content-Type':'application/json'},signal,body:JSON.stringify(body)
            })
            if(signal?.aborted) return
            if(!response.ok) {
                if(response.status===409) {
                    block(true)
                    fail('The decision or its evidence changed. Compare with the latest saved version before proceeding.')
                    return
                }
                throw Error()
            }
            const data=await response.json()
            if(signal?.aborted) return
            if(data.workspace!==workspace||!sameFields(data.target,target)||!Array.isArray(data.entries)) throw Error()
            if(!sameFields(data.evidence,revisions)) {
                block(true)
                fail('The reports have changed. Refresh evidence in the report picker before deciding.')
                setAudit([{},{}])
                return
            }
            if(older) {setEntries(previous=>previous.concat(data.entries));return}
            const head=data.entries[0]
            setEntries(data.entries)
            block(false)
            if(compare && head && head.revision!==version) {
                resolve(head)
                return
            }
            if(saving && (!head||head.revision!==version+1)) {
                block(true)
                fail('The journal changed while saving. Compare versions to check what was recorded.')
                return
            }
            setVersion(head?.revision||0)
            if(method==='initial'&&head) restore(head)
            if(saving) {edit(false);markChanged(false);write(head.note)}
        } catch {
            if(!signal?.aborted) {
                block(true)
                fail('Decision history could not be verified. Check saved versions before retrying.')
            }
        } finally {if(!signal?.aborted)setPending('')}
    }
    function restore(entry) {
        decide(entry.action)
        write(entry.note)
        setQuestion(q=>q && !conflict ? q : (entry.question||''))
        setPrior(entry.observations||'')
        const current=sameEvidence(entry)
        markChanged(!current)
        setAudit(current?entry.records.map((record,i)=>{
            const state=assessRecord(claims[i],record)
            return {state,restored:entry.revision,rating:entry.ratings[i]==='Supported'&&state!=='matched'?'':entry.ratings[i],
                returned:'Saved with revision '+entry.revision+' · '+record.file+' · '+record.index+' · '+windowLabel(record.window)}
        }):[{},{}])
        setVersion(entry.revision)
        resolve(null)
        edit(false)
    }
    const started=useRef(false)
    const flight=useRef(null)
    useEffect(()=>()=>flight.current?.abort(),[])
    useEffect(()=>{
        if(!visible||independent||started.current)return
        started.current=true
        flight.current=new AbortController()
        journal('initial',flight.current.signal)
    },[visible])
    const decisionState=independent?'Temporary draft · independent review'
        :pending==='save'?'Saving decision…':pending?'Checking journal…'
        :blocked||conflict?'Draft · check saved versions'
        :changed?'Draft · reassess changed evidence'
        :dirty?'Draft · unsaved decision edits'
        :version?'Saved · revision '+version:'Draft · no saved decision'
    const preview=handoffPreview({claims,audit,workspaceName,synthetic,row,decision,decisionState,note,link,question,observations,prior,next})
    const history=independent?<small>Saved decisions stay hidden. This review is temporary.</small>:<>
        <small>Saving keeps your decision and reason in this workspace. It sends nothing to the next shift. Earlier versions stay available. Recheck attempts are temporary. Notes stay out of Chat and the Knowledge Base.</small>
        {changed&&<p role="alert">The evidence changed since this decision. The previous action and reason are shown for review. Reassess both counts.</p>}
        {error&&<p role="alert">{error} <Action disabled={!!pending} onClick={()=>journal('compare')}>Compare versions</Action></p>}
        {conflict&&<article className="d4-well" role="alert">
            <b>Newer decision · revision {conflict.revision}</b>
            <p>{conflict.action} · {conflict.note}</p>
            <p>Earlier · {conflict.ratings[0]} · Later · {conflict.ratings[1]}</p>
            <div className="d4-inline">
                <Action onClick={()=>restore(conflict)}>Use saved version</Action>
                <Action onClick={()=>{setVersion(conflict.revision);resolve(null);edit(true)}}>Keep my draft for review</Action>
            </div>
        </article>}
        {!!entries.length&&<details className="d4-history">
            <summary>Decision history · {latest.revision} {latest.revision===1?'version':'versions'}</summary>
            {entries.map(entry=><article key={entry.revision}>
                <small>Revision {entry.revision} · {entry.saved} · {sameEvidence(entry)?'Same evidence':'Earlier evidence'}</small>
                {entry.question&&<b>{entry.question}</b>}
                {entry.observations&&<p>Analyst observations · recheck independently<br/>{entry.observations}</p>}
                <h3>{entry.action}</h3><p>{entry.note}</p>
                {entry.records.map((record,i)=><div key={i}>
                    {when[i]} · {record.metric_points!=null?number(record.metric_points)+' metric points':record.state==='not_checked'?'Not checked':record.count===null?'Count unknown':number(record.count)+' events'} · {entry.ratings[i]}
                    <small> · {record.timestamp} · {windowLabel(record.window)}</small>
                </div>)}
            </article>)}
            {entries.at(-1).revision>1&&<Action disabled={!!pending} onClick={()=>journal('older')}>Earlier revisions</Action>}
        </details>}
    </>
    return <>
        <div className="d4-label">{handoff?'Shift handoff':'Supporting records'} · saved evidence</div>
        <h1>{row.name}</h1>
        <p className="d4-intro">{describeIndex(row).join('. ')}</p>
        <p>These checks verify the saved fields. The original Splunk caller and search permissions are unverified.</p>
        <fieldset ref={fields} disabled={!!pending} className="d4-fields">
        <label>Investigation question<textarea rows={2} maxLength={1600} value={question}
            placeholder={'Did the recorded event count change for '+row.name+'?'}
            onChange={e=>{edit(true);setQuestion(e.target.value)}}/></label>
        {prior&&<details open={prior.includes('COUNT DIFFERS')}><summary>Prior analyst observations · recheck independently</summary><pre>{prior}</pre></details>}
        <div className="d4-columns">{claims.map((claim,i)=>
            <Claim key={i} guidance={guidance(i)} {...{claim,i,row,audit,patch,request,open,workspaceName}}/>)}</div>
        {!synthetic&&context&&<LiveCheck result={live} show={show} {...{context,claims,workspace,workspaceName,request}}/>}
        <section className="d4-card d4-section">
            <div className="d4-spread"><h2>What should the next shift do?</h2>
                <Action icon="chat" onClick={()=>ask('What evidence could challenge this finding?',true)}>Challenge in Chat</Action></div>
            <p>{windowRelation(claims)}. {next}</p>
            <label>Decision<select value={decision} aria-describedby={handoff&&first===2?'d4-handoff-needed':undefined}
                onChange={e=>{edit(true);decide(e.target.value)}}>
                <option value="">Choose an action…</option>{actions.map(v=><option key={v}>{v}</option>)}</select></label>
            {guidance(2)}
            <label>Reason and next check<textarea rows={3} placeholder="What would settle the open question?"
                aria-describedby={handoff&&first===3?'d4-handoff-needed':undefined}
                value={note} maxLength={1600} onChange={e=>{edit(true);write(e.target.value)}}/></label>
            {guidance(3)}
            {/* Keep both tap targets ahead of the status and newly inserted history. */}
            <div className="d4-save">
                {!independent&&<Action primary icon="save" disabled={!authoring} onClick={()=>journal('save')}>
                    {pending==='save'?'Saving…':version?'Save amendment':'Save decision'}
                </Action>}
                {!handoff&&<Action primary={independent} onClick={()=>go('handoff')}>Preview handoff <I n="arrow"/></Action>}
                <span role="status">{decisionState}</span>
            </div>
            {history}
        </section>
        </fieldset>
        {handoff&&<section className="d4-card d4-section" id="d4-handoff" tabIndex={-1} aria-labelledby="d4-handoff-heading">
            <h2 id="d4-handoff-heading">Handoff preview</h2>
            <small>{synthetic?'Synthetic example':'Saved reports'} · {workspaceName}</small>
            <div className="d4-decision-state">Decision · {decisionState}</div>
            {unsettled&&<p role="alert" className="d4-disagreement">Live and saved counts have disagreed. Include the discrepancy in the decision.</p>}
            <h3>{preview.finding}</h3>
            <p>{preview.explanation}</p>
            <div className="d4-well">
                {preview.results.map(result=><div key={result}>{result}</div>)}
                <small>{preview.timing}</small>
            </div>
            <p><b>Next check</b> · {next}</p>
            <p><b>Decision</b> · {decision||'Unassessed'}</p>
            <p className="d4-handoff-note"><b>Analyst note</b> · {note||'None'}</p>
            <details>
                <summary>Question, saved fields, assessments and checks</summary>
                <pre>{preview.details}</pre>
            </details>
            {!ready&&<div className="d4-needed"><b>Still needed</b> · {remaining}
                <button className="d4-link" onClick={e=>focusHandoff(e.currentTarget.closest('main'))}>Go to first incomplete field</button>
            </div>}
            {synthetic?<><p>Download this synthetic example as plain text, including your note. Keep private data out of the file. The link works only on this computer while the local preview is running.</p>
                <div className="d4-spread">
                    <a href={link} target="_blank" rel="noopener noreferrer">Reopen independently ↗</a>
                    <TextDownload primary disabled={!ready||!!pending} filename="Discovery-synthetic-handoff.txt" text={preview.text}>Save synthetic handoff</TextDownload>
                </div></>:<>
                <p>This preview stays on screen. To share a source report, open it and choose <b>Export with Stand-ins</b> if available. Check the masked copy before sharing it with an authorized recipient. The report excludes your decision and note.</p>
                <div className="d4-spread">
                    {claims.map((claim,i)=><Action key={claim.file} onClick={()=>open(claim.file)}>
                        Open {when[i].toLowerCase()} report <I n="out"/></Action>)}
                </div>
            </>}
        </section>}
    </>
}

function Decisions({request,workspace,stamps,open}) {
    const [page,turn]=useState(0)
    const [revision,retry]=useState(0)
    const [result,receive]=useState(null)
    useEffect(()=>{
        const controller=new AbortController()
        receive(null)
        request('/api/discovery/decisions/recent?page='+page,{signal:controller.signal,cache:'no-store'})
            .then(r=>{if(!r.ok) throw Error();return r.json()})
            .then(data=>{
                if(data.workspace!==workspace||!Array.isArray(data.entries))throw Error()
                if(!controller.signal.aborted)receive(data)
            }).catch(()=>{if(!controller.signal.aborted)receive({error:true})})
        return ()=>controller.abort()
    },[page,revision,workspace])
    return <section className="d4-launch">
        <div className="d4-spread">
            <p>Latest saved action per index and report pair. Open a decision to check its sources or amend it.</p>
            <Action onClick={()=>retry(n=>n+1)}>Refresh decisions</Action>
        </div>
        {!result?<p role="status">Opening your journal…</p>:result.error?<p role="alert">Decision history is unavailable.</p>:<>
            {!result.entries.length&&<p>Nothing saved here yet. Inspect a briefing record and save a decision to return to it later.</p>}
            {result.entries.map(entry=>{
                const {index,earlier,later}=entry.target
                const available=stamps.includes(earlier)&&stamps.includes(later)
                return <article key={JSON.stringify(entry.target)} className="d4-card d4-section d4-spread">
                    <div>
                        <small>Revision {entry.revision} · {entry.saved}</small>
                        <h2>{index}</h2><b>{entry.action}</b>
                        <div>{label(earlier)} → {label(later)}</div>
                    </div>
                    <Action primary disabled={!available} onClick={()=>open(entry.target)}>
                        {available?'Open decision':'Report unavailable'}
                    </Action>
                </article>
            })}
            {(page>0||result.more)&&<div className="d4-spread">
                <Action disabled={!page} onClick={()=>turn(page-1)}>Previous</Action>
                <span>Page {page+1}</span><Action disabled={!result.more} onClick={()=>turn(page+1)}>Next</Action>
            </div>}
        </>}
    </section>
}
