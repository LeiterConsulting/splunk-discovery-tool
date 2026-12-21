const outcomes = {
    waiting:'Not rechecked', busy:'Reopening report…', matched:'Saved count matches',
    unavailable:'Record unavailable', stale:'Earlier run returned', out_of_scope:'Different scope',
    incomplete:'Incomplete ledger', different_window:'Window mismatch', changed:'Saved record changed',
    not_checked:'Outside this check', unknown:'Entry matches · count unknown',
}
const judgment = ['Supported','Incomplete','Contradicted']
const actions = ['Keep monitoring','Pause pending verification','Escalate for review']
const openCheck = 'Confirm the index type, search access and exact windows. Recheck the original windows if retained data permits. A current count cannot fill a historical gap.'

function handoffText({claims, audit, workspaceName, synthetic, row, decision, note, link}) {
    return ['Discovery 4.0 · '+(synthetic?'Synthetic example':'Saved reports')+' · '+workspaceName,
        'Question · Did the recorded event count change for '+row.name+'?',
        'Decision · '+(decision||'Unassessed'), 'Analyst note · '+(note||'None'),
        'Comparison · '+describeIndex(row).join('. '), '',
        ...claims.flatMap((claim,i)=>{
            const check=audit[i]
            return [when[i]+' · '+count(row,i)+(row.v[i]===null?'':' events'),
                'Requested · '+claim.file+' · '+claim.index+' · '+windowLabel(claim.window),
                'Saved fields · '+JSON.stringify(claim.fields),
                'Returned · '+(check?.returned||'No response recorded'),
                'Recheck · '+outcomes[check?.state||'waiting']+' · attempts '+(check.attempts||0),
                'Analyst assessment · '+(check?.rating||'Unassessed'), '']
        }), 'Next check · '+openCheck,
        ...(link ? ['', 'Reopen independently on this preview while it is running', link] : [])].join('\n')
}

function Claim({claim, row, i, audit, patch, request, open, workspaceName}) {
    const check = audit[i] || {}
    const state = check.state || 'waiting'
    const busy = state==='busy'
    const controller = useRef(null)
    useEffect(()=>()=>controller.current?.abort(),[])
    async function verify() {
        controller.current?.abort()
        const current = new AbortController()
        controller.current=current
        patch(i,{state:'busy',rating:'',returned:'',attempts:(check.attempts||0)+1})
        let payload
        try {
            const response = await request('/api/discovery/compare/record',{
                method:'POST', headers:{'Content-Type':'application/json'}, signal:current.signal,
                body:JSON.stringify({timestamp:claim.timestamp,index:claim.index})
            })
            if(response.ok) payload=await response.json()
        } catch { /* A failed read says nothing about the count. */ }
        if(current.signal.aborted) return
        const result=assessRecord(claim,payload)
        const returned=!payload?'No record received':payload.workspace!==claim.workspace?'Different workspace · details withheld':
            [workspaceName,payload.timestamp,payload.file,payload.index,windowLabel(payload.window),
             payload.state==='present' ? (Number.isSafeInteger(payload.count)?number(payload.count)+' events':'Count unknown') : payload.state].join(' · ')
        patch(i,{state:result,returned})
    }
    return <section className="d4-card d4-section">
        <div className="d4-label">{when[i]} · {label(claim.timestamp)}</div>
        <h2>{count(row,i)}{row.v[i]!==null?' events':''}</h2>
        <div className="d4-well"><div className="d4-label">Saved fields</div>
            <pre>{claim.fields?JSON.stringify(claim.fields,null,2):'No entry for this index in this check.'}</pre></div>
        <button className="d4-link" onClick={()=>open(claim.file)}>{claim.file} <I n="out"/></button>
        <p><b>Requested</b> · {workspaceName} · {claim.timestamp} · {claim.index} · {windowLabel(claim.window)}</p>
        <p><b>Returned</b> · {check.returned||'Reopen the registered file to check this record.'}</p>
        <small>Recheck attempts · {check.attempts||0} · one saved record requested per attempt</small>
        <div className="d4-spread">
            <Action icon="search" disabled={busy} onClick={verify}>Recheck {when[i].toLowerCase()} record</Action>
            <span role="status" className={'d4-tag '+(state==='matched'?'d4-good':'')}>{outcomes[state]}</span>
        </div>
        <label>Support for the {when[i].toLowerCase()} event count
            <select value={check.rating||''} disabled={busy} onChange={e=>patch(i,{rating:e.target.value})}>
                <option value="">Your assessment…</option>{judgment.map(v=>
                    <option key={v} disabled={v==='Supported' && state!=='matched'}>{v}</option>)}
            </select></label>
        <small>Support requires a matching numeric count. A recheck clears this assessment.</small>
    </section>
}

function Review({sources, row, workspace, workspaceName, synthetic, request, open, go, ask, handoff}) {
    const [audit,setAudit]=useState([{},{}])
    const [decision,decide]=useState('')
    const [note,write]=useState('')
    const claims=sources.map((s,i)=>expectedRecord(workspace,s,row,i))
    const patch=(i,delta)=>setAudit(prev=>prev.map((v,n)=>n===i?{...v,...delta}:v))
    const params=new URLSearchParams(sources.map(s=>['run',s.timestamp]))
    params.set('index',row.name)
    const link=synthetic?location.origin+'/?ui=4#review?'+params:''
    const text=handoffText({claims,audit,workspaceName,synthetic,row,decision,note,link})
    const ready=decision && note.trim() && audit.every(v=>v.rating && v.state!=='busy')
    function download(){
        const a=document.createElement('a')
        a.href=URL.createObjectURL(new Blob([text],{type:'text/plain;charset=utf-8'}))
        a.download='Discovery-synthetic-handoff.txt'
        a.click()
        setTimeout(()=>URL.revokeObjectURL(a.href),1000)
    }
    return <>
        <div className="d4-label">{handoff?'Shift handoff':'Supporting records'} · saved evidence</div>
        <h1>{row.name}</h1>
        <p className="d4-intro">{describeIndex(row).join('. ')}</p>
        <p>These checks verify the saved fields. The original Splunk caller and search permissions are unverified.</p>
        <div className="d4-columns">{claims.map((claim,i)=>
            <Claim key={i} {...{claim,i,row,audit,patch,request,open,workspaceName}}/>)}</div>
        <section className="d4-card d4-section">
            <div className="d4-spread"><h2>What should the next shift do?</h2>
                <Action icon="chat" onClick={()=>ask('What evidence could challenge this finding?')}>Challenge in Chat</Action></div>
            <p>{openCheck}</p>
            <label>Decision<select value={decision} onChange={e=>decide(e.target.value)}>
                <option value="">Choose an action…</option>{actions.map(v=><option key={v}>{v}</option>)}</select></label>
            <label>Reason and next check<textarea rows={3} placeholder="What would settle the open question?"
                value={note} maxLength={1600} onChange={e=>write(e.target.value)}/></label>
            <small>This review stays in this tab until you reload, change indexes, reports or connection, or refresh the evidence.</small>
            {!handoff && <Action primary onClick={()=>go('handoff')}>Preview handoff <I n="arrow"/></Action>}
        </section>
        {handoff&&<section className="d4-card d4-section" id="d4-handoff">
            <h2>Handoff preview</h2><pre>{text}</pre>
            {!ready&&<p>Assess both counts independently, choose an action and add your reasoning.</p>}
            {synthetic?<div className="d4-spread">
                <a href={link} target="_blank" rel="noopener noreferrer">Reopen independently ↗</a>
                <Action primary disabled={!ready} icon="download" onClick={download}>Save synthetic handoff</Action></div>:
                <small>On-screen review only. Use the existing protected report export for sharing.</small>}
        </section>}
    </>
}
