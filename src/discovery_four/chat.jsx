function Prompt({name,ask,busy=false}) {
    const [value,write]=useState('')
    return <form className="d4-prompt" onSubmit={e=>{e.preventDefault();if(!busy){ask(value.trim());write('')}}}>
        <I n="chat"/>
        <input aria-label="Ask about this index" placeholder={'Ask about '+name+'…'} maxLength={1600}
            value={value} onChange={e=>write(e.target.value)}/>
        <small>2 saved reports</small>
        <button disabled={busy} aria-label="Ask Chat"><I n="arrow"/></button>
    </form>
}

function SavedChat({workspace,sources,row,request,askRef,inspect,close,expand,expanded,open}) {
    const [messages,update]=useState([])
    const [busy,wait]=useState(false)
    const flight=useRef(null)
    const end=useRef(null)
    useEffect(()=>()=>flight.current?.abort(),[])
    useEffect(()=>{end.current?.scrollIntoView({block:'nearest'})},[messages])
    const send=async question=>{
        if (flight.current||!question) return
        const [a,b]=sources
        const active=new AbortController()
        flight.current=active
        wait(true)
        const message='For index '+row.name+', '+question
        const body={message,workspace_key:workspace,report_timestamp:a.timestamp,compare_report_timestamp:b.timestamp}
        try {
            const response=await request('/chat',{method:'POST',headers:{'Content-Type':'application/json'},
                body:JSON.stringify(body),signal:active.signal})
            if (!response.ok) throw Error()
            const result=await response.json()
            if (!result.response || result.report_timestamp!==a.timestamp || result.compare_report_timestamp!==b.timestamp ||
                result.report_source!==a.file || result.compare_report_source!==b.file || result.tool_calls?.length) throw Error()
            if (!active.signal.aborted) update(prev=>[...prev,{question,text:result.response}])
        } catch {
            if (!active.signal.aborted) update(prev=>[...prev,{question,error:true}])
        } finally {
            if (!active.signal.aborted) {wait(false);flight.current=null}
        }
    }
    React.useLayoutEffect(()=>{askRef.current=send;return ()=>{askRef.current=null}})
    return <section className="d4-chat" aria-label="Chat about saved reports">
        <div className="d4-spread"><h2>Chat</h2><div className="d4-inline">
            <Action onClick={expand} icon="expand">{expanded?'Beside evidence':'Expand'}</Action>
            <Action onClick={close} aria-label="Close Chat" icon="exit"/></div></div>
        <div className="d4-label">{row.name} · saved only</div>
        <div className="d4-well">
            <b>Selected index · event counts</b>
            <p>[1] {count(row,0)} → [2] {count(row,1)}</p>
            <button className="d4-link" onClick={inspect}>{describeIndex(row)[0]} · Inspect <I n="arrow"/></button>
        </div>
        <div className="d4-thread" role="log">
            <p>Ask about the selected reports. Each question uses the saved comparison. No live search or model call.</p>
            {!messages.length&&<Action disabled={busy} onClick={()=>send('what changed in the coverage?')}>What changed in the coverage?</Action>}
            {messages.map((m,i)=><div key={i}>
                <div className="d4-question">{m.question}</div>
                {m.error?<p role="alert">The answer could not be matched to both reports. Reopen the briefing and check the selected runs.</p>:<>
                    <p className="d4-answer">{m.text.replace(/\*\*/g,'').replace(/\n{3,}/g,'\n\n')}</p>
                    <details><summary>How Discovery answered</summary>
                        <p>The comparison engine read the two selected blueprints and matched names. Each percentage uses the number of indexes checked in its own scope. No other Chat history or KB material was used.</p>
                        {sources.map((s,n)=><button key={n} className="d4-link" onClick={()=>open(s.file)}>[{n+1}] {s.file}</button>)}
                        <Action onClick={inspect}>Inspect {row.name}</Action>
                    </details>
                </>}
            </div>)}
            {busy&&<p role="status">Reading the selected reports…</p>}
            <div ref={end}/>
        </div>
        <Prompt name={row.name} ask={send} busy={busy}/>
    </section>
}
