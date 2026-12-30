// Generated from the offline exercise. This module has no workspace, account,
// model, storage or request dependency, including for the downloaded handoff.
const sampleReplay = /* VERIFIED_REPLAY */
const sampleSteps = [['runs','Compare runs'],['cause','Test the cause'],['share','Share evidence']]
const sampleLabels = {first:'First count', repeat:'Repeat count', arrivals:'Arrivals'}
const sampleTime = seconds => new Date(Number(seconds)*1000).toISOString().slice(11,19)
const sampleMinute = seconds => sampleTime(seconds).slice(0,5)

function sampleFacts({activity,exchanges}) {
    const [first,repeat,arrivals]=exchanges
    const {earliest_time:start,latest_time:end}=first.request.params.arguments
    const result=exchange=>exchange.response.result.structuredContent.results[0]
    const batches=activity.map(batch=>{
        const included=Number(batch._time)>=Number(start) && Number(batch._time)<Number(end)
        return {...batch,first:included && Number(batch._indextime)<=first.observed_at,
            repeat:included && Number(batch._indextime)<=repeat.observed_at}
    })
    const late=batches.find(b=>b.repeat&&!b.first)
    const date=new Date(Number(start)*1000).toISOString().slice(0,10)
    const name=activity[0].index
    const checks=[first,repeat].map(item=>({
        id:item.id,at:sampleMinute(item.observed_at),count:result(item).event_count,
        start:sampleMinute(item.request.params.arguments.earliest_time),
        end:sampleMinute(item.request.params.arguments.latest_time)
    }))
    const [a,b]=checks
    const note=[
        {text:'Keep both counts and record when each was taken.'},
        {text:`The ${name} searches included ${a.start} and excluded ${a.end} UTC. They returned ${a.count} events at ${a.at} and ${b.count} at ${b.at}.`, refs:['first','repeat']},
        {text:`${result(arrivals).late_events} events from ${sampleTime(late._time)} were indexed at ${sampleMinute(late._indextime)}. This sample counts events as soon as they are indexed. That explains the difference here.`, refs:['arrivals']},
        {text:'In a live investigation, verify the caller’s access, search completion and indexing times before attributing a change to late arrivals.'}
    ]
    return {checks,batches,date,name,note}
}

function downloadSample({note,date,name}) {
    const lines=note.map(({text,refs})=>text+(refs?' '+refs.map(id=>'['+sampleLabels[id]+']').join(' '):''))
    const records=sampleReplay.exchanges.map(item=>sampleLabels[item.id]+' · '+sampleTime(item.observed_at)+' UTC\n'+JSON.stringify(item,null,2))
    const text=[`Discovery · Synthetic example · ${name} · ${date} UTC`,
        'Offline simulation. No live search or AI call. No saved Discovery decision.',
        ...lines,'Sample batches · _time and _indextime are Unix seconds',JSON.stringify(sampleReplay.activity,null,2),
        'Simulated MCP exchanges',...records].join('\n\n')
    const url=URL.createObjectURL(new Blob([text+'\n'],{type:'text/plain;charset=utf-8'}))
    const link=document.createElement('a')
    link.href=url
    link.download='edge-demo-synthetic-handoff.txt'
    link.click()
    setTimeout(()=>URL.revokeObjectURL(url),2000)
}

function SampleRuns({checks}) {
    return <div className="d4-sample-grid">
        <div><h3>Did the search window move?</h3>
            <table aria-label="Sample event counts by observation time">
                <thead><tr><th>Checked at</th><th>Event time (UTC)</th><th>Events</th></tr></thead>
                <tbody>{checks.map(c=><tr key={c.id}><td>{c.at}</td><td>{c.start} – {c.end}</td><td><b>{c.count}</b></td></tr>)}</tbody>
            </table>
            <small>Both searches include the start of the hour and exclude its end.</small>
        </div>
        <aside><div className="d4-label">What you can say</div>
            <h3>Same window, later observation</h3>
            <p>Both requests cover the same hour. The counts alone can’t explain the difference. Check when Splunk indexed the events.</p>
        </aside>
    </div>
}

function SampleBatches({checks,batches}) {
    const [at,setAt]=useState('first')
    const selected=checks.find(item=>item.id===at)
    return <div className="d4-sample-grid">
        <div><h3>Which events could each search see?</h3>
            <table aria-label="Sample batches in UTC"><thead><tr><th>Event time</th><th>Indexed</th><th>Events</th><th>Counted in</th></tr></thead>
                <tbody>{batches.map((b,i)=><tr key={i} data-late={b.repeat&&!b.first}>
                    <td>{sampleTime(b._time)}</td><td>{sampleTime(b._indextime)}</td><td>{b.events}</td>
                    <td>{b.first?'Both':b.repeat?'Second only':'Outside hour'}</td>
                </tr>)}</tbody>
            </table>
            <small>This simulation makes an event visible as soon as it is indexed. The event at {checks[0].end} falls outside both searches.</small>
        </div>
        <aside><div className="d4-label">Replay the sample</div>
            <div aria-live="polite" aria-atomic="true"><strong data-testid="sample-count">{selected.count}</strong> events visible
                <p>{at==='first'?'The two late events haven’t arrived yet.':'The two late events are now visible.'}</p>
            </div>
            <SwitchBar label="Observation time in UTC" items={checks.map(c=>[c.id,'At '+c.at])} current={at} choose={setAt}/>
        </aside>
    </div>
}

function SampleHandoff({facts,inspect}) {
    const [saved,setSaved]=useState(false)
    const [title,...paragraphs]=facts.note
    return <div className="d4-sample-note">
        <div className="d4-label">Sample shift handoff · {facts.date} UTC</div>
        <h3>{title.text}</h3>
        {paragraphs.map(({text,refs},i)=><p key={i}>{text} {refs?.map(id=><button type="button"
            className="d4-sample-cite" key={id} onClick={()=>inspect(id)}>{sampleLabels[id]}</button>)}</p>)}
        <Action primary icon="download" onClick={()=>{downloadSample(facts);setSaved(true)}}>Download sample handoff</Action>
        <small role="status">{saved?'Download requested · edge-demo-synthetic-handoff.txt':'Includes the note, sample batches and all three source records. Nothing is saved to Discovery.'}</small>
    </div>
}

function DeveloperExamples() {
    return <details className="d4-example-files">
        <summary>Developer examples</summary>
        <p>Open the standalone kit in a new tab to inspect the files and reuse them under the MIT license.</p>
        <div className="d4-example-links">{[
            ['investigate/changing-count','Reproduce the two counts'],
            ['discover','Trace a dashboard to its index'],
            ['investigate','Inspect a grouped search'],
            ['create','Trace four panels to three rows']
        ].map(([hash,title])=><a key={hash} href={'/static/show-how-it-works.html#'+hash}
            target="_blank" rel="noopener noreferrer">{title} <I n="out" size={14}/></a>)}</div>
        <p>Run the exercise from a checkout without credentials or network access.</p>
        <pre>python -m examples.challenges changing-count --json</pre>
        <small>Source data · examples/fixtures/changing-count/activity.csv</small>
    </details>
}

function SampleSource({exchange,facts}) {
    const {request,response,id}=exchange
    const args=request.params.arguments
    const row=response.result.structuredContent.results[0]
    const arrivals=id==='arrivals'
    const [first,repeat]=facts.checks
    return <>
        <div aria-live="polite" className="d4-sample-readout">
            <b>{arrivals?row.late_events+' events indexed after '+first.at+' through '+repeat.at:
                row.event_count+' events at '+sampleMinute(exchange.observed_at)}</b>
            <small>{facts.name} · {facts.date} · {sampleMinute(args.earliest_time)} to {sampleMinute(args.latest_time)} UTC · end excluded</small>
        </div>
        <pre>{args.query}</pre>
        <details className="d4-sample-raw">
            <summary>View MCP request and response{arrivals?' and sample batches':''}</summary>
            <pre key={id} data-testid="sample-exchange">{JSON.stringify(exchange,null,2)}</pre>
            {arrivals&&<><b>Sample batches · Unix seconds</b><pre>{JSON.stringify(sampleReplay.activity,null,2)}</pre></>}
        </details>
    </>
}

function InvestigationExample({close}) {
    const facts=useMemo(()=>sampleFacts(sampleReplay),[])
    const [first,repeat]=facts.checks
    const [step,choose]=useState('runs')
    const [record,select]=useState('first')
    const exchange=sampleReplay.exchanges.find(item=>item.id===record)
    const details=useRef(null), section=useRef(null)
    const group=React.useId()
    const inspect=id=>{
        select(id)
        details.current.open=true
        details.current.querySelector('input[value="'+id+'"]').focus({preventScroll:true})
        details.current.scrollIntoView({block:'start'})
    }
    const change=next=>{
        details.current.open=false
        select(next==='runs'?'first':'arrivals')
        choose(next)
    }
    const advance=()=>{
        change(step==='runs'?'cause':step==='cause'?'share':'runs')
        section.current.focus({preventScroll:true})
        section.current.scrollIntoView({block:'start'})
    }
    return <section data-testid="investigation-example" className="d4-example">
        <div className="d4-spread">
            <span className="d4-label">Synthetic example · <span className="d4-example-index">{facts.name}</span> · <time>{facts.date} UTC</time></span>
            {close&&<Action icon="left" onClick={close}>Return to investigation</Action>}
        </div>
        <h2>Why did the same hour gain two events?</h2>
        <p>Your colleague saw {first.count} events. Five minutes later you saw {repeat.count}. Follow the evidence without running a live search.</p>
        <div ref={section} tabIndex={-1} className="d4-sample-steps" role="group" aria-label="Sample investigation">
            <SwitchBar label="Investigation steps" items={sampleSteps} current={step} choose={change}/>
            <article className="d4-card">
                {step==='runs'?<SampleRuns {...facts}/>:step==='cause'?<SampleBatches {...facts}/>:<SampleHandoff facts={facts} inspect={inspect}/>}
                <div className="d4-spread d4-sample-actions">
                    <small>{step==='runs'?'In Briefing, use Inspect saved records to compare the original measurements.':
                        step==='cause'?'Recheck in Splunk requests a new count. It cannot establish when individual events arrived.':
                        'Use Hand off in Briefing for your own evidence.'}</small>
                    {step==='share'&&close&&<Action onClick={close}>Close sample</Action>}
                    <Action primary={step!=='share'} onClick={advance}>{step==='runs'?'Check arrival times':step==='cause'?'Prepare a handoff':'Start again'}<I n="arrow"/></Action>
                </div>
            </article>
        </div>
        <details ref={details}>
            <summary>Inspect the searches and source records</summary>
            <p>Discovery reads saved reports locally. A live check can use the Model Context Protocol (MCP) to ask Splunk for a fresh result. These three exchanges are simulated.</p>
            <fieldset className="d4-sample-records">
                <legend className="sr-only">Sample record</legend>
                {sampleReplay.exchanges.map(x=><label key={x.id}>
                    <input type="radio" name={group} value={x.id} checked={x.id===record} className="sr-only"
                        onChange={()=>{
                            select(x.id)
                            if(details.current.querySelector('.d4-sample-raw').open)
                                details.current.scrollIntoView({block:'start'})
                        }}/>
                    {sampleLabels[x.id]}<small>{sampleMinute(x.observed_at)} UTC</small>
                </label>)}
            </fieldset>
            <SampleSource key={step} exchange={exchange} facts={facts}/>
            <Action icon="up" onClick={()=>{details.current.open=false;section.current.focus()}}>Back to the example</Action>
        </details>
        <DeveloperExamples/>
    </section>
}

// A native dialog keeps the originating filters, evidence, and drafts mounted.
function ExampleLaunch({children}) {
    const [open,setOpen]=useState(false)
    const modal=useRef(null), trigger=useRef(null)
    React.useLayoutEffect(()=>{
        if(!open) {
            trigger.current?.focus({preventScroll:true})
            trigger.current=null
            return
        }
        const node=modal.current
        node.showModal()
        return ()=>node.close()
    },[open])
    return <>
        <Action icon="play" aria-haspopup="dialog" onClick={e=>{trigger.current=e.currentTarget;setOpen(true)}}>{children}</Action>
        {open&&<dialog data-testid="investigation-example-dialog" className="d4-example-dialog"
            ref={modal} aria-label="How it works · Sample investigation" onCancel={()=>setOpen(false)}
            onKeyDown={e=>e.stopPropagation()}>
            <InvestigationExample close={()=>setOpen(false)}/>
        </dialog>}
    </>
}
