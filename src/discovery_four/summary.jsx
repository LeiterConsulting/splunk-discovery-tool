// This editor receives a run from the host. A portable template cannot select data or a provider.
const startingBriefs = {
    decision:{audience:'Splunk service owner',purpose:'Which issue deserves attention first, and what would justify action?',
        topics:['risks','inventory','gaps']},
    handoff:{audience:'Incoming shift analyst',purpose:'Which signals need a second check before we escalate?',
        topics:['activity','alerts','gaps']},
    technical:{audience:'Splunk engineer',purpose:'Which collection limits could change our interpretation of the results?',
        topics:['gaps','inventory','activity','recommendations']},
}
function briefPreset(style) {
    return {version:summaryContract.version,style,...startingBriefs[style],context:''}
}
function validBrief(d) {
    return d?.version===summaryContract.version && typeof d.style==='string' && Object.hasOwn(summaryContract.styles,d.style) &&
        Array.isArray(d.topics) && d.topics.length>0 && d.topics.length===new Set(d.topics).size &&
        d.topics.every(key=>typeof key==='string'&&Object.hasOwn(summaryContract.topics,key)) &&
        Object.entries(summaryContract.fields).every(([key,n])=>typeof d[key]==='string'&&d[key].length<=n&&
            (key==='context'||d[key].trim())&&!/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]/.test(d[key]))
}
function briefFile(name,text,type='text/plain'){
    const url=URL.createObjectURL(new Blob([text],{type}))
    try{
        const link=document.createElement('a')
        link.href=url
        link.download=name
        link.click()
    }finally{setTimeout(()=>URL.revokeObjectURL(url),1000)}
}
// An anchor click hands off to the browser. It cannot confirm a file was saved.
function TextDownload({filename,text,children,...props}){
    const [receipt,record]=useState(null)
    const status=useRef(null)
    useEffect(()=>{record(null)},[filename,text])
    useEffect(()=>{
        if(receipt)status.current?.scrollIntoView({block:'nearest'})
    },[receipt])
    function download(){
        let requested=false
        try{
            briefFile(filename,text,'text/plain;charset=utf-8')
            requested=true
        }catch{ /* Do not include browser errors or file contents in the receipt. */ }
        record(last=>({attempt:(last?.attempt||0)+1,requested}))
    }
    return <>
        <Action {...props} icon="download" onClick={download}>{children}</Action>
        <div ref={status} className="d4-download-status" role="status" aria-atomic="true">
            {receipt&&<><strong>{receipt.requested?'Download requested':'Could not request download'}{receipt.attempt>1?' · attempt '+receipt.attempt:''}</strong>
                <div>{filename}</div>
                {receipt.requested?'Check your browser’s downloads.':'Try again or check browser permissions.'}</>}
        </div>
    </>
}
function SummaryPurpose({design}){
    if(!validBrief(design)) return null
    return <div className="d4-purpose">
        <strong>{summaryContract.styles[design.style]} · {design.audience}</strong>
        <p>{design.purpose}</p>
        {design.context.trim()&&<p><b>Owner context · unverified</b> {design.context}</p>}
    </div>
}
// Use the same wording and record numbers in the preview and the handoff file.
function briefReading(product,route){
    if(!product)return {title:'Summary outline'}
    const claims=Array.isArray(product.claims)?product.claims:[]
    const citedLine=({text,cited})=>[text,...cited.map(i=>'['+i+']')].join(' ')
    const model=route==='model'
    const fallback=route==='fallback'
    if(claims.length){
        return {
            title:model?'Report findings · AI helped choose the focus':'Report findings · Discovery',
            origin:'Discovery wrote these findings using the numbered records below. Figures come from the saved report.',
            lines:claims.map(citedLine),
            review:product.review||(fallback?'Discovery withheld the model’s wording and used the saved evidence.':''),
        }
    }
    return {
        title:product.interpretation?'Model interpretation · verify independently':'Evidence only',
        lines:product.interpretation?[citedLine({text:product.interpretation,cited:product.cited})]:[],
        review:product.review||(fallback?'A cited interpretation was unavailable. Review the saved records below.':''),
        unavailable:fallback&&!product.interpretation,
    }
}
function SummaryDesigner({stamp,workspace,initial,model,canSave,busy,privateMode,onClose,onBuild,onInspect,onChat,onSave}) {
    const [design,setDesign]=useState(()=>validBrief(initial?.design)?initial.design:briefPreset('decision'))
    const [result,show]=useState(initial?.result||null)
    const [pending,wait]=useState('')
    const [error,warn]=useState('')
    const [tip,notify]=useState('')
    const dialog=useRef(null), importFile=useRef(null), controller=useRef(null), preview=useRef(null)
    const valid=validBrief(design)
    const product=result?.summary_product
    const reading=briefReading(product,result?.report_route)
    React.useLayoutEffect(()=>{
        const node=dialog.current
        node.showModal()
        return ()=>{controller.current?.abort();node.close()}
    },[])
    const change=patch=>{setDesign({...design,...patch});show(null);warn('');notify('')}
    const draft={design,result}
    const close=()=>onClose(draft)
    function choose(style){
        const preset=briefPreset(style)
        // Preserve an author's wording when changing presentation.
        for(const key of ['audience','purpose']) if(design[key]!==startingBriefs[design.style][key]) preset[key]=design[key]
        if(design.topics.join()!==startingBriefs[design.style].topics.join()) preset.topics=design.topics
        change({...preset,context:design.context})
    }
    async function loadTemplate(e) {
        const file=e.target.files?.[0]
        e.target.value=''
        if(!file)return
        try{
            if(file.size>8192)throw Error()
            const fields=JSON.parse(await file.text())
            const imported={...fields,context:''}
            if(Object.keys(fields).sort().join()!=='audience,purpose,style,topics,version'||!validBrief(imported))throw Error()
            change(imported)
            notify('Template loaded. Review it and add context for this run.')
        }catch{warn('Choose a valid Discovery summary template. It must contain only the audience, purpose, style, topics and version.')}
    }
    async function build(mode){
        if(!valid||pending)return
        wait(mode);warn('');notify('')
        const call=new AbortController()
        controller.current=call
        try{
            const value=await onBuild(design,mode,call.signal)
            if(!call.signal.aborted){
                show(value)
                requestAnimationFrame(()=>{
                    preview.current?.focus({preventScroll:true})
                    if(dialog.current)dialog.current.scrollTop=Math.max(0,(preview.current?.offsetTop||0)-dialog.current.querySelector('header').offsetHeight)
                })
            }
        }catch(e){if(!call.signal.aborted)warn(e.message||'Could not read this report. Check the connection and try again.')}
        finally{if(!call.signal.aborted)wait('')}
    }
    function download(){
        const text=[summaryContract.styles[design.style]+' · '+design.audience,workspace+' · '+label(stamp)+' server time',result.report_source,
            '\nPurpose',design.purpose, ...(design.context.trim()?['\nOwner context · unverified',design.context]:[]),
            '\n'+reading.title,...(reading.origin?[reading.origin]:[]),...reading.lines,
            ...(reading.review?['\nReview note',reading.review]:[]),
            '\nSaved records', ...product.records.map((r,i)=>'['+(i+1)+'] '+r.title+' · '+r.text+'\n    '+r.source),
            '\nNext check',product.check].join('\n')
        briefFile('discovery-'+stamp+'-'+design.style+'.txt',text)
    }
    return <dialog className="d4-confirmation d4-designer" ref={dialog} aria-labelledby="d4-brief-title"
            onCancel={e=>{e.preventDefault();close()}} onKeyDown={e=>e.stopPropagation()}>
        <header className="d4-spread"><div>
            <div className="d4-label">{workspace} · {label(stamp)} · server time</div>
            <h3 id="d4-brief-title">Tailor summary</h3></div>
            <Action onClick={close}>Close</Action>
        </header>
        <div className="d4-design-columns">
            <fieldset disabled={!!pending} aria-label="Summary definition">
                <div className="d4-formats">{Object.entries(summaryContract.styles).map(([id,name])=>
                    <button type="button" key={id} aria-pressed={design.style===id} onClick={()=>choose(id)}>{name}</button>)}</div>
                {Object.entries(summaryContract.fields).map(([key,max])=>{
                    const props={value:design[key],maxLength:max,onChange:e=>change({[key]:e.target.value})}
                    return <label key={key}>{{audience:'Who is this for?',purpose:'What decision or question should it address?',context:'Owner context (optional)'}[key]}
                        {key==='audience'?<input required {...props}/>:<textarea rows={key==='context'?2:3} required={key==='purpose'} {...props}
                            placeholder={key==='context'?'Business constraints or assumptions to check. Keep secrets out.':''}/>}</label>
                })}
                <fieldset><legend>Include in the summary</legend>
                    <div className="d4-design-topics">{Object.entries(summaryContract.topics).map(([key,name])=>
                        <label key={key}><input type="checkbox" checked={design.topics.includes(key)} onChange={e=>change({
                            topics:e.target.checked?[...design.topics,key]:design.topics.filter(x=>x!==key)})}/>{name}</label>)}</div>
                </fieldset>
                <small>Coverage limits always travel with the summary. The first selected topic guides the next check.</small>
                <div className="d4-inline">
                    <Action onClick={()=>importFile.current.click()}>Load template</Action>
                    <input type="file" hidden ref={importFile} accept=".json,application/json" aria-label="Summary template file" onChange={loadTemplate}/>
                    <Action disabled={!valid} onClick={()=>{
                        const {context,...portable}=design
                        briefFile('discovery-'+design.style+'.json',JSON.stringify(portable,null,2),'application/json')
                        notify('Template contains your wording and topic choices. Context and report data were left out.')
                    }}>Download template</Action>
                </div>
                <small>Templates include audience, purpose, format and topics. Loading one replaces these choices and clears owner context.</small>
                {tip&&<p role="status">{tip}</p>}
            </fieldset>
            <section className="d4-design-preview" aria-label="Tailored summary" ref={preview} tabIndex="-1">
                <div className="d4-label">{reading.title}</div>
                {valid?<SummaryPurpose design={design}/>:<p role="alert">Enter an audience and purpose and choose at least one section.</p>}
                {!product&&<><ol>{design.topics.map(k=><li key={k}>{summaryContract.topics[k]}</li>)}<li>Coverage limits</li><li>Next check</li></ol>
                    <p>Build a separate brief from this run. Original files and the Knowledge Base stay unchanged.</p></>}
                {product&&<>
                    {reading.origin&&<small>{reading.origin}</small>}
                    {reading.lines.map((line,i)=><p key={i}>{line}</p>)}
                    {reading.review&&<p role={reading.unavailable?'alert':'status'}><strong>Review note</strong><br/>{reading.review}</p>}
                    <strong>Saved records</strong>
                    {product.records.map((r,i)=><article key={i}>
                        <strong>[{i+1}] {r.title}</strong><p>{r.text}</p>
                        {r.paths.length>0&&<button className="d4-link" type="button" onClick={()=>onInspect(r.paths[0],draft)}>
                            Inspect {r.title.toLowerCase()} <span aria-hidden="true">↗</span></button>}
                    </article>)}
                    <p><strong>Next check</strong><br/>{product.check}</p>
                    <div className="d4-inline">
                        <Action onClick={download}>Download brief</Action>
                        {model&&<Action disabled={busy||!!pending} primary onClick={()=>onChat(draft)}>Use in Chat</Action>}
                    </div>
                    <small>The text download includes context and references. {model?'Chat uses this design until you clear it or change reports.':''}</small>
                </>}
                {error&&<p role="alert">{error}</p>}
                <div className="d4-inline">
                    {!product&&<Action disabled={!valid||!!pending} primary onClick={()=>build('evidence')}>{pending==='evidence'?'Reading…':'Build from evidence'}</Action>}
                    {model&&<Action disabled={!valid||!!pending} onClick={()=>build('interpret')}>{pending==='interpret'?'Writing…':reading.lines?.length?'Interpret again':'Interpret with AI'}</Action>}
                </div>
                <small>{model?'AI sends selected excerpts, audience and purpose'+(privateMode?'':' and owner context')+' to '+model+'. Provider charges may apply.':'Evidence only · No model available here.'}
                    {privateMode?' Incognito keeps optional owner context out of model requests and shared summaries. Keep secrets out of all fields.':''}</small>
                {canSave&&<div className="d4-design-save">
                    <Action disabled={!valid||!!pending} onClick={()=>onSave(draft)}>Review shared generation</Action>
                    <small>Create the first saved summary for this run with this design and separate operational panels.</small>
                </div>}
            </section>
        </div>
    </dialog>
}

// Only show server-masked text. Never use the original as a fallback for copying or saving.
function SummaryShare({stamp,workspace,synthetic,sections,records,gaps,request,copy}) {
    const [open,toggle]=useState(false)
    const [result,setResult]=useState(null)
    const [status,notify]=useState('')
    const modal=useRef(null)
    React.useLayoutEffect(()=>{
        if(!open)return
        const node=modal.current
        node.showModal()
        const abort=new AbortController()
        const lines=section=>[...(section?.paragraphs||[]),...(section?.items||[])]
        const citations=records.map((row,i)=>'['+(i+1)+'] '+(
            typeof row?.title==='string'&&typeof row?.text==='string'?row.title+' · '+row.text:'Record unavailable'))
        const text=[
            'Discovery · Executive summary'+(synthetic?' · Synthetic example':''),
            workspace+' · '+label(stamp)+' server time',
            'Model interpretation of one saved run. Verify claims against the source before acting.',
            '', 'What this run found', ...lines(sections.finding),
            ...lines(sections.trend),
            ...(lines(sections.risk).length?['','Risks to verify',...lines(sections.risk)]:[]),
            '', 'Evidence gaps',
            ...(gaps.length?gaps:['No limitations listed here. Check the source for coverage.']),
            '', 'Next check',
            ...(lines(sections.next).length?lines(sections.next):['Confirm coverage and scope against the saved findings.']),
            '', 'Source · v2_intelligence_blueprint_'+stamp+'.json',
            ...(citations.length?citations:['This summary has no numbered source records.'])
        ].join('\n')
        async function prepare(){
            try{
                const response=await request('/api/incognito/export',{method:'POST',signal:abort.signal,
                    headers:{'Content-Type':'application/json'},
                    body:JSON.stringify({text,filename:'summary-'+stamp+'.txt'})})
                if(!response.ok)throw Error()
                const value=await response.json()
                if(typeof value?.content!=='string'||!value.content.trim())throw Error()
                if(!abort.signal.aborted)setResult(value.content)
            }catch{
                if(!abort.signal.aborted)notify('Could not prepare a masked copy. Close and retry after checking access and Incognito settings.')
            }
        }
        prepare()
        return ()=>{abort.abort();node.close()}
    },[open])
    return <>
        <Action icon="share" onClick={()=>{setResult(null);notify('');toggle(true)}}>Share summary</Action>
        {open&&<dialog ref={modal} className="d4-share-summary" aria-labelledby="d4-share-title"
            onKeyDown={e=>e.stopPropagation()} onCancel={e=>{e.preventDefault();toggle(false)}}>
            <div className="d4-spread">
                <h2 id="d4-share-title">Review summary for sharing</h2>
                <Action onClick={()=>toggle(false)}>Close</Action>
            </div>
            <p>Discovery replaces recognized names with stand-ins locally. Check for sensitive details before sharing. This copy includes the summary and references only. It grants no access to the report.</p>
            {result&&<pre tabIndex={0} aria-label="Summary with stand-ins">{result}</pre>}
            <p role="status">{status||(!result?'Preparing a copy with stand-ins…':'')}</p>
            {result&&<div className="d4-inline">
                <Action primary onClick={async()=>notify(await copy(result)?'Summary copied.':'Could not copy. Select the text or download the file.')}>Copy summary</Action>
                <TextDownload filename={'summary-'+stamp+'-stand-ins.txt'} text={result}>Download summary</TextDownload>
            </div>}
        </dialog>}
    </>
}
