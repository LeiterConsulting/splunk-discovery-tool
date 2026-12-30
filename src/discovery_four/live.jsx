// Host components supply the authenticated transport. These views hold no credentials or durable state.
function Connections({request,workspace,actions,privacy,stamps}) {
    const [check,update]=useState(null)
    const coverage=actions.reportCoverage
    const checked=check?.state==='checked'
    const pending=check?.state==='checking'
    async function verify(){
        update({state:'checking'})
        try {
            const r=await request('/api/discovery/services',{method:'POST',cache:'no-store'})
            if(!r.ok) throw Error()
            const data=await r.json()
            if(data.workspace!==workspace) throw Error()
            update(data)
        } catch {update({state:'unavailable'})}
    }
    const approved=check?.freshness_index_count
    const freshnessStates={
        missing:'Tools missing',off:'Pilot off for this user',probe:'Access checks only',
        no_indexes:'No approved indexes',identity:'Caller unconfirmed',incompatible:'Check tool versions',
        ready:!check?.freshness_enabled?'Module off':Number.isInteger(approved)?
            'Ready · '+approved+' approved '+(approved===1?'index':'indexes'):'Ready',
    }
    const services=[
        ['Discovery',check?.core==='listed'?'Core tools listed':'Check required tools',actions.discovery],
        ['Companion',check?.dependencies?'Dependencies listed':'Dependencies unavailable',actions.investigate],
        ['Index Freshness',freshnessStates[check?.freshness]||'Unconfirmed',actions.freshness||actions.modules],
        ['Constellation',check?.constellation==='listed'?check.inspect?'Create, Status and Inspect listed':'Create and Status listed':
            check?.constellation==='missing'?'Tools missing':'Check tool versions',actions.dashboards],
    ]
    return <div className="d4-content">
        <article className="d4-card d4-section">
            <div className="d4-label">Active Splunk connection</div>
            <div className="d4-spread"><h2>{actions.host||'No server configured'}</h2>
                {actions.access&&actions.host&&<Action primary disabled={pending||!!actions.changing} onClick={verify}>
                    {pending?'Checking…':'Check MCP tools'}</Action>}</div>
            {actions.host?<><p>{actions.trust}. The MCP token owner’s Splunk permissions determine which indexes and objects Discovery can read.</p>
                <p>Check MCP tools to confirm the Splunk identity and available tools without running event searches or creating dashboards.</p></>:
                actions.setup?<><p>Add a Splunk MCP URL and token, then select the saved connection. You can collect evidence without an AI model.</p>
                    <Action primary onClick={actions.setup}>Set up connection</Action></>:
                <p>Ask your administrator to assign a Splunk connection.</p>}
            <div role="status">
                {checked&&<><p><b>{check.tools} tools</b> · {check.identity_verified?'Splunk identity confirmed':'Identity unconfirmed'}</p>
                    <div className="d4-service-grid">{services.map(([name,detail,fn])=>
                        <button key={name} disabled={!fn} onClick={fn}><b>{name}</b><small>{detail}</small></button>)}</div>
                    <small>Listing a tool does not guarantee permission to run it. Check authoring separately in Dashboards.</small></>}
                {check&&!checked&&!pending&&<p>{check.state==='tls'?'Verified HTTPS is required.':
                    check.state==='token'?'Save an MCP token first.':'Could not verify this connection. Check Settings and try again.'}</p>}
            </div>
        </article>
        <div className="d4-columns"><article className="d4-card d4-section">
            <h2>Evidence on this host</h2>
            <p>{stamps.length} saved {stamps.length===1?'run':'runs'} · {coverage?
                number(coverage.indexed_files)+' of '+number(coverage.eligible_files)+' eligible report files indexed':'Knowledge Base coverage unconfirmed'}</p>
            <div className="d4-inline"><Action onClick={actions.library}>Report Library</Action>
                <Action onClick={actions.knowledge}>Knowledge Base</Action></div>
            {coverage&&actions.access&&<ReportMatches {...{request,workspace}} open={actions.report}/>}
            <p>Chat · {actions.model} · {privacy}</p>
        </article><article className="d4-card d4-section">
            <h2>{actions.switchProfile?'Switch connection':'Assigned connection'}</h2>
            {actions.switchProfile?<><p>Switching changes your reports, Chat, Knowledge Base and available tools. Save unfinished work first.</p>
                {actions.profileStatus==='loading'&&<p role="status">Loading saved connections…</p>}
                {actions.profileStatus==='error'&&<p role="alert">Could not load saved connections. Check Settings.</p>}
                {actions.profileStatus==='ready'&&!actions.profiles.length&&<p>No saved MCP connections yet.</p>}
                {actions.profiles.map(name=><div key={name} className="d4-spread d4-profile"><b>{name}</b>
                    {name===actions.profile?<span className="d4-tag">In use</span>:
                        <Action disabled={!!actions.changing||pending||actions.busy} onClick={()=>actions.switchProfile(name)}>
                            {actions.changing===name?'Switching…':'Use '+name}</Action>}</div>)}
                <Action onClick={actions.setup}>Manage in Settings</Action></>:
                <p>Your administrator manages which Splunk connection is assigned to this account.</p>}
        </article></div>
    </div>
}

function ReportMatches({workspace,request,open}) {
    const [query,write]=useState('index activity')
    const [result,show]=useState(null)
    async function search(event) {
        event.preventDefault()
        if(result?.busy||!query.trim()) return
        show({busy:true})
        try {
            const r=await request('/api/discovery/related-reports',{method:'POST',headers:{'Content-Type':'application/json'},
                body:JSON.stringify({query})})
            if(!r.ok) throw Error()
            const data=await r.json()
            if(data.workspace!==workspace || !Array.isArray(data.files)) throw Error()
            show({files:data.files})
        } catch {show({error:'Retrieval unavailable. Check the Knowledge Base and connection.'})}
    }
    return <form onSubmit={search}>
        <div className="d4-inline d4-fields">
            <label>Find indexed reports<input value={query} maxLength={300} disabled={result?.busy}
                onChange={e=>{write(e.target.value);show(null)}}/></label>
            <button className="d4-button" disabled={!query.trim()||result?.busy}>Search</button>
        </div>
        <small role="status">{result?.busy?'Searching…':result?.error||(!result?'Search this host’s Knowledge Base without sending a Chat message.':
            result.files.length?'Related files from up to six passages. Open a report to verify it.':'No registered report in the top matches.')}</small>
        {result?.files?.map(name=><button type="button" className="d4-link" key={name} onClick={()=>open(name)}>{name}<I n="out"/></button>)}
    </form>
}

function LiveCheck({context,claims,workspace,workspaceName,request,result,show}) {
    const planned=claims.filter(c=>Number.isSafeInteger(c.count)&&!c.untyped&&c.window)
    async function replay(){
        show({busy:true})
        try {
            const r=await request('/api/discovery/compare/check',{method:'POST',headers:{'Content-Type':'application/json'},
                body:JSON.stringify({context,mode:'replay',index:claims[0].index,first:claims[0].timestamp,second:claims[1].timestamp})})
            if(!r.ok) {
                show({error:r.status===409?'Refresh the reports and confirm the index is still enabled and accessible.':
                    'Could not confirm the original search. Check the connection and your permissions.'})
                return
            }
            const checks=assessReplay(claims,await r.json())
            if(!checks || workspace!==claims[0].workspace) throw Error()
            show({checks,at:new Date().toISOString()})
        } catch {show({error:'No matching reply. Check Splunk before trying again.'})}
    }
    return <section className="d4-card d4-section">
        <div className="d4-label">Live verification · {workspaceName}</div>
        <div className="d4-spread"><h2>Can Splunk reproduce these counts?</h2>
            {!!planned.length&&<Action primary disabled={result?.busy} onClick={replay}>{result?.busy?'Checking Splunk…':'Recheck in Splunk'}</Action>}</div>
        <p>{planned.length?'Run up to '+planned.length+' read-only count '+(planned.length===1?'search':'searches')+
            ' for '+claims[0].index+' using the original UTC windows, latest first. A difference or incomplete reply stops the check.':
            'No measured event count with an exact search window is available to replay.'}</p>
        {planned.length===1&&<p>Only the {when[claims.indexOf(planned[0])].toLowerCase()} count can be checked.</p>}
        {result?.checks?.some(v=>v.state==='different')&&<p role="alert" className="d4-disagreement">
            Live count differs. The handoff includes both observations. Investigate the difference before relying on this count.</p>}
        <div role="status">
            {result?.error&&<p>{result.error}</p>}
            {result?.checks?.map(v=><div className="d4-well d4-profile" key={v.i}>
                <b>{when[v.i]} · {v.state==='matched'?'Count matches':v.state==='different'?'Count differs':'Count unconfirmed'}</b>
                <p>Saved {number(claims[v.i].count)} · Splunk {v.observed===null?'unconfirmed':number(v.observed)} · {windowLabel(v.window)}</p>
            </div>)}
            {result?.checks?.length<planned.length&&<p>The earlier window was not run.</p>}
        </div>
        <small>Retention, late arrivals and permissions can change the result. Live checks stay separate from your saved assessments.</small>
        <ExampleLaunch>Why can a count change? Try a sample</ExampleLaunch>
    </section>
}

function DashboardStart({actions,request}) {
    const {dashboardView:view}=actions
    const ready=actions.canAuthor&&view.data?.can_inspect&&view.data.binding_key
    const checking=['idle','loading'].includes(view.status)||view.data?.support?.state==='checking'
    const [pending,setPending]=useState(null)
    const draftDashboard=prompt=>actions.hasChatDraft?setPending(prompt):actions.draftDashboard(prompt)
    return <>
        {pending&&<ConfirmAction title="Change the Chat draft?"
            description="This replaces any unsent text and switches the source to Latest + live. You can edit the question before sending."
            confirm="Replace draft" onCancel={()=>setPending(null)} onConfirm={()=>{setPending(null);actions.draftDashboard(pending)}}/>}
        <article className="d4-card d4-section">
            <div className="d4-label">Splunk Dashboard Studio</div>
            <div className="d4-spread"><h2>{actions.dashboardSummary}</h2>
                <Action disabled={view.status==='loading'} onClick={()=>actions.refreshDashboard({refresh:true})}>Check authoring</Action></div>
            <p>{actions.canAuthor?'Start from a report or ask Chat to plan a dashboard. Check the source and panel outline before creating anything.':
                checking?'Checking the current connection…':view.data?.blocked_reason||'Check tools and privacy settings before starting a plan.'}</p>
            <div className="d4-inline">
                {actions.canAuthor&&<Action primary icon="chat" disabled={actions.busy} onClick={()=>draftDashboard(
                    'Plan a one-page Constellation dashboard with four complementary panels. Ask about my source, time range and question before choosing the panels.'
                )}>Plan in Chat</Action>}
                <Action onClick={actions.library}>Browse reports</Action>
                <Action onClick={actions.dashboardDetails}>Dashboard capability</Action>
                {!actions.canAuthor&&!checking&&<Action disabled={actions.busy} onClick={()=>draftDashboard(
                    'Help me design a Splunk dashboard using panel SPL only. Ask me for the source and time range first.')}>Draft panel SPL in Chat</Action>}
                <a href="/static/show-how-it-works.html#create" target="_blank" rel="noreferrer">View example ↗</a></div>
        </article>
        {ready&&<InspectIndex key={ready} binding={ready} {...{actions,request,draftDashboard}}/>}
        {actions.dashboardHistory.status==='success'&&actions.dashboardHistory.items.length>0&&
            <article className="d4-card d4-section d4-recent-plans">
                <div className="d4-label">Your recent requests</div>
                <h2>Continue in Splunk</h2>
                {actions.dashboardHistory.items.map(op=><section key={op.request_id}>
                    <div className="d4-spread">
                        <b>{op.title||'Untitled dashboard'}</b><span>{actions.dashboardLabel(op)}</span>
                    </div>
                    <p>{[op.connection_label,op.splunk_user,actions.dashboardTime(op.created_at)].filter(Boolean).join(' · ')}</p>
                    <div className="d4-inline">
                        {op.receipt?.view_url&&<a href={op.receipt.view_url} target="_blank" rel="noopener noreferrer">Open Dashboard ↗</a>}
                        {op.receipt?.edit_url&&<a href={op.receipt.edit_url} target="_blank" rel="noopener noreferrer">Edit in Constellation ↗</a>}
                    </div>
                    {op.recovery?.message&&<p>{op.recovery.message}</p>}
                    {actions.dashboardLinks(op)}
                </section>)}
            </article>}
    </>
}

function InspectIndex({binding,actions,request,draftDashboard}) {
    const [index,pick]=useState('')
    const [earliest,range]=useState('-1h')
    const [options,list]=useState([])
    const [result,show]=useState(null)
    const valid=/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,119}$/.test(index)
    async function inspect(load) {
        show({busy:true})
        const scope={source:{kind:'index',index},time_range:{earliest,latest:'now'}}
        const body=load?{binding_key:binding}:{binding_key:binding,scope,refresh:true}
        try{
            const r=await request('/api/dashboards/'+(load?'source-options':'inspect-source'),
                {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})
            if(!r.ok) throw Error()
            const data=await r.json()
            if(load){list(data.options);show({note:data.options.length+' choices loaded. You can also enter another permitted index.'});return}
            const p=data.profile
            if(p?.status==='empty'){show({note:'No rows in the selected window. Try another range or index.'});return}
            if(p?.status!=='observed'||!sameFields(scope,data.scope)) throw Error()
            show({sample:p.sample,fields:p.fields.map(f=>f.name)})
        } catch {show({note:'Could not verify this source. Check authoring and the selected connection before retrying.'})}
    }
    return <article className="d4-card d4-section">
        <div className="d4-label">Constellation · read only</div>
        <h2>Inspect a source before planning</h2>
        <p>Check a bounded sample on this connection. Only field names and sample coverage appear here.</p>
        <fieldset disabled={!!result?.busy} className="d4-inline d4-fields">
            <label>Index<input list="d4-index-options" maxLength={120} value={index} onChange={e=>{pick(e.target.value);show(null)}}/></label>
            <datalist id="d4-index-options">{options.map(name=><option key={name} value={name}/>)}</datalist>
            <Action onClick={()=>inspect(true)}>List indexes</Action>
            <label>Window<select value={earliest} onChange={e=>{range(e.target.value);show(null)}}>
                {['-15m','-1h','-24h','-7d'].map(t=><option key={t} value={t}>Last {t.slice(1)}</option>)}</select></label>
            <Action disabled={!valid||!!result?.busy} primary onClick={()=>inspect(false)}>Inspect source</Action>
        </fieldset>
        <div role="status">{result?.busy?'Checking Splunk…':result?.note}
            {result?.sample&&<div className="d4-well d4-profile">
                <b>{index} · last {earliest.slice(1)} · {result.sample.rows} sampled rows · {result.sample.completion} sample</b>
                <p>{result.fields.join(', ')||'No field names confirmed.'}</p>
                <Action icon="chat" disabled={actions.busy} onClick={()=>draftDashboard(
                    'Plan a Constellation dashboard for index='+index+' over the last '+earliest.slice(1)+'. Inspect this source and propose panels supported by its fields.'
                )}>Draft request in Chat</Action>
            </div>}
        </div>
    </article>
}
