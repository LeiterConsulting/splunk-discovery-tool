// Presentation only. The host owns the draft, scope, permission checks and writes.
function WorkflowNav({label,items,current,onSelect,disabled}) {
    return <div className="d4-flow" role="group" aria-label={label}>
        {items.map(([id,name],i)=><button type="button" key={id} disabled={!!disabled}
            aria-pressed={id===current} onClick={()=>onSelect(id)}>
            <span aria-hidden="true">{i+1}</span>{name}
        </button>)}
    </div>
}

function ConfirmAction({title,description,confirm,onConfirm,onCancel,destructive=false}) {
    const dialog=useRef(null)
    const titleId=React.useId()
    React.useLayoutEffect(()=>{
        const node=dialog.current
        node.showModal()
        return ()=>node.close()
    },[])
    return <dialog ref={dialog} aria-labelledby={titleId} className="d4-confirmation" onKeyDown={e=>{
        e.stopPropagation()
        if(e.key==='Escape'){e.preventDefault();onCancel()}
    }} onCancel={onCancel}>
        <h3 id={titleId}>{title}</h3>
        <div>{description}</div>
        <div className="d4-inline">
            <Action onClick={onCancel}>Cancel</Action>
            <Action primary data-danger={destructive||undefined} onClick={onConfirm}>{confirm}</Action>
        </div>
    </dialog>
}

const planSteps=[['brief','Brief'],['source','Source'],['panels','Panels'],['review','Review']]
function planStep(field='') {
    if (/^(source|time_range)/.test(field)) return 'source'
    if (/^(pages|panels)/.test(field)) return 'panels'
    return 'brief'
}

function PanelEditor({draft,update,setPage,limits,total}) {
    const change=(page,fn)=>setPage(page,current=>({...current,panels:fn(current.panels)}))
    const move=(page,from,to)=>change(page,panels=>{
        const copy=panels.slice()
        copy.splice(to,0,...copy.splice(from,1))
        return copy
    })
    return <div className="d4-panel-editor">
        <p className="d4-hint">Describe what each panel should show. Constellation chooses the layout.
            Up to {limits.panelsPerPage} panels per page and {limits.panelsTotal} in total.</p>
        {draft.pages.map((page,i)=><section key={i}>
            <div className="d4-spread">
                <label>Page {i+1} name<input maxLength={limits.pageName} value={page.name}
                    onChange={e=>{const name=e.target.value;setPage(i,p=>({...p,name}))}}/></label>
                {draft.pages.length>1&&<button className="d4-link" type="button" onClick={()=>update(d=>({...d,
                    pages:d.pages.filter((_,j)=>i!==j)}))}>Remove page</button>}
            </div>
            {page.panels.map((panel,j)=><div key={j} className="d4-panel-input">
                <span>{j+1}</span>
                <textarea aria-label={'Panel '+(j+1)+' on page '+(i+1)} maxLength={limits.panel}
                    value={panel} rows={2} placeholder="Event arrivals over time"
                    onChange={e=>{const value=e.target.value;change(i,items=>items.map((p,n)=>n===j?value:p))}}/>
                <div>
                    <Action icon="up" aria-label={'Move panel '+(j+1)+' up on page '+(i+1)} disabled={!j} onClick={()=>move(i,j,j-1)}/>
                    <Action icon="down" aria-label={'Move panel '+(j+1)+' down on page '+(i+1)} disabled={j===page.panels.length-1} onClick={()=>move(i,j,j+1)}/>
                    <Action icon="exit" aria-label={'Remove panel '+(j+1)+' on page '+(i+1)} onClick={()=>change(i,items=>items.filter((_,n)=>j!==n))}/>
                </div>
            </div>)}
            <Action icon="plus" disabled={page.panels.length>=limits.panelsPerPage||total>=limits.panelsTotal}
                onClick={()=>change(i,items=>[...items,''])}>Add panel</Action>
        </section>)}
        {draft.pages.length<limits.pages&&<Action icon="layers" disabled={total>=limits.panelsTotal}
            onClick={()=>update(d=>({...d,pages:[...d.pages,{name:'Page '+(d.pages.length+1),panels:['']}]}))}>Add page</Action>}
    </div>
}

function DashboardEditor({draft,payload,updateDraft,setPage,totalPanels,limits,ranges,identity,origin,example,
    step,choose,busy,sourcePicker,inspection,inspectedScope,needsReinspection,createBlocked,incognitoActive,
    pendingSource,problems,notes,requestError,repair,create,cancel,testIdPrefix:id,timeRangeLabel,web,ai}) {
    const top=useRef(null)
    const isReview=step==='review'
    const source=inspectedScope?.source||payload.source
    // Finish moving focus in the same render. A later frame could interrupt typing in the new section.
    const lastStep=useRef(step)
    React.useLayoutEffect(()=>{
        if(lastStep.current===step) return
        lastStep.current=step
        top.current.focus({preventScroll:true})
        top.current.scrollIntoView({block:'start'})
    },[step])
    const go=to=>{if(!pendingSource&&!busy) choose(to)}
    const patch=fields=>updateDraft(d=>({...d,...fields}))
    const changeSource=fields=>updateDraft(d=>({...d,source:{...d.source,...fields}}))
    const query=draft.source.kind==='spl'
    const title=payload.title||'Untitled dashboard'
    const count=payload.pages.reduce((sum,p)=>sum+p.panels.length,0)
    const next=planSteps[planSteps.findIndex(([key])=>key===step)+1]
    return <section ref={top} tabIndex={-1} className="d4-plan" data-testid={id} aria-label="Dashboard plan">
        <div className="d4-spread"><span className="d4-label">Constellation · {ai?'AI proposal':'Starter plan'}</span>{example}</div>
        <h3 data-testid={id+'-title'}>{title}</h3>
        <div className="d4-plan-meta">{identity}<span>{origin}</span></div>
        {repair&&<p className="d4-caution" data-testid={id+'-repair-note'}>{repair}</p>}
        <WorkflowNav label="Dashboard plan sections" current={step} items={planSteps} disabled={busy||pendingSource} onSelect={go}/>
        <fieldset disabled={!!busy} className="d4-plan-body" data-testid={id+(isReview?'-summary':'-editor')}>
            {step==='brief'&&<>
                <label>Title<input value={draft.title} maxLength={limits.title} onChange={e=>patch({title:e.target.value})}/></label>
                <label>Purpose<textarea rows={2} value={draft.purpose} maxLength={limits.purpose} onChange={e=>patch({purpose:e.target.value})}/></label>
                <label>Findings to show · optional, one per line<textarea rows={3} value={draft.findings.join('\n')}
                    onChange={e=>patch({findings:e.target.value.split('\n')})}/></label>
                <label>Requirements · optional<textarea rows={2} maxLength={limits.requirements} value={draft.requirements}
                    onChange={e=>patch({requirements:e.target.value})}/></label>
            </>}
            {step==='source'&&<>
                <div className="d4-two">
                    <label>Data<select aria-label="Data" value={draft.source.kind} onChange={e=>patch({source:e.target.value==='spl'
                        ? {kind:'spl',query:''}:{kind:'index',index:'',sourcetype:''}})}>
                        <option value="index">An index</option><option value="spl">A search</option></select></label>
                    <label>Time range<select aria-label="Time range" value={draft.time_range.earliest}
                        onChange={e=>patch({time_range:{earliest:e.target.value,latest:'now'}})}>
                        {!ranges.some(r=>r.value===draft.time_range.earliest)&&<option value={draft.time_range.earliest}>Pick a time range</option>}
                        {ranges.map(r=><option key={r.value} value={r.value}>{r.label}</option>)}</select></label>
                </div>
                {query?<label>Search<textarea rows={4} className="font-mono" value={draft.source.query}
                    maxLength={limits.query} onChange={e=>changeSource({query:e.target.value})}/></label>:<>
                    <div className="d4-two">
                        <label>Index<input maxLength={120} value={draft.source.index} onChange={e=>changeSource({index:e.target.value})}/></label>
                        <label>Sourcetype (optional)<input maxLength={200} value={draft.source.sourcetype||''}
                            onChange={e=>changeSource({sourcetype:e.target.value})}/></label>
                    </div>
                    {sourcePicker}
                </>}
            </>}
            {isReview&&<>
                <div className="d4-purpose">{payload.purpose}</div>
                <div className="d4-plan-source">
                    <div className="d4-spread"><b>{inspectedScope?'Inspected SPL':query?'Proposed SPL':'Index and sourcetype'}</b>
                        <span>{timeRangeLabel} · through now</span></div>
                    {query?<pre data-testid={id+'-source-query'}>{source.query||'No search selected'}</pre>:
                        <code>{source.index||'No index selected'}{source.sourcetype?' · '+source.sourcetype:''}</code>}
                </div>
            </>}
            {/* Inspection stays mounted when moving between plan sections. */}
            <div hidden={step==='brief'||!inspection} className="d4-inspect">{inspection}</div>
            {step==='panels'&&<PanelEditor {...{draft,setPage,limits}} update={updateDraft} total={totalPanels}/>}
            {isReview&&<section data-testid={id+'-panel-outline'}>
                <div className="d4-spread"><h4>Panel outline · {count}</h4>
                    <button type="button" className="d4-link" onClick={()=>go('panels')}>Edit panels</button></div>
                {payload.pages.map((page,i)=><div className="d4-plan-page" key={i}>
                    <b>{page.name||'Unnamed page'}</b>
                    <ol>{page.panels.map((panel,n)=><li key={n}><span>{n+1}</span>{panel}</li>)}</ol>
                </div>)}
            </section>}
            {isReview&&payload.findings?.length>0&&<div><h4>Findings</h4><ul>{payload.findings.map((f,i)=><li key={i}>{f}</li>)}</ul></div>}
            {isReview&&payload.requirements&&<div><h4>Requirements</h4><p>{payload.requirements}</p></div>}
        </fieldset>
        {!!problems.length&&<div className="d4-caution" role="alert" data-testid={id+'-problems'}>
            {problems.map(({field,message},i)=><button type="button" key={i} disabled={!!busy} onClick={()=>go(planStep(field))}>
                {message} <I n="right" size={14}/></button>)}</div>}
        {notes.length>0&&<ul className="d4-hint" data-testid={id+'-notes'}>{notes.map((n,i)=><li key={i}>{n}</li>)}</ul>}
        {pendingSource&&<p role="status">Choose an index or clear the search to continue.</p>}
        {needsReinspection&&<p role="status">Inspect the updated search before creating this dashboard.</p>}
        {incognitoActive&&<p data-testid={id+'-incognito'} className="d4-caution">Incognito pauses creation because Constellation sends real names to its model.</p>}
        {requestError&&<p role="alert">{requestError}</p>}
        {isReview&&<p className="d4-hint">Create sends this plan to Constellation. Review the saved result there for final adjustments.
            {web&&<> Links open at {web}.</>}</p>}
        <div className="d4-spread d4-plan-actions">
            <button type="button" className="d4-link" disabled={!!busy} data-testid={id+'-cancel'} onClick={cancel}>Cancel plan</button>
            {next?<Action primary disabled={!!busy||pendingSource} onClick={()=>go(next[0])}>Continue to {next[1]} <I n="right"/></Action>:
                <Action primary icon="grid" data-testid={id+'-create'} disabled={createBlocked} onClick={create}>
                    {busy==='create'?'Sending…':'Create Dashboard'}</Action>}
        </div>
    </section>
}

// Search and pagination stay local to each directory.
function Directory({records,fields,kind,placeholder,options,category,children}) {
    const [query,search]=useState('')
    const [filter,pick]=useState('')
    const [page,turn]=useState(0)
    const term=query.trim().toLowerCase()
    const matches=records.filter(r=>(!filter||category(r)===filter)&&fields(r).join(' ').toLowerCase().includes(term))
    const current=Math.min(page,Math.max(0,Math.ceil(matches.length/8)-1))
    return <div className="d4-directory">
        <div className="d4-tools">
            <input type="search" value={query} onChange={e=>{search(e.target.value);turn(0)}}
                aria-label={'Search '+kind} placeholder={placeholder}/>
            <select aria-label={'Filter '+kind} value={filter} onChange={e=>{pick(e.target.value);turn(0)}}>
                <option value="">All {kind}</option>
                {options.map(v=><option key={v} value={v}>{v}</option>)}
            </select>
        </div>
        <p className="d4-hint" role="status">{matches.length} of {records.length} {kind}</p>
        {matches.slice(current*8,current*8+8).map(children)}
        {!matches.length&&<p>{records.length?'No matches. Try a different search or filter.':'No '+kind+' yet.'}</p>}
        <Pages total={matches.length} page={current} turn={turn} size={8}/>
    </div>
}

function UserDirectory({editingRef,users,state,currentUser,roles,assignments,initial,create,save,remove,minimum,date}) {
    const [target,select]=useState(null)
    const [draft,edit]=useState(null)
    const [review,ask]=useState('')
    const [busy,wait]=useState(false)
    const [error,fail]=useState('')
    const heading=useRef(null)
    const opener=useRef(null)
    const current=user=>!!user&&currentUser&&Number(currentUser.id)===Number(user.id)
    const begin=user=>{
        opener.current=document.activeElement
        select(user)
        edit(user?initial(user):{username:'',role:'analyst',is_enabled:true,mcp_config_name:'',new_password:'',require_password_reset:true})
    }
    const change=fields=>{fail('');edit({...draft,...fields})}
    const leave=()=>{
        edit(null);select(null);ask('');fail('')
    }
    const editing=!!draft
    React.useLayoutEffect(()=>{
        editingRef.current=editing
        return ()=>{editingRef.current=false}
    },[editing])
    React.useLayoutEffect(()=>{
        if(editing) heading.current?.focus()
        else opener.current?.focus()
    },[editing])
    const username=target?.username||draft?.username?.trim()
    const confirm=async()=>{
        if(busy) return
        wait(true)
        ask('')
        try {
            if(review==='delete') await remove(target)
            else if(target) await save(target,draft)
            else await create({...draft,password:draft.new_password})
            leave()
        } catch (e) {
            fail(e.message||'Could not apply the account change. Check the account and try again.')
        } finally {wait(false)}
    }
    const enabled=user=>user.is_enabled?'Enabled':'Disabled'
    const changes=draft&&[
        ['Role',target?.role,draft.role],
        ['MCP connection',target?.mcp_config_name||'No default',draft.mcp_config_name||'No default'],
        ['Account',target&&enabled(target),enabled(draft)],
        ['Password change at sign-in',target?.require_password_reset?'Required':'Optional',draft.require_password_reset?'Required':'Optional'],
        ...(draft.new_password?[['Password',null,target?'Replace password':'Set initial password']]:[])
    ].filter(([,before,after])=>!target||before!==after)
    const canReview=!!username&&!!changes?.length&&(target||draft?.new_password)&&(!draft?.new_password||draft.new_password.trim().length>=minimum)
    return <section className="d4-admin" aria-label="User administration">
        <div hidden={!!draft}>
            <div className="d4-spread"><h3>Users and roles</h3>
                <Action primary icon="plus" disabled={state.loading} onClick={()=>begin(null)}>Create user</Action></div>
            <p className="d4-hint">Manage local accounts and their default Splunk connections.</p>
            {state.error?<p role="alert">{state.error}</p>:state.loading?<p role="status">Reading accounts…</p>:
                <Directory records={users} kind="users" placeholder="Find a name, role or connection" category={enabled} options={['Enabled','Disabled']}
                    fields={u=>[u.username,u.role,u.mcp_config_name]}>
                    {user=><button type="button" className="d4-user-row" key={user.id}
                        aria-label={'Edit '+user.username} onClick={()=>begin(user)}>
                        <span><strong>{user.username}</strong>{current(user)&&' · You'}
                            <small>{user.role} · {user.mcp_config_name||'No default connection'}</small></span>
                        <span>{enabled(user)}<small>{user.require_password_reset?'Password change required':
                            user.last_login_at?'Last login '+date(user.last_login_at):'Never signed in'}</small></span>
                        <I n="right"/>
                    </button>}
                </Directory>}
        </div>
        {draft&&<fieldset disabled={busy} className="d4-user-edit">
            <button className="d4-link" type="button" onClick={leave}><I n="left"/> All users</button>
            <h3 ref={heading} tabIndex={-1}>{target?username:'Create user'}{current(target)&&' · Your account'}</h3>
            {!target&&<label>Username<input autoComplete="off" value={draft.username} onChange={e=>change({username:e.target.value})}/></label>}
            <div className="d4-two">
                <label>Role<select aria-label="Role" value={draft.role} onChange={e=>change({role:e.target.value})}>
                    {roles.map(r=><option key={r} value={r}>{r}</option>)}</select></label>
                <label>Default MCP connection<select aria-label="Default MCP connection" value={draft.mcp_config_name} onChange={e=>change({mcp_config_name:e.target.value})}>
                    <option value="">No default assignment</option>
                    {draft.mcp_config_name&&!assignments.includes(draft.mcp_config_name)&&
                        <option value={draft.mcp_config_name}>{draft.mcp_config_name} · unavailable</option>}
                    {assignments.map(v=><option key={v} value={v}>{v}</option>)}</select></label>
            </div>
            <label>{target?'New password (optional)':'Initial password'}<input type="password" autoComplete="new-password"
                value={draft.new_password} onChange={e=>change({new_password:e.target.value})}/></label>
            <p className="d4-hint">Minimum {minimum} characters. {target&&'Leave blank to keep the current password.'}</p>
            <label><input type="checkbox" checked={draft.is_enabled} onChange={e=>change({is_enabled:e.target.checked})}/> Account enabled</label>
            <label><input type="checkbox" checked={draft.require_password_reset} onChange={e=>change({require_password_reset:e.target.checked})}/> Require a password change at sign-in</label>
            {error&&<p role="alert">{error}</p>}
            <div className="d4-spread">
                {target&&<button className="d4-link" type="button" data-danger onClick={()=>ask('delete')}>Delete user</button>}
                <div className="d4-inline"><Action onClick={leave}>Cancel</Action>
                    <Action primary disabled={!canReview} onClick={()=>ask('save')}>{busy?'Saving…':'Review account'}</Action></div>
            </div>
        </fieldset>}
        {review&&<ConfirmAction title={(review==='delete'?'Delete ':target?'Update ':'Create ')+username+'?'}
            description={review==='delete'?'This permanently removes the local account.':<>
                <dl>{changes.map(([label,before,after])=><div key={label}><dt>{label}</dt>
                    <dd>{target&&before&&<>{before} → </>}{after}</dd></div>)}</dl>
                <p>Confirming applies these account changes immediately.</p></>}
            confirm={review==='delete'?'Delete account':target?'Save account':'Create account'}
            destructive={review==='delete'} onConfirm={confirm} onCancel={()=>ask('')}/>}
    </section>
}

function TokenDirectory({tokens,revoke,remove,date}) {
    const [review,ask]=useState(null)
    const [busy,wait]=useState(false)
    const status=t=>t.revoked_at?'Revoked':t.expires_at&&Date.parse(t.expires_at)<Date.now()?'Expired':'Not revoked'
    return <>
        <Directory records={tokens} kind="tokens" placeholder="Find a name, owner or scope" category={status} options={['Not revoked','Revoked','Expired']}
            fields={t=>[t.name,t.owner_username,t.token_type,...(t.scopes||[])]}>
            {t=><details key={t.id}>
                <summary>{t.name} · {status(t)}<small>{t.token_type} · {t.owner_username||'Service-managed'}</small></summary>
                <p>{(t.scopes||[]).join(' · ')}</p>
                <p className="d4-hint">Prefix {t.token_prefix||'hidden'} · Created by {t.created_by_username||'system'}
                    {t.created_at&&' · '+date(t.created_at)}</p>
                <p className="d4-hint">{t.expires_at?'Expires '+date(t.expires_at):'No expiry'} · {t.use_count||0} uses
                    {t.last_used_at&&' · Last used '+date(t.last_used_at)}</p>
                <div className="d4-inline">
                    {!t.revoked_at&&<Action disabled={busy} onClick={()=>ask({t,action:'Revoke'})}>Revoke</Action>}
                    <Action disabled={busy} data-danger onClick={()=>ask({t,action:'Remove'})}>Remove</Action>
                </div>
            </details>}
        </Directory>
        {review&&<ConfirmAction title={review.action+' '+review.t.name+'?'} destructive
            description={(review.action==='Remove'?'This deletes the token. ':'')+'Clients using this token will lose access immediately.'}
            confirm={review.action+' token'} onCancel={()=>ask(null)} onConfirm={async()=>{
                wait(true);ask(null)
                try {await (review.action==='Revoke'?revoke:remove)(review.t)} finally {wait(false)}
            }}/>}
    </>
}

function ModuleVersions({records,activate,copy,date}) {
    const entries=Object.entries(records)
    if(!entries.length) return <p>No local versions yet. Build and test a draft to publish it here.</p>
    return <Directory records={entries} kind="modules" placeholder="Find a module ID or version"
        fields={([id,entry])=>[id,...Object.keys(entry.versions)]} category={([,entry])=>entry.active?'Active':'Disabled'}
        options={['Active','Disabled']}>
        {([id,entry])=><details key={id}>
            <summary>{id}<small>{entry.active?'Active version '+entry.active:'Disabled'} · {Object.keys(entry.versions).length} saved</small></summary>
            {Object.entries(entry.versions).reverse().map(([version,record])=>
                <div key={version} className="d4-spread d4-version">
                    <div><b>{version}</b>{version===entry.active&&' · Active'}
                        <small>Published {date(record.at)}</small></div>
                    <div className="d4-inline">
                        <Action onClick={()=>copy(id,version,record.source)}>Open as draft</Action>
                        {version===entry.active?<Action data-danger onClick={()=>activate(id,null,entry.revision)}>Disable module</Action>:
                            <Action onClick={()=>activate(id,version,entry.revision)}>Activate {version}</Action>}
                    </div>
                </div>)}
            {!!entry.changes?.length&&<details>
                <summary>Activation history</summary>
                {entry.changes.slice().reverse().map((c,i)=><p key={i}>
                    {date(c.at)} · {c.version?'Activated '+c.version:'Disabled'}
                </p>)}
            </details>}
        </details>}
    </Directory>
}
