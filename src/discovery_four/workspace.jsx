function Pair({pair,workspace,request,actions,workspaceName,synthetic,screen,go,independent,initialName,preferred,onFocus,replaceReview}) {
    const [result,receive]=useState(null)
    const [attempt,retry]=useState(0)
    const content=useRef(null)
    const [name,select]=useState(initialName)
    const [editing,onEditing]=useState(false)
    const [question,setQuestion]=useState('')
    const [references,setReferences]=useState([null,null])

    useEffect(()=>{
        const controller=new AbortController()
        const params=new URLSearchParams({first:pair[0],second:pair[1]})
        request('/api/discovery/compare/activity?'+params,{signal:controller.signal,cache:'no-store'})
            .then(r=>{if(!r.ok) throw Error();return r.json()})
            .then(p=>{
                const data=compareEvidence(p,workspace,pair)
                if(controller.signal.aborted) return
                const keep=preferred && !initialName && data.ok
                const available=keep && data.rows.some(r=>r.name===preferred)
                if(available) select(preferred)
                receive({...data,sources:p.sources,revisions:p.revisions,context:p.context,missing:keep&&!available})
            }).catch(()=>{
                if(!controller.signal.aborted) receive({reason:'The selected records are unavailable. Check the connection and report access.'})
            })
        return ()=>controller.abort()
    },[attempt]) // A new workspace, refresh or report pair mounts a fresh request.
    useEffect(()=>{
        // A retry removes its own button. Restore context unless the analyst moved on.
        if(!attempt || !result) return
        const frame=requestAnimationFrame(()=>{
            if(!content.current?.getClientRects().length) return
            if(document.activeElement!==document.body && document.activeElement!==content.current.closest('main')) return
            content.current.querySelector('h1')?.focus()
        })
        return ()=>cancelAnimationFrame(frame)
    },[attempt,result])
    const row=result?.ok?(name?result.rows.find(r=>r.name===name):result.focus):null
    const [trace,setTrace]=useState(false)
    useEffect(()=>{if(screen==='map') setTrace(true)},[screen])
    useEffect(()=>{
        if(row) onFocus({editing,available:result.rows.map(r=>r.name),index:row.name,selected:!!name,question,timing:windowRelation(result.sources)})
        return ()=>onFocus(null)
    },[row,question,editing])
    React.useImperativeHandle(actions.investigation,()=>row?{
        pair,index:row.name,workspace,revisions:result.revisions,
        inspect:()=>go('records'),
        reviewIndex:index=>{
            if(editing || !result.rows.some(r=>r.name===index)) return
            actions.closeDock();setTrace(false);setQuestion('');setReferences([null,null]);select(index);go('records')
        },
        ask:text=>setQuestion(q=>q||text.slice(0,1600))
    }:null)
    // Keep the same live region mounted when the comparison replaces its loading state.
    const progress=<span role="status" aria-atomic="true" className={result?'sr-only':undefined}>
        {!result?'Opening saved reports…':attempt && row?'Index activity loaded for the selected reports.':''}
    </span>
    if(!result) return <div className="d4-content">{progress}</div>
    if(!result.ok) return <div ref={content} className="d4-content"><h1 tabIndex={-1}>Comparison unavailable</h1>
        <p role="alert">{result.reason}</p>
        <Action aria-label={'Retry comparison. '+result.reason} onClick={()=>{
            // Retry only this pair. Refresh evidence can separately fetch the latest reports.
            go('brief');receive(null);retry(n=>n+1)
        }}>Retry comparison</Action></div>
    if (!row) return <div ref={content} className="d4-content"><h1 tabIndex={-1}>Index unavailable</h1>
        <p>This handoff refers to an index outside both checks. Choose a different report pair.</p></div>
    const inspect=()=>go('records')
    const ask=(text,challenge=false)=>{
        const sent=actions.ask(pair,row,text)
        if(sent!==false && text && !challenge && !question) setQuestion(text)
        return sent
    }
    const shared={row,sources:result.sources,revisions:result.revisions,request,workspace,open:actions.report,ask,inspect,question,setQuestion,references,setReferences}
    return <div ref={content} className="d4-content">
                {progress}
                <div hidden={screen!=='brief'}>
                    {result.missing && !name && <p role="status">{preferred} is outside this pair. Showing {row.name} instead.</p>}
                    <Comparison {...shared} data={result} current={row} review={()=>go('handoff')} trace={()=>go('map')}
                        select={r=>{if(r.name!==row.name) replaceReview(()=>{
                            actions.closeDock();setTrace(false);setQuestion('');setReferences([null,null]);select(r.name)
                        })}}/>
                </div>
                <div hidden={screen!=='map'}>{(trace||screen==='map')&&<References key={row.name} {...shared} go={go}/>}</div>
                <div hidden={screen==='brief'||screen==='map'}><Review onEditing={onEditing} visible={screen==='handoff'||screen==='records'} key={row.name} {...shared}
                    {...{workspaceName,synthetic,go,independent}} context={result.context} handoff={screen==='handoff'}/></div>
        </div>
}

// Reject ambiguous selectors instead of silently presenting a different finding.
function reviewTarget() {
    if (!location.hash.startsWith('#review?')) return null
    const params=new URLSearchParams(location.hash.slice(8))
    const names=params.getAll('index')
    return names.length===1 && names[0].trim() ? params : new URLSearchParams()
}

function FirstReports({actions,stamps,selected,synthetic,retry}) {
    const single=stamps.length===1
    return <div className="d4-content">
        <div className="d4-label">{synthetic?'Offline preview':'Saved discovery reports'}</div>
        <h1>{selected?'A selected report is unavailable':single?'Start with your first report':'Explore your Splunk environment'}</h1>
        {selected&&<p role="status">Your selection has not been replaced. {stamps.length>=2?'Choose another report pair.':'Refresh when the missing reports are available.'}</p>}
        <p className="d4-intro"><strong>One saved run</strong> shows the platform, apps, data, saved objects and coverage gaps. <strong>Two runs on this connection</strong> let you compare software, saved objects and index activity.</p>
        {single&&<Action primary onClick={()=>actions.report('v2_intelligence_blueprint_'+stamps[0]+'.json')}>Read the report</Action>}
        {stamps.length<2&&<div className="d4-columns">
            <article className="d4-card d4-section">
                <h2>Why did the event count change?</h2>
                <p>Compare two observations, check the source records and share your finding. This offline sample needs no connection.</p>
                <ExampleLaunch>Try a sample investigation</ExampleLaunch>
                <a className="d4-link" href="/static/show-how-it-works.html#discover" target="_blank" rel="noreferrer">
                    Trace a sample dashboard <I n="out"/><span className="sr-only"> (opens in a new tab)</span>
                </a>
            </article>
            <article className="d4-card d4-section">
                <h2>{synthetic?'How to connect Splunk':actions.configured?'Review your connection':'Connect Splunk'}</h2>
                <p>{synthetic?'Live collection is off. You can explore the setup here using example values.':
                    actions.setup?'Use a Splunk MCP server and token. The token owner’s permissions determine what Discovery can read.':
                    'Your administrator assigns the Splunk connection. The token owner’s permissions determine which data it can read.'}</p>
                <div className="d4-inline flex-wrap">
                    {!synthetic&&actions.configured&&actions.access&&<Action primary onClick={actions.discovery}>Open Discovery</Action>}
                    {actions.setup?<Action onClick={actions.setup}>{synthetic?'Review connection setup':actions.configured?'Connection settings':'Set up connection'}</Action>:
                        !synthetic&&<Action onClick={actions.connections}>View connection</Action>}
                </div>
            </article>
        </div>}
        <Action onClick={retry}>Refresh</Action>
    </div>
}

// Only the signed-in shell has an account. Local previews still have personal appearance settings.
function AccountMenu({identity,session,appearance,dismiss}) {
    const trigger=useRef(null)
    const list=useRef(null)
    const [item,highlight]=useState(null)
    const open=item!==null
    const role=({admin:'Administrator',analyst:'Analyst',viewer:'Viewer'})[session.role] || 'Signed in'
    React.useLayoutEffect(()=>{
        if(open) list.current.children[item]?.focus({preventScroll:true})
    },[item])
    useEffect(()=>{
        if(!open) return
        const outside=e=>{
            if(!trigger.current?.contains(e.target)&&!list.current?.contains(e.target)) highlight(null)
        }
        document.addEventListener('pointerdown',outside,true)
        document.addEventListener('focusin',outside,true)
        return ()=>{
            document.removeEventListener('pointerdown',outside,true)
            document.removeEventListener('focusin',outside,true)
        }
    },[open])
    const close=()=>{
        highlight(null)
        trigger.current?.focus({preventScroll:true})
    }
    const choose=action=>{close();dismiss();action()}
    const navigate=e=>{
        const key=e.key
        if(key==='Tab') {highlight(null);return}
        if(!open && key!=='ArrowDown' && key!=='ArrowUp') return
        if(!['Escape','Home','End','ArrowDown','ArrowUp'].includes(key)) return
        e.preventDefault()
        e.stopPropagation()
        if(key==='Escape') return close()
        if(key==='Home'||key==='End') return highlight(key==='Home'?0:1)
        highlight(open?1-item:key==='ArrowUp'?1:0)
    }
    return <div className="d4-account-anchor" onKeyDown={navigate}>
        <button ref={trigger} type="button" className="d4-account" title={session.summary}
            aria-label={'Account menu for '+identity} aria-describedby="d4-account-role"
            aria-haspopup="menu" aria-expanded={open} aria-controls={open?'d4-user-menu':undefined}
            onClick={()=>open?close():highlight(0)}>
            <span aria-hidden="true">{identity.slice(0,1).toUpperCase()}</span>
            <div><b>{identity}</b><small id="d4-account-role">{role}</small></div><I n="down"/>
        </button>
        {open&&<div ref={list} id="d4-user-menu" role="menu" aria-label="Account">
            <button type="button" role="menuitem" tabIndex={-1} onClick={()=>choose(appearance)}>
                <I n="sliders"/>Appearance
            </button>
            <button type="button" role="menuitem" tabIndex={-1} onClick={()=>choose(session.signOut)}>
                <I n="signout"/>Sign out
            </button>
        </div>}
    </div>
}

function Workspace({session,selection,modulePage,reading,openingReport,actions,stamps,workspace,workspaceName,synthetic,dark,request,active,identity,privacy,slots,pageName,chatMode,tools,modules,summaryRuns,account}) {
    // Only the synthetic preview accepts a link. No notes, ratings or evidence are inherited.
    const [review,link]=useState(()=>synthetic ? reviewTarget() : null)
    const [resume,setResume]=useState(null)
    const [preferred,prefer]=useState('')
    const [selected,pick]=useState(()=>review?review.getAll('run'):null)
    const [screen,change]=useState(review?'records':'brief')
    // The dedicated offline comparison exercise still starts on its assigned pair.
    const [mode,setMode]=useState(synthetic?'changes':'environment')
    const [indexes,showIndexes]=useState(synthetic)
    const [openedPair,keepPair]=useState(null)
    const [openedReport,keepReport]=useState(!synthetic)
    const [run,setRun]=useState(null)
    const [menu,rail]=useState(false)
    const home=pageName==='Briefing'
    const example=tools==='examples4'
    const overlay=chatMode==='overlay'
    const pinned=chatMode==='pinned'
    const [revision,reload]=useState(0)
    const [picker,toggle]=useState(false)
    const page=useRef(null)
    const menuButton=useRef(null)
    const pickerButton=useRef(null)
    const [focus,onFocus]=useState(null)
    const positions=useRef({})
    const alongside=timestamp=>{
        const at=stamps.indexOf(timestamp)
        const adjacent=at<0?null:stamps[at+1]||stamps[at-1]
        return adjacent?[timestamp,adjacent].sort():[timestamp]
    }
    const pair=selected||(run?alongside(run):stamps.slice(0,2).reverse())
    const ready=pair.length===2 && pair[0]<pair[1] && pair.every(t=>stamps.includes(t))
    const stamp=run||pair.at(-1)
    const validRun=!!stamp&&stamps.includes(stamp)
    const comparing=mode==='changes'||screen!=='brief'
    const activity=comparing&&(indexes||screen!=='brief')
    const pairKey=JSON.stringify([workspace,pair,revision])
    // Preserve a visited comparison draft. Never start a hidden comparison
    // just because the newly refreshed catalog now contains a second report.
    useEffect(()=>{if(activity&&ready) keepPair(pairKey)},[activity,ready,pairKey])
    const showMode=next=>{
        if(next!=='changes') keepReport(true)
        setMode(next);toggle(false)
    }
    const go=to=>{
        if(to!=='brief') {showIndexes(true);showMode('changes')}
        const previous=page.current?.querySelector('#d4-main')
        if(previous && home) positions.current[screen]=previous.scrollTop
        rail(false);actions.brief();change(to)
        requestAnimationFrame(()=>{
            const target=page.current?.querySelector('#d4-main')
            if(target) target.scrollTop=positions.current[to]||0
            if(to==='handoff') focusHandoff(page.current)
        })
    }
    // The hidden Pair still owns its draft while the journal or library is open.
    // Keep the proposed navigation in memory only and invalidate it on scope changes.
    const [replacement,setReplacement]=useState(null)
    const reviewKey=JSON.stringify([identity,workspace,pair,revision,focus?.index])
    const replaceReview=proceed=>{
        if(focus?.editing) setReplacement({key:reviewKey,proceed})
        else proceed()
    }
    React.useImperativeHandle(actions.environmentPair,()=>runs=>{
        if(!runs.every(t=>stamps.includes(t))||runs.length!==2||runs[0]===runs[1]) return false
        replaceReview(()=>{
            actions.closeDock();setResume(null);link(null);prefer('');setRun(null)
            showIndexes(false);showMode('changes');pick([...runs].sort());reload(n=>n+1);go('brief')
            page.current.querySelector('#d4-main').scrollTop=0
        })
        return true
    })
    const chooseReport=stamp=>replaceReview(()=>{
        // Prefer a preceding observation. For the oldest run, compare to the next.
        if(!stamps.includes(stamp)) return
        setRun(stamp);pick(stamps.length>1?alongside(stamp):null)
        prefer('');link(null);setResume(null)
        keepPair(null)
        page.current.querySelector('#d4-main').scrollTop=0
    })
    useEffect(()=>{setReplacement(null)},[reviewKey,active])
    const retry=()=>replaceReview(()=>{actions.refresh();reload(n=>n+1);go('brief')})
    useEffect(()=>{
        if (!synthetic || !active) return
        function reopen() {
            const next=reviewTarget()
            if (!next) return
            replaceReview(()=>{
                setResume(null);prefer('');link(next);pick(next.getAll('run'));toggle(false);reload(n=>n+1);go('records')
            })
        }
        window.addEventListener('hashchange',reopen)
        return ()=>window.removeEventListener('hashchange',reopen)
    },[synthetic,active,reviewKey,focus?.editing])
    useEffect(()=>{positions.current={}},[workspace,pair.join(),revision,focus?.index])
    const openChat=()=>{rail(false);actions.chat(ready?pair:[])}
    const name=!home?pageName:{brief:'Briefing',records:'Supporting records',handoff:'Hand off',map:'Dependency map'}[screen]
    const contentId=home?'d4-main':chatMode==='full'?'d4-chat':'d4-panels'
    const focusContent=()=>page.current?.querySelector('#'+contentId)?.focus({preventScroll:true})
    const lastView=useRef(name)
    React.useLayoutEffect(()=>{
        const previous=lastView.current
        lastView.current=name
        // Leave initial focus, dialogs and the report picker to their own controls.
        if(!active || previous===name || menu || document.activeElement?.closest('dialog,[role=dialog],.d4-pick')) return
        focusContent()
    },[active,name,menu])
    const dismissMenu=()=>{
        if(!menu) return
        rail(false)
        // Settings can open immediately and needs a visible return target.
        menuButton.current?.focus({preventScroll:true})
    }
    // Pin the first selection even if a later discovery arrives.
    useEffect(()=>{
        if(!selected&&ready) pick(pair)
        else if(!selected&&!run&&stamps.length===1) setRun(stamps[0])
    },[ready,selected,run,stamps])
    React.useLayoutEffect(()=>{
        if(!menu) return
        const narrow=window.matchMedia('(max-width:1020px)')
        const resize=()=>{if(!narrow.matches) rail(false)}
        narrow.addEventListener('change',resize)
        // The viewport may already be wide by the time the drawer mounts.
        resize()
        return ()=>narrow.removeEventListener('change',resize)
    },[menu])
    useEffect(()=>{
        if(!home) toggle(false)
        if(page.current) page.current.querySelector('.d4-panels').scrollTop=0
    },[pageName])
    const [target,chooseTarget]=useState(null)
    const selectedRuns=selection?.reports?.filter(Boolean) || (selection?.report?.match(/\d{8}_\d{6}/g)||[])
    const scopeTitle=selection && [selection.origin,selection.app,selection.index,...selectedRuns.map(label)].filter(Boolean).join(' · ')
    const handoffIdentity=JSON.stringify([workspace,pair,focus?.index,scopeTitle])
    const cannotBegin=focus?.editing?'Save the unsaved briefing decision before switching investigations.':
        selection?.pending?'Apply the pending index selection first.':
        selection?.app?'The briefing covers all applications. Clear the application filter to compare one index.':
        !selection?.index?'Choose two reports and a specific index in Briefing to review a new case.':
        !selectedRuns.length || selectedRuns.join()!==pair.slice(-selectedRuns.length).join()?
            'This report selection differs from the briefing. Choose the matching report pair in Briefing.':
        !focus?.available.includes(selection.index)?'This index is outside both saved checks. Choose a pair that includes it.':
        selection.index===focus.index?'The briefing uses this index and an additional earlier report.':''
    const canBegin=!cannotBegin
    const needsChoice=!!selection && !(selectedRuns.join()===pair.join() && selection.index===focus?.index)
    const sections=[
        ['Explore',[['home','Briefing',()=>go('brief')],['chat','Chat',openChat],['grid','Overview',actions.overview],
            ['flag','Findings',actions.findings],['map','Investigate',actions.investigate],
            ['clock','Decisions',actions.decisions],['code','SPL Library',actions.spl]]],
        ['Library',[['scan','Discovery',actions.discovery],['book','Report Library',actions.library],
            ['file','Summaries',actions.summaries],['layers','Knowledge Base',actions.knowledge],['grid','Dashboards',actions.dashboards]]],
        ['Tools',[['cube','Modules',actions.modules],['sliders','Capabilities',actions.capabilities],
            ['braces','How it works',actions.examples],['gear','Settings',actions.settings]]]
    ]
    // Browser entries contain an opaque ordinal only. Never replay forms, actions or requests.
    const visits=useRef({id:null,routes:new Map(),next:0,back:false})
    const route=home?'brief/'+(screen==='brief'?mode:screen):reading?'reader':name
    const routeTo=useRef(null)
    routeTo.current=({route:dest,file,stamp})=>{
        if(dest==='Summary'){actions.resumeSummary(stamp);return}
        if(dest==='Report Library'){actions.listRuns();return}
        if(dest==='Connections'&&!synthetic){actions.connections();return}
        if(dest==='reader'){
            if(file && actions.available(file) && actions.currentFile!==file) actions.report(file)
            else if(file && actions.currentFile===file) actions.library()
            else actions.listRuns()
            return
        }
        if(dest.startsWith('brief/')) {
            const target=dest.slice(6)
            if(['environment','applications','changes'].includes(target)){showMode(target);go('brief')}
            else go(target)
            return
        }
        const action=sections.flatMap(([,items])=>items).find(([,text])=>text===dest)?.[2]
        if(action && dest!=='Settings'){actions.closeDock();action()}
        else go('brief')
    }
    React.useLayoutEffect(()=>{
        if(!active) return
        const log=visits.current
        log.id=crypto.randomUUID?.()||String(performance.timeOrigin+performance.now());log.routes.clear();log.next=0;log.back=false
        log.restoring=null
        const back=e=>{
            const spot=e.state?.discovery
            if(!spot||spot.id!==log.id||!log.routes.has(spot.n)||location.hash) return
            const entry=log.routes.get(spot.n)
            log.back=true
            log.restoring=entry
            routeTo.current(entry)
            requestAnimationFrame(()=>{log.back=false})
        }
        window.addEventListener('popstate',back)
        return ()=>window.removeEventListener('popstate',back)
    },[active,workspace,identity])
    React.useLayoutEffect(()=>{
        // Following a citation passes through an empty library while the record loads.
        // Back should return to the citing page in one step.
        if(!active || location.hash || openingReport) return
        const log=visits.current
        const entry={route:modulePage?'Modules':route,
            file:reading?actions.currentFile:null,stamp:name==='Summary'?selectedRuns[0]:null}
        // Back/Forward can finish rendering after the first animation frame.
        // Re-adding the restored entry would discard the Forward stack.
        const target=log.restoring
        const restored=target && target.route===entry.route && target.file===entry.file && target.stamp===entry.stamp
        log.restoring=null
        if(log.back||restored){log.back=false;return}
        const n=log.next++
        log.routes.set(n,entry)
        history[n?'pushState':'replaceState']({...history.state,discovery:{id:log.id,n}},'')
    },[active,workspace,identity,route,openingReport,reading?actions.currentFile:null])
    return <div ref={page} hidden={!active} className={'d4 '+(synthetic?'d4-synthetic ':'')+(dark?'d4-dark ':'')+(menu?'d4-open':'')}>
        {active && replacement?.key===reviewKey && <ConfirmAction destructive title="Discard unsaved decision edits?"
            description={<>
                <p>Continuing will discard your edits for <strong>{focus.index}</strong> · {pair.map(label).join(' → ')}. Saved revisions will stay in the journal.</p>
                <Action onClick={()=>{setReplacement(null);toggle(false);go('records')}}>Return to draft</Action>
            </>} confirm="Discard and continue" onCancel={()=>setReplacement(null)}
            onConfirm={()=>{setReplacement(null);replacement.proceed()}}/>}
        {target===handoffIdentity && focus && <ConfirmAction title="Which investigation are you handing off?"
            description={<>
                <p>Current selection · {scopeTitle}{!selectedRuns.length && ' · no saved pair selected'}</p>
                <p>Briefing · <strong>{focus.index}</strong> · {pair.map(label).join(' → ')} · {workspaceName}</p>
                {canBegin ? <Action onClick={()=>{chooseTarget(null);actions.investigation.current?.reviewIndex(selection.index)}}>
                    Review {selection.index} against this pair</Action> :
                    <p>{cannotBegin}</p>}
            </>} confirm={'Preview briefing · '+focus.index} onConfirm={()=>{chooseTarget(null);go('handoff')}} onCancel={()=>chooseTarget(null)}/>}
        <a className="d4-skip" href={'#'+contentId} onClick={e=>{e.preventDefault();focusContent()}}>Skip to main content</a>
        {menu&&<div className="d4-veil" aria-hidden="true" onClick={dismissMenu}/>}
        <div className="d4-rail" id="d4-navigation" role={menu?'dialog':undefined} aria-modal={menu||undefined}
            aria-label={menu?'Navigation':undefined} onKeyDown={e=>{
                if(menu&&e.key==='Escape'){e.preventDefault();dismissMenu()}
            }}>
            {menu&&<ModalFocus/>}
            <div className="d4-brand"><Mark/>Discovery <small>4.1</small>
                {menu&&<button type="button" aria-label="Dismiss navigation" onClick={dismissMenu}><I n="exit"/></button>}
            </div>
            <button className="d4-workspace" onClick={()=>{
                dismissMenu()
                if(synthetic){go('brief');toggle(stamps.length>=2);return}
                actions.closeDock();actions.connections()
            }}>
                <span className="d4-label">{synthetic?'Synthetic workspace':'Connections'}</span>
                <span className="d4-spread">{synthetic?workspaceName:actions.profile||(!actions.configured&&actions.setup?'Set up MCP':workspaceName)}<I n={synthetic&&stamps.length>=2?'down':'right'}/></span>
                {!synthetic&&actions.host&&<small>{actions.host}</small>}
            </button>
            <nav aria-label="Primary">{sections.map(([title,items])=><React.Fragment key={title}>
                <div className="d4-navlabel">{title}</div>
                {items.map(([icon,text,fn])=>fn&&<button key={text}
                    aria-current={text===(home?'Briefing':modulePage?'Modules':name==='Summary'?'Summaries':name)?'page':undefined}
                    onClick={()=>{dismissMenu();if(text!=='Chat') actions.closeDock();fn()}}><I n={icon}/>{text}</button>)}
            </React.Fragment>)}</nav>
            {session?<AccountMenu key={JSON.stringify([identity,session.role,menu,active,workspace])}
                identity={identity} session={session} dismiss={dismissMenu} appearance={actions.appearance}/>:
            <button type="button" className="d4-account" aria-label="Appearance settings" onClick={()=>{dismissMenu();actions.appearance()}}>
                <span>{identity.slice(0,1).toUpperCase()}</span>
                <div><b>{identity}</b><small>Appearance</small></div><I n="right"/></button>}
        </div>
        <div className="d4-stage">
            <header>
                <div className="d4-inline">
                    <button ref={menuButton} className="d4-hamburger" aria-label="Navigation" aria-controls="d4-navigation"
                        aria-haspopup="dialog" aria-expanded={menu} onClick={()=>rail(true)}><I n="menu"/></button>
                    {(!home||screen!=='brief')&&<button className="d4-parent-button" aria-label={modulePage?'Back to modules':'Back to briefing'} onClick={()=>modulePage?actions.modules():go('brief')}><I n="left"/><span className="d4-parent">{modulePage?'Modules':'Briefing'} /</span></button>}
                    <b>{name}</b>
                </div>
                <div className="d4-inline">
                    {synthetic&&<span className="d4-status"><I n="lock" size={15}/> Synthetic · saved only</span>}
                    {account}
                    {(!example||pinned)&&chatMode!=='full'&&<button id="d4-chat-toggle" className="d4-link d4-chat-toggle"
                        aria-controls="d4-chat" aria-expanded={!!chatMode} aria-label={actions.openingSidebar?'Cancel opening Chat':chatMode?'Hide Chat panel':'Open Chat panel'}
                        title={actions.openingSidebar?'Checking access. Click to cancel.':chatMode?'Hide Chat and keep the conversation':'Open Chat beside this page'}
                        onClick={actions.toggleSidebar}><I n="sidebar"/> {actions.openingSidebar?'Opening…':chatMode?'Hide Chat':'Chat panel'}</button>}
                    {example?<span className="d4-tag">Offline sample</span>:activity&&<Action icon="share" disabled={!ready||!focus} onClick={()=>needsChoice?chooseTarget(handoffIdentity):go('handoff')}
                        aria-label={!home||needsChoice?'Hand off index':'Hand off'}>
                        <span>Hand off{(!home||needsChoice)&&' index'}</span>
                    </Action>}
                </div>
            </header>
            {!example&&activity&&ready&&focus&&<div className="d4-case">
                {home&&screen==='records'?<div>
                    <I n="book"/><b>{focus.index}</b>{focus.question&&<span>{focus.question}</span>}
                </div>:<button type="button" title="Return to the current investigation" onClick={()=>go(home?'records':screen)}>
                    <I n="book"/><b>{focus.index}</b>
                    <span>{home?focus.question||'View supporting records':<>Return to investigation<span className="d4-wide-label"> · {focus.question||pair.map(label).join(' → ')}</span></>}</span>
                </button>}
                <small>{focus.timing}</small>
            </div>}
            <div className="d4-scope" hidden={!home} onKeyDown={e=>{
                if(picker&&e.key==='Escape'&&!e.defaultPrevented){e.preventDefault();toggle(false);pickerButton.current?.focus()}
            }}>
                <small className="d4-mobile-scope">{workspaceName} · {synthetic?'Synthetic · saved only':privacy}</small>
                {!comparing&&!!stamp&&<div className="d4-brief-scope">
                    <label>Briefing report <select value={stamp} onChange={e=>chooseReport(e.target.value)}>
                        {!validRun&&<option disabled value={stamp}>Unavailable</option>}
                        {stamps.map((s,i)=><option key={s} value={s}>{label(s)}{i===0?' · latest saved':''}</option>)}
                    </select></label>
                    <button type="button" className="d4-link" onClick={retry}>Refresh evidence</button>
                </div>}
                {comparing&&stamps.length>=2&&<button ref={pickerButton} aria-expanded={picker} onClick={()=>toggle(!picker)}><I n="book" size={16}/>
                    {ready?<span className="d4-pair-dates">{pair.map((stamp,i)=><React.Fragment key={stamp}>
                        {i===1&&' → '}<time title={label(stamp)}>{date(stamp)}<span className={date(pair[0])===date(pair[1])?'':'d4-clock'}>{label(stamp).slice(10)}</span></time>
                    </React.Fragment>)}</span>:'Choose reports'} <I n="down" size={15}/></button>}
                {comparing&&stamps.length>=2&&picker&&<div className="d4-pick">
                    {when.map((t,i)=><label key={t}>{t} report<select value={pair[i]||''} onChange={e=>{
                        const next=pair.slice()
                        next[i]=e.target.value
                        replaceReview(()=>{
                            prefer(focus?.selected?focus.index:'')
                            setResume(null);link(null);setRun(null);pick(next.sort());go('brief')
                        })
                    }}><option value="" disabled>Choose…</option>
                    {pair[i]&&!stamps.includes(pair[i])&&<option disabled value={pair[i]}>Unavailable</option>}
                    {stamps.map(s=><option key={s} disabled={s===pair[1-i]} value={s}>{label(s)}</option>)}</select></label>)}
                    <Action onClick={retry}>Refresh evidence</Action>
                    <small>Run times use the server clock. Runs sort chronologically. Save your decision before changing reports or refreshing.</small>
                </div>}
            </div>
            <div className="d4-body">
            <div className="d4-investigation" hidden={!home}>
            <main id="d4-main" tabIndex={-1} aria-label={name}>
            {screen==='brief'&&!!stamp&&<BriefingQuestions mode={mode} canCompare={stamps.length>=2} choose={showMode}/>}
            {openedReport&&validRun&&<div hidden={comparing}>
                <SavedBriefing key={JSON.stringify([workspace,stamp,revision])}
                    {...{mode,stamp,workspace,workspaceName,actions,request}} refresh={retry}
                    explore={()=>{showMode('applications');page.current.querySelector('#d4-main').scrollTop=0}}/>
            </div>}
            {ready&&comparing&&screen==='brief'&&<div className="d4-change-switch" role="group" aria-label="Compare saved reports">
                <button type="button" aria-pressed={!indexes} onClick={()=>showIndexes(false)}>Environment changes</button>
                <button type="button" aria-pressed={indexes} onClick={()=>showIndexes(true)}>Index activity</button>
            </div>}
            {ready&&comparing&&!activity&&<EnvironmentChanges key={pairKey} {...{pair,workspace,workspaceName,request,actions}} refresh={retry} active={home}/>}
            {ready&&(activity||openedPair===pairKey)&&<div hidden={!activity}><Pair key={pairKey}
                preferred={preferred} initialName={resume || (review && pair.join()===review.getAll('run').join() ? review.get('index') : '')}
                    {...{pair,workspace,request,actions,workspaceName,synthetic,screen,go,onFocus,replaceReview}}
                independent={!!review && pair.join()===review.getAll('run').join()}/></div>}
            {comparing&&!ready&&stamps.length===1&&!selected&&stamp===stamps[0]?
                <div className="d4-content"><h1>Compare two discovery runs</h1>
                    <p>Save a second report on this connection to compare the environment and index activity. Your first report is ready to explore.</p>
                    <Action onClick={()=>showMode('environment')}>Explore this report</Action>
                    {!synthetic&&actions.access&&<Action primary onClick={actions.discovery}>Open Discovery</Action>}
                </div>:
                (comparing?!ready:!validRun)&&<FirstReports {...{actions,stamps,selected:selected||run,synthetic,retry}}/>}
            </main>
            </div>
            <div id="d4-panels" role="main" tabIndex={-1} aria-label={name} className="d4-panels" data-page={pageName} hidden={home||chatMode==='full'}>
                {pageName!=='Summary'&&<PageHeading name={pageName} workspaceName={example?'Offline practice':workspaceName} synthetic={synthetic&&!example}>
                    {pageName==='Investigate'?<ExampleLaunch>Try a sample investigation</ExampleLaunch>:actions.toolbar}
                </PageHeading>}
                {tools==='decisions4'&&<Decisions {...{request,workspace,stamps}} open={target=>{
                    if(focus?.editing && !review && target.index===focus.index &&
                        target.earlier===pair[0] && target.later===pair[1]) {
                        go('records')
                        return
                    }
                    replaceReview(()=>{
                        link(null);prefer('');setRun(null);setResume(target.index);pick([target.earlier,target.later])
                        reload(n=>n+1);go('records')
                    })
                }}/>}
                {tools==='connections4'&&!synthetic&&<Connections {...{request,workspace,actions,privacy,stamps}}/>}
                {tools && !['decisions4','connections4'].includes(tools) && <Destinations key={tools} {...{tools,actions,modules,summaryRuns,stamps,synthetic,request}}/>}
                <div ref={slots.panels} className="d4-embedded"/>
            </div>
            <div id="d4-chat" role={chatMode==='full'?'main':overlay?'dialog':'complementary'}
                aria-modal={overlay||undefined} tabIndex={-1} aria-label="Chat"
                hidden={!chatMode} ref={slots.chat} className={'d4-embedded d4-conversation '+(chatMode==='full'?'d4-expanded':pinned?'d4-pinned':'')}>
                {overlay&&<ModalFocus/>}
            </div>
            </div>
        </div>
    </div>
}

function Destinations({tools,modules,summaryRuns,stamps,actions,synthetic,request}) {
    const [term,filter]=useState('')
    const [page,turn]=useState(0)
    const runs=stamps.filter(s=>label(s).includes(term.trim())||s.includes(term.trim()))
    return <section className="d4-launch">
        {tools==='modules4'&&<>
            <div className="d4-spread"><p>Installed workspaces available to your account.</p>
                <Action onClick={actions.capabilities}>Manage capabilities</Action></div>
            {modules.map(item=><article className="d4-card d4-section" key={item.id}>
                <h2>{item.label}</h2><p>{item.description}</p>
                <Action onClick={item.open}>Open {item.label} <I n="arrow"/></Action>
            </article>)}
            {!modules.length&&<p>No optional modules are active. Review capabilities for availability and access.</p>}
            {actions.investigate&&<article className="d4-card d4-section"><h2>Investigation modules</h2>
                <p>Run approved workflows on saved evidence. Administrators can build, test and publish local versions.</p>
                <div className="d4-inline"><Action primary icon="cube" onClick={actions.moduleLibrary}>Open module library</Action>
                    <Action onClick={actions.investigate}>Open Investigate</Action></div></article>}
        </>}
        {tools==='summaries4'&&<>
            <div className="d4-spread"><p>Choose the discovery run you want to review.</p>
                <input type="search" aria-label="Find a run" placeholder="Filter by date" value={term}
                    onChange={e=>{filter(e.target.value);turn(0)}}/></div>
            {!runs.length&&<p>No matching reports in this workspace.</p>}
            {runs.slice(page*10,page*10+10).map(stamp=>{
                const run=summaryRuns.find(s=>s.timestamp===stamp)
                const saved=!!(run?.hasSummary||run?.has_summary)
                return <article className="d4-card d4-section d4-spread" key={stamp}>
                    <div><h2>{label(stamp)}</h2><small>{saved?'Saved summary':'No saved summary'}</small></div>
                    <div className="d4-inline"><Action onClick={()=>actions.report('v2_intelligence_blueprint_'+stamp+'.json')}>Read report</Action>
                        <Action onClick={()=>actions.tailor(stamp)}>Tailor summary</Action>
                        {(saved||!synthetic)&&<Action primary onClick={()=>actions.summary(stamp,{hasSummary:saved})}>
                            {saved?'Open summary':'Review generation options'}</Action>}</div>
                </article>
            })}
            <Pages total={runs.length} size={10} {...{page,turn}}/>
        </>}
        {tools==='dashboards4'&&!synthetic&&<DashboardStart {...{actions,request}}/>}
        {tools==='dashboards4'&&synthetic&&<>
            <article className="d4-card d4-section"><div className="d4-label">Splunk Dashboard Studio</div>
                <h2>Plan a dashboard with Constellation</h2>
                <p>{actions.canAuthor?'Open a report or a live Chat result, inspect the source and review the outline before creating a dashboard.':
                    'Authoring is unavailable on this connection. Check the capability and privacy settings, or explore a synthetic four-panel plan.'}</p>
                <div className="d4-inline"><Action onClick={actions.dashboardDetails}>Dashboard capability</Action>
                    <Action onClick={actions.library}>Browse reports</Action>
                    <a href="/static/show-how-it-works.html#create" target="_blank" rel="noreferrer">View example ↗</a></div>
            </article>
        </>}
        {tools==='examples4'&&<InvestigationExample/>}
    </section>
}

// Report dates and artifacts come from the caller's current catalog.
function ReportFinder({stamps,groups,open,ask,busy,summary,tailor,compare,view,update,display,synthetic,opened,review,side=false}) {
    const {term='',expanded=''}=view
    const query=term.trim().toLowerCase()
    const runs=groups.filter(({timestamp:t,reports})=>t.includes(query) ||
        (t!=='other'&&label(t).includes(query)) || reports.some(r=>r.name.toLowerCase().includes(query)))
    const page=Math.min(view.page||0,Math.max(0,Math.ceil(runs.length/8)-1))
    const turn=n=>update({...view,page:n})
    return <section className="d4-finder" aria-labelledby="report-library-heading">
        <div className="d4-spread"><h2 id="report-library-heading">Saved discoveries</h2>{compare}</div>
        <div className="d4-spread">
            <input type="search" value={term} placeholder="Filter by date or filename" aria-label="Find saved discoveries"
                onChange={e=>update({...view,term:e.target.value,page:0,expanded:''})}/>
            <small role="status">{runs.length} of {groups.length} groups · server time</small>
        </div>
        {!side&&<p>Read the collected evidence, check what the summary inferred or ask a question limited to one run.</p>}
        {runs.slice(page*8,page*8+8).map(({timestamp:stamp,reports,hasSummary})=>{
            const ready=stamps.includes(stamp)
            const visible=expanded===stamp||(!expanded&&(side||groups.length===1)&&stamp===runs[0]?.timestamp)
            const file='v2_intelligence_blueprint_'+stamp+'.json'
            const available=reports.some(r=>r.name===file)
            const saved=reports.some(r=>r.name==='v2_ai_summary_'+stamp+'.json')
            return <article key={stamp} data-run={stamp}>
                <div className="d4-spread">
                    <div><small>{stamp===stamps[0]?'Most recent findings · ':''}{saved?'Saved summary':hasSummary?'Legacy summary in files':'No saved summary'}</small>
                        <h3>{stamp==='other'?'Other reports':label(stamp)}</h3></div>
                    <div className="d4-inline">
                        {available&&<Action onClick={()=>open(file)}>Read findings</Action>}
                        {ready&&!side&&<Action onClick={()=>tailor(stamp)}>Tailor summary</Action>}
                        {(saved || ready&&!synthetic)&&<Action onClick={()=>summary(stamp,{hasSummary:saved})}>
                            {saved?'View summary':'Review generation options'}</Action>}
                        {ready&&<Action icon="chat" primary disabled={busy} onClick={()=>ask(stamp)}>Ask Chat</Action>}
                        <Action aria-expanded={visible} onClick={()=>update({...view,expanded:visible?'-':stamp})}>
                            {reports.length} {reports.length===1?'file':'files'} <I n={visible?'up':'down'}/></Action>
                    </div>
                </div>
                {visible&&<SourceQuestions files={reports} review={stamp==='other'?null:review} filter={query}
                    {...{stamp,view,update,display,open,opened}}/>}
            </article>
        })}
        {!runs.length&&<p>No saved discovery matches this filter.</p>}
        <Pages total={runs.length} size={8} {...{page,turn}}/>
    </section>
}
