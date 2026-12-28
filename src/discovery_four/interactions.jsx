// Local presentation only. Service calls, authentication and drafts stay in Discovery.
function SwitchBar({label,items,current,choose}) {
    return <div className="d4-switchbar" role="group" aria-label={label}>
        {items.map(([key,title,icon])=><button key={key} type="button" aria-pressed={key===current}
            onClick={()=>choose(key)}>{icon&&<I n={icon} size={16}/>}{title}</button>)}
    </div>
}

function ScopeSummary({app,index,rows,names,activity,pending,clear,filter}) {
    const unresolved=rows.filter(row=>row.gaps.length).length
    return <div className="d4-scope-summary">
        <div className="d4-spread">
            <strong>{app||'All applications'} <span> / </span> {index||'All indexes'}</strong>
            {(app||index||filter||pending)&&<button type="button" className="d4-link" onClick={clear}>Clear filters</button>}
        </div>
        {pending&&<p role="status">Choose an index to apply your search. Results still use the selection above.</p>}
        <div className="d4-scope-totals" aria-live="polite">
            <div><b>{rows.length}</b>Matching objects</div>
            <div><b>{names.length}</b>Referenced indexes</div>
            <div><b>{unresolved}</b>Objects with gaps</div>
            {index&&<div><b>{activity}</b>Activity at capture</div>}
        </div>
    </div>
}

// Place this inside a custom dialog. Native <dialog> already handles focus itself.
function ModalFocus() {
    const anchor=useRef(null)
    const opener=useRef(document.activeElement)
    React.useLayoutEffect(()=>{
        const panel=anchor.current.closest('[role=dialog]')
        if(!panel) return
        const previous=opener.current
        const controls=()=>Array.from(panel.querySelectorAll('button, input, select, textarea, a[href], [tabindex]'))
            .filter(el=>el.tabIndex>=0&&!el.matches(':disabled')&&el.getClientRects().length&&getComputedStyle(el).visibility!=='hidden')
        const keepInside=e=>{
            if(e.key!=='Tab'||e.defaultPrevented||e.target.closest('dialog,[role=dialog]')!==panel) return
            const items=controls()
            if(!items.length) {e.preventDefault();return}
            const i=items.indexOf(document.activeElement)
            if(i===-1 || (e.shiftKey?i===0:i===items.length-1)){
                e.preventDefault()
                items[e.shiftKey?items.length-1:0].focus()
            }
        }
        panel.addEventListener('keydown',keepInside)
        if(!panel.contains(document.activeElement)) (controls()[0]||anchor.current).focus({preventScroll:true})
        return ()=>{
            panel.removeEventListener('keydown',keepInside)
            if(panel.contains(document.activeElement)&&previous?.isConnected) previous.focus({preventScroll:true})
        }
    },[])
    return <span ref={anchor} tabIndex={-1} className="sr-only" />
}

// Only mounted for the selected administrator view. Leaving cancels an in-flight read.
function PackageList({request}) {
    const [attempt,retry]=useState(0)
    const [packages,receive]=useState(null)
    const [failed,fail]=useState(false)
    const [query,search]=useState('')
    useEffect(()=>{
        const controller=new AbortController()
        const {signal}=controller
        async function read() {
            fail(false)
            try {
                const response=await request('/api/dependencies',{signal})
                if(!response.ok) throw new Error()
                const {packages}=await response.json()
                if(!Array.isArray(packages)||!packages.every(p=>typeof p?.name==='string'&&typeof p.version==='string')) throw new Error()
                if(!signal.aborted) receive(packages)
            } catch {
                if(!signal.aborted) fail(true)
            }
        }
        read()
        return ()=>controller.abort()
    },[attempt]) // The parent remounts on workspace change. Its request wrapper changes on every render.
    const term=query.trim().toLowerCase()
    const rows=packages?.filter(({name,version})=>(name+' '+version).toLowerCase().includes(term))
    return <section className="d4-packages" aria-label="Python dependencies">
        <h3>Installed Python packages</h3>
        <p className="d4-hint">Versions reported by the Discovery server.</p>
        {failed?<div role="alert">Package information is unavailable. <button type="button"
            className="d4-link" onClick={()=>retry(attempt+1)}>Try again</button></div>:
        !rows?<p role="status">Reading installed packages…</p>:<>
            <input type="search" aria-label="Filter packages" placeholder="Search by package or version"
                value={query} onChange={e=>search(e.target.value)}/>
            <p className="d4-hint" role="status">{rows.length} of {packages.length} packages</p>
            {rows.length?<dl>{rows.map(({name,version})=><div key={name}><dt>{name}</dt><dd>{version}</dd></div>)}</dl>:
                <p>{term?'No matching packages.':'No packages were returned.'}</p>}
        </>}
    </section>
}
