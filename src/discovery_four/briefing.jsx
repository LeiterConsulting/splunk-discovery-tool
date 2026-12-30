const {useState, useRef, useEffect, useMemo} = React
const number = n => n.toLocaleString('en-US')
const date = stamp => stamp.slice(0,4)+'-'+stamp.slice(4,6)+'-'+stamp.slice(6,8)
const label = stamp => date(stamp)+' · '+stamp.slice(9,11)+':'+stamp.slice(11,13)+':'+stamp.slice(13)
const windowLabel = bounds => {
    if (bounds === null) return 'Reported 24 hours · Exact search times unavailable'
    if (!Array.isArray(bounds) || bounds.length!==2 ||
        !bounds.every(t=>Number.isSafeInteger(t)&&t>=0&&t<=9999999999)) return 'Time window unavailable'
    return bounds.map(t => new Date(t*1000).toISOString().replace('T',' ').slice(0,19)).join(' → ')+' UTC · end exclusive'
}
const count = (row,i) => !row.known[i] ? (row.points?.[i]!=null?number(row.points[i])+' metric points':'Not checked') : row.v[i] === null ? 'Count unknown' : number(row.v[i])
const countWithUnit = (row,i) => count(row,i)+(row.v[i]===null?'':row.v[i]===1?' event':' events')
const when = ['Earlier','Later']

function Action({icon, children, primary, ...props}) {
    return <button type="button" className={'d4-button'+(primary?' d4-primary':'')} {...props}>
        {icon && <I n={icon}/>}{children}</button>
}

function ActivityGrid({rows, selected, inspect, source, i, scope}) {
    const cols = Math.max(4,Math.ceil(Math.sqrt(rows.length)))
    const [cursor,move]=useState('')
    const entry=rows.find(r=>r.known[i] && r.name===cursor)||rows.find(r=>r.known[i])
    function navigate(e) {
        const step={ArrowRight:1,ArrowLeft:-1,ArrowUp:-cols,ArrowDown:cols}[e.key]
        if (!step) return
        e.preventDefault()
        const cells=Array.from(e.currentTarget.children)
        for (let pos=cells.indexOf(e.target)+step;pos>=0&&pos<cells.length;pos+=step) {
            if (cells[pos].tagName==='BUTTON') {cells[pos].focus();break}
        }
    }
    return <div className="d4-chart">
        <div className="d4-label">{when[i]} <time>{date(source.timestamp)}</time></div>
        <div className="d4-spread"><strong>{scope.percent}</strong><span>{number(scope.count)} of {number(scope.num)}</span></div>
        <div className="d4-counts">
            <span>Zero events <b>{number(scope.zeroCount)}</b></span>
            <span>Unknown <b>{number(scope.unknownCount)}</b></span>
        </div>
        <div className="d4-cells" role="group" aria-label={when[i]+' indexes. Use arrows to explore and Enter to inspect.'}
            onKeyDown={navigate} style={{'--cols':cols}}>
            {rows.map(r => {
                if (!r.known[i]) return <span key={r.name} className="d4-absent" title={r.name+' · '+count(r,i)}/>
                const title = r.name+' · '+when[i]+' · '+countWithUnit(r,i)
                return <button key={r.name} title={title} aria-label={title} aria-pressed={r === selected}
                    tabIndex={r===entry?0:-1} onFocus={()=>move(r.name)}
                    className={r.v[i]>0?'d4-positive':r.v[i]===0?'d4-zero':'d4-missing'}
                    onClick={()=>inspect(r)}/>
            })}
        </div>
    </div>
}

function Comparison({data, sources, current, select, inspect, review, ask, trace}) {
    const [same,setSame] = useState(true)
    const [chunk,setChunk] = useState(0)
    const [query,search] = useState('')
    const [filter,choose] = useState('all')
    const [page,turn] = useState(0)
    const {scope,sharedScope,common,ordered} = data
    const total = common.length
    const displayed = same ? sharedScope : scope
    const grid = data.grid.filter(r=>!same||r.shared)
    const visible = ordered.filter(r=>(!same||r.shared) && r.name.toLowerCase().includes(query.trim().toLowerCase()) &&
        (filter==='all'||(filter==='missing'?r.known.some((k,i)=>k&&r.v[i]===null)
        :filter==='change'?r.delta!==null&&r.delta!==0:!r.shared)))
    const [heading, explanation] = describeIndex(current)
    const jump = (only) => {
        setSame(only)
        choose('all')
        turn(0)
        // Changing the denominator must not switch indexes and discard an open decision.
        setChunk(only && !current.shared ? 0 : Math.floor(data.grid.indexOf(current)/169))
    }
    const cells = grid.slice(chunk*169,chunk*169+169)
    return <>
        <div className="d4-label">Comparison · two saved reports</div>
        <div className="d4-spread"><h1 tabIndex={-1}>Index activity</h1>
            <Action icon="map" onClick={trace}>Trace dependencies</Action></div>
        <p className="d4-intro"><strong>{number(displayed[0].count)} of {number(displayed[0].num)} {displayed[0].num===1?'index':'indexes'} reported events earlier and {number(displayed[1].count)} of {number(displayed[1].num)} later.</strong> {coverageNote(scope,total)}</p>
        {current.delta===null&&<div className="d4-early-gap">
            <b>{current.name}</b> · {countWithUnit(current,0)} → {countWithUnit(current,1)}
            <div>{explanation}</div>
        </div>}
        <div className="d4-card d4-comparison">
            <section className="d4-matrix">
                <div className="d4-spread"><h2>Share of indexes reporting events</h2>
                    <div className="d4-switch" role="group" aria-label="Indexes included in the comparison">
                        <button aria-pressed={same} onClick={()=>jump(true)}>Indexes checked both times</button>
                        <button aria-pressed={!same} onClick={()=>jump(false)}>Coverage of each run</button>
                    </div>
                </div>
                <small>{same?'Both percentages use the same '+number(total)+(total===1?' index.':' indexes.'):'Each percentage uses all indexes checked in that run.'} One square per index.</small>
                <div className="d4-charts">{sources.map((source,i)=><ActivityGrid key={i} {...{source,i}} scope={displayed[i]}
                    selected={current} rows={cells} inspect={select}/>)}</div>
                {grid.length>169 && <Pages {...{page:chunk,turn:setChunk}} total={grid.length} size={169}/>}
                {!same&&<div className="d4-well d4-spread"><b>Same {number(total)} {total===1?'index':'indexes'}</b>
                    <span>{sharedScope[0].percent} → {sharedScope[1].percent}</span>
                    <span>{number(sharedScope[0].count)} → {number(sharedScope[1].count)} reporting events</span></div>}
                <div className="d4-legend">{[['positive','Events reported'],['zero','Zero'],['missing','Unknown'],['absent','Not checked']]
                    .map(([k,t])=><span key={k}><i className={'d4-'+k}/>{t}</span>)}</div>
            </section>
            <section className="d4-focus" aria-live="polite">
                <span className="d4-label">Event volume · selected index</span>
                <span className={'d4-tag'+(current.delta===null?'':' d4-good')}>{!current.shared?(same?'Outside the shared indexes':'Coverage differs'):current.delta===null?'Missing event count':'Measured counts'}</span>
                <h2>{current.name}</h2>
                <div className="d4-well d4-columns">{when.map((t,i)=><div key={t}><small>{t} · {current.points?.[i]!=null?'separate check':'events'}</small><strong>{count(current,i)}</strong></div>)}</div>
                <h3>{heading}</h3><p>{explanation}</p>
                <Action primary onClick={inspect}>Inspect saved records <I n="arrow"/></Action>
                <button className="d4-link" onClick={review}><I n="share"/> Prepare handoff</button>
            </section>
        </div>
        <div className="d4-spread d4-meta">
            <span>{sources.every(s=>s.window)?'Two saved 24-hour windows':'Reported 24 hours'}
                {sources.some(s=>s.untyped)?' · index types unverified':''}{' · '+windowRelation(sources)}</span>
            <a href="#d4-indexes">Compare {same?'shared':'all'} counts ↓</a>
        </div>
        <Prompt name={current.name} ask={ask}/>
        <section id="d4-indexes" className="d4-card d4-section">
            <div className="d4-spread"><h2>Index records · {number(visible.length)}</h2>
                <input type="search" aria-label="Find an index" placeholder="Find an index" value={query} onChange={e=>{search(e.target.value);turn(0)}}/>
                <select aria-label="Filter indexes" value={filter} onChange={e=>{choose(e.target.value);turn(0)}}>
                    <option value="all">All records</option><option value="change">Count changed</option>
                    <option value="missing">Unknown count</option>{!same&&<option value="coverage">One check only</option>}
                </select>
            </div>
            <div className="d4-list d4-label"><span>Index</span><span>Earlier</span><span>Later</span></div>
            {visible.slice(page*15,page*15+15).map(r=><button className="d4-list" key={r.name}
                aria-label={r.name+' · Earlier '+count(r,0)+' · Later '+count(r,1)}
                onClick={()=>{select(r); inspect()}}><b>{r.name}</b><span>{count(r,0)}</span><span>{count(r,1)}</span></button>)}
            {!visible.length&&<p>No matching indexes. Try a different name or filter.{same&&grid.length<data.grid.length&&' For indexes checked only once, choose Coverage of each run.'}</p>}
            <Pages {...{page,turn}} total={visible.length} size={15}/>
        </section>
    </>
}

function Pages({total,size,page,turn}) {
    if (total<=size) return null
    return <div className="d4-spread d4-pages"><Action disabled={!page} onClick={()=>turn(page-1)}>Previous</Action>
        <span>{page*size+1}–{Math.min((page+1)*size,total)} of {number(total)}</span>
        <Action disabled={(page+1)*size>=total} onClick={()=>turn(page+1)}>Next</Action></div>
}
