// The card owns a single transient result. Changing faces, views or size never dispatches SPL.
const SplFrameContext = React.createContext(null);
const cardRules = Object.freeze(/* SPL_CARD_RULES */);
const bucketSizes = new RegExp('^'+cardRules.buckets+'$', 'i');
const unresolvedCard = new RegExp(cardRules.unresolved, 'i');

// Give advice on the front of the card. The server checks every submitted query again.
function cardSource(query) {
    if (unresolvedCard.test(query)) return {error:'Run now needs a complete search without placeholders, macros or subsearches.'};
    const storage=query.match(bucketSizes);
    if (storage) return {buckets:true, allIndexes:storage[1]==='*'};
    if (/^\|\s*dbinspect\b/i.test(query)) {
        return {error:'Run now supports dbinspect with one index selector and stats sum(sizeOnDiskMB) by index.'};
    }
    const [base,...pipeline]=query.split('|');
    const tstats=!base && /^\s*tstats\s/i.test(pipeline[0] || '');
    const first=tstats ? pipeline.shift() : base;
    if (!tstats && !/^(?:search\s+)?index\s*=/i.test(first)) {
        return {error:'Run now supports event searches starting with index=, scoped tstats and dbinspect size summaries.'};
    }
    if (!/(?:^|\s)index\s*=\s*(?:"[\w.*-]+"|[\w.*-]+)(?=\s|$)/i.test(first)) {
        return {error:'Specify an index in the base search to use Run now.'};
    }
    if (pipeline.some(part=>!cardRules.transforms.includes(part.trim().split(/\s+/,1)[0].toLowerCase()))) {
        return {error:'This pipeline uses a command outside the supported read-only set. Review it in Splunk.'};
    }
    return {};
}
const cardDate = epoch => new Date(Number(epoch)*1000).toJSON()?.slice(0,19).replace('T',' ') || 'Invalid time';
const cardUnits = {s:1,m:60,h:3600,d:86400,w:604800};
const cardWindowSeconds = value => /^-[1-9]\d{0,4}[smhdw]$/.test(value || '')
    ? Number(value.slice(1,-1))*cardUnits[value.slice(-1)] : NaN;
const cardDuration = value => cardWindowSeconds(value)<=30*86400 ? 'Last ' + value.slice(1) : '';
const cardButton = 'rounded-md border px-2 py-1 text-xs font-medium disabled:opacity-50';
const cardPrimary = cardButton + ' border-indigo-600 bg-indigo-600 text-white hover:bg-indigo-700';

// Manual runs belong to this open conversation, never to the persisted assistant response.
// Two identical searches in different positions are independent. Inventory isn't an SPL run.
function splActivity(state, event) {
    if (!event) return {};
    const {key,kind,phase,at} = event;
    const slot = kind==='Inventory' ? 'inventory' : 'search';
    const previous = state[key]?.[slot];
    if (phase!=='Running' && previous?.phase!=='Running') return state;
    const confirmed = ['Complete','Empty','Limited'].includes(phase);
    const receipt = {kind,phase,at,count:(previous?.count || 0) + Number(confirmed)};
    return {...state, [key]:{...state[key], [slot]:receipt}};
}

function SplRunStatus({activity}) {
    if (!activity) return null;
    return <span className="block space-y-0.5 text-xs font-sans font-medium normal-case" data-testid="card-activity">
        {[activity.search,activity.inventory].filter(Boolean).map(({kind,phase,at})=>
            <span key={kind} className="block">
                {kind} · {phase}{at ? ' · '+cardDate(at).slice(11)+' UTC' : ''}
            </span>)}
    </span>;
}

// Match the same complete SPL fences in the message and in the conversation list.
function chatSplCards(message) {
    if (!message) return [];
    if (message.spl_query) return searchSteps(message).map(step=>({query:step.query}));
    const cards=[];
    if (!message.report_timestamp) {
        const lines=String(message.content || '').replace(/\r\n?/g,'\n').split('\n');
        for(let i=0;i<lines.length;i++){
            if(!/^\s*```/.test(lines[i])) continue;
            const start=i;
            while(++i<lines.length && !/^\s*```/.test(lines[i])) {}
            if(i<lines.length && /^\s*```spl\s*$/i.test(lines[start])){
                const query=lines.slice(start+1,i).join('\n').trim();
                if(query) cards.push({query,line:start});
            }
        }
    }
    if (message.spl_in_text && cards.length<=1) return [{query:message.spl_in_text}];
    return cards;
}

function SplCardFrame({children, dark, actions, preferredView, activity, onRun, as:Tag='div', ...props}) {
    // Library and report cards keep their status here. Only Chat has a conversation list.
    const [local,updateLocal] = React.useReducer(splActivity,{});
    const status = onRun ? activity : local.card;
    const [result,setResult] = useState(null);
    const [back,showBack] = useState(false);
    const active = useRef(null);
    const original = useRef(null);
    const face = useRef(null);
    const cancel=React.useCallback(()=>{
        active.current?.abort();
        active.current=null;
    },[]);
    const reset=React.useCallback(()=>{
        cancel();
        updateLocal(null);
        setResult(null);
        showBack(false);
    },[cancel]);
    useEffect(() => cancel, [cancel]);
    useEffect(() => {if (back) face.current?.focus({preventScroll:true});}, [back]);
    const hide = () => {
        showBack(false);
        requestAnimationFrame(()=>original.current?.focus({preventScroll:true}));
    };
    const stop = () => {
        cancel();
        setResult(previous=>({...previous,loading:false,error:'Stopped waiting. Splunk may still finish the search.'}));
    };
    async function run(source,trigger) {
        if (active.current) return;
        original.current = trigger;
        const controller = new AbortController();
        active.current = controller;
        const {request,scope,query,range,inventory} = source;
        const kind=inventory?'Inventory':range.latest==='now'?'Run now':'Replay';
        const report=(phase,at)=>onRun ? onRun({kind,phase,at}) : updateLocal({key:'card',kind,phase,at});
        controller.signal.addEventListener('abort',()=>report('Unconfirmed'),{once:true});
        report('Running');
        setResult({scope,query,range,inventory,loading:true});
        showBack(true);
        try {
            const response = await request(inventory?'/api/chat/index-sizes':'/api/chat/run-spl',{
                method:'POST',signal:controller.signal,cache:'no-store',headers:{'Content-Type':'application/json'},
                body:inventory?undefined:JSON.stringify({query,...range}),
            });
            const data = await response.json();
            if (controller.signal.aborted) return;
            if (!response.ok || !Array.isArray(data.rows)) {
                const reason = typeof data.detail==='string' ? data.detail : 'Check the search, connection and time range.';
                report([400,401,403,422].includes(response.status)?'Rejected':'Unconfirmed');
                setResult({scope,query,range,error:reason});
            } else {
                report(data.partial || data.limited ? 'Limited' : data.rows.length ? 'Complete' : 'Empty',
                    data.observed || Math.floor(Date.now()/1000));
                setResult({scope,query,range,data});
            }
        } catch {
            if (!controller.signal.aborted) {
                report('Unconfirmed');
                setResult({scope,query,range,error:'No confirmed result. Check Splunk before retrying.'});
            }
        } finally {
            if (active.current===controller) active.current=null;
        }
    }
    return <Tag {...props}>
        {status && <div className="mb-2 flex flex-wrap items-center justify-between gap-1 text-xs font-sans normal-case" role="status">
            <SplRunStatus activity={status}/>
            {result?.data && <span>Temporary · Closing the card or reloading clears results.</span>}
            {!result && (status.search?.count || status.inventory?.count) > 0 && <span>Temporary result cleared.</span>}
        </div>}
        <SplFrameContext.Provider value={{run,result,reset,reopen:()=>showBack(true)}}>
            <div className={result && !back?'spl-flip':''} style={{display:back?'none':'block'}}>{children}</div>
        </SplFrameContext.Provider>
        {result && <div ref={face} hidden={!back} tabIndex={-1} data-testid="spl-run-face"
            className={'min-w-0 font-sans text-sm font-normal normal-case leading-normal tracking-normal ' + (back?'spl-flip':'')}>
            {result.loading ? <div className="flex flex-wrap gap-3 items-center justify-between p-3">
                <span role="status"><i className="fas fa-circle-notch fa-spin mr-2" aria-hidden="true" />
                    Running on {result.scope} · {result.inventory?'Current index sizes':cardDuration(result.range.earliest) || 'Original window'}</span>
                <button type="button" className={cardButton} onClick={stop}>Stop waiting</button>
            </div> : result.error ? <div className="space-y-3 p-2">
                <p role="alert">{result.error}</p>
                <button type="button" className={cardButton} onClick={hide}>Show SPL</button>
            </div> : <SplResult data={result.data} scope={result.scope} hide={hide} visible={back} dark={dark}
                preferredView={preferredView} actions={actions} />}
        </div>}
    </Tag>;
}

// Mirror spl_cards._lift_window for the picker. The server rechecks the original SPL.
function cardInlineWindow(query) {
    const terms=query.match(/\b(?:_index_)?(?:earliest|latest|starttime|endtime)(?:u|day|month|year)?\s*=/gi);
    if (!terms) return null;
    const base=query.split('|',1)[0];
    const match=base.match(/(?:^|\s)earliest\s*=\s*(0|-[1-9]\d{0,4}[smhdw]|[1-9]\d{0,9})(?:\s+latest\s*=\s*(now|[1-9]\d{0,9}))?(?=\s|$)/i);
    if (!match || terms.length!==(match[2]?2:1) || /["'\\]/.test(base.slice(0,match.index))) {
        return {error:'Run now needs one simple time range in the base search. Review the SPL in Splunk.'};
    }
    const earliest=match[1].toLowerCase(), latest=(match[2] || 'now').toLowerCase();
    if (earliest==='0' && latest==='now') return {allTime:true};
    const relative=earliest.startsWith('-');
    const seconds=relative && latest==='now'
        ? cardWindowSeconds(earliest)
        : !relative && earliest!=='0' ? Number(latest)-Number(earliest) : NaN;
    if (!(seconds>0 && seconds<=30*86400)) {
        return {error:'Run now needs a window of up to 30 days. Review the time range in the SPL.'};
    }
    return {earliest,latest};
}

// Use only explicit rolling language. Dates, calendar windows and comparisons
// need an analyst's choice unless this card has its own unambiguous label.
function cardTextWindows(text) {
    const prose=String(text || '').toLowerCase().replace(/\x60{3}[\s\S]*?\x60{3}/g,' ').replace(/[*_]/g,' ');
    if (/\b(?:yesterday|today|since|calendar|ago|between|\d{4}-\d{2}-\d{2})\b/.test(prose)) return null;
    const words={a:1,an:1,one:1,two:2,three:3,four:4,five:5,six:6,seven:7,eight:8,twelve:12};
    const pattern=/\b(?:last|past|previous|prior|over|for|within)\s+(?:(\d+|an?|one|two|three|four|five|six|seven|eight|twelve)[ -]*)?(seconds?|secs?|minutes?|mins?|hours?|hrs?|days?|weeks?|months?|[smhdw])\b|(?:^|\s)-(\d+)([smhdw])\s+to\s+now\b/g;
    const windows=new Map();
    for (const [,amount,unit,n,u] of prose.matchAll(pattern)) {
        const count=Number(n || (amount && Object.hasOwn(words,amount) ? words[amount] : amount) || 1);
        if (unit?.startsWith('month')) return null;
        const value='-'+count+(u || unit[0]);
        if (!cardDuration(value)) return null;
        const seconds=cardWindowSeconds(value);
        windows.set(seconds,({60:'-1m',3600:'-1h',86400:'-24h',604800:'-7d',2592000:'-30d'})[seconds] || value);
    }
    return [...windows.values()];
}

function suggestCardWindow(query,options,allTime,buckets) {
    const asked=cardTextWindows(options.question);
    const nearby=cardTextWindows(options.windowContext);
    if (asked?.length===1) return {value:asked[0],source:'From your question'};
    if (nearby?.length===1 && asked && (!asked.length || asked.includes(nearby[0]))) {
        return {value:nearby[0],source:'From the search description'};
    }
    if (!asked || !nearby || asked.length || nearby.length) return {source:'Choose the window for this search'};
    if (allTime) return {value:'-30d',source:'30-day limit for all-time SPL'};
    if (buckets) return {value:'-30d',source:'Widest bucket window'};
    const span=query.match(/\|\s*timechart\b[^|]*?\bspan=([1-9]\d{0,4}[smhd])\b/i);
    if (span) {
        const step=cardWindowSeconds('-'+span[1].toLowerCase());
        // Keep roughly 24–96 buckets for common spans. A bucket is not a search window.
        const value=['-15m','-1h','-6h','-24h','-7d','-30d'].find(v=>{
            const buckets=cardWindowSeconds(v)/step;
            return buckets>=24 && buckets<=96;
        });
        if (value) return {value,source:'Suggested for '+span[1]+' buckets'};
    }
    if (/^(?:search\s+)?index=[^|]+\|\s*(?:sort\s+(?:\d+\s+)?-\s*_time\s*\|\s*)?head\s+1\s*$/i.test(query) ||
        /\b(?:latest|newest|most recent)\s+event\b/i.test(options.question || '')) {
        return {value:'-24h',source:'Suggested for recent events'};
    }
    return {};
}

function SplRunAction({query, options, request, scope, enabled, blocked}) {
    const frame = React.useContext(SplFrameContext);
    const [selected,choose] = useState('');
    const [useSearchOrder,setUseSearchOrder] = useState(true);
    const range = options.deeplinkOptions || {};
    useEffect(()=>{
        choose('');
        setUseSearchOrder(true);
        frame?.reset();
    },[query,range.earliest,range.latest,range.app,scope,enabled,blocked,frame?.reset]);
    if (!frame || !enabled) return null;
    if (blocked) return <span className="text-xs">Switch to Latest + live to run searches.</span>;
    const kind = cardSource(query);
    if (kind.error) return <span className="text-xs" role="status" data-testid="spl-unavailable">{kind.error}</span>;
    const embedded = cardInlineWindow(query);
    if (embedded?.error) return <span className="text-xs" role="status">{embedded.error}</span>;
    const app = range.app || undefined;
    const earliest = String((embedded || range).earliest || '');
    const latest = String((embedded || range).latest || '');
    const original = /^\d+$/.test(earliest) && /^\d+$/.test(latest);
    const recorded = !embedded && options.rolling?.earliest;
    const pinned = latest==='now' && cardDuration(earliest) ? earliest : '';
    const hint = original || pinned || recorded ? {} : suggestCardWindow(query, options, embedded?.allTime, kind.buckets);
    const moving = recorded || pinned || hint.value || '';
    const source = selected && selected!==moving ? 'Your selection' : pinned && embedded ? 'From SPL' :
        recorded ? 'Recorded duration' : pinned ? 'Saved window' : hint.source;
    const window = selected || moving;
    const durations = [...new Set([moving,'-15m','-1h','-6h','-24h','-7d','-30d'].filter(Boolean))];
    // Only a plain historical index scan has this order. Never simplify a transformed pipeline.
    const latestEvent = embedded?.allTime && options.originKind==='chat_assistant_suggestion' &&
        query.match(/^((?:search\s+)?index=[\w.-]+)\s+earliest=0(?:\s+latest=now)?\s*\|\s*sort\s+0\s+-\s*_time\s*\|\s*head\s+1$/i);
    const effective = latestEvent && useSearchOrder ? latestEvent[1]+' | head 1' : query;
    const launch = (el,range) => frame.run({query:effective,request,scope,range:{...range,app}},el);
    return <div className="flex max-w-full flex-wrap items-center gap-1.5 font-sans normal-case" data-testid="spl-run-controls">
        <span className="text-xs font-medium truncate max-w-[14rem]" title={scope}>{scope} · Read only</span>
        {(!original || moving) && <>
            <select aria-label="Live search window" value={window} onChange={e=>choose(e.target.value)}
                disabled={!!embedded && !embedded.allTime} className="rounded-md border px-2 py-1 text-xs bg-white text-gray-900 disabled:opacity-80">
                {!moving && <option value="">Choose time</option>}
                {durations.map(value=><option key={value} value={value}>{cardDuration(value)}</option>)}
            </select>
            <button type="button" disabled={!window || !!frame.result?.loading} className={cardPrimary}
                onClick={e=>launch(e.currentTarget,{earliest:window,latest:'now'})}>
                <i className="fas fa-play mr-1.5" aria-hidden="true"/>Run now</button>
        </>}
        {original && <button type="button" className={moving?cardButton:cardPrimary}
            title={cardDate(earliest)+' – '+cardDate(latest)+' UTC'} onClick={e=>launch(e.currentTarget,{earliest,latest})}>
            Replay original window</button>}
        {kind.allIndexes && <button type="button" className={cardButton}
            onClick={e=>frame.run({request,scope,inventory:true},e.currentTarget)}>Check total index sizes</button>}
        {frame.result?.data && <button type="button" className={cardButton} onClick={frame.reopen}>Show result</button>}
        {source && <span className="text-xs" data-testid="spl-window-source">{source}</span>}
        {kind.buckets && <span className="w-full text-xs" data-testid="spl-storage-scope">
            Run now sums whole buckets that overlap the selected window.
            {kind.allIndexes && ' For total storage, check the current index sizes instead.'}
        </span>}
        {embedded?.allTime && <span role="status" data-testid="spl-all-time" className="w-full text-xs">
            {window ? 'Run now uses '+cardDuration(window)+' in place of earliest=0. The original SPL stays unchanged.'
                : 'This SPL requests all time. Choose up to 30 days for Run now.'}
        </span>}
        {latestEvent && window && <label className="flex w-full items-center gap-2 text-xs">
            <input type="checkbox" checked={useSearchOrder} onChange={e=>setUseSearchOrder(e.target.checked)} />
            <span>Use Splunk’s newest-first order. {useSearchOrder
                ? <code className="break-all">{effective}</code>
                : 'Run now will sort all matching events.'}</span>
        </label>}
    </div>;
}

function splNumber(value) {
    if (typeof value==='number' && Number.isFinite(value)) return value;
    if (typeof value!=='string' || !/^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$/.test(value.trim())) return null;
    const n=Number(value);
    return Number.isFinite(n) && (!Number.isInteger(n)||Number.isSafeInteger(n)) ? n : null;
}
function splTime(value) {
    const n=splNumber(value);
    if (n!==null) return new Date(n<1e11?n*1000:n).getTime();
    return typeof value==='string' ? Date.parse(value) : NaN;
}
const splUtc = value => new Date(splTime(value)).toISOString().replace('T',' ').replace(/(?:\.000)?Z$/, ' UTC');
function matchSplTime(value,query) {
    const utc=splUtc(value).toLowerCase();
    // A partial clock value is UTC. Do not also match the source offset or minutes:seconds.
    if (/^\d\d:\d\d(?::\d\d)?(?: utc)?$/.test(query)) return utc.slice(11).startsWith(query.replace(/ utc$/, ''));
    if (/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d utc$/.test(query)) return utc.slice(0,19)===query.slice(0,19);
    return utc.includes(query) || String(value).toLowerCase().includes(query);
}
function splViews({columns,rows,query},preferredView) {
    const time=columns.find(k=>/^(_time|time|timestamp)$/i.test(k) && rows.length && rows.every(row=>Number.isFinite(splTime(row[k]))));
    const measures=columns.filter(k=>k!==time && !k.startsWith('_') && rows.length &&
        rows.every(row=>splNumber(row[k])!==null));
    const metric=measures.find(k=>/^(event_count|events|count|total|sum\(.+\))$/i.test(k)) || measures[0];
    const labels=columns.filter(k=>k!==metric && k!==time && !k.startsWith('_'));
    const group=labels.find(k=>!measures.includes(k)) || labels[0];
    const views=[];
    if (metric && time && rows.length>1 && new Set(rows.map(r=>splTime(r[time]))).size===rows.length) views.push('Line');
    if (metric && rows.length===1) views.push('Single value');
    if (metric && (group || time) && (rows.length>1 || group)) views.push('Bar');
    views.push('Table');
    const hint = preferredView || (/\|\s*table\s+[^|]+$/i.test(query) ||
        (time && /\|\s*head\s+1\s*$/i.test(query)) ? 'table' : '');
    const first = views.findIndex(v=>v.toLowerCase()===hint);
    if(first>0) views.unshift(...views.splice(first,1));
    return {views,metric,group:group || time,measures,time};
}

// Thin only the interactive markers. The path and scale always use every returned point.
function splPreview(points,limit) {
    if (points.length<=limit) return points;
    const step=(points.length-2)/(limit-2);
    const sample=[points[0]];
    for(let i=0;i<limit-2;i++){
        const bin=points.slice(1+Math.floor(i*step),1+Math.floor((i+1)*step));
        const previous=sample[sample.length-1];
        sample.push(bin.reduce((best,p)=>Math.abs(p.value-previous.value)>Math.abs(best.value-previous.value)?p:best));
    }
    return [...sample,points[points.length-1]];
}

function SplLine({points,series,metric,expanded,stamp,selectStamp}) {
    const focus=points.findIndex(p=>p.stamp===stamp);
    const setFocus=i=>selectStamp(points[i].stamp);
    const width=expanded?850:490, height=expanded?260:145;
    const min=Math.min(0,...series.map(p=>p.value)),max=Math.max(0,...series.map(p=>p.value));
    const first=points[0].stamp,last=points[points.length-1].stamp;
    const x=p=>8+(width-16)*(p.stamp-first)/(last-first || 1);
    const y=p=>8+(height-16)*(1-(p.value-min)/(max-min || 1));
    const index=focus<0?points.length-1:focus;
    const active=points[index];
    return <div>
        <div className="mb-1 flex flex-wrap justify-between gap-1 text-xs">
            <span>{cardDate(active.stamp/1000)} UTC</span>
            <strong>{metric} · {active.value.toLocaleString(undefined,{maximumSignificantDigits:12})}</strong>
        </div>
        <svg viewBox={`0 0 `+width+' '+height} className="block w-full text-indigo-500" role="slider"
            aria-label="Explore time series" aria-valuemin={1} aria-valuemax={points.length} aria-valuenow={index+1}
            aria-valuetext={cardDate(active.stamp/1000)+' UTC · '+active.value} tabIndex={0}
            onKeyDown={e=>{
                if (['ArrowLeft','ArrowRight'].includes(e.key)) {
                    e.preventDefault();setFocus(Math.max(0,Math.min(points.length-1,index+(e.key==='ArrowRight'?1:-1))));
                }
            }}
            onPointerMove={e=>{
                const rect=e.currentTarget.getBoundingClientRect();
                const px=(e.clientX-rect.left)*width/rect.width;
                setFocus(points.reduce((best,p,i)=>Math.abs(x(p)-px)<Math.abs(x(points[best])-px)?i:best,0));
            }}>
            {[0,0.25,0.5,0.75,1].map(t=><line key={t} x1="0" x2={width} y1={8+t*(height-16)} y2={8+t*(height-16)} stroke="currentColor" opacity=".17" />)}
            <polyline fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinejoin="round"
                points={series.map(p=>x(p)+','+y(p)).join(' ')} />
            {points.length<=32 && points.map((p,i)=><circle key={i} cx={x(p)} cy={y(p)} r={3} fill="currentColor" />)}
            <circle cx={x(active)} cy={y(active)} r="5" stroke="currentColor" fill="white" strokeWidth="3"/>
        </svg>
        <div className="flex flex-wrap justify-between gap-1 text-xs">
            <span>{cardDate(first/1000).slice(5,16)}</span>
            <span>Scale {min.toLocaleString()} – {max.toLocaleString()}</span>
            <span>{cardDate(last/1000).slice(5,16)} UTC</span>
        </div>
    </div>;
}

function SplResult({data,scope,hide,visible,dark,preferredView,actions}) {
    const model=React.useMemo(()=>splViews(data,preferredView),[data,preferredView]);
    const [view,setView]=useState(model.views[0]);
    const [metric,setMetric]=useState(model.metric);
    const [category,setCategory]=useState(model.group);
    const [filter,setFilter]=useState('');
    const [sort,setSort]=useState(null);
    const [offset,setOffset]=useState(0);
    const [expanded,expand]=useState(false);
    const [overflow,setOverflow]=useState(false);
    const [narrow,setNarrow]=useState(false);
    const preview=useRef(null);
    const modal=useRef(null);
    const opener=useRef(null);
    const [stamp,selectStamp]=useState(null);
    const label=category===metric?data.columns.find(k=>k!==metric && k!==model.time) || model.time:category;
    const rows=React.useMemo(()=>{
        const q=filter.trim().toLowerCase();
        const result=data.rows.filter(row=>!q || Object.entries(row).some(([key,v])=>
            key===model.time ? matchSplTime(v,q) : String(v).toLowerCase().includes(q)));
        if(sort) result.sort((a,b)=>{
            const left=a[sort.field],right=b[sort.field];
            if (sort.field===model.time) return sort.direction*(splTime(left)-splTime(right));
            const l=splNumber(left),r=splNumber(right);
            return sort.direction * (l!==null && r!==null ? l-r : String(left??'').localeCompare(String(right??'')));
        });
        return result;
    },[data,filter,sort,model.time]);
    const series=React.useMemo(()=>{
        const points=rows.map(row=>({value:splNumber(row[metric]),name:label && label===model.time?splUtc(row[label]):String(row[label]??'—'),
            stamp:splTime(row[model.time])}));
        return view==='Line'?points.sort((a,b)=>a.stamp-b.stamp):points;
    },[rows,metric,label,model.time,view]);
    const size=narrow?5:8;
    const available=rows.length;
    const limited=data.limited || data.partial;
    const shown=Math.min(available,size);
    const needsSpace=overflow || (available>size && view!=='Single value');
    useEffect(()=>{
        if (!visible || expanded) return;
        const el=preview.current;
        function measure(){
            setNarrow(el.clientWidth<430);
            setOverflow([...el.querySelectorAll('[data-fit]')].some(node=>
                node.scrollWidth>node.clientWidth+1 || node.scrollHeight>node.clientHeight+1));
        }
        measure();
        const observer=new ResizeObserver(measure);
        observer.observe(el);
        return ()=>observer.disconnect();
    },[visible,expanded,view,rows,metric,label,narrow,offset]);
    useEffect(()=>{
        if(expanded && !modal.current.open) modal.current.showModal();
    },[expanded]);
    const outline=cardButton + (dark?' border-slate-600 bg-slate-800 text-slate-100 hover:bg-slate-700':' border-gray-300 bg-white text-gray-800 hover:bg-indigo-50');
    const muted=dark?'text-slate-300':'text-slate-600';
    const accent=dark?'text-indigo-200':'text-indigo-700';
    const format=n=>n.toLocaleString(undefined,{maximumSignificantDigits:12});
    function bars(full) {
        const scale=Math.max(...series.map(p=>Math.abs(p.value))) || 1;
        const negative=series.some(p=>p.value<0);
        const draw=full?series:series.slice(0,size);
        return <div data-fit="" className={'space-y-2 overflow-auto '+(full?'max-h-[52vh]':'max-h-72')}>
            {draw.map((point,i)=>{
                const w=Math.abs(point.value)/scale*(negative?50:100);
                return <div key={i} className="grid items-center gap-2 text-xs" style={{gridTemplateColumns:'minmax(0, 32%) minmax(30px,1fr) minmax(0,auto)'}}>
                    <span title={point.name} data-fit="" className={full?'break-all':'truncate'}>{point.name}</span>
                    <div className={'relative h-3 rounded '+(dark?'bg-slate-700':'bg-indigo-50')}>
                        <div data-testid="spl-bar" className="absolute h-full rounded bg-indigo-500" style={{width:w+'%',left:(negative?50-(point.value<0?w:0):0)+'%'}}/>
                    </div>
                    <span className="font-medium tabular-nums" data-fit="">{format(point.value)}</span>
                </div>;
            })}
        </div>;
    }
    function table(full) {
        const n=full?25:size;
        const start=Math.floor(offset/n)*n;
        return <>
            <div data-fit="" tabIndex={0} role="region" aria-label="Scrollable search results" className={'overflow-auto rounded-lg border '+(full?'max-h-[49vh]':'max-h-72')}>
                <table className="w-full text-left text-xs" aria-label="Returned rows">
                    <thead className={'sticky top-0 '+(dark?'bg-slate-800':'bg-slate-100')}><tr>
                        {data.columns.map(key=><th key={key} className="whitespace-nowrap px-3 py-2"
                            aria-sort={sort?.field===key?(sort.direction===1?'ascending':'descending'):'none'}>
                            <button type="button" onClick={()=>{setOffset(0);setSort({field:key,direction:sort?.field===key?-sort.direction:1});}}>
                                {key}{key===model.time?' (UTC)':''} {sort?.field===key?(sort.direction===1?'↑':'↓'):'↕'}
                            </button></th>)}
                    </tr></thead>
                    <tbody>{rows.slice(start,start+n).map((row,i)=><tr key={i} className={'border-t '+(dark?'border-slate-700':'border-slate-200')}>
                        {data.columns.map(key=><td key={key} className="px-3 py-2 tabular-nums align-top">
                            {key===model.time ? <details className="min-w-max">
                                <summary className="cursor-pointer whitespace-nowrap">{splUtc(row[key])}</summary>
                                <span className={muted}>Source · {String(row[key])}</span>
                            </details> : <div data-fit="" className={full?'min-w-[6rem] max-w-xl break-words':'truncate max-w-[14rem]'}>{String(row[key]??'—')}</div>}
                        </td>)}
                    </tr>)}</tbody>
                </table>
            </div>
            {available>n && <div className="flex flex-wrap gap-2 items-center text-xs">
                <button type="button" className={outline} disabled={!start} onClick={()=>setOffset(start-n)}>Previous</button>
                <span>{start+1}–{Math.min(available,start+n)} of {available}</span>
                <button type="button" className={outline} disabled={start+n>=available} onClick={()=>setOffset(start+n)}>Next</button>
            </div>}
        </>;
    }
    function body(full) {
        const points=full || view!=='Line' ? series : splPreview(series,size);
        if (!full && points!==series && stamp!==null && !points.some(p=>p.stamp===stamp)) {
            const selected=series.find(p=>p.stamp===stamp);
            if (selected) {
                points.splice(1,1,selected);
                points.sort((a,b)=>a.stamp-b.stamp);
            }
        }
        const count=available!==data.rows.length?available+' matching · ':'';
        const clipped=available>size && !full && (view==='Line'||view==='Bar');
        const caption=(clipped?shown+' of ':'')+(clipped?available:count+data.rows.length);
        const expandText=!needsSpace?'Expand':view==='Line' && clipped?'Expand to inspect '+available+' points':
            view==='Bar' && clipped?'Expand to see '+available+' bars':view==='Table'?'Expand table':'Expand view';
        return <div className="space-y-3 p-1 break-words" data-testid={full?'expanded-result':'inline-result'}>
            <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex min-w-0 flex-1 items-center gap-2">
                    <i className={'fas fa-database '+accent} aria-hidden="true"/>
                    <strong className="truncate" title={scope}>{scope}</strong>
                </div>
                <div className="flex flex-wrap gap-2">
                    {!full && <button type="button" className={outline} onClick={hide}>
                        <i className="fas fa-rotate-left mr-1" aria-hidden="true"/>Show SPL</button>}
                    {full ? <button type="button" className={outline} onClick={()=>modal.current.close()}>Close expanded result</button>
                        : data.rows.length>0 && <button type="button" ref={opener} aria-haspopup="dialog" className={needsSpace?cardPrimary:outline} onClick={()=>expand(true)}>
                            <i className="fas fa-expand mr-1" aria-hidden="true"/>{expandText}</button>}
                </div>
            </div>
            <div className={'text-xs '+muted}>
                {data.storage==='inventory'
                    ? 'Current index sizes · '+cardDate(data.observed)+' UTC'
                    : cardDate(data.earliest)+' – '+cardDate(data.latest)+' UTC'} · {data.tool}
                {data.storage==='inventory' && <div>Visible inventory only. Splunk reports the current size in MB regardless of the selected time.</div>}
                {data.federated>0 && <div>Includes {data.federated} federated {data.federated===1?'entry':'entries'}. A local zero does not establish remote storage size.</div>}
                {data.storage==='buckets' && <div>Whole bucket sizes in MB. Buckets may extend beyond this window and include replicated copies.</div>}
                {!data.storage && data.observed && data.observed-Number(data.latest)<120 && <div>Recent counts can change as events arrive.</div>}
            </div>
            <div role="status" className={'text-xs font-medium '+accent}>
                {clipped && view==='Line' ? available+' points plotted · '+shown+' markers' :
                    caption+' '+(clipped?'bars':(data.rows.length===1?'row':'rows'))+' returned'}
                {clipped && filter && ' after local filtering'}
                {data.received!==data.rows.length && ' · '+data.received+' received'}
            </div>
            {(limited || data.omitted) && <p className="text-xs border-l-4 border-amber-500 pl-2" data-testid="spl-coverage">
                {data.partial && 'Results may be incomplete. '}
                {data.skipped>0 && data.skipped+' inventory rows lacked a usable name or size. '}
                {data.duplicates && 'Some index names repeat. Rows are shown separately. '}
                {data.limited && 'Result limit reached. '}
                {limited && 'Coverage is uncertain. Expand only shows retained rows. '}
                {data.omitted && 'Raw, sensitive, long or unsupported fields were omitted or masked.'}
            </p>}
            {!data.rows.length ? <p>{data.storage==='inventory'?'No indexes returned. Check inventory access.':'No rows returned for this search and window. Check scope and access.'}</p> : <>
                <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Result view">
                    {model.views.map((v,i)=><button type="button" key={v} className={view===v?cardPrimary:outline} aria-pressed={view===v}
                        onClick={()=>setView(v)}>{v}{!i && model.views.length>1 && ' · Suggested'}</button>)}
                </div>
                <div className={'flex flex-wrap items-center gap-2 text-xs '+muted}>
                    {view!=='Table' && <label>Measure <select className={outline+' max-w-[12rem]'} value={metric}
                        onChange={e=>setMetric(e.target.value)}>{model.measures.map(k=><option key={k}>{k}</option>)}</select></label>}
                    {view==='Bar' && <label>Group <select className={outline+' max-w-[12rem]'} value={label}
                        onChange={e=>setCategory(e.target.value)}>{data.columns.filter(k=>k!==metric).map(k=><option key={k}>{k}</option>)}</select></label>}
                    {data.rows.length>1 && <input aria-label="Filter returned rows" className={outline+' min-w-0 flex-1 max-w-xs'}
                        placeholder={model.time?'Filter rows or time (UTC)':'Filter returned rows'} value={filter} onChange={e=>{setFilter(e.target.value);setOffset(0);}}/>}
                </div>
                {!available ? <p>No rows match this filter. <button type="button" className="underline" onClick={()=>{setFilter('');setOffset(0)}}>Clear filter</button></p> :
                    view==='Table'?table(full):view==='Line'?
                    <SplLine points={points} series={series} metric={metric} expanded={full} stamp={stamp} selectStamp={selectStamp} />:
                    view==='Bar'?bars(full):
                    <div className="py-3"><div className={'text-3xl tabular-nums font-semibold '+accent}>{format(series[0].value)}</div>
                        <div className="text-xs">{metric} {label && ' · '+series[0].name}</div></div>}
            </>}
            {full && data.query && <details className="text-xs"><summary className="cursor-pointer">Search sent to Splunk</summary>
                <pre className="mt-2 whitespace-pre-wrap break-all">{data.query}</pre></details>}
            {!full && actions && data.query && actions(data)}
        </div>;
    }
    return <>
        <div ref={preview}>{body(false)}</div>
        {expanded && <dialog className={'spl-modal p-4 sm:p-6 rounded-2xl shadow-xl text-sm '+(dark?'bg-slate-900 text-gray-100':'bg-white text-gray-900')}
            ref={modal} aria-label="Expanded Splunk result" onKeyDown={e=>e.stopPropagation()}
            onClose={()=>{expand(false);opener.current?.focus({preventScroll:true});}}>
            {body(true)}
        </dialog>}
    </>;
}
