// A pure projection of Discovery's activity_evidence. Never rank a missing count.
function interpret(pair) {
 const unavailable = reason=>({ok:false, reason})
 const incomplete = 'The saved index checks are incomplete. Coverage, membership and count changes cannot be verified.'
 const conflict = 'Saved fields and report totals disagree. Resolve the records before comparing indexes.'
 const q=pair?.shared, src=pair?.sources
 if(!q || !Array.isArray(src)||src.length!==2||!src.every(s=>s?.complete===true)||!Array.isArray(pair.rows)||!pair.rows.length)return unavailable(incomplete)
 const validSource=s=>typeof s.untyped==='boolean' && typeof s.file==='string' && s.file.length>0 && /^\d{8}_\d{6}$/.test(s.timestamp) &&
  (s.window===null || (Array.isArray(s.window)&&s.window.length===2&&s.window.every(t=>Number.isSafeInteger(t)&&t>=0&&t<=9999999999)&&s.window[1]-s.window[0]===86400))
 if(!src.every(validSource)||src[0].timestamp>=src[1].timestamp||src[0].file===src[1].file)return unavailable(conflict)
 const both=[[],[]], all=[[],[]], positives=[[],[]], ids=new Set(), rows=[]
 function matches(r,i){
   const fields=r.records[i], v=i?r.later:r.earlier
   if(fields===null)return v===null
   if(!fields||typeof fields!=='object'||Array.isArray(fields))return false
   const keys=Object.keys(fields)
   if(Number.isSafeInteger(v)&&v>0){
     const counts=fields.recent_event_counts
     return keys.length===1&&counts&&Object.keys(counts).length===1&&Object.hasOwn(counts,r.name)&&counts[r.name]===v
   }
   if(v!==(src[i].untyped?null:0))return false
   return keys.filter(k=>/^(freshness\.)?(stale_indexes|empty_indexes)$/.test(k)).length===1&&
    keys.every(k=>(/^(freshness\.)?(stale_indexes|empty_indexes)$/.test(k)||k==='indexes_without_recent_events')&&Array.isArray(fields[k])&&fields[k].length===1&&fields[k][0]===r.name)&&
    (!src[i].untyped||Object.hasOwn(fields,'indexes_without_recent_events'))
 }
 for(const r of pair.rows){
   if(!r||typeof r.name!=='string'||!r.name.trim()||ids.has(r.name)||!Array.isArray(r.records)||r.records.length!==2||!matches(r,0)||!matches(r,1)||!r.records.some(Boolean))return unavailable(conflict)
   if(r.points!==undefined&&(!Array.isArray(r.points)||r.points.length!==2||r.points.some((v,i)=>
     v!==null&&(!Number.isSafeInteger(v)||v<0||r.records[i]!==null||!src[i].window||src[i].untyped))))return unavailable(conflict)
   ids.add(r.name)
   const known=r.records.map(Boolean), v=[r.earlier,r.later], shared=known.every(Boolean)
   const delta=shared&&v.every(Number.isSafeInteger)?v[1]-v[0]:null
   const state=!known[0]?'later_only':!known[1]?'earlier_only':v[0]>0&&!(v[1]>0)?'events_earlier':v[1]>0&&!(v[0]>0)?'events_later':delta?'volume':'same'
   if(state!==r.state)return unavailable(conflict)
   const row={...r,known,v,shared,delta,flip:shared&&((v[0]>0)!==(v[1]>0))}
   rows.push(row)
   for(let i=0;i<2;i++){
     if(known[i])all[i].push(row)
     if(v[i]>0)positives[i].push(row)
     if(shared&&v[i]>0)both[i].push(row)
   }
 }
 const common=rows.filter(r=>r.shared)
 const each=fn=>[0,1].map(fn)
 const exactly=(a,b)=>Array.isArray(a)&&a.length===2&&a.every((n,i)=>n===b[i])
 if(q.checked!==common.length||!exactly(q.only,each(i=>all[i].length-common.length))||!exactly(q.active,each(i=>both[i].length)))return unavailable(conflict)
 for(let i=0;i<2;i++){
   const match=/^(\d+) of (\d+) active/.exec(src[i].coverage)
   if(!all[i].length||!match||Number(match[1])!==positives[i].length||Number(match[2])!==all[i].length)return unavailable(conflict)
 }
 if(!common.length)return unavailable('The reports checked different indexes with no names in common. There is no shared set to compare.')
 const alpha=(a,b)=>a.name<b.name?-1:a.name>b.name?1:0
 const paired=common.filter(r=>r.delta!==null).sort((a,b)=>a.delta-b.delta||alpha(a,b))
 const drops=paired.filter(r=>r.delta<0)
 const biggest=drops.filter(r=>r.delta===drops[0].delta)
 const changed=paired.filter(r=>r.delta!==0)
 const flips=common.filter(r=>r.flip).sort(alpha)
 const unknown=flips.filter(r=>r.delta===null)
 const focus=unknown[0]||biggest[0]||changed[0]||paired[0]||common[0]
 const weight=r=>r===focus?0:r.flip?1:r.delta<0?2:r.delta>0?3:r.delta===0?4:r.shared?5:6
 const ordered=[...rows].sort((a,b)=>weight(a)-weight(b)||(a.delta??0)-(b.delta??0)||alpha(a,b))
 const format=(count,checked,i)=>{
   const num=checked.length
   const unknownCount=checked.filter(r=>r.v[i]===null).length
   return {count,num,unknownCount,zeroCount:num-count-unknownCount,percent:(100*count/num).toFixed(1)+'%'}
 }
 const scope=each(i=>format(positives[i].length,all[i],i))
 const sharedScope=each(i=>format(both[i].length,common,i))
 const grid=[...rows].sort((a,b)=>Number(b.shared)-Number(a.shared)||Number(b.v.some(c=>c>0))-Number(a.v.some(c=>c>0))||alpha(a,b))
 return {ok:true,common,rows,scope,sharedScope,grid,ordered,paired,changed,flips,unknown,focus,biggest,
   activeSame:!flips.length&&rows.every(r=>r.shared||!r.v.some(v=>v>0)),
   overlap:!!(src[0].window&&src[1].window&&src[0].window[1]>src[1].window[0]&&src[1].window[1]>src[0].window[0])}
}

function compareEvidence(payload, workspace, stamps) {
    if (!workspace || payload?.workspace !== workspace ||
        !Array.isArray(payload.sources) || payload.sources.length !== 2 ||
        !payload.sources.every((source, n) => source?.timestamp === stamps[n] &&
            source.file === 'v2_intelligence_blueprint_' + stamps[n] + '.json')) {
        return {ok:false, reason:'The response does not match the requested workspace and runs. Reopen the comparison.'}
    }
    return interpret(payload)
}

function expectedRecord(workspace, source, row, i) {
    return {
        workspace, index: row.name, timestamp: source.timestamp, file: source.file,
        metric_points: row.points?.[i]??null,
        window: source.window, untyped: source.untyped, fields: row.records[i], count: row.v[i],
        state: row.known[i] ? 'present' : 'not_checked',
    }
}

// Compare only the projected ledger fields. Never render arbitrary extras from an unexpected response.
function sameFields(left, right) {
    if (left === right) return true
    if (!left || !right || typeof left !== 'object' || typeof right !== 'object' ||
        Array.isArray(left) !== Array.isArray(right)) return false
    const keys = Object.keys(left)
    return keys.length === Object.keys(right).length &&
        keys.every(k => Object.hasOwn(right,k) && sameFields(left[k], right[k]))
}

function assessRecord(expected, receipt) {
    if (!receipt || typeof receipt !== 'object') return 'unavailable'
    if (['workspace','index'].some(k => receipt[k] !== expected[k])) return 'out_of_scope'
    if (receipt.timestamp !== expected.timestamp)
        return /^\d{8}_\d{6}$/.test(receipt.timestamp) && receipt.timestamp < expected.timestamp ? 'stale' : 'out_of_scope'
    if (receipt.file !== expected.file) return 'out_of_scope'
    if (receipt.state === 'incomplete') return 'incomplete'
    if (!sameFields(receipt.window, expected.window)) return 'different_window'
    if (expected.revision && expected.revision !== receipt.revision) return 'changed'
    if (receipt.state !== expected.state || receipt.untyped !== expected.untyped ||
        receipt.count !== expected.count || !sameFields(receipt.fields, expected.fields)) return 'changed'
    if ((receipt.metric_points??null)!==(expected.metric_points??null)) return 'changed'
    if (receipt.state === 'not_checked') return receipt.metric_points!=null?'metric':'not_checked'
    return receipt.count === null ? 'unknown' : 'matched'
}

function describeIndex(row) {
    if (row.points?.some(Number.isSafeInteger)) return ['Separate metric check',
        'Only one event check included this name. Metric points cannot be compared to event counts. Check series cadence before inferring a gap.']
    if (!row.shared) return ['Coverage differs', 'Only one report checked this name. Creation, removal and event count changes remain unverified.']
    if (row.delta === null) {
        const missing=row.v.every(v=>v===null)?'Neither report gives an event count.':
            row.v[0]===null?'The earlier report gives no event count.':'The later report gives no event count.'
        return ['Count change unknown', missing+' A missing count cannot establish zero events or an outage.']
    }
    if (row.delta === 0) return ['Same recorded count', 'Both saved windows report the same number of events. Activity between them remains unknown.']
    const amount=Math.abs(row.delta)
    return [amount.toLocaleString('en-US') + (row.delta > 0 ? ' more' : ' fewer') + (amount===1?' event':' events'),
        'This compares recorded counts for this index alone. Verify the search windows and access before interpreting a cause.']
}

// A net difference hides names that disappear from one run as others appear.
function coverageNote(scope,shared) {
    const [earlier,later]=scope.map(s=>s.num-shared)
    if(!earlier&&!later) return 'Both runs checked the same indexes.'
    const names=n=>n.toLocaleString('en-US')+(n===1?' index':' indexes')
    return [earlier && names(earlier)+' checked only in the earlier run',
            later && names(later)+' checked only in the later run'].filter(Boolean).join(' · ')+'.'
}

// Treat a replay independently of the saved evidence. A stopped search cannot verify later steps.
function assessReplay(claims, receipt) {
    const [first,second]=claims
    if (!receipt || receipt.workspace!==first.workspace || receipt.index!==first.index ||
        receipt.first!==first.timestamp || receipt.second!==second.timestamp || receipt.mode!=='replay' ||
        !Array.isArray(receipt.checks)) return null
    const plan=[1,0].filter(i=>Number.isSafeInteger(claims[i].count)&&claims[i].window&&!claims[i].untyped)
    if(!plan.length || receipt.planned!==plan.length || !receipt.checks.length || receipt.checks.length>plan.length) return null
    const result=[]
    for(const [n,check] of receipt.checks.entries()){
        const i=plan[n], claim=claims[i]
        if(!check || check.side!==(i?'later':'earlier') || !sameFields(check.window,claim.window) ||
           check.expected!==claim.count || (check.observed!==null&&(!Number.isSafeInteger(check.observed)||check.observed<0))) return null
        const state=check.observed===null?'unconfirmed':check.observed===claim.count?'matched':'different'
        if(check.state!==state || (state!=='matched' && n!==receipt.checks.length-1)) return null
        result.push({i,state,observed:check.observed,window:check.window})
    }
    if(result.length!==plan.length && result.at(-1).state==='matched') return null
    return result
}

function windowRelation(sources) {
    const [a,b]=sources.map(s=>s.window)
    if(!a||!b) return 'Exact search times unavailable'
    const seconds=Math.min(a[1],b[1])-Math.max(a[0],b[0])
    if(!seconds) return 'Adjacent windows'
    const n=Math.abs(seconds)
    return (seconds>0?'Overlap':'Gap')+' · '+Math.floor(n/3600)+'h '+Math.floor(n%3600/60)+'m '+n%60+'s'
}

if (typeof module !== 'undefined') module.exports = {windowRelation, compareEvidence, expectedRecord, assessRecord, describeIndex, coverageNote, assessReplay}
