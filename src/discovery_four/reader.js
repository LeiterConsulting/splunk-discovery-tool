// Directory hints only. Never accept source text, a verdict, or a list of required IDs.
// Match words from report kinds, retaining original order within each question.
const readerTopics = [
    ['observations', 'What did Discovery measure?', 'Check the recorded scope, collection limits and original fields.',
        /\b(intelligence blueprint|detailed discovery|discovery export|discovered inventory|index freshness|discovery findings)\b/],
    ['pages', 'Did collection reach the last page?', 'Match the run and cursor. Distinguish pages returned from pages requested. Look for a final receipt.',
        /\b(inventory|pagination|collection|page|cursor)\b.*\b(start|continuation|resume|checkpoint|end)\b|\b(collection status|coverage report|search receipt)\b/],
    ['inventory', 'What changed in the inventory?', 'Match caller, scope and coverage across both snapshots. A missing entry alone cannot prove removal.',
        /\b(inventory comparison|inventory delta|report comparison|(prior|previous|earlier|baseline) (views|inventory|report|snapshot))\b/],
    ['identity', 'Which object was active?', 'Match the original ID and effective time through the cutoff. A title can be reused.',
        /\b(object history|object lifecycle|audit history|current identity|custodian response|object registry|registry record|lifecycle history)\b/],
    ['access', 'What could the caller see?', 'Check the principal, grant and effective time. Limited visibility leaves content unverified.',
        /\b(effective grants|effective permissions|access history|role assignments|object permissions|access control|grant history)\b/],
    ['location', 'What happened at the original path?', 'A path response and file history answer different questions. Neither establishes a replacement.',
        /\b(view read|file history|path history|file audit|view response|endpoint response)\b/],
    ['definition', 'What does the calculation include?', 'Follow the panel binding to the effective search version. Verify the data source and filters in both layers.',
        /\b(panel|search definition|saved search|dashboard definition|linked search|spl definition|search pipeline)\b/],
    ['context', 'How was it interpreted?', 'Check each interpretation against the source findings.',
        /\b(ai summary|executive summary|insights brief|summary infographic|data classification)\b/],
    ['actions', 'What should we do next?', 'Check prerequisites and who owns the next step.',
        /\b(runbook|developer handoff|recommendations|suggested use cases|persona playbooks|implementation guide|mcp capabilities)\b/]
]
const readerWords=file=>file.name.toLowerCase().replace(/[^a-z0-9]+/g,' ')
function readerQuestions(files) {
    const groups=new Map()
    const more=[]
    for(const file of files) {
        const words=readerWords(file)
        // Keep derived previews and training examples available for independent checks.
        const topic=!/\b(preview|training|mirror|example)\b/.test(words) &&
            readerTopics.find(([, , ,matches])=>matches.test(words))
        if(!topic) {more.push(file);continue}
        const [id]=topic
        if(!groups.has(id)) groups.set(id,[])
        groups.get(id).push(file)
    }
    const questions=readerTopics.filter(([id])=>groups.has(id))
        .map(([id,title,hint])=>({id,title,hint,files:groups.get(id)}))
    if(!questions.length) return {questions:[{id:'files',title:'What do the saved files show?',
        hint:'Check the source, scope and time before relying on a record.',files}],more:[]}
    return {questions,more}
}
// Explicit question reads are for small text products from one dated run.
// The directory can be incomplete. Always recheck membership when opening.
function readerBundle(files) {
    return files.length>=2 && files.length<=3 && files.every(file=>{
        const size=file.size_bytes??file.size
        return Number.isSafeInteger(size) && size>=0 && size<=3*1024*1024 &&
            /\.(?:json|md|markdown|txt|csv)$/i.test(file.name)
    })
}
function readerRevision(file) {
    const o=file.observation
    return JSON.stringify([file.name,file.modified_at??file.modified,file.size_bytes??file.size,
        file.workspace_label,o?.kind,o?.source_scope,o?.start,o?.end,o?.time_utc])
}
// The catalog checks file revision and workspace. Neither session ID nor
// modification time tells us when an observation took place.
function readerProvenance(file,cutoff='') {
    const raw=file.observation
    const label=value=>typeof value==='string'&&value.trim()&&value.length<=160&&!/[\u0000-\u001f\u007f]/.test(value)?value.trim():''
    const unknown={scope:label(file.workspace_label)?'Library · '+label(file.workspace_label):'Scope unavailable',
        time:'Observation time unavailable',warning:''}
    if(!label(raw?.source_scope)||!['observation','collection'].includes(raw.kind)) return unknown
    const scope=label(raw.source_scope)
    if(raw.kind==='observation'&&!raw.start&&!raw.end) {
        if(!raw.time_utc) return {...unknown,scope}
        if(typeof raw.time_utc==='string'&&/^(?:[01]\d|2[0-3]):[0-5]\d$/.test(raw.time_utc))
            return {scope,time:raw.time_utc+' UTC · date unavailable',warning:''}
        return unknown
    }
    function utc(s) {
        if(typeof s!=='string'||!/^\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|\+00:00)$/.test(s)) return null
        const t=Date.parse(s)
        return Number.isFinite(t)&&new Date(t).toISOString().slice(0,19)===s.slice(0,19)?t:null
    }
    const start=utc(raw.start),end=raw.end==null&&raw.kind==='observation'?start:utc(raw.end)
    if(start===null||end===null||end<start||raw.time_utc) return unknown
    const limit=utc(cutoff+':00Z')
    const stamp=t=>new Date(t).toISOString().slice(0,19).replace('T',' ')
    const from=stamp(start),to=stamp(end)
    const range=start===end?from:from+' – '+(from.slice(0,10)===to.slice(0,10)?to.slice(11):to)
    const warning=limit===null?'':start>limit?'After cutoff':end>limit?'Spans cutoff':end<limit?'Earlier than cutoff':'At cutoff'
    return {scope,time:(raw.kind==='collection'?'Collection window · ':'Observed · ')+range+' UTC',warning}
}
// Suggest what a separate check could answer without opening the source.
function readerPurpose(file) {
    const words=readerWords(file)
    if(/\b(training|example|mirror|preview)\b/.test(words)) return 'Example or preview · compare scope first'
    if(/\b(dependency|dependencies)\b/.test(words)) return 'References · verify filters in the definitions'
    if(/\b(request|bookmark|endpoint|path|view read)\b/.test(words)) return 'Access or location · check the caller'
    if(/\b(archive|prior|previous|earlier|history|baseline)\b/.test(words)) return 'History · check effective time'
    if(/\b(calendar|task|plan)\b/.test(words)) return 'Intent · check completion separately'
    if(/\b(inventory|catalog)\b/.test(words)) return 'Visibility · check coverage'
    if(/\b(panel|definition|pipeline|search)\b/.test(words)) return 'Logic · check the exact binding'
    return 'Context · check relevance to your claim'
}
// An inspection is the extent of our knowledge. Do not turn a directory match
// or the absence of a detected limit into a verdict about the user's claim.
function readerCheck(question,opened) {
    const files=question.files
    const inspected=files.filter(f=>opened?.has(readerRevision(f)))
    const limited=inspected.filter(f=>opened.get(readerRevision(f))?.gaps>0)
    const history=question.id==='inventory'?readerHistory(files,opened):null
    let next
    if(history && !history.prior.length) next='Find the original baseline before claiming a change.'
    else if(history?.unopened.length) next='The earlier record still needs inspection.'
    else if(!inspected.length) next=''
    else if(inspected.length<files.length) next='Check for missing links in this claim before drawing a conclusion.'
    else if(limited.length) next='Cite the usable facts. If a limit matters, name the missing evidence and the check that would resolve it.'
    else next='If the records support the claim at the requested time and scope, cite them. Check another source if it could change the decision.'
    return {count:inspected.length,total:files.length,limited:limited.length,next}
}
// Within a dated directory, names can suggest a baseline but cannot prove a pairing.
// A comparison referring to a previous report is not itself the earlier report.
function readerHistory(files,opened) {
    const inventory=readerQuestions(files).questions.find(q=>q.id==='inventory')
    if(!inventory) return null
    const changes=[], prior=[]
    for(const file of inventory.files) {
        if(/\b(comparison|delta)\b/.test(readerWords(file))) changes.push(file)
        else prior.push(file)
    }
    if(!changes.length) return null
    return {changes,prior,unopened:prior.filter(file=>!opened?.has(readerRevision(file)))}
}

// A selected pair supplies an exact earlier run. Never substitute a neighbouring
// run, a summary, or a file from a different result for the source blueprint.
function readerPairBaseline(pair,reports,opened) {
    if(pair.length!==2 || pair[0]===pair[1] || !pair.every(t=>/^\d{8}_\d{6}$/.test(t))) return null
    const stamp=pair[0]<pair[1]?pair[0]:pair[1]
    const file=reports.find(r=>r.name==='v2_intelligence_blueprint_'+stamp+'.json')
    if(file && opened?.has(readerRevision(file))) return null
    return {stamp,file}
}
if (typeof module !== 'undefined') module.exports = {readerQuestions,readerRevision,readerBundle,readerHistory,readerPairBaseline,readerCheck,readerProvenance,readerPurpose}
