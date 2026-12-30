// Directory hints only. Never accept source text, a verdict, or a list of required IDs.
// Match words from report kinds, retaining original order within each question.
const readerAccessNames=/\b(effective grants|effective permissions|access history|role assignments|object permissions|access control|grant history)\b/
const readerTopics = [
    ['observations', 'What did Discovery measure?', 'Verify scope, units and collection limits.',
        /\b(intelligence blueprint|detailed discovery|discovery export|discovered inventory|index freshness|discovery findings)\b/],
    ['pages', 'Did collection reach the last page?', 'Trace one run from the first page to the final receipt. Match cursors and count distinct IDs on returned pages.',
        /\b(inventory|pagination|collection|page|cursor)\b.*\b(start|continuation|resume|checkpoint|end)\b|\b(collection status|coverage report|search receipt|pagination|(?:first|initial|last|final) page|page ?(?:\d+|one|two|three))\b/],
    ['schedule', 'Which searches were scheduled?', 'Match IDs and enabled states at the time. Verify execution separately.',
        /\b(schedules?|scheduled|cron|crontab)\b/],
    ['inventory', 'What changed in the inventory?', 'Compare caller, scope and coverage. A missing entry alone cannot prove removal.',
        /\b(inventory comparison|inventory delta|report comparison|(prior|previous|earlier|baseline) (views|inventory|report|snapshot))\b/],
    ['identity', 'Which object was active?', 'Match the original ID and effective time. Titles can be reused.',
        /\b(object history|object lifecycle|audit history|current identity|custodian response|object registry|registry record|lifecycle history)\b/],
    ['access', 'What could the caller see?', 'Check caller, grant and effective time. Unreadable content remains unverified.',
        readerAccessNames],
    ['location', 'What happened at the original path?', 'Check the response and file history. Verify a replacement separately.',
        /\b(view read|file history|path history|file audit|view response|endpoint response)\b/],
    ['definition', 'What does the calculation include?', 'Trace the panel to its bound search version. Check sources and filters in both.',
        /\b(panel|search definition|saved search|dashboard definition|linked search|spl definition|search pipeline)\b/],
    ['context', 'How was it interpreted?', 'Check each interpretation against the cited findings.',
        /\b(ai summary|executive summary|insights brief|summary infographic|data classification)\b/],
    ['actions', 'What should we do next?', 'Check prerequisites and who owns the next step.',
        /\b(runbook|developer handoff|recommendations|suggested use cases|persona playbooks|implementation guide|mcp capabilities)\b/]
]
const readerWords=file=>file.name.toLowerCase().replace(/[^a-z0-9]+/g,' ')

// Questions about the draft, never a verdict on the records. Keep this local.
const readerAttributionRules = [
    [/\b(?:no|without)(?:[ \t]+[\w-]+){0,5}?[ \t]+(?:grants?|permissions?|access)\b/gi,
        'Which permission was absent, for whom, where and at what time? A missing read grant at cutoff says nothing about other permissions. Separate an access gap from its possible effects.','access'],
    [/\b(?:theory|hypothesis|explanation|assumption|argument|claim|conclusion)\s+(?:relies on|relied on|rests on|rested on|(?:was |is )?based on|cites?|cited|uses?|used|assumes?|assumed)\b/i,
        'Did the earlier explanation actually cite this reason? Describe its stated basis first. Report any plan or other evidence you found separately.','rationale'],
    [/\b(?:preliminary (?:analysis|assessment|explanation|claim)|(?:prior|earlier|previous|outgoing|original) (?:analyst|shift|handoff)|the analyst)\s+(?:(?:correctly|incorrectly|also)\s+)?(?:reports?|reported|says?|said|notes?|noted|claims?|claimed|used|relies on|relied on|confirmed|verified|saw|identified|cites?|cited)\b/i,
        'Which words came from the earlier analyst? Cite any numbers, versions or limits you found in a separate sentence.'],
    [/\b(?:title|listing|listed|visible|entry|row|label|inventory)\b[^.!?\n]{0,90}\b(?:identifies|explains|belongs to|proves|matches|fails|same (?:as|id|object))\b|\bexplains why\b[^.!?\n]{0,70}\b(?:title|listing)\b/i,
        'Separate the registry mapping from the caller’s listing. Does that row show the app and object ID, or just a matching title?','identity'],
    [/\b(?:(?:registry|inventory|audit log|history|catalog) (?:committed|moved|deleted|removed|renamed|changed)|(?:saw|opened|viewed) (?:(?:both|the|all|these|those) )?(?:inventory )?(?:entries|rows|listing|dashboard|view|link))\b/i,
        'Does a record name who performed the action? A readback establishes state. Visibility alone cannot establish what someone opened.'],
    [/\b(?:explain(?:s|ed|ing)|caus(?:es|ed|ing)|accounts? for) (?:the |this |its )?(?:(?:visibility|inventory|listing|coverage) gap|omission|absence|missing (?:row|entry))\b/gi,
        'What links the access change to the missing row? If the cause is uncertain, say the change could explain the omission.','cause'],
    [/\b(?:unchanged|identical|the same) because\b/gi,
        'Do the records establish a cause? State what matched and which details the comparison leaves out.','comparison'],
    [/\b(?:retirement|cleanup|migration|removal|deletion) (?:was|is) only (?:planned|scheduled)\b/gi,
        'Does the plan name this object and report an outcome? A schedule alone leaves both the target and the result open.','rationale'],
    [/\b(?:repeatedly (?:match(?:es|ed|ing)?|compar(?:e|es|ed|ing)(?: with| against)?|verified against) (?:the )?native (?:keys|Splunk)|repeated native (?:checks?|matches|comparisons?)|matched (?:the )?native (?:keys|Splunk) (?:repeatedly|twice))\b/gi,
        'Which step ran more than once? Give the inventory count and the native match result separately. Only count comparisons if they were recorded.','comparison'],
    [/\b(?:dashboard|view|panel|[a-z][\w-]{0,40}\d[\w-]{0,40})\s*,\s*an?(?:[ \t]+[\w-]+){0,4}[ \t]+report\b/i,
        'Is the object itself a report, or does it use one? Name the object, its local filters and the report it uses separately.','binding']
]
// A proposed check can presume the very evidence it needs to establish.
// Keep these separate from assertions about completed work.
const readerNextRules = [
    [/\b(?:date the change|determine when (?:it|the [\w-]+) changed)\b/gi,
        'Did a change occur? Establish the earlier state and compare it with the current one before assigning a date.','binding'],
    [/\b(?:compare|recover|obtain|retrieve|use) (?:the |an? )?(?:archived?|prior|previous|earlier|historical|dated)\b(?:[ \t]+[\w-]+){0,4}?[ \t]+(?:audit|migration map|definition)\b/gi,
        'Is the historical evidence available and usable? Say where to look and what to compare if you find it.','history'],
    [/\bcopy (?:the )?(?:[\w-]+ ){0,4}(?:link|url) from (?:the )?(?:registry|inventory|catalog|listing)\b/gi,
        'Does that source include a working URL? Locate the exact destination and test it as the intended reader before sharing.','identity'],
    [/\b(?:through|using|verify|check) [a-z][\w-]*\d[\w-]* revision \d+\b/gi,
        'Which component owns the revision? Identify the caller, panel and bound search separately before comparing.','binding'],
    [/\b(?:bound|linked) (?!search\b|report\b|panel\b|upstream\b|source\b|saved\b)[\w-]+ (?:revision|version|build)\b/gi,
        'Which source was bound at the cutoff? Recover the effective panel first, then identify the search and revision it used.','binding'],
    [/\b(?:match|compare|reconcile|cross-check)\b[^.!?\n]{0,72}?\b(?:against|with|to) (?:the |its )?(?:task |job |request )?completion (?:record|receipt|event|log)\b/gi,
        'Is a completion record available? Look for one first. Compare identifiers only if you find it. Acceptance alone leaves completion unknown.','completion']
]
const readerAttributionTopics = {
    access:/\b(grants?|permissions?|access|role)\b/i,
    cause:/\b(grants?|permissions?|access|role|denied|rows?)\b/i,
    rationale:/\b(plan(?:ned)?|calendar|proposed|scheduled|retirement|intent)\b/i,
    identity:/\b(title|listed|rows?|registry|belongs to|inactive|visible)\b/i,
    comparison:/\b(native|inventory|keys|pages|dependencies|predicates)\b/i,
    history:/\b(archive|archived|migration|definition|audit|history)\b/i,
    binding:/\b(binds?|bound|linked|local|revision|definition|version|upstream)\b/i,
    completion:/\b(accepted|completion|completed|pending)\b/i
}
// Compare only the sentence being edited with its own currently opened citations.
// Match displayed text, never a generated paraphrase or an uncited record.
function readerAttributionLines(sentence,kind,{sources,opened,cutoff,scope}) {
    if(!scope?.source||!sources||!opened) return []
    const cited=new Map()
    for(const [,ids] of sentence.matchAll(/\[([^\[\]]+)\]/g)) {
        for(const token of ids.split(',')) {
            const id=token.trim().toUpperCase(), source=sources.get(id)
            if(!source) continue
            const hint=readerGuidance(source.file,cutoff,scope)
            if(!hint.eligible||(cutoff&&!hint.rank)) continue
            cited.set(id,source)
        }
    }
    return readerOpenedCheck(sentence,cited,opened,cutoff,scope,[],readerAttributionTopics[kind]).matches
        .map(({ref,line,time,scope})=>({ref,line,time,scope}))
}
function readerAttributionMatch(value,pattern,kind) {
    if(!pattern.global) return pattern.exec(value)
    for(const match of value.matchAll(pattern)) {
        const end=match.index+match[0].length
        const after=value.slice(end,end+120).split(/[.!?]\s+|\n/,1)[0]
        if(kind==='access') {
            // A missing test result is a statement about evidence, not permissions.
            if(/^\s+(?:checks?|tests?|results?|records?|receipts?|logs?)\b/i.test(after)) continue
            if(/\b(read|write|edit|delete|admin|execute)\b/i.test(match[0])&&
                /\b(?:at (?:the )?cutoff|as of|at \d\d?:\d\d)\b/i.test(after)) continue
        } else {
            const paragraph=value.slice(Math.max(0,match.index-220),match.index).split('\n').pop()
            const sentences=paragraph.split(/[.!?]\s+/)
            const before=sentences.pop()
            if(kind==='cause') {
                // A demonstrative can point to the preceding denial. Never borrow
                // the preceding sentence's citations or carry a cause across fields.
                const context=/^\s*(?:this|that|it)\s*$/i.test(before)?sentences.pop()||'':before
                if(!/\b(grants?|permissions?|access|roles?|denial|denied|403)\b/i.test(context)) continue
            }
            if(kind==='comparison'&&/\b(?:unknown|unconfirmed|unspecified|unclear|not recorded)\b/i.test(after)) continue
            // An explicit alternative avoids depending on one presumed artifact.
            if(kind==='history'&&/^\s+or (?:an? |the )?(?:documented|independent|equivalent|alternative)\b/i.test(after)) continue
            if(/\b(whether|might|may|could|possibly|perhaps|cannot|not|never|unknown)\b/i.test(before)) continue
            if(/\bif\b[^.!?]{0,65}\b(available|exists?|found|present|completed|located|recorded|recovered|usable)\b/i.test(before)) continue
            if(/\bif (?:available|found|present|recovered|usable|(?:it|one) exists)\b/i.test(after)) continue
        }
        return match
    }
}
function readerReviewFields(draft,context,rules,fields) {
    const checks=[]
    for(const [pattern,prompt,kind] of rules) {
        for(const field of fields) {
            const value=draft[field]||''
            const match=readerAttributionMatch(value,pattern,kind)
            if(!match) continue
            if(checks.some(c=>c.field===field&&match.index<c.start+c.phrase.length&&match.index+match[0].length>c.start)) continue
            const check={field,start:match.index,phrase:match[0],prompt}
            if(kind) {
                const sentence=value.slice(0,match.index).split(/[.!?]\s+|\n/).pop()+value.slice(match.index).split(/[.!?]\s+|\n/,1)[0]
                check.lines=readerAttributionLines(sentence,kind,context)
            }
            checks.push(check)
            break
        }
    }
    return checks
}
function readerAttributionChecks(draft,context={}) {
    return [
        ...readerReviewFields(draft,context,readerAttributionRules,['finding','detail','unknown']),
        ...readerReviewFields(draft,context,readerNextRules,['next'])
    ]
}

// These prompts describe common attribution errors. A filename suggests a
// question. It cannot establish what the caller verified or how often.
function readerScopePrompts(records) {
    const names=records.map(({file})=>readerWords(file))
    const prompts=[]
    if(names.some(name=>readerAccessNames.test(name))) {
        prompts.push('Keep the caller, resource, permission and cutoff together. The time a role changed can differ from the time access was checked.')
    }
    if(names.some(name=>/\b(inventory (comparison|delta|reconciliation)|native comparison|repeated inventory)\b/.test(name))) {
        prompts.push('Which check was repeated? Separate the inventory run from the comparison with native Splunk. Give a count for each only if the record supplies it.')
    }
    if(names.some(name=>/\b(bookmarks?|view read|view response|endpoint response|link check|redirect|path check)\b/.test(name))) {
        prompts.push('Which path was tested, by whom? A listing shows visibility. If a destination check is missing, say “no result recorded here” instead of assuming nobody tested it.')
    }
    return prompts
}
// A continuation can be paired with an unnumbered inventory. Only suggest
// a unique candidate in the same scope, never infer its page number.
function inventoryCompanion(files) {
    const stems=files.map(file=>readerWords(file).replace(/\s+\d{8} \d{6}\b/,'')
        .replace(/\s+(txt|csv|md|json|markdown)\s*$/,'').trim())
    const allowed=words=>!/\b(preview|training|mirror|example|prior|previous|earlier|history|historical|baseline|delta|comparison)\b/.test(words)
    const matches=pattern=>files.filter((_,i)=>allowed(stems[i])&&pattern.test(stems[i]))
    const continuations=matches(/\binventory (continuation|resume|page ?(?:2|two))$/)
    if(!continuations.length) return
    const candidates=matches(/\binventory$/)
    if(candidates.length!==1) return
    const base=candidates[0]
    if(continuations.every(file=>file.workspace_label===base.workspace_label &&
        file.observation?.source_scope===base.observation?.source_scope)) return base
}
function readerQuestions(files) {
    const companion=inventoryCompanion(files)
    const pages=companion&&readerTopics.find(([id])=>id==='pages')
    const groups=new Map()
    const more=[]
    for(const file of files) {
        const words=readerWords(file)
        // Keep derived previews and training examples available for independent checks.
        const topic=file===companion?pages:!/\b(preview|training|mirror|example)\b/.test(words) &&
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
function readerCatalogTag(file) {
    const tag=file.catalog_tag
    return typeof tag==='string'&&/^[a-f0-9]{64}$/.test(tag)?tag:null
}
function readerRevision(file) {
    const o=file.observation
    return JSON.stringify([file.name,file.modified_at??file.modified,file.size_bytes??file.size,
        file.workspace_label,file.briefing_cutoff,o?.kind,o?.source_scope,o?.start,o?.end,o?.time_utc,readerCatalogTag(file)])
}
// Older servers omit the tag on both sides. A one-sided tag signals a
// changed binding, including a previously verified file losing its receipt.
function readerMatchesResponse(file,body) {
    if(file.catalog_tag!=null||body.catalog_tag!=null)
        return !file.observation&&!body.observation&&readerCatalogTag(file)!==null&&file.catalog_tag===body.catalog_tag
    return !file.observation||readerRevision(file)===readerRevision({...file,observation:body.observation})
}
// A trusted deadline belongs to a whole briefing. Never derive it from
// observations, the run name or a file modification date.
function readerInstant(s) {
    if(typeof s!=='string'||s.startsWith('0000-')||!/^\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,6})?(?:Z|\+00:00)$/.test(s)) return null
    const t=Date.parse(s)
    if(!Number.isFinite(t)||new Date(t).toISOString().slice(0,19)!==s.slice(0,19)) return null
    // Compare canonical UTC strings so a sub-millisecond observation stays after its minute boundary.
    const digits=s.match(/\.(\d+)/)?.[1]||''
    return s.slice(0,19)+'.'+digits.padEnd(6,'0')
}
function readerCutoff(files,choices) {
    const raw=files[0]?.briefing_cutoff
    const supplied=files.some(f=>f.briefing_cutoff!=null)
    const valid=readerInstant(raw)!==null && raw.endsWith(':00Z') && files.every(f=>f.briefing_cutoff===raw)
    const brief=valid?raw.slice(0,16):''
    const manual=choices?.cutoff!=null && choices.basedOn===brief
    return {brief,conflict:supplied&&!valid,value:manual?choices.cutoff:brief}
}

// State belongs to the analyst. The presence of a record, or the absence
// of a detected limit, is never sufficient to mark a claim supported.
function readerAssessment(question,opened,cutoff,marks) {
    const revisions=question.files.map(readerRevision)
    if(!revisions.length||!revisions.every(key=>opened?.has(key))) return null
    const key=JSON.stringify([cutoff,...revisions])
    const mark=marks?.[question.id]
    return {key,value:mark?.key===key?mark.value:''}
}
function readerProgress(questions,opened,cutoff,marks) {
    const counts={pending:0,unrated:0,supported:0,gap:0,disputed:0}
    const items=questions.map(q=>{
        const assessment=readerAssessment(q,opened,cutoff,marks)
        counts[!assessment?'pending':assessment.value||'unrated']++
        return {q,assessment}
    })
    return {items,counts}
}

// The catalog checks file revision and workspace. Neither session ID nor
// modification time tells us when an observation took place.
const readerLabel=value=>typeof value==='string'&&value.trim()&&value.length<=160&&!/[\u0000-\u001f\u007f]/.test(value)?value.trim():''
function readerProvenance(file,cutoff='') {
    const workspace=readerLabel(file.workspace_label)
    return readerObservation(file,cutoff)||{scope:workspace?'Library · '+workspace:'Scope unavailable',
        time:'Observation time unavailable',warning:''}
}
function readerObservation(file,cutoff='') {
    const raw=file.observation
    const scope=readerLabel(raw?.source_scope)
    if(!scope||!['observation','collection'].includes(raw.kind)) return null
    if(raw.kind==='observation'&&!raw.start&&!raw.end) {
        if(!raw.time_utc) return {scope,time:'Observation time unavailable',warning:''}
        if(typeof raw.time_utc==='string'&&/^(?:[01]\d|2[0-3]):[0-5]\d$/.test(raw.time_utc))
            return {scope,time:raw.time_utc+' UTC · date unavailable',warning:''}
        return null
    }
    const start=readerInstant(raw.start),end=raw.end==null&&raw.kind==='observation'?start:readerInstant(raw.end)
    if(start===null||end===null||end<start||raw.time_utc) return null
    const limit=readerInstant(cutoff+':00Z')
    const stamp=t=>t.replace(/0+$/,'').replace(/\.$/,'').replace('T',' ')
    const from=stamp(start),to=stamp(end)
    const range=start===end?from:from+' – '+(from.slice(0,10)===to.slice(0,10)?to.slice(11):to)
    const warning=limit===null?'':start>limit?'After cutoff':end>limit?'Spans cutoff':end<limit?'Earlier than cutoff':'At cutoff'
    return {scope,time:(raw.kind==='collection'?'Collection window · ':'Observed · ')+range+' UTC',warning}
}
// A filename can point to a check. It cannot verify a binding, effective
// date, caller or conclusion. Keep author text and source bodies out of labels.
const readerChecks=[
    {name:/\b(training|example|mirror|preview)\b/,ask:/\b(training|example|mirror|preview)\b/,
        hint:'Example or preview · Compare the expected behavior. Verify the deployed revision separately.'},
    // A UI lookup establishes which names appeared, not how a saved
    // search computed its results. Keep it out of definition suggestions.
    {name:/\b((ui|interface|title|name|object|dashboard) search|search by (name|title)|(name|title) lookup)\b/,
        ask:/\b((ui|interface|title|name|object|dashboard) search|search by (name|title)|same (name|title)|similar (name|title)|title match)\b/,
        hint:'Name lookup · which object appeared? A matching title cannot verify the calculation or binding.'},
    {name:/\b(dependency|dependencies|projection)\b/,ask:/\b(dependenc(y|ies)|projection|reference[sd]?)\b/,
        topics:['definition'],hint:'References · Trace the source a panel names. Check its definition for the actual filters.'},
    {name:/\b(bookmark|endpoint|path|view read|url)\b/,ask:/\b(bookmark|endpoint|path|url|link|404|route)\b/,
        topics:['location'],hint:'Location · did that exact link open for this caller? A failed path alone cannot prove removal.'},
    {name:/\b(request|access|permission|grant|acl)\b/,ask:/\b(access|denied|403|permissions?|grants?|acl|authorized)\b/,
        topics:['access'],hint:'Access · Check what this caller could retrieve. A denial leaves the content unknown.'},
    {name:/\b(archive policy|retention)\b/,ask:/\b(archive|retention|retained|recover(y|able)?|restore)\b/,
        topics:['pages'],hint:'Recovery · Check whether the archive could retain the original run. Verify the missing pages separately.'},
    {name:/\b(chat archive|shift log)\b/,ask:/\b(chat|shift|log|handoff)\b/,
        hint:'Prior account · Trace an earlier explanation. Check the underlying record before relying on it.'},
    {name:/\b(archive|prior|previous|earlier|history|baseline|historical)\b/,ask:/\b(archive|prior|previous|earlier|history|historical|baseline)\b/,
        topics:['inventory','identity'],hint:'History · Check what the earlier revision contained. A matching version alone cannot show who used it.'},
    {name:/\b(calendar|task|plan)\b/,ask:/\b(calendar|task|plan|planned|schedule)\b/,
        topics:['actions'],hint:'Intent · Check what was planned. Confirm completion in an audit or lifecycle record.'},
    {name:/\b(migration|replacement)\b/,ask:/\b(migration|moved|destination|replacement|equivalen(ce|t)|successor|redirect)\b/,
        topics:['location','identity'],hint:'Migration · Check the mapping from original to successor. Verify that the destination serves the same function.'},
    {name:/\bcatalog\b/,ask:/\b(catalog|migration|moved|destination|replacement|equivalen(ce|t)|successor|redirect)\b/,
        topics:['location','identity'],hint:'Catalog · Look for candidate destinations. Listed names alone cannot establish a functional replacement.'},
    {name:/\b(inventory|pages?|cursor)\b/,ask:/\b(inventory|pages?|pagination|cursor|visibility|coverage)\b/,
        topics:['pages','inventory','access','observations'],hint:'Visibility · Check what this run listed. A different run cannot fill missing pages in the original.'},
    {name:/\b(shared library|namespace|binding)\b/,ask:/\b(namespace|binding|bound|revision|version|build)\b/,
        topics:['definition'],hint:'Binding · Compare the app, namespace and revision. A shared name alone cannot identify the bound search.'},
    {name:/\b(search activity|scheduler|execution history|dispatch history)\b/,ask:/\b(activity|dispatch|ran|executed|execution)\b/,
        hint:'Activity · Match the search ID, caller and time. A run alone cannot establish its schedule.'},
    {name:/\b(panel|definition|pipeline|search|spl)\b/,ask:/\b(panel|definitions?|pipeline|search|spl|filters?|predicates?|calculation)\b/,
        topics:['definition','context'],hint:'Logic · Inspect the calculation and filters. Match the revision to the active panel before relying on it.'}
]
function readerCheckKind(file) {
    const words=readerWords(file)
    return readerChecks.find(check=>check.name.test(words))
}
function readerPurpose(file) {
    return readerCheckKind(file)?.hint||'Context unclear'
}

// Use the current question set, never a majority vote or an optional record.
// Treat the whole source label (including caller) as opaque. A workspace
// mismatch excludes a candidate, but agreement cannot prove source identity.
function readerScope(items) {
    const files=items.flatMap(({q})=>(q.files||[]).filter(file=>
        q.id!=='inventory'||/\b(comparison|delta)\b/.test(readerWords(file))))
    const labels=new Set(files.map(f=>readerObservation(f)?.scope).filter(Boolean))
    const libraries=new Set(files.map(f=>readerLabel(f.workspace_label)).filter(Boolean))
    return {source:[...labels][0],workspace:[...libraries][0],conflict:labels.size>1||libraries.size>1,
        unanchored:items.length>0&&!labels.size}
}
function readerGuidance(file,cutoff,scope) {
    const observation=readerObservation(file,cutoff)
    const workspace=readerLabel(file.workspace_label)
    const different=(scope.workspace&&workspace&&scope.workspace!==workspace)||
        (scope.source&&observation&&scope.source!==observation.scope)
    const unknown=!scope.source||!observation
    const warning=observation?.warning
    const late=warning==='After cutoff'||warning==='Spans cutoff'
    const label=scope.conflict?'Conflicting source scopes · Context only':
        different?'Different scope · Context only':unknown?'Scope unverified':'Same source scope'
    const timing=late?'Cannot isolate the cutoff':cutoff&&!warning?'Date unverified':''
    const compatible=!scope.conflict&&!different&&(!scope.source||!!observation)&&!(scope.unanchored&&observation)
    return {purpose:[label,timing,readerPurpose(file)].filter(Boolean).join(' · '),compatible,
        eligible:compatible&&!late,
        rank:warning==='At cutoff'?2:warning==='Earlier than cutoff'?1:0}
}

// Keep only complete, short lines of displayed text in this tab. Never
// traverse arbitrary JSON fields or retain whole response objects.
function readerRemember(previous,revision,body,limits,grouped=false) {
    const gaps=Array.isArray(limits)?limits.length:limits
    const coverage=Array.isArray(limits)&&limits.find(g=>g.coverage)?.coverage
    const lines=[]
    let remaining=8192
    function add(text) {
        if(typeof text!=='string'||!remaining) return
        const prefix=text.slice(0,remaining)
        remaining-=prefix.length
        const parts=prefix.split(/\r?\n/)
        if(prefix.length<text.length) parts.pop()
        for(const part of parts) {
            const line=part.trim().replace(/\s+/g,' ')
            if(line && line.length<=360) lines.push(line)
            if(lines.length>=64) {remaining=0;break}
        }
    }
    if(body?.type==='text') add(body.content)
    if(body?.type==='json') {
        const showsBrief=grouped||(body.content && typeof body.content==='object' &&
            !Array.isArray(body.content) && Object.keys(body.content).length>0)
        if(showsBrief&&Array.isArray(body.evidence_brief)) {
            for(const row of body.evidence_brief.slice(0,64)) add(row?.text)
        }
        if(grouped) add(body.content?.ai_summary)
    }
    const result=new Map(previous)
    result.delete(revision)
    result.set(revision,{gaps,lines,...(coverage?{coverage}:{})})
    // Evict only text. Keep inspection status, gaps and references intact.
    let copies=0
    for(const [key,entry] of [...result].reverse()) {
        if(entry.lines?.length&&++copies>32) {
            const {lines,...status}=entry
            result.set(key,status)
        }
    }
    return result
}

const readerNoise=new Set(('a an the and or for at on in from with to by of it that this these their there here which who what how when why where was were does did do have has had is are be been could would should can will as any only same check confirm verify show shows record records exact evidence whether').split(' '))
function readerTerms(text) {
    // Preserve Splunk identifiers, field values, versions and clock times.
    const tokens=text.toLowerCase().match(/[\p{L}\p{N}_]+(?:[.:=-][\p{L}\p{N}_]+)*/gu)||[]
    return new Set(tokens.filter(t=>!readerNoise.has(t)).map(t=>t.replace(/^(grant|filter|panel|bookmark|permission|page|link|view)s$/,'$1')))
}

function readerOpenedCheck(ask,sources,opened,cutoff,reference={},unresolved=[],topic) {
    const terms=readerTerms(ask.slice(0,800))
    const matches=[]
    if(!terms.size||!sources||!opened) return {matches,defer:false}
    // A text match in an unresolved question must not hide a possible
    // follow-up. This is a question-level check, not a limit on the record.
    const pending=new Set(unresolved.flatMap(q=>q.files.map(readerRevision)))
    for(const source of sources.values()) {
        const {file,revision,gaps}=source
        if(!readerGuidance(file,cutoff,reference).compatible) continue
        const {time,scope,warning}=readerProvenance(file,cutoff)
        const limited=gaps>0||time.includes('unavailable')||
            (!!cutoff&&warning!=='At cutoff')||/\b(preview|training|example|mirror)\b/.test(readerWords(file))
        const canDefer=!limited&&!pending.has(revision)
        let best
        for(const line of opened.get(revision)?.lines||[]) {
            if(topic&&!topic.test(line)) continue
            const words=readerTerms(line)
            const hits=[...terms].filter(t=>words.has(t))
            const specific=hits.some(t=>/[\p{L}_].*\d|=|^\d+[.:]\d+/u.test(t))
            if(hits.length<2&&!specific) continue
            const strong=canDefer&&hits.length>=2&&hits.length===terms.size&&ask.length<=800
            const score=hits.length*4+Number(specific)*2+Number(canDefer)
            if(!best||score>best.score) best={...source,line,score,strong,scope,time,warning}
        }
        if(best) matches.push(best)
    }
    matches.sort((a,b)=>Number(b.strong)-Number(a.strong)||b.score-a.score)
    // A word match can surface contrary evidence. Never resolve a claim,
    // change a mark, merge passages or imply completeness.
    return {matches:matches.slice(0,2),defer:!!matches[0]?.strong}
}

function readerInquiry(items,more,opened,draft,cutoff,sources,reference=readerScope(items)) {
    const unresolved=items.filter(({assessment})=>['gap','disputed'].includes(assessment?.value))
        .map(({q})=>q)
    const ask=(draft.next||'').replace(/\[[^\[\]]*\]/g,' ').trim().toLowerCase()
    const result={unresolved,checking:!!ask}
    if(!ask&&!unresolved.length) return result
    result.review=readerOpenedCheck(ask||unresolved[0].title||'',sources,opened,cutoff,reference,unresolved)
    if(!ask) result.review.defer=false
    if(result.review.defer) return result
    // Match only the analyst's stated check, or their explicitly marked
    // question if there is no check. Never infer a gap from a limit alone.
    const candidates=[]
    for(const file of more) {
        const kind=readerCheckKind(file)
        if(!kind) continue
        const claim=unresolved.find(q=>kind.topics?.includes(q.id))
        if(ask?!kind.ask.test(ask):!claim) continue
        const {eligible,rank,purpose}=readerGuidance(file,cutoff,reference)
        if(!eligible) {result.outside=true;continue}
        const score=Number(!!claim)+rank*2
        candidates.push({file,score,hint:purpose})
    }
    // Stick with the same lead once opened. Do not suggest an endless
    // succession of optional records for an unchanged question.
    const lead=candidates.sort((a,b)=>b.score-a.score)[0]
    if(lead) result.lead={...lead,seen:!!opened?.has(readerRevision(lead.file))}
    return result
}

// Selection is local. A matching filename is only a reason to ask a question.
// Use current assessments and the analyst's own next check, never the unseen body.
function readerSelectionContext(file,items,draft,sources,cutoff,reference) {
    const {purpose,eligible}=readerGuidance(file,cutoff,reference)
    if(!eligible) return {question:'',refs:'',next:'',purpose,contextOnly:true}
    const kind=readerCheckKind(file)
    const relevant=items.filter(({q})=>kind?.topics?.includes(q.id))
    const marked=relevant.find(({assessment})=>['gap','disputed'].includes(assessment?.value))
    const supported=relevant.length>0&&relevant.every(({assessment})=>assessment?.value==='supported')
    const revisions=new Set(relevant.flatMap(({q})=>q.files.map(readerRevision)))
    const related=[...sources.values()].filter(s=>revisions.has(s.revision))
    const refs=related.slice(0,4).map(s=>'['+s.ref+']').join(' ')
    const next=draft.next?.trim()
    const applicable=next&&kind?.ask.test(next.toLowerCase())&&!readerHandoff(draft,sources,cutoff).changed
    const question=marked?(marked.assessment.value==='gap'?'Gap':'Disputed')+' · '+marked.q.title:
        supported?'You marked the related questions supported. Which part would you challenge?':''
    return {question,refs,next:applicable?next:'',purpose}
}

function readerClaimCheck(intent,more,opened,cutoff,sources=new Map(),items=[],draft={},reference=readerScope(items)) {
    const text=intent.text||''
    const claim=/[\p{L}\p{N}]/u.test(text)
    const mode=claim?'claim':'ask'
    const selected=more.find(file=>file.name===intent.name&&!opened?.has(readerRevision(file)))
    const context=selected&&readerSelectionContext(selected,items,draft,sources,cutoff,reference)
    const ask=claim?text:context?.next
    const {lead,review,outside}=ask?readerInquiry(items,more,opened,{next:ask},cutoff,sources,reference):{}
    return {text,mode,lead,selected,review,context,outside}
}

// Filename hints locate the provenance reminder only. Never infer an
// effective version or a person's source from a filename or a text match.
function readerNeedsAttribution(file) {
    const words=readerWords(file)
    if(/\b(archive policy|retention policy)\b/.test(words))return false
    if(/\brevisions?\b/.test(words))return true
    return /\b(archive[ds]?|prior|previous|earlier|history|historical|baseline|versions?|snapshot|old)\b/.test(words)
        && /\b(definitions?|objects?|bindings?|dashboards?|views?|panels?|saved searches|saved search)\b/.test(words)
}

// An inspection is the extent of our knowledge. Do not turn a directory match
// or the absence of a detected limit into a verdict about the user's claim.
function readerCheck(question,opened) {
    const files=question.files
    const inspected=files.filter(f=>opened?.has(readerRevision(f)))
    const limited=inspected.filter(f=>opened.get(readerRevision(f))?.gaps>0)
    const history=question.id==='inventory'?readerHistory(files,opened):null
    let next=''
    if(history && !history.prior.length) next='Find the original baseline before claiming a change.'
    else if(history?.unopened.length) next='Inspect the earlier record before claiming a change.'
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
// A reference is local to a run. Keep short, unambiguous record IDs when
// supplied. Assign the rest in catalog name order, never in opening order.
function readerReferences(files,opened) {
    const labels=new Map(),counts=new Map()
    for(const f of files) {
        const ref=f.name.match(/^([a-z]{1,10}\d{1,8})[_. -]/i)?.[1].toUpperCase()
        labels.set(f.name,ref)
        if(ref) counts.set(ref,1+(counts.get(ref)||0))
    }
    let n=0
    const sources=new Map()
    for(const name of [...labels.keys()].sort()) {
        let ref=labels.get(name)
        if(!ref||counts.get(ref)>1) {
            do {ref='F'+(++n)} while(counts.has(ref))
        }
        labels.set(name,ref)
    }
    for(const file of files) {
        const revision=readerRevision(file)
        const status=opened?.get(revision)
        if(!status) continue
        const ref=labels.get(file.name)
        sources.set(ref,{ref,file,revision,gaps:status.gaps,
            ...(status.coverage?{coverage:status.coverage}:{})})
    }
    return sources
}

function readerHandoff(draft,sources,cutoff,{provisional=false,items=[]}={}) {
    const {decision='',finding='',unknown='',detail='',next='',bindings={}}=draft
    const errors=new Set(),cited=new Map(),pins={}
    let firstInvalid
    const problem=(field,message)=>{
        firstInvalid??=field
        errors.add(message)
    }
    const moved=draft.cutoff!=null&&draft.cutoff!==cutoff
    let changed=!!draft.invalidated||moved
    if(!['Use','Exclude','Hold'].includes(decision)) problem('decision','Choose an action.')
    // The analyst assigns each reference by citing it in a field. One
    // record can support several roles without becoming several reads.
    const roles={decision:new Set(),unknown:new Set(),detail:new Set(),next:new Set()}
    const parse=(text,role)=>{
        const invalid=message=>problem(role==='decision'?'finding':role,message)
        const plain=text.replace(/\[([^\[\]]*)\]/g,(_,list)=>{
            for(const token of list.split(',')) {
                const id=token.trim().toUpperCase()
                if(!/^[A-Z]{1,10}\d{1,8}$/.test(id)) {
                    invalid('Use record IDs in brackets, separated by commas.')
                    continue
                }
                const source=sources.get(id),old=bindings[id]
                if(old) pins[id]=old
                if(!source) {
                    if(old) changed=true
                    invalid('['+id+'] is unavailable. Open the record in this run or correct the citation.')
                    continue
                }
                if(old&&old.name!==source.file.name) {
                    changed=true
                    invalid('['+id+'] previously cited '+old.name+'. Remove it before inserting the current reference.')
                    continue
                }
                const pin={name:source.file.name,revision:source.revision}
                if(old&&old.revision!==pin.revision) changed=true
                pins[id]=old||pin
                cited.set(id,source)
                roles[role].add(id)
            }
            return ''
        })
        if(/[\[\]]/.test(plain)) invalid('Check the brackets around each citation.')
        return /[\p{L}\p{N}]/u.test(plain)
    }
    if(!parse(finding,'decision')) problem('finding','Explain what the evidence establishes in your own words.')
    if(!roles.decision.size) problem('finding','Cite at least one opened record in the finding.')
    if(unknown.trim()&&(!parse(unknown,'unknown')||!roles.unknown.size))
        problem('unknown','Describe what remains unknown and cite the record that shows the limit, or leave it out.')
    if(detail.trim()&&(!parse(detail,'detail')||!roles.detail.size))
        problem('detail','Explain the supporting detail and cite its opened record, or leave it out.')
    if(!parse(next,'next')&&decision==='Hold'&&!provisional) problem('next','Name the check that would resolve the hold.')
    const records=[...cited.values()]
    const assessments=items.filter(({assessment})=>assessment?.value)
        .map(({q,assessment})=>({id:q.id,title:q.title,value:assessment.value}))
    // A new record may qualify the finding even if it is never cited.
    const signature=JSON.stringify([cutoff,decision,finding,unknown,detail,next,assessments,
        [...sources.values()].map(s=>[s.ref,s.revision,s.gaps,s.coverage]).sort(([a],[b])=>a.localeCompare(b))])
    const text=errors.size||changed?'':decision+' — '+finding.trim()+
        (unknown.trim()?'\nStill unknown — '+unknown.trim():'')+
        (detail.trim()?'\nSupporting detail — '+detail.trim():'')+
        (next.trim()?'\nNext check — '+next.trim():'')
    return {changed,errors:[...errors],firstInvalid,records,roles,assessments,pins,signature,text}
}

// Working positions share the handoff's scoped citation pins. Keep optional
// supporting detail in the full editor and never issue a review from here.
function readerProvisional(draft,sources,cutoff,items) {
    const result=readerHandoff({...draft,detail:''},sources,cutoff,{provisional:true,items})
    const saved=!!result.text&&!!draft.provisional
    return {...result,saved,recheck:saved&&draft.provisional!==result.signature}
}

if (typeof module !== 'undefined') module.exports = {readerAttributionChecks,readerScopePrompts,readerNeedsAttribution,readerQuestions,readerRevision,readerMatchesResponse,readerBundle,readerHistory,readerPairBaseline,readerCheck,readerProvenance,readerPurpose,readerCutoff,readerAssessment,readerProgress,readerReferences,readerHandoff,readerProvisional,readerInquiry,readerClaimCheck,readerRemember,readerOpenedCheck}
