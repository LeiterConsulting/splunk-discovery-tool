// A listing and a shell result have different units. Only attach a number to a
// single explicit retained-report statement. Keep identifiers and prose out of
// the derived label. A shell marker has no per-report inspection denominator.
function readerShellCoverage(body) {
    const single=body.length<=8192&&body.match(/\bretained reports?\b/gi)?.length===1&&
        body.match(/\bInspection · /gi)?.length===1
    const listed=single&&/^([1-9]\d{0,8}) retained reports? (?:contained|listed) [\w.-]+ \/ [\w-]+\. (?:Last saved app version [\w.+-]{1,64}\. )?Inspection · view_shell\b/im.exec(body)
    const missing=/Inspection · view_shell \(no usable definition\)\.?[ \t]*$/im.test(body)
    return {
        heading:'View history',
        facts:[
            ...(listed?[['Reports listing the view',listed[1]]]:[]),
            ['Recorded inspection',missing?'View shell, no usable definition':'View shell'],
            ['Reports with definition inspections','Unknown from the shell result']
        ],
        review:'Distinguish the listing from the shell result. State whether the number of definition inspections is known.'
    }
}

// Match the saved-report brief. Companion failure reasons conflict with a
// positive inspection flag, even when a legacy report lost its status field.
function readerFullyInspected(row) {
    return row.inspected===true&&[undefined,'inspected'].includes(row.inspection)&&row.reason==null
}

// Count rows of each kind in this file only. A partial result may contain
// references. Missing or contradictory flags cannot establish a completed read.
function readerRowCoverage(objects) {
    const facts=[]
    for(const [kind,label] of [['views','Views'],['saved_searches','Saved searches'],['macros','Macros']]) {
        const rows=objects.filter(o=>o?.kind===kind)
        if(!rows.length) continue
        let full=0,unknown=0
        for(const o of rows) {
            if(readerFullyInspected(o)) full++
            else if(o.inspected!==false||![undefined,'partial','limited','unavailable'].includes(o.inspection)) unknown++
        }
        const complete=unknown===rows.length?'inspection status unknown':
            full+' confirmed fully inspected'+(unknown?' · '+unknown+' unknown':'')
        facts.push([label,rows.length+' listed · '+complete])
    }
    if(facts.length) return {heading:'Definition coverage in this file',facts,
        review:'Count saved rows separately from full inspections. Check app scope before attributing a definition.'}
}

// Local projection of one /reports response. An empty list makes no claim about coverage.
// Never return report prose, names, raw diagnostics or suggested actions from the file.
function readerGaps(reportContent) {
    const gaps=[]
    const add=(title,detail,next,coverage)=>gaps.push({title,detail,next,...(coverage?{coverage}:{})})
    const record=v=>v!==null&&typeof v==='object'&&!Array.isArray(v)
    const values=v=>record(v)?Object.values(v):[]
    const inspectionLimit='Inventory totals alone cannot show how many definitions were inspected.'
    const body=reportContent?.content
    if(reportContent?.type==='text' && typeof body==='string') {
        // Match explicit outcomes, not bare mentions of timeouts, policies or missing rows.
        if(/(?:^|[.·]\s+)(?:HTTP (?:401(?: Unauthorized)?|403(?: Forbidden)?)|(?:Read|Access) denied)(?=[.\s]*$|\. )/im.test(body))
            add('Access denied','The file reports a denied read. That response cannot establish the object’s state.',
                'Check the caller and permissions for the requested object.')
        if(/(?:^|[.·]\s+)(?:(?:The )?(?:(?:old|saved|requested|original) )?(?:path|lookup|request) returned )?HTTP 404(?: Not Found)?(?=[.\s]*$|\. | to )/im.test(body))
            add('Location unresolved','The file reports a 404. That response cannot prove deletion.',
                'Check the exact app, owner, object ID and caller at the requested time.')
        // Only these fixed subjects can identify which part of the read timed out.
        const timedOut=subject=>new RegExp(String.raw`(?:^|[.·]\s+)(?:The )?(?:${subject.source})(?: for (?![^.!?\r\n]{0,200}\b(?:not|never)\b)[^.!?\r\n]{1,200})? timed out(?=[.\s]*$|\. )`,'im').test(body)
        const stop=/(?:^|[.·]\s+)(?:Timeout before page \d+|Pages? \d+(?: and \d+)? never returned|Cursor expired)(?=[.\s]*$|\. )/im.exec(body)
        if(stop||timedOut(/Page \d+/)) {
            const reason=/cursor/i.test(stop?.[0])?'The cursor expired.':
                /never returned/i.test(stop?.[0])?'One or more pages did not return.':'Pagination timed out.'
            add('Read interrupted',reason+' Any pages already returned remain usable. Missing pages leave the result incomplete.',
                'Check the remaining pages for the same caller and snapshot before relying on totals or absence.')
        }
        else if(timedOut(/Effective read|Read|Request/))
            add('Read interrupted','The read timed out. That read cannot establish absence.',
                'Check the original read for the same caller and snapshot.')
        if(timedOut(/Definition (?:read|request)/))
            add('Definition read timed out','Any returned metadata remains usable. The definition and its references are unverified.',
                'Check the definition for the same object, caller and version.')
        if(/(?:^|[.·]\s+)No (?:historical|earlier|prior|(?:[01]?\d|2[0-3]):[0-5]\d) definition(?: was retained)?(?=[.\s]*$|\. )/im.test(body))
            add('Historical definition unavailable','A current definition cannot establish what the object contained at the requested time.',
                'Check for an archived definition for that object and time.')
        if(/(?:^|[.·]\s+)No historical version link(?: to \S{1,200})?(?=[.\s]*$|\. )/im.test(body))
            add('Historical version link missing','The record does not connect the requested time to a specific version.',
                'Find a version history entry that links the object and time to the exact version.')
        if(/(?:^|[.·]\s+)No historical readback(?=[.\s]*$|\. )/im.test(body))
            add('Historical readback missing','The file lacks a readback for the requested time. A later read cannot confirm the earlier state.',
                'Look for a readback from the original time and scope.')
        const views=/(?:^|[.·]\s+)(?:View names only|Only view names were returned|Inspection · view_shell)(?=[.\s]*$|\. | \()/im.test(body)
        const metadata=/(?:^|[.·]\s+)(?:(?:Metadata|Permissions|Metadata and permissions) only|Only (?:metadata was|permissions were|metadata and permissions were) (?:released|returned|disclosed))(?=[.\s]*$|\. )/im.test(body)
        if(views) {
            const shell=/(?:^|[.·]\s+)Inspection · view_shell(?: \(no usable definition\))?\.?[ \t]*$/im.test(body)
            add('View definitions unavailable','View names or shells identify views but leave searches and dependencies unverified. '+inspectionLimit,
                'Check the underlying view definitions for the same app and caller.',shell?readerShellCoverage(body):undefined)
        }
        if(metadata)
            add('Metadata or permissions only','The disclosed fields remain usable. They cannot establish the contents of the definitions.',
                'Check whether the caller can read the definitions for these objects.')
        if(!views&&!metadata&&/(?:^|[.·]\s+)(?:No usable definition|No current definitions were disclosed)(?=[.\s]*$|\. | \()/im.test(body))
            add('Definition unavailable','The file lacks a usable definition. Its contents and references remain unverified.',
                'Find the original definition for the requested object and time.')
        if(/(?:^|[.·]\s+)Read unavailable(?=[.\s]*$|\. | \()/im.test(body))
            add('Evidence unavailable','The unavailable read leaves the requested state unverified.',
                'Check the original read and its scope.')
        if(/(?:^|[.·]\s+)(?:Ambiguous scope|Scope(?: is|:)? ambiguous|Scope mismatch)(?=[.\s]*$|\. |: )/im.test(body))
            add('Scope unresolved','The file flags an ambiguous or mismatched scope.',
                'Compare the requested installation, caller and app with the returned scope.')
        if(/^[-*] (?:24h ingest volume: Unavailable|Event activity is unverified|Metric activity could not be verified)\b/im.test(body))
            add('Measurement unavailable','The brief flags an unverified measurement.',
                'Check the collection status, units and search times in the original report.')
        return gaps.slice(0,6)
    }
    if(reportContent?.type!=='json'||!record(body)) return gaps

    // v2 coverage_gaps lists recommendations. Only collection receipts and checked limits
    // establish what was inspected, even if a recommendation sounds like a measured fact.
    const steps=values(body.discovery_step_status)
    const failed=steps.filter(s=>s?.status==='error').length
    const skipped=steps.filter(s=>s?.status==='skipped').length
    const counts=(a,n,b,m)=>[n&&`${a} · ${n}.`,m&&`${b} · ${m}.`].filter(Boolean).join(' ')
    if(failed||skipped) add('Collection steps incomplete',
        counts('Failed',failed,'Skipped',skipped)+' Any completed steps remain usable. Incomplete steps cannot confirm an empty result.',
        'Review Discovery step status and check the affected tools and access.')
    const metrics=body.discovery_metrics
    if(steps.some(s=>s?.truncated===true)||values(metrics?.truncated).includes(true)||values(body.overview?.truncated).includes(true))
        add('Results truncated','At least one collection reached a limit. Returned rows remain usable, but other rows may exist.',
            'Check the flagged steps and their row limits before using totals.')

    const graph=body.object_dependencies
    const sources=values(graph?.sources)
    const sourceIssues=sources.filter(s=>['limited','inconsistent','unavailable','unverified'].includes(s?.status))
    if(graph?.limited===true||sourceIssues.length)
        add('Dependency coverage limited',(graph?.limited===true?'The dependency inventory records an inspection limit.':
            `Sources with an incomplete or unverified response · ${sourceIssues.length}.`)+' Observed references remain usable within the inspected scope.',
            'Compare the source inventories and check caller access before ruling out consumers.')
    const objects=Array.isArray(graph?.objects)?graph.objects:[]
    const incomplete=objects.filter(o=>['views','macros','saved_searches','alerts','data_models'].includes(o?.kind) &&
        !readerFullyInspected(o)).length
    const unresolved=objects.filter(o=>o?.app==='(unassigned)'||
        values(o?.bindings).some(b=>['unverified','not_visible','ambiguous'].includes(b))).length
    if(incomplete||unresolved) add('Definitions need review',
        counts('Without confirmed full inspection',incomplete,'With unresolved app or binding',unresolved)+
            (incomplete&&unresolved?' Counts may overlap.':'')+(incomplete?' '+inspectionLimit:''),
        'Review the original definitions and app bindings. Static references cannot rule out runtime use.',
        readerRowCoverage(objects))

    const brief=reportContent.evidence_brief??body.evidence_brief
    const limited=title=>Array.isArray(brief)&&brief.some(row=>row?.title===title&&row.limited===true)
    const activity=metrics?.freshness
    if(activity?.status==='unknown'||activity?.truncated===true||(activity?.status!=='not_applicable'&&limited('Activity')))
        add('Event activity uncertain','The saved activity check is incomplete or unverified. Missing counts cannot establish zero.',
            'Check the event window, index types and activity ledger for this run.')
    if(metrics?.metric_activity?.status==='unknown'||metrics?.metric_activity?.truncated===true)
        add('Metric activity uncertain','The metric check cannot establish a point count for this window.',
            'Check the metric search separately from event counts.')
    if(body.coverage_assessed===false||(!gaps.length&&limited('Coverage')))
        add('Coverage unverified','The report flags a limit in its coverage assessment.',
            'Check the source report for collection status and inspected definitions.')
    if(limited('Inventory')) add('Inventory or readiness unavailable','The brief flags a missing or invalid inventory total or readiness estimate.',
        'Review the original overview and score basis before using these figures.')
    return gaps.slice(0,6)
}

if (typeof module !== 'undefined') module.exports = {readerGaps}
