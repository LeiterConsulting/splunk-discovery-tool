// Local projection of one /reports response. An empty list makes no claim about coverage.
// Never return report prose, names, raw diagnostics or suggested actions from the file.
function readerGaps(reportContent) {
    const gaps=[]
    const add=(title,detail,next)=>gaps.push({title,detail,next})
    const record=v=>v!==null&&typeof v==='object'&&!Array.isArray(v)
    const values=v=>record(v)?Object.values(v):[]
    const body=reportContent?.content
    if(reportContent?.type==='text' && typeof body==='string') {
        // Match explicit outcomes, not bare mentions of timeouts, policies or missing rows.
        if(/(?:^|[.·]\s+)(?:HTTP (?:401(?: Unauthorized)?|403(?: Forbidden)?)|(?:Read|Access) denied)(?=[.\s]*$|\. )/im.test(body))
            add('Access denied','The file reports a denied read. That response cannot establish the object’s state.',
                'Check the caller and permissions for the requested object.')
        if(/(?:^|[.·]\s+)(?:(?:The )?(?:(?:old|saved|requested|original) )?(?:path|lookup|request) returned )?HTTP 404(?: Not Found)?(?=[.\s]*$|\. | to )/im.test(body))
            add('Location unresolved','The file reports a 404. That response cannot prove deletion.',
                'Check the exact app, owner, object ID and caller at the requested time.')
        const timeout=/(?:^|[.·]\s+)(?:The )?(?:Effective read|Read|(?:Definition )?request|Page \d+)(?: for (?![^.!?\r\n]{0,200}\b(?:not|never)\b)[^.!?\r\n]{1,200})? timed out(?=[.\s]*$|\. )/im
        const interrupted=/(?:^|[.·]\s+)(?:Timeout before page \d+|Pages? \d+(?: and \d+)? never returned|Cursor expired)(?=[.\s]*$|\. )/im
        const stop=interrupted.exec(body)
        if(stop||timeout.test(body)) {
            const reason=/cursor/i.test(stop?.[0])?'The cursor expired.':
                /never returned/i.test(stop?.[0])?'One or more pages did not return.':'The read timed out.'
            add('Read interrupted',reason+' That read cannot establish absence.',
                'Check the original read and any continuation for the same caller and snapshot.')
        }
        if(/(?:^|[.·]\s+)(?:Read unavailable|No historical readback|No usable definition|View names only|Inspection · view_shell)(?=[.\s]*$|\. | \()/im.test(body))
            add('Evidence unavailable','The file describes a read or definition limit.',
                'Find the original record and definition for the requested time.')
        if(/(?:^|[.·]\s+)(?:Ambiguous scope|Scope(?: is|:)? ambiguous|Scope mismatch)(?=[.\s]*$|\. |: )/im.test(body))
            add('Scope unresolved','The file flags an ambiguous or mismatched scope.',
                'Compare the requested installation, caller and app with the returned scope.')
        if(/^[-*] (?:24h ingest volume: Unavailable|Event activity is unverified|Metric activity could not be verified)\b/im.test(body))
            add('Measurement unavailable','The brief flags an unverified measurement.',
                'Check the collection status, units and search times in the original report.')
        return gaps
    }
    if(reportContent?.type!=='json'||!record(body)) return gaps

    // v2 coverage_gaps lists recommendations. Only collection receipts and checked limits
    // establish what was inspected, even if a recommendation sounds like a measured fact.
    const steps=values(body.discovery_step_status)
    const failed=steps.filter(s=>s?.status==='error').length
    const skipped=steps.filter(s=>s?.status==='skipped').length
    const counts=(a,n,b,m)=>[n&&`${a} · ${n}.`,m&&`${b} · ${m}.`].filter(Boolean).join(' ')
    if(failed||skipped) add('Collection steps incomplete',
        counts('Failed',failed,'Skipped',skipped)+' These steps cannot confirm an empty result.',
        'Review Discovery step status and check the affected tools and access.')
    const metrics=body.discovery_metrics
    if(steps.some(s=>s?.truncated===true)||values(metrics?.truncated).includes(true)||values(body.overview?.truncated).includes(true))
        add('Results truncated','At least one collection reached a limit. Other rows may exist.',
            'Check the flagged steps and their row limits before using totals.')

    const graph=body.object_dependencies
    const sources=values(graph?.sources)
    const sourceIssues=sources.filter(s=>['limited','inconsistent','unavailable','unverified'].includes(s?.status))
    if(graph?.limited===true||sourceIssues.length)
        add('Dependency coverage limited',graph?.limited===true?'The dependency inventory records an inspection limit.':
            `Sources with an incomplete or unverified response · ${sourceIssues.length}.`,
            'Compare the source inventories and check caller access before ruling out consumers.')
    const objects=Array.isArray(graph?.objects)?graph.objects:[]
    const incomplete=objects.filter(o=>['views','macros','saved_searches','alerts','data_models'].includes(o?.kind) &&
        (o.inspected===false||['limited','partial','unavailable'].includes(o.inspection))).length
    const unresolved=objects.filter(o=>o?.app==='(unassigned)'||
        values(o?.bindings).some(b=>['unverified','not_visible','ambiguous'].includes(b))).length
    if(incomplete||unresolved) add('Definitions need review',
        counts('Without full inspection',incomplete,'With unresolved app or binding',unresolved)+(incomplete&&unresolved?' Counts may overlap.':''),
        'Review the original definitions and app bindings. Static references cannot rule out runtime use.')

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
