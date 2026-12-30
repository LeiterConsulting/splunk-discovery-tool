const {test}=require('node:test')
const assert=require('node:assert/strict')
const {readerAttributionChecks,readerScopePrompts,readerNeedsAttribution,readerQuestions,readerRevision,readerMatchesResponse,readerBundle,readerHistory,readerPairBaseline,readerCheck,readerProvenance,readerPurpose,readerCutoff,readerProgress,readerReferences,readerHandoff,readerProvisional,readerInquiry,readerClaimCheck,readerRemember,readerOpenedCheck}=require('../src/discovery_four/reader.js')

test('review distinguishes earlier claims, uncertain identity and observed activity without changing the draft',()=>{
    const draft=Object.freeze({
        finding:'The preliminary analysis correctly reports a drop from 900 to 500 [A10].',
        detail:'The visible entry fails both requirements [B09].',
        unknown:'The registry committed the move [C31].',
        next:'Did the analyst verify the result?'
    })
    const checks=readerAttributionChecks(draft)
    assert.deepEqual(checks.map(c=>c.field),['finding','detail','unknown'])
    for(const {field,start,phrase} of checks) assert.equal(draft[field].slice(start,start+phrase.length),phrase)
    for(const finding of ['The earlier analyst relied on a particular export','The title identifies the dashboard',
        'Title reuse explains the listing','That explains why Sam saw the title',
        'The reader saw both inventory entries','The visible row fails this test']) {
        assert.equal(readerAttributionChecks({finding,detail:finding}).length,1)
    }
    assert.deepEqual(readerAttributionChecks({finding:'The count fell [A10]. The entry was visible [B09].',
        detail:'A registry readback confirmed the destination [C31].',next:'Find which record the analyst used.'}),[])
})

test('only dated source observations permit a cutoff comparison',()=>{
    const file={name:'other_20261215_100000.txt',modified:'2026-12-15',workspace_label:'Team A',
        get content(){throw Error('No speculative read')}}
    const cutoff='2026-12-15T10:00'
    const stamp=changes=>readerProvenance({name:file.name,observation:{
        source_scope:'Team B',kind:'observation',...changes
    }},cutoff)
    assert.deepEqual(readerProvenance(file,cutoff),{
        scope:'Library · Team A',time:'Observation time unavailable',warning:''})
    assert.deepEqual(stamp({time_utc:'11:00'}),{
        scope:'Team B',time:'11:00 UTC · date unavailable',warning:''})
    const start=cutoff+':00.000000Z'
    assert.equal(stamp({start}).warning,'At cutoff')
    assert.equal(stamp({start:'2026-12-15T10:00:01+00:00'}).warning,'After cutoff')
    assert.equal(stamp({start:'2026-12-15T09:59:59Z'}).warning,'Earlier than cutoff')
    const span=stamp({kind:'collection',start:'2026-12-14T23:12:00Z',end:'2026-12-15T10:03:00Z'})
    assert.equal(span.warning,'Spans cutoff')
    assert.equal(span.time,'Collection window · 2026-12-14 23:12:00 – 2026-12-15 10:03:00 UTC')
    for(const bad of [{start:'2026-02-31T10:00:00Z'},{start:'2026-12-15T10:00:00'},{start,time_utc:'11:00'},
        {start,end:'2026-12-15T09:00:00Z'},{kind:'collection',start},{time_utc:'24:00'}]) {
        assert.equal(stamp(bad).time,'Observation time unavailable')
        assert.equal(stamp(bad).warning,'')
    }
    assert.notEqual(readerRevision(file),readerRevision({name:file.name,workspace_label:'Team A',modified:file.modified,observation:{start}}))
})

test('suggested uses rely only on filenames',()=>{
    const purpose=name=>readerPurpose({name,get content(){throw Error('No body reads')}})
    assert.match(purpose('training_search.txt'),/Example/)
    assert.match(purpose('dependency_inventory.txt'),/References/)
    assert.match(purpose('service_desk_task.txt'),/Intent/)
    assert.match(purpose('report.txt'),/Context/)
})

test('attribution is specific to revision and archived object hints, without reading bodies',()=>{
    for(const name of ['prior_dashboard.json','archived_search_definition.md','definition_archive.txt','revision.json','object_history.txt']) {
        const file={name,get content(){throw Error('No body reads')}}
        assert.equal(readerNeedsAttribution(file),true)
    }
    for(const name of ['archive_policy.txt','overview.csv','search_definition.txt','prior_snapshot.csv','topology_snapshot.txt','historical_settings.txt','dispatch_history.txt','access_history.txt','version_inventory.csv']) {
        assert.equal(readerNeedsAttribution({name,content:'historical'}),false)
    }
})

test('question checks count only matching revisions and keep inspection separate from a conclusion',()=>{
    const files=['search_definition.txt','panel_definition.txt','other.txt'].map(name=>({
        name,modified:1,get content(){throw Error('Never fetch while listing')}
    }))
    const q=readerQuestions(files).questions[0]
    const opened=new Map([[readerRevision(files[2]),{gaps:1}]])
    assert.equal(readerCheck(q,opened).count,0)
    opened.set(readerRevision(files[0]),{gaps:2})
    const partial=readerCheck(q,opened)
    assert.equal(partial.count,1)
    assert.equal(partial.limited,1)
    assert.equal(partial.total,2)
    assert.equal(partial.next,'')
    opened.set(readerRevision(files[1]),{gaps:0})
    assert.equal(readerCheck(q,opened).limited,1)
    opened.set(readerRevision(files[0]),{gaps:0})
    assert.equal(readerCheck(q,opened).limited,0)
    assert.equal(readerCheck(q,opened).next,'')
    files[0].modified=2
    assert.equal(readerCheck(q,opened).count,1)
})

test('comparison checks distinguish a missing baseline from an unopened or limited one',()=>{
    const files=[{name:'inventory_delta.txt'}]
    const opened=new Map([[readerRevision(files[0]),{gaps:0}]])
    const check=()=>readerCheck(readerQuestions(files).questions[0],opened)
    assert.match(check().next,/original baseline/)
    files.push({name:'earlier_snapshot.csv'})
    assert.match(check().next,/earlier record/)
    opened.set(readerRevision(files[1]),{gaps:1})
    assert.equal(check().limited,1)
    assert.equal(check().next,'')
})

test('a comparison does not stand in for an unopened historical file',()=>{
    const history={name:'Previous-inventory.csv',modified_at:'old',size:700}
    const delta={name:'inventory_delta.json'}
    const files=[delta,history,{name:'training_prior_views.txt'},{name:'previous_inventory_preview.csv'}]
    const opened=new Map([[readerRevision(delta),{gaps:0}]])
    assert.deepEqual(readerHistory(files,opened),{changes:[delta],prior:[history],unopened:[history]})
    opened.set(readerRevision(history),{gaps:2})
    assert.deepEqual(readerHistory(files,opened).unopened,[])
    const other={name:'earlier_snapshot.csv'}
    assert.deepEqual(readerHistory([...files,other],opened).unopened,[other])
    assert.equal(readerHistory([{...history,modified_at:'new'},delta],opened).unopened.length,1)
    assert.equal(readerHistory([history],opened),null)
    assert.equal(readerHistory([{name:'previous_inventory_comparison.json'}],opened).prior.length,0)
    assert.equal(readerHistory([{name:'inventory_delta.json'},{name:'prior_views.csv'}],new Map()).unopened.length,1)
})

test('a saved pair uses only the exact earlier blueprint, independent of selection order',()=>{
    const a='20260702_111212',b='20260702_111213',c='20260703_150500'
    const files=[a,b,c].map(t=>({name:'v2_intelligence_blueprint_'+t+'.json',size:400}))
    const summary={name:'v2_ai_summary_'+a+'.json'}
    const opened=new Map([files[2],summary].map(file=>[readerRevision(file),{gaps:0}]))
    for(const pair of [[a,c],[c,a]]) assert.deepEqual(readerPairBaseline(pair,files,opened),{stamp:a,file:files[0]})
    assert.deepEqual(readerPairBaseline([c,a],[summary,...files.slice(1)],opened),{stamp:a,file:undefined})
    for(const pair of [[a,a],[a,''],['latest',c],[a]]) assert.equal(readerPairBaseline(pair,files,opened),null)
    opened.set(readerRevision(files[0]),{gaps:1})
    assert.equal(readerPairBaseline([c,a],files,opened),null)
    assert.equal(readerPairBaseline([c,b],files,opened).file,files[1])
    assert.equal(readerPairBaseline([c,a],[{...files[0],size:500}],opened).stamp,a)
    assert.equal(readerPairBaseline([c,a],files,new Map()).stamp,a)
})

test('joint review requires a bounded number of small text or JSON sources',()=>{
    const row={name:'report.md',size_bytes:133}
    const second={name:'findings.json',size:1024}
    assert(readerBundle([row,second]))
    assert(!readerBundle([row]))
    assert(!readerBundle([row,second,row,second]))
    for(const invalid of [{name:'x.png',size:1},{name:'unknown.txt'},{...row,size_bytes:4*1024*1024}])
        assert(!readerBundle([row,invalid]))
})

test('questions are hints from names alone, retaining all files and original order within each topic',()=>{
    const names=['operator_runbook.md','inventory_delta.json','training_panel.json','notes.txt','v2_intelligence_blueprint_20260110_021500.json','previous_inventory.csv','v2_ai_summary_20260110_021500.json']
    const files=names.map(name=>({name,get content(){throw Error('No body reads')}}))
    const {questions,more}=readerQuestions(files)
    assert.deepEqual(questions.map(q=>q.id),['observations','inventory','context','actions'])
    assert.deepEqual(questions[1].files,[files[1],files[5]])
    assert.deepEqual(more,[files[2],files[3]])
    assert.deepEqual([...questions.flatMap(q=>q.files),...more].map(f=>f.name).sort(),[...names].sort())
    assert.deepEqual(readerQuestions(more).questions[0].files,more)
})

test('source IDs, contents and ordering cannot change the question assigned to a report kind',()=>{
    const names=['object_history','effective_grants','search_definition','panel_definition','cursor_checkpoint','endpoint_response']
    const map=files=>Object.fromEntries(readerQuestions(files).questions.flatMap(q=>q.files.map(f=>[f.kind,q.id])))
    const first=names.map(kind=>({name:'111_'+kind+'.txt',kind,content:'unknown'}))
    const second=first.map(f=>({...f,name:f.name.replace('111','Z99'),content:'success'})).reverse()
    assert.deepEqual(map(first),map(second))
    assert.deepEqual(map(first),{object_history:'identity',effective_grants:'access',search_definition:'definition',
        panel_definition:'definition',cursor_checkpoint:'pages',endpoint_response:'location'})
})

test('first and numbered pages and search schedules are discoverable by filename alone',()=>{
    const files=['first_page','results-page-1','page02','collection_continuation',
        'saved_search_schedule','scheduled_searches','cron','preview_first_page','training_schedule','other']
        .map(kind=>({name:kind+'_20261215_100000.txt',get content(){throw Error('Never request source bodies')}}))
    const {questions,more}=readerQuestions(files)
    assert.deepEqual(questions.map(q=>q.id),['pages','schedule'])
    assert.deepEqual(questions[0].files,files.slice(0,4))
    assert.match(questions[0].hint,/distinct IDs/)
    assert.deepEqual(questions[1].files,files.slice(4,7))
    assert.match(questions[1].hint,/execution separately/)
    assert.deepEqual(more,files.slice(7))
})

test('a unique unnumbered inventory and its continuation appear together without assuming completeness',()=>{
    const file=(kind,source_scope='east')=>({name:kind+'_20260909_170000.csv',
        observation:{source_scope},get content(){throw Error('No body access')}})
    const body=file('user_inventory'), continuation=file('inventory_continuation')
    const schedule=file('cron'), extra=file('previous_inventory')
    const group=(...files)=>readerQuestions(files).questions.find(q=>q.id==='pages')?.files
    assert.deepEqual(group(body,extra,continuation,schedule),[body,continuation])
    assert.deepEqual(group(continuation,body),[continuation,body])
    assert.deepEqual(group(body,continuation,file('app_inventory')),[continuation])
    assert.deepEqual(group(continuation,file('user_inventory','west')),[continuation])
    assert.deepEqual(group(continuation,file('preview_inventory')),[continuation])
    assert.equal(group(body,schedule),undefined)
    const activity=file('search_activity'), scheduler=file('scheduler_extract')
    assert.deepEqual(readerQuestions([activity,scheduler,schedule]).more,[activity,scheduler])
    assert.match(readerPurpose(activity),/Activity/)
    assert.match(readerPurpose(scheduler),/cannot establish its schedule/)
})

test('draft validation identifies the first incomplete field, including a bad reference',()=>{
    const file={name:'F1_archive.md'}
    const sources=readerReferences([file],new Map([[readerRevision(file),{gaps:0}]]))
    const draft={}
    const incomplete=()=>readerHandoff(draft,sources,'').firstInvalid
    assert.equal(incomplete(),'decision')
    Object.assign(draft,{decision:'Hold',unknown:'Unclear [F9]',detail:'Check timestamp.'})
    assert.equal(incomplete(),'finding')
    draft.finding='An earlier version matches [F1].'
    assert.equal(incomplete(),'unknown')
    draft.unknown='Source of the recommendation unknown [F1].'
    assert.equal(incomplete(),'detail')
    draft.detail=''
    assert.equal(incomplete(),'next')
    assert.equal(readerProvisional(draft,sources,'').firstInvalid,undefined)
    draft.next='Check the original recommendation for a citation.'
    assert.equal(incomplete(),undefined)
})

test('a new catalog revision invalidates read markers and private paths never enter the key',()=>{
    const entry={name:'file.txt',size_bytes:0,modified_at:'yesterday',path:'/private'}
    assert.equal(readerRevision(entry),readerRevision({name:'file.txt',size:0,modified:'yesterday'}))
    for(const change of [{size_bytes:1},{modified_at:'today'},{name:'other.txt'}])
        assert.notEqual(readerRevision(entry),readerRevision({...entry,...change}))
})

test('a tagged untimed report requires a matching descriptor before using its body',()=>{
    const old={name:'file.txt',size:6,modified:'today'}
    const file={...old,catalog_tag:'a'.repeat(64)}
    const body={type:'text',content:'source'}
    const observation={kind:'observation',source_scope:'Team A',time_utc:'12:05'}
    assert.equal(readerMatchesResponse(file,{...body,catalog_tag:file.catalog_tag}),true)
    assert.equal(readerMatchesResponse(file,{...body,catalog_tag:'b'.repeat(64)}),false)
    assert.equal(readerMatchesResponse(file,body),false)
    assert.equal(readerMatchesResponse(old,{...body,catalog_tag:file.catalog_tag}),false)
    assert.equal(readerMatchesResponse(file,{...body,observation}),false)
    assert.equal(readerMatchesResponse(old,body),true)
    assert.equal(readerMatchesResponse({...old,observation},{...body,observation}),true)
    assert.equal(readerMatchesResponse({...old,observation},{...body,catalog_tag:file.catalog_tag}),false)
    assert.equal(readerMatchesResponse({...old,observation},{...body,observation:{...observation,time_utc:'12:06'}}),false)
    const malformed={...old,catalog_tag:'/private/path'}
    assert.equal(readerMatchesResponse(malformed,{...body,catalog_tag:malformed.catalog_tag}),false)
    assert.equal(readerRevision(malformed),readerRevision(old))
})

test('same-size untimed replacements cannot inherit coverage, marks or a reviewed handoff',()=>{
    const file={name:'A1_search_definition.txt',size:6,modified:'today',catalog_tag:'a'.repeat(64)}
    const replacement={...file,catalog_tag:'b'.repeat(64)}
    const opened=readerRemember(new Map(),readerRevision(file),{type:'text',content:'source'},[{coverage:{heading:'A'}}])
    const inspect=(f,marks)=>readerProgress(readerQuestions([f]).questions,opened,'',marks).items[0].assessment
    const marks={definition:{key:inspect(file).key,value:'supported'}}
    const refs=f=>readerReferences([f],opened)
    const draft={decision:'Use',finding:'Evidence [A1]'}
    draft.bindings=readerHandoff(draft,refs(file),'').pins
    assert.equal(inspect(file,marks).value,'supported')
    assert.equal(inspect(replacement,marks),null)
    assert.equal(refs(replacement).size,0)
    opened.set(readerRevision(replacement),{gaps:0})
    assert.equal(inspect(replacement,marks).value,'')
    assert.equal(refs(replacement).get('A1').coverage,undefined)
    const result=readerHandoff(draft,refs(replacement),'')
    assert.equal(result.changed,true)
    assert.equal(result.text,'')
})

test('automatic cutoff requires a single explicitly dated brief and manual clear is sticky',()=>{
    const file={name:'facts_20261220_112200.md',modified:'2026-12-20T11:22:00Z'}
    const timed={...file,briefing_cutoff:'2026-12-20T11:00:00Z'}
    const stamp='2026-12-20T11:00'
    assert.equal(readerCutoff([file]).value,'')
    assert.deepEqual(readerCutoff([timed,file]),{brief:'',conflict:true,value:''})
    assert.equal(readerCutoff([timed]).value,stamp)
    assert.equal(readerCutoff([timed],{basedOn:stamp,cutoff:''}).value,'')
    assert.equal(readerCutoff([timed],{basedOn:'',cutoff:'2026-12-21T10:00'}).value,stamp)
    for(const raw of ['2026-12-20T11:00:01Z','2026-02-29T11:00:00Z','11:00','2026-01-01T16:00:00']) {
        assert.equal(readerCutoff([{...file,briefing_cutoff:raw}]).value,'')
    }
    const after=readerProvenance({observation:{kind:'observation',source_scope:'Scope',start:stamp+':00.000001Z'}},stamp)
    assert.equal(after.warning,'After cutoff')
    assert.match(after.time,/00[.]000001 UTC/)
})

test('inspection does not imply support and marks expire with a new cutoff or source revision',()=>{
    const files=[{name:'panel.txt',size:5},{name:'saved_search.md',size:3}]
    const {questions}=readerQuestions(files)
    const q=questions[0]
    const opened=new Map()
    const read=(marks,cutoff='')=>readerProgress(questions,opened,cutoff,marks)
    assert.equal(read().counts.pending,1)
    for(const f of files) opened.set(readerRevision(f),{gaps:1})
    const first=read()
    assert.equal(first.counts.unrated,1)
    assert.equal(first.counts.supported,0)
    const marks={[q.id]:{key:first.items[0].assessment.key,value:'gap'}}
    assert.equal(read(marks).counts.gap,1)
    assert.equal(read(marks,'2026-12-20T11:00').counts.unrated,1)
    files[1].size++
    assert.equal(read(marks).counts.pending,1)
    opened.set(readerRevision(files[1]),{gaps:0})
    assert.equal(read(marks).counts.unrated,1)
})

test('run IDs are unique, independent of opening order and preserve single source IDs',()=>{
    const files=['v2_summary','v2_report','F1_export','R01_card','another'].map(name=>({name}))
    const seen=new Map(files.map(f=>[readerRevision(f),{gaps:1}]))
    const refs=readerReferences(files,seen)
    assert.equal(refs.size,files.length)
    assert.equal(refs.get('F1').file.name,'F1_export')
    assert.equal(refs.get('R01').file.name,'R01_card')
    seen.delete(readerRevision(files[2]))
    const reverse=readerReferences([...files].reverse(),seen)
    assert.equal(reverse.size,4)
    for(const [id,record] of reverse) assert.deepEqual(record,refs.get(id))
})

test('handoff validates all cited records and requires an actionable hold',()=>{
    const files=[{name:'A01_card'},{name:'A02_card'},{name:'A03_card'}]
    const seen=new Map(files.slice(0,2).map(f=>[readerRevision(f),{gaps:0}]))
    const sources=readerReferences(files,seen)
    const draft={decision:'Hold',finding:'Scope differs [A01, A02].',next:'Verify owner [A01].'}
    const review=patch=>readerHandoff({...draft,...patch},sources,'')
    assert.equal(review({}).text,'Hold — Scope differs [A01, A02].\nNext check — Verify owner [A01].')
    assert.equal(review({}).records.length,2)
    for(const bad of [{decision:'Other'},{finding:'[A01]'},{finding:'Missing.'},{next:'  '},{next:'[A01]'},
        {finding:'See [A01] [A03]'},{finding:'See [A01,]'},{finding:'See [A01] ['},{next:'Verify [A03]'}]) {
        assert.equal(review(bad).text,'')
        assert.ok(review(bad).errors.length)
    }
    assert.ok(review({decision:'Use',next:''}).text)
    assert.ok(review({decision:'Exclude',next:''}).text)
})

test('draft cannot silently substitute a new revision, filename or cutoff',()=>{
    const sources=(name,modified=1)=>{
        const file={name,modified}
        return readerReferences([file],new Map([[readerRevision(file),{gaps:1}]]))
    }
    const draft={decision:'Use',finding:'Retained [F1]',cutoff:''}
    const original=readerHandoff(draft,sources('one'),'')
    draft.bindings=original.pins
    for(const [catalog,cutoff] of [[sources('one',2),''],[sources('one'),'2026-12-20T12:00'],[new Map(),'']]) {
        const result=readerHandoff(draft,catalog,cutoff)
        assert.equal(result.changed,true)
        assert.equal(result.text,'')
    }
    const replaced=readerHandoff(draft,sources('two'),'')
    assert.equal(replaced.text,'')
    assert.match(replaced.errors.join(' '),/previously cited one/)
})

test('conflicting corrections change the assessment of the question alone',()=>{
    const files=['L1_ledger','C2_correction','C3_correction'].map(name=>({name:name+'.txt'}))
    const {questions}=readerQuestions(files)
    const opened=new Map(files.map((file,i)=>[readerRevision(file),{gaps:i===2?1:0}]))
    const sources=readerReferences(files,opened)
    const draft={decision:'Hold',finding:'Corrections disagree [C2, C3].',detail:'Ledger lists 50 [L1].',next:'Verify the final total.'}
    const original=readerHandoff(draft,sources,'')
    const key=readerProgress(questions,opened,'').items[0].assessment.key
    const marks=value=>({files:{key,value}})
    const signatures=new Set([original.signature])
    for(const value of ['disputed','gap','supported']) {
        const {items}=readerProgress(questions,opened,'',marks(value))
        const current=readerHandoff(draft,sources,'',{items})
        assert.deepEqual(current.assessments,[{id:'files',title:questions[0].title,value}])
        assert.equal(current.text,original.text)
        assert.deepEqual(current.records,original.records)
        assert.deepEqual(current.records.map(r=>[r.ref,r.gaps]),[['C2',0],['C3',1],['L1',0]])
        assert(current.records.every(r=>!('mark' in r)))
        signatures.add(current.signature)
        const provisional=readerProvisional(draft,sources,'',items)
        assert.equal(readerProvisional({...draft,provisional:provisional.signature},sources,'',[]).recheck,true)
    }
    assert.equal(signatures.size,4)
    const cutoff='2026-12-20T12:00'
    const {items}=readerProgress(questions,opened,cutoff,marks('disputed'))
    assert.deepEqual(readerHandoff(draft,sources,cutoff,{items}).assessments,[])
})

test('opening every suggested group never generates a follow-up claim by itself',()=>{
    const files=['panel','saved_search','effective_grants','bookmark'].map(name=>({name,modified:1}))
    const {questions,more}=readerQuestions(files)
    const opened=new Map()
    for(const file of files) {
        opened.set(readerRevision(file),{gaps:2})
        const {items}=readerProgress(questions,opened,'',{})
        assert.deepEqual(readerInquiry(items,more,opened,{},''),{unresolved:[],checking:false})
    }
})

test('only explicit questions and unresolved assessments guide follow-ups from filenames',()=>{
    const files=['panel','saved_search','training_search','dependency','bookmark','access_request','bookmark_copy']
        .map(name=>({name,get content(){throw Error('Never open a source for a suggestion')}}))
    const {questions,more}=readerQuestions(files)
    const opened=new Map(files.slice(0,2).map(f=>[readerRevision(f),{gaps:0}]))
    const check=(next,value='')=>readerInquiry([{q:questions[0],assessment:{value}}],more,opened,
        {next,finding:'Bookmark access unknown.',decision:'Hold'},'')
    assert.equal(check('','supported').lead,undefined)
    assert.equal(check('','disputed').lead.file.name,'dependency')
    assert.equal(check('','gap').unresolved.length,1)
    assert.equal(check('unrelated evidence','gap').lead,undefined)
    assert.equal(check('Which bookmark worked?','gap').lead.file.name,'bookmark')
    assert.equal(check('Is permission granted?').lead.file.name,'access_request')
    assert.equal(check('Is the search currently effective?').lead,undefined)
    assert.equal(check('Was that example in training?').lead.file.name,'training_search')
    assert.equal(opened.size,2)
    opened.set(readerRevision(files[4]),{gaps:0})
    const prior=check('Which bookmark worked?').lead
    assert.equal(prior.seen,true)
    assert.equal(prior.file.name,'bookmark')
})

test('date ranks a matching lead without declaring it proved or inferring a historical snapshot',()=>{
    const file=(name,start)=>({name,observation:{kind:'observation',source_scope:'Source',start}})
    const more=[file('late_inventory','2026-12-19T11:00:00Z'),file('inventory','2026-12-19T10:00:00Z')]
    const draft={next:'Verify inventory at cutoff.'}
    const inquiry=readerInquiry([],more,new Map(),draft,'2026-12-19T10:00')
    assert.equal(inquiry.lead.file.name,'inventory')
    assert.equal(inquiry.lead.seen,false)
    assert.equal(more[0].name,'late_inventory')
})

test('a new optional source requires fresh review without silently adding a citation',()=>{
    const files=[{name:'H1_panel'},{name:'H2_archive'}]
    const opened=new Map([[readerRevision(files[0]),{gaps:0}]])
    const draft={decision:'Hold',finding:'Not established [H1]',next:'Check the archive.'}
    const review=()=>readerHandoff(draft,readerReferences(files,opened),'')
    const before=review()
    opened.set(readerRevision(files[1]),{gaps:1})
    const after=review()
    assert.notEqual(before.signature,after.signature)
    assert.equal(after.text,before.text)
    assert.equal(after.changed,false)
    assert.deepEqual(after.records.map(r=>r.ref),['H1'])
})

test('name lookups cannot answer a question about effective search logic',()=>{
    const items=[{q:{id:'definition'},assessment:{value:'gap'}}]
    const find=(files,next)=>readerInquiry(items,files,new Map(),{next},'').lead
    const lookups=['UI_search.txt','object-search.csv','title_lookup.json','search_by_name.txt'].map(name=>({name}))
    for(const lookup of lookups) {
        assert.match(readerPurpose(lookup),/Name lookup/)
        assert.equal(find([lookup],'Read the bound search and verify its filters'),undefined)
        assert.equal(find([lookup],''),undefined)
        assert.equal(find([lookup],'Does the same title appear?').file,lookup)
    }
    const logic={name:'Search_pipeline.csv'}
    assert.equal(find([...lookups,logic],'Which filters did the linked search apply?').file,logic)
})

test('review keeps decision, detail and next citations independent even when a record is reused',()=>{
    const files=['A01','A02','A03'].map(id=>({name:id+'_card'}))
    const sources=readerReferences(files,new Map(files.map(f=>[readerRevision(f),{gaps:0}])))
    const draft={decision:'Hold',finding:'Owner differs [A01].',detail:'Renamed [a02, A01] [A02].',next:'Check the link [A03].'}
    const review=readerHandoff(draft,sources,'')
    assert.deepEqual([...review.roles.decision],['A01'])
    assert.deepEqual([...review.roles.detail],['A02','A01'])
    assert.deepEqual([...review.roles.next],['A03'])
    assert.equal(review.records.length,3)
    assert.equal(review.text,'Hold — Owner differs [A01].\nSupporting detail — Renamed [a02, A01] [A02].\nNext check — Check the link [A03].')
    assert.notEqual(review.signature,readerHandoff({...draft,detail:'Earlier name [A02].'},sources,'').signature)
    assert.equal(readerHandoff({...draft,detail:'  '},sources,'').text,'Hold — Owner differs [A01].\nNext check — Check the link [A03].')
})

test('initial uncertainty stays cited, separate from the decision and the resolving check',()=>{
    const files=['A01','A02'].map(id=>({name:id+'_source',size:1}))
    const opened=new Map(files.map(f=>[readerRevision(f),{gaps:1}]))
    const sources=readerReferences(files,opened)
    const base={decision:'Hold',finding:'The path failed [A01].',next:'Verify the destination.'}
    const draft={...base,unknown:'Cause remains unverified [A02].'}
    const review=readerHandoff(draft,sources,'')
    assert.equal(review.text,'Hold — The path failed [A01].\nStill unknown — Cause remains unverified [A02].\nNext check — Verify the destination.')
    assert.deepEqual([...review.roles.unknown],['A02'])
    assert.deepEqual([...review.roles.decision],['A01'])
    assert.notEqual(review.signature,readerHandoff(base,sources,'').signature)
    assert.equal(readerHandoff({...base,unknown:'  '},sources,'').text,readerHandoff(base,sources,'').text)
    for(const patch of [{unknown:'Unverified.'},{unknown:'[A02]'},{unknown:'Missing [X01].'},{finding:'Uncited'},{next:''}])
        assert.equal(readerHandoff({...draft,...patch},sources,'').text,'')
    const revised=new Map(sources)
    revised.set('A02',{...sources.get('A02'),revision:'another'})
    const changed=readerHandoff({...draft,bindings:review.pins},revised,'')
    assert.equal(changed.changed,true)
    assert.equal(changed.text,'')
    assert.equal(readerInquiry([],[],opened,{unknown:'Check the bookmark [A01].'},'',sources).checking,false)
})

test('supporting detail needs its own citation and cannot fulfill a decision or next check',()=>{
    const file={name:'R02_note'}
    const sources=readerReferences([file],new Map([[readerRevision(file),{gaps:0}]]))
    const draft={decision:'Hold',finding:'Owner unknown [R02].',detail:'Alias [R02].',next:'Verify owner.'}
    for(const patch of [{finding:'Uncited.'},{next:''},{detail:'Uncited.'},{detail:'[R02]'},{detail:'Alias [R02, X01]'},{detail:'Alias [R02] ]'}]){
        const review=readerHandoff({...draft,...patch},sources,'')
        assert.ok(review.errors.length)
        assert.equal(review.text,'')
    }
})

test('a revision to a supporting record invalidates the checkpoint independently of the finding',()=>{
    const sources=size=>{
        const files=[{name:'S01_scope'},{name:'S02_context',size}]
        return readerReferences(files,new Map(files.map(f=>[readerRevision(f),{gaps:0}])))
    }
    const draft={decision:'Use',finding:'Same scope [S01].',detail:'Background [S02].'}
    const before=readerHandoff(draft,sources(1),'')
    const after=readerHandoff({...draft,bindings:before.pins},sources(2),'')
    assert.ok(before.text)
    assert.equal(after.changed,true)
    assert.equal(after.text,'')
})

test('an optional question never changes which additional source is selected',()=>{
    const files=[{name:'bookmark_1.txt'},{name:'archive_policy.txt'}]
    const check=patch=>readerClaimCheck({name:files[0].name,...patch},files,new Map(),'')
    for(const text of ['', '  ', '???']) {
        const pending=check({text})
        assert.equal(pending.mode,'ask')
        assert.equal(pending.selected,files[0])
        assert.equal(pending.lead,undefined)
    }
    assert.equal(check({context:true}).mode,'ask') // No prior browse flag can arm a different row.
    assert.equal(check({text:'¿Qué cambió?'}).mode,'claim')
    const explicit=check({text:'Can the archive recover that snapshot?'})
    assert.equal(explicit.mode,'claim')
    assert.equal(explicit.lead.file,files[1])
    assert.equal(explicit.selected,files[0]) // A hint cannot override a selection.
})

test('an inspected match stays identifiable without proposing another read',()=>{
    const files=[{name:'bookmark_1.txt'},{name:'bookmark_2.txt'}]
    const opened=new Map([[readerRevision(files[0]),{gaps:1}]])
    const check=readerClaimCheck({name:files[0].name,text:'Was the bookmark broken?'},files,opened,'')
    assert.equal(check.selected,undefined)
    assert.equal(check.lead.file,files[0])
    assert.equal(check.lead.seen,true)
    assert.equal(opened.size,1)
    assert.equal(readerClaimCheck({text:'Unrelated fact'},files,opened,'').lead,undefined)
})

const reviewCutoff='2026-12-15T10:00'
const reviewFile={name:'A12_registry.txt',observation:{
    kind:'observation',start:reviewCutoff+':00Z',source_scope:'East · on call'}}
const otherFile={...reviewFile,name:'B07_bookmark.txt'}
test('missing grants retain permission and cutoff, separate from the time a role changed',()=>{
    const full='Jules had no alternate write permission for claims at 14:00 [G7].'
    assert.deepEqual(readerAttributionChecks({finding:full}),[])
    const partial='Jules lost membership at 09:30 and had no other claims grant [G7].'
    const draft=Object.freeze({finding:full+' '+partial,unknown:'No remaining permissions [G7].'})
    const [check]=readerAttributionChecks(draft)
    assert.equal(check.phrase,'no other claims grant')
    assert.equal(check.start,draft.finding.indexOf(check.phrase))
    assert.match(check.prompt,/permission.*at what time/)
    assert.equal(readerAttributionChecks({detail:'Without any other read grant [G7].'}).length,1)
    assert.deepEqual(readerAttributionChecks({finding:'Lee had no alternative read grant for billing at cutoff [G7].'}),[])
    const records=['effective_grants','role-assignments'].map(name=>({file:{name}}))
    const prompts=readerScopePrompts(records)
    assert.equal(prompts.length,1)
    assert.match(prompts[0],/caller, resource, permission and cutoff/)
})

test('an attributed explanation can be compared only with its own opened citations',()=>{
    const scope={source:reviewFile.observation.source_scope}
    const calendar='Planned migration of inventory records. No change outcome supplied.'
    const grant='Lee lost the billing role at 09:15. No alternative read grant for billing at cutoff.'
    const draft={finding:'The transfer theory relies on a planned migration [A12]. Lee had no other billing grant [B07].'}
    const check=(file=otherFile,context={})=>{
        let opened=readerRemember(new Map(),readerRevision(reviewFile),{type:'text',content:calendar},0)
        opened=readerRemember(opened,readerRevision(file),{type:'text',content:grant},0)
        const sources=readerReferences([reviewFile,file],opened)
        return readerAttributionChecks(draft,{sources,opened,cutoff:reviewCutoff,scope,...context})
    }
    const [access,rationale]=check()
    assert.deepEqual(access.lines.map(m=>[m.ref,m.line]),[['B07',grant]])
    assert.deepEqual(rationale.lines.map(m=>[m.ref,m.line]),[['A12',calendar]])
    assert.equal(rationale.phrase,'theory relies on')
    assert.equal(readerAttributionChecks({finding:'The earlier explanation relied on an inventory.'}).length,1)
    for(const observation of [{source_scope:'Other caller'},{start:'2026-12-15T11:00:00Z'},{start:null}]) {
        assert.deepEqual(check({...otherFile,observation:{...reviewFile.observation,...observation}})[0].lines,[])
    }
    assert.deepEqual(check(otherFile,{opened:new Map()})[0].lines,[])
    assert.deepEqual(check(otherFile,{scope:{...scope,conflict:true}})[0].lines,[])
    draft.finding='Lee had no other billing grant [A12]. Separately, see [B07].'
    assert.deepEqual(check()[0].lines,[])
})

test('handoff wording separates observation, possible cause, identity and comparison frequency',()=>{
    const pairs=[
        ['Loss of access caused the omission.','Loss of access could explain the omission.',/access change/],
        ['All keys matched native Splunk twice.','The inventory ran twice. All keys matched native Splunk.',/inventory count/],
        ['The listing identifies the object.','The registry maps the app to X23. Only a title appears in the listing.',/registry mapping/],
        ['The entry is X23, a regional report.','X23 applies the local filter and uses a regional report.',/local filters/]
    ]
    for(const [claim,qualified,expected] of pairs) {
        const draft=Object.freeze({detail:qualified+' '+claim})
        assert.deepEqual(readerAttributionChecks({detail:qualified}),[])
        const check=readerAttributionChecks(draft).find(c=>expected.test(c.prompt))
        assert(check,claim)
        assert.equal(check.field,'detail')
        assert(check.start>qualified.length)
        assert.equal(draft.detail.slice(check.start,check.start+check.phrase.length),check.phrase)
    }
    for(const finding of ['This schedule explains the gap.','Access loss did not cause the omission.',
        'The audit explains the absence.','The number of repeated native checks is unknown.',
        'No destination access result was recorded.','The inventory lists billing / Invoices as X23.'])
        assert.deepEqual(readerAttributionChecks({finding}),[])
})

test('next steps distinguish prerequisites from known outcomes without assuming a source or completion',()=>{
    const next='Get the bound Sales revision. If needed, compare IDs with the job completion record [A12].'
    const checks=readerAttributionChecks({next})
    assert.deepEqual(checks.map(c=>c.phrase),['bound Sales revision','compare IDs with the job completion record'])
    for(const check of checks) {
        assert.equal(check.field,'next')
        assert.equal(check.start,next.indexOf(check.phrase))
    }
    for(const next of ['Recover the panel and identify which saved search was bound at cutoff.',
        'Get the bound search revision.','First seek a completion receipt, then compare identifiers if available.',
        'Compare IDs with the job completion record if one exists.','If available, compare against the completion event.',
        'Check whether the bound Sales revision was in effect.','Did the previous analyst use the entry?'])
        assert.deepEqual(readerAttributionChecks({next}),[],next)
})

test('an adjacent access denial can prompt a causal question without lending its citation',()=>{
    const scope={source:reviewFile.observation.source_scope}
    const opened=readerRemember(new Map(),readerRevision(reviewFile),{type:'text',content:'Denied access before lookup.'},0)
    const context={scope,opened,sources:readerReferences([reviewFile],opened),cutoff:reviewCutoff}
    const denial='Access denied [A12]. '
    const finding=denial+'This explains the inventory gap.'
    const [check]=readerAttributionChecks({finding},context)
    assert.equal(check.phrase,'explains the inventory gap')
    assert.equal(check.start,finding.indexOf(check.phrase))
    assert.deepEqual(check.lines,[])
    for(const text of ['This could explain the omission.','The export limit explains the omission.',
        'No rows returned. This explains the absence.','\nThis explains the absence.'])
        assert.deepEqual(readerAttributionChecks({finding:denial+text},context),[],text)
    assert.deepEqual(readerAttributionChecks({detail:denial,finding:'That explains the absence.'},context),[])
    assert.match(readerAttributionChecks({finding:'The dependencies are identical because filters are missing.'})[0].prompt,/cause/)
    assert.match(readerAttributionChecks({detail:'Migration was only scheduled.'})[0].prompt,/outcome/)
})

test('next checks distinguish presumed artifacts from conditional comparisons and alternatives',()=>{
    for(const [text,prompt] of [
        ['Determine when the source changed',/earlier state/],
        ['Compare an archived dashboard definition',/historical evidence/],
        ['Obtain the dated migration audit',/historical evidence/],
        ['Copy the link from the catalog',/URL/],
        ['Check ID53 revision 11',/component/]
    ]) {
        const next='Check scope. '+text+'.'
        const [review]=readerAttributionChecks({next})
        assert.match(review.prompt,prompt)
        assert.equal(next.slice(review.start,review.start+review.phrase.length),text)
        assert.deepEqual(readerAttributionChecks({next:'If available, '+text+'.'}),[])
        assert.deepEqual(readerAttributionChecks({next:text+' if recovered.'}),[])
        assert.deepEqual(readerAttributionChecks({detail:text}),[])
    }
    for(const next of ['Compare the earlier definition or documented behavior.',
        'Establish whether a change occurred.','Look for the historical audit before comparing.',
        'Identify the panel revision and read its effective search.'])
        assert.deepEqual(readerAttributionChecks({next}),[])
})

test('only opened evidence cited in the same sentence can illustrate a wording prompt',()=>{
    const scope={source:reviewFile.observation.source_scope}
    const line='X23 applies a local gate. Bound to a regional report.'
    const task='Task 65 accepted. No completion field.'
    const draft={finding:'The entry is X23, a regional report [A12].',
        next:'Compare task 65 with the completion record [B07].'}
    const check=(file=otherFile,extra={})=>{
        const a=readerRemember(new Map(),readerRevision(reviewFile),{type:'text',content:line},0)
        const opened=readerRemember(a,readerRevision(file),{type:'text',content:task},0)
        const sources=readerReferences([reviewFile,file],opened)
        return readerAttributionChecks(draft,{scope,opened,sources,cutoff:reviewCutoff,...extra})
            .map(c=>c.lines.map(m=>[m.ref,m.line]))
    }
    assert.deepEqual(check(),[[['A12',line]],[['B07',task]]])
    assert.deepEqual(check(otherFile,{scope:{...scope,conflict:true}}),[[],[]])
    assert.deepEqual(check(otherFile,{opened:new Map()}),[[],[]])
    for(const changes of [{source_scope:'unrelated'},{start:'2026-12-15T10:01:00Z'},{start:null}])
        assert.deepEqual(check({...otherFile,observation:{...otherFile.observation,...changes}})[1],[])
    draft.next='Compare task 65 with the completion record. A separate request was accepted [B07].'
    assert.deepEqual(check()[1],[])
})

test('selection connects a marked claim to the current opened sources without making a decision',()=>{
    const file={name:'K18_archive_policy.txt',observation:reviewFile.observation}
    const source={...reviewFile,name:'S10_inventory_start.txt'}
    const files=[source,reviewFile,file]
    const {questions,more}=readerQuestions(files)
    const opened=readerRemember(new Map(),readerRevision(source),
        {type:'text',content:'Archive retention expired.'},0)
    const key=readerProgress(questions,opened,reviewCutoff).items.find(i=>i.q.id==='pages').assessment.key
    const draft={next:'Archive retention expired?',cutoff:reviewCutoff}
    const check=(value,changes={},text='')=>{
        const {items}=readerProgress(questions,opened,reviewCutoff,{pages:{key,value}})
        return readerClaimCheck({name:file.name,text},more,opened,reviewCutoff,
            readerReferences(files,opened),items,{...draft,...changes})
    }
    const gap=check('gap')
    assert.equal(gap.context.refs,'[S10]')
    assert.equal(gap.context.next,draft.next)
    assert.match(gap.context.purpose,/archive/)
    assert.match(gap.context.question,/Gap.*last page/)
    assert.equal(gap.review.matches[0].ref,'S10')
    assert.equal(gap.review.defer,false)
    assert.equal(gap.selected,file)
    assert.match(check('disputed').context.question,/Disputed/)
    assert.match(check('supported').context.question,/challenge/)
    assert.equal(check('').context.question,'')
    assert.equal(check('',{invalidated:true}).context.next,'')
    assert.equal(check('',{cutoff:''}).context.next,'')
    assert.equal(check('',{next:'Who holds editor access?'}).context.next,'')
    assert.equal(check('',{},'Who holds editor access?').review.matches.length,0)
    assert.equal(opened.size,1)
})
function reviewCase({file=reviewFile,mark='',gaps=0,claim='Does the cobalt bookmark work?'}={}) {
    const opened=readerRemember(new Map(),readerRevision(file),
        {type:'text',content:'The cobalt bookmark does NOT work.'},gaps)
    const sources=readerReferences([file,otherFile],opened)
    const items=mark?[{q:{id:'location',files:[file]},assessment:{value:mark}}]:[]
    const result=readerClaimCheck({text:claim,name:otherFile.name},[otherFile],opened,reviewCutoff,sources,items)
    const handoff=readerInquiry(items,[otherFile],opened,{next:claim},reviewCutoff,sources)
    assert.deepEqual(result.review,handoff.review)
    assert.deepEqual(result.lead,handoff.lead)
    return result
}

test('both claim surfaces show contrary text before another filename and preserve the manual choice',()=>{
    const {lead,review,selected}=reviewCase()
    assert.equal(lead,undefined)
    assert.equal(selected,otherFile)
    assert.equal(review.defer,true)
    assert.equal(review.matches[0].line,'The cobalt bookmark does NOT work.')
    assert.equal(review.matches[0].ref,'A12')
    assert.equal(review.matches[0].scope,'East · on call')
    assert.equal(review.matches[0].warning,'At cutoff')
})

test('limited, partial, disputed and mistimed hits keep the optional next check',()=>{
    for(const change of [{mark:'gap'},{mark:'disputed'},{gaps:1},{claim:'Does the cobalt bookmark work remotely?'},
        {file:{name:'A13_training.txt',observation:reviewFile.observation}},
        {file:{name:'A15.txt',workspace_label:'East'}},
        ...['09:59','10:01'].map(t=>({file:{...reviewFile,observation:{...reviewFile.observation,start:'2026-12-15T'+t+':00Z'}}}))]){
        const {lead,review}=reviewCase(change)
        assert.equal(lead.file,otherFile)
        assert.equal(review.matches.length,1)
        assert(!('mark' in review.matches[0]))
        assert.equal(review.defer,false)
    }
    assert.equal(reviewCase({claim:'What bookmark?'}).review.matches.length,0)
})

test('old revisions and other runs cannot supply excerpts, even for an exact identifier',()=>{
    const key=readerRevision(reviewFile)
    const opened=readerRemember(new Map(),key,{type:'text',content:'index=alpha_prod v2.5 detected'},0)
    const match=(files,query)=>readerOpenedCheck(query,readerReferences(files,opened),opened,reviewCutoff)
    for(const files of [[otherFile],[{...reviewFile,modified:13}],[{...reviewFile,workspace_label:'West'}]])
        assert.equal(match(files,'index=alpha_prod v2.5').matches.length,0)
    assert.equal(match([reviewFile],'index=alpha_prod v2.5').defer,true)
    assert.equal(match([reviewFile],'index=alpha_prod').defer,false)
    assert.equal(match([reviewFile],'index=alpha v2.6').matches.length,0)
})

test('never combine separate lines to claim a full match or repeat every candidate',()=>{
    let opened=new Map()
    const files=['A','B','C'].map(id=>({...reviewFile,name:id+'02.txt'}))
    for(const f of files) opened=readerRemember(opened,readerRevision(f),{type:'text',content:'blue server\nport 9022'},0)
    const result=readerOpenedCheck('blue server port 9022',readerReferences(files,opened),opened,reviewCutoff)
    assert.equal(result.matches.length,2)
    assert.equal(result.defer,false)
})

test('only displayed brief text and displayed grouped summaries enter the excerpt cache',()=>{
    const json={type:'json',evidence_brief:[{text:'Visible brief'}],content:{ai_summary:'Summary',private:'Hidden'}}
    const lines=(body,grouped)=>readerRemember(new Map(),'a',body,0,grouped).get('a').lines
    assert.deepEqual(lines(json,false),['Visible brief'])
    assert.deepEqual(lines(json,true),['Visible brief','Summary'])
    assert.deepEqual(lines({...json,content:[]},false),[])
    assert.deepEqual(lines({...json,content:{}},false),[])
    assert.deepEqual(lines({type:'image',content:'hidden'},true),[])
})

test('cache evicts excerpts without dropping inspected status, omits oversized and truncated lines',()=>{
    let cache=new Map()
    for(let n=0;n<33;n++) cache=readerRemember(cache,n,{type:'text',content:'line\n'.repeat(100)},1)
    assert.deepEqual(cache.get(0),{gaps:1})
    assert.equal(cache.get(1).lines.length,64)
    const content='x'.repeat(8188)+'\npartial quote\n'
    const current=readerRemember(cache,1,{type:'text',content},0)
    assert.deepEqual(current.get(1),{gaps:0,lines:[]})
    assert.equal(cache.get(1).lines.length,64)
})

test('a reassigned citation cannot supply a previous next check for the selected file',()=>{
    const original={name:'before.txt'}
    const replacement={name:'after.txt'}
    const file={name:'X2_bookmark.txt'}
    const draft={decision:'Hold',finding:'Look again [F1]',next:'Which bookmark failed? [F1]'}
    const prior=readerReferences([original],new Map([[readerRevision(original),{gaps:0}]]))
    draft.bindings=readerHandoff(draft,prior,'').pins
    const opened=readerRemember(new Map(),readerRevision(replacement),
        {type:'text',content:'The new bookmark failed.'},0)
    const current=readerReferences([replacement,file],opened)
    const selection=text=>readerClaimCheck({name:file.name,text},[file],opened,'',current,[],draft)
    const pending=selection('')
    assert.equal(pending.selected,file)
    assert.equal(pending.context.next,'')
    assert.equal(pending.review,undefined)
    assert.equal(readerHandoff(draft,current,'').changed,true)
    assert.equal(selection('Which bookmark failed?').review.matches[0].file,replacement)
    assert.equal(opened.size,1)
})

test('provisional positions remain cited and never relax full handoff rules',()=>{
    const files=[{name:'A01_card'},{name:'A02_card'}]
    const opened=new Map([[readerRevision(files[0]),{gaps:1}]])
    const sources=readerReferences(files,opened)
    const draft={decision:'Hold',finding:'A shell was recorded [A01].',unknown:'Inspection count unknown [A01].'}
    const check=patch=>readerProvisional({...draft,...patch},sources,'')
    const position=check({detail:'Full handoff only [A02]'})
    assert.equal(position.text,'Hold — A shell was recorded [A01].\nStill unknown — Inspection count unknown [A01].')
    assert.equal(position.saved,false)
    for(const patch of [{finding:'No source.'},{finding:'[A01]'},{unknown:'Missing citation.'},
        {decision:''},{next:'Unknown [A02].'},{unknown:'Unsupported [A02].'},{invalidated:true}]){
        assert.equal(check(patch).text,'')
    }
    assert.equal(readerHandoff({...draft,provisional:position.signature},sources,'').text,'')
})
test('provisional findings survive more reads while stale pins and scope require review',()=>{
    const a={name:'V01_card',modified:1},b={name:'V02_card'}
    const refs=(...files)=>readerReferences(files,new Map(files.map(f=>[readerRevision(f),{gaps:0}])))
    const draft={cutoff:'2026-12-21T12:00',decision:'Use',finding:'Confirmed [V01].'}
    const first=readerProvisional(draft,refs(a),draft.cutoff)
    Object.assign(draft,{bindings:first.pins,provisional:first.signature})
    const position=(sources,cutoff=draft.cutoff)=>readerProvisional(draft,sources,cutoff)
    assert.equal(position(refs(a)).saved,true)
    assert.equal(position(refs(a)).recheck,false)
    assert.equal(position(refs(a,b)).recheck,true)
    assert.equal(position(refs(a,b)).text,first.text)
    assert.equal(position(refs(a),'').saved,false)
    assert.equal(position(refs({...a,modified:2})).saved,false)
    assert.equal(position(refs(b)).saved,false)
})

test('both claim checks and marked gaps use the current observation, never catalog order or the historical baseline',()=>{
    const file=(name,source_scope)=>({name,workspace_label:'Shared',observation:{kind:'observation',source_scope},
        get content(){throw Error('No speculative read')}})
    const local='West · snapshot · operator'
    const main=[file('view_read.txt',local),file('prior_views.txt','West · baseline · operator'),file('inventory_comparison.txt',local)]
    const catalog=file('native_catalog.txt',local)
    const foreign=file('other_catalog.txt','East · snapshot · operator')
    const other=[foreign,file('guest_catalog.txt','West · snapshot · guest'),
        Object.assign(file('elsewhere_catalog.txt',local),{workspace_label:'Other'}), {name:'West_operator_catalog.txt'}]
    const {questions}=readerQuestions(main)
    const items=questions.map(q=>({q,assessment:{value:'gap'}}))
    const next='Check the catalog for a replacement'
    const opened=new Map()
    const draft={next}
    for(const more of [[...other,catalog],[catalog,...other]]) {
        for(const ask of [draft,{}]) {
            const {lead}=readerInquiry(items,more,opened,ask,'')
            assert.equal(lead.file,catalog)
            assert.match(lead.hint,/Same source scope.*functional replacement/)
        }
        const selected=readerClaimCheck({name:foreign.name,text:next},more,opened,'',new Map(),items,draft)
        assert.equal(selected.selected,foreign)
        assert.equal(selected.lead.file,catalog)
        assert.equal(selected.context.next,'')
        assert.match(selected.context.purpose,/Different scope.*functional replacement/)
    }
    const miss=readerInquiry(items,other,opened,draft,'')
    assert.equal(miss.lead,undefined)
    assert.equal(miss.outside,true)
    assert.equal(opened.size,0)
})

test('a manually inspected unrelated source cannot settle a claim or change the reference scope',()=>{
    const local={...reviewFile,name:'D02_view_response.txt'}
    const other={...reviewFile,name:'T09_catalog.txt',observation:{...reviewFile.observation,source_scope:'West · on call'}}
    const bookmark={...reviewFile,name:'B03_bookmark.txt'}
    const items=[{q:{id:'location',files:[local]}}]
    const opened=readerRemember(new Map(),readerRevision(other),{type:'text',content:'The cobalt bookmark works.'},0)
    const sources=readerReferences([local,other,bookmark],opened)
    const result=readerInquiry(items,[other,bookmark],opened,{next:'cobalt bookmark works'},reviewCutoff,sources)
    assert.deepEqual(result.review,{matches:[],defer:false})
    assert.equal(result.lead.file,bookmark)
    assert.equal(sources.get('T09').file,other)
})

test('ambiguous scope, invalid metadata and late collections remain manual choices',()=>{
    const local={...reviewFile,name:'B03_bookmark.txt'}
    const next='Check bookmark'
    const wrong={...local,observation:{...local.observation,source_scope:'Other'}}
    const late={...local,observation:{...local.observation,end:'2026-12-15T10:05:00Z'}}
    const unknown={...local,observation:{...local.observation,start:'invalid'}}
    for(const [core,candidate,reason] of [
        [[reviewFile,reviewFile,wrong],local,/Conflicting/],
        [[reviewFile],late,/Cannot isolate/],
        [[reviewFile],unknown,/Scope unverified/],
        [[{name:'panel.txt',workspace_label:local.observation.source_scope}],local,/Scope unverified/]
    ]) {
        const items=[{q:{id:'location',files:core}}]
        const selected=readerClaimCheck({name:candidate.name,text:next},[candidate],new Map(),reviewCutoff,new Map(),items)
        assert.equal(selected.selected,candidate)
        assert.match(selected.context.purpose,reason)
        assert.equal(selected.lead,undefined)
    }
})

test('handoff prompts separate repeat counts and path tests without inferring results',()=>{
    const file=name=>({file:{name,get content(){throw Error('No speculative read')}}})
    const inventory=file('Service_inventory-delta.txt'),link=file('archive_link_check.csv')
    assert.deepEqual(readerScopePrompts([]),[])
    assert.deepEqual(readerScopePrompts([file('inventory.csv'),file('views.json')]),[])
    const both=readerScopePrompts([link,inventory,file('Bookmarks.json')])
    assert.equal(both.length,2)
    assert.match(both[0],/Which check was repeated/)
    assert.match(both[1],/Which path was tested/)
    assert.deepEqual(readerScopePrompts([link]),[both[1]])
    assert.deepEqual(readerScopePrompts([inventory]),[both[0]])
})
