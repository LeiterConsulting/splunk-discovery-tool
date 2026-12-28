const {test}=require('node:test')
const assert=require('node:assert/strict')
const {readerQuestions,readerRevision,readerBundle}=require('../src/discovery_four/reader.js')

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

test('a new catalog revision invalidates read markers and private paths never enter the key',()=>{
    const entry={name:'file.txt',size_bytes:0,modified_at:'yesterday',path:'/private'}
    assert.equal(readerRevision(entry),readerRevision({name:'file.txt',size:0,modified:'yesterday'}))
    for(const change of [{size_bytes:1},{modified_at:'today'},{name:'other.txt'}])
        assert.notEqual(readerRevision(entry),readerRevision({...entry,...change}))
})
