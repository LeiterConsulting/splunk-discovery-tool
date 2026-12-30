// Offline tests for the index briefing and the finding used in a shift handoff.
const {test}=require('node:test')
const assert=require('node:assert/strict')
const {coverageNote,describeIndex,windowRelation}=require('../src/discovery_four/evidence.js')

test('coverage reports names exclusive to each run even when their totals match',()=>{
    const note=(a,b,n)=>coverageNote([{num:a},{num:b}],n)
    assert.equal(note(62,62,62),'Both runs checked the same indexes.')
    assert.equal(note(62,169,62),'107 indexes checked only in the later run.')
    assert.equal(note(63,62,62),'1 index checked only in the earlier run.')
    assert.equal(note(62,62,60),'2 indexes checked only in the earlier run · 2 indexes checked only in the later run.')
})

test('unknown event counts identify the affected run and make no outage claim',()=>{
    for(const [v,reason] of [[[851,null],/later report/],[[null,0],/earlier report/],[[null,null],/Neither report/]]) {
        const [title,detail]=describeIndex({v,shared:true,delta:null})
        assert.equal(title,'Count change unknown')
        assert.match(detail,reason)
        assert.match(detail,/cannot establish zero events or an outage/)
    }
})

test('zero, absent checks and metric points remain distinct',()=>{
    assert.equal(describeIndex({v:[1,0],shared:true,delta:-1})[0],'1 fewer event')
    assert.equal(describeIndex({v:[0,2],shared:true,delta:2})[0],'2 more events')
    assert.equal(describeIndex({v:[0,0],shared:true,delta:0})[0],'Same recorded count')
    const missing={v:[null,7],shared:false,delta:null}
    assert.equal(describeIndex(missing)[0],'Coverage differs')
    assert.equal(describeIndex({...missing,points:[0,null]})[0],'Separate metric check')
})

test('missing search times on either side preclude an overlap or gap claim',()=>{
    for(const pair of [[null,[0,86400]],[[0,86400],null],[null,null]]) {
        assert.equal(windowRelation(pair.map(window=>({window}))),'Exact search times unavailable')
    }
    assert.equal(windowRelation([{window:[0,86400]},{window:[86400,172800]}]),'Adjacent windows')
})
