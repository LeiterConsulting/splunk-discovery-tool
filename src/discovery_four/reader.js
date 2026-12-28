// Directory hints only. Never accept source text, a verdict, or a list of required IDs.
// Match words from report kinds, retaining original order within each question.
const readerTopics = [
    ['observations', 'What did Discovery measure?', 'Check the recorded scope, collection limits and original fields.',
        /\b(intelligence blueprint|detailed discovery|discovery export|discovered inventory|index freshness|discovery findings)\b/],
    ['pages', 'Did collection reach the last page?', 'Match the run and cursor before combining pages. A gap leaves missing rows unresolved.',
        /\b(inventory|pagination|collection|page|cursor)\b.*\b(start|continuation|resume|checkpoint|end)\b|\b(collection status|coverage report|search receipt)\b/],
    ['inventory', 'What changed in the inventory?', 'Compare the same caller and scope. A missing entry alone cannot prove removal.',
        /\b(inventory comparison|prior views|prior inventory|inventory delta|report comparison|previous inventory)\b/],
    ['identity', 'Which object was active?', 'Follow the original ID through the cutoff. Titles can be reused.',
        /\b(object history|object lifecycle|audit history|current identity|custodian response|object registry|registry record|lifecycle history)\b/],
    ['access', 'What could the caller see?', 'Check the principal, grant and effective time. Limited visibility leaves content unverified.',
        /\b(effective grants|effective permissions|access history|role assignments|object permissions|access control|grant history)\b/],
    ['location', 'What happened at the original path?', 'A path response and file history answer different questions. Neither establishes a replacement.',
        /\b(view read|file history|path history|file audit|view response|endpoint response)\b/],
    ['definition', 'What does the calculation include?', 'Match the panel to its bound search, version and time. Check filters in both layers.',
        /\b(panel|search definition|saved search|dashboard definition|linked search|spl definition|search pipeline)\b/],
    ['context', 'How was it interpreted?', 'Check each interpretation against the source findings.',
        /\b(ai summary|executive summary|insights brief|summary infographic|data classification)\b/],
    ['actions', 'What should we do next?', 'Check prerequisites and who owns the next step.',
        /\b(runbook|developer handoff|recommendations|suggested use cases|persona playbooks|implementation guide|mcp capabilities)\b/]
]
function readerQuestions(files) {
    const groups=new Map()
    const more=[]
    for(const file of files) {
        const words=file.name.toLowerCase().replace(/[^a-z0-9]+/g,' ')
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
    return JSON.stringify([file.name,file.modified_at??file.modified,file.size_bytes??file.size])
}
if (typeof module !== 'undefined') module.exports = {readerQuestions,readerRevision,readerBundle}
