// The briefing composer delegates to the same streaming Chat as every other screen.
function Prompt({name,ask,busy=false}) {
    const [value,write]=useState('')
    return <form className="d4-prompt" onSubmit={e=>{
        e.preventDefault()
        if(!busy && ask(value.trim())!==false) write('')
    }}>
        <I n="chat"/>
        <input aria-label="Ask about this index" placeholder={'Ask about '+name+'…'} maxLength={1600}
            value={value} onChange={e=>write(e.target.value)}/>
        <small>2 saved reports</small>
        <button disabled={busy} aria-label="Ask Chat"><I n="arrow"/></button>
    </form>
}
