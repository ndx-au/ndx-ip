// SPDX-License-Identifier: Apache-2.0
import {date, esc, expires} from './ui.js'
import {practice, showHelp, welcome} from './learn.js'
import {create, join, overview} from './profile.js'

const main=document.querySelector('#main')
const notice=document.querySelector('#notice')
const progress=document.querySelector('#progress')
const api='/api/setup/v1/'
let state, csrf, page='home', stage='idle', busy=false, expired=false
let draft={}, draftKey, revision=0, checked=0, deferred=false
const wizardPages=['create','devices','review']
const practiceActions=['practice','advance','reset']

function error(message){
    notice.replaceChildren()
    if (!message) return
    const close=document.createElement('button')
    close.textContent='×'
    close.className='plain'
    close.ariaLabel='Dismiss'
    close.onclick=()=>error()
    notice.append(document.createTextNode(message),close)
}

function render(focus=true){
    if(expired) return
    deferred=false
    const p=state.profile
    if(page==='home') main.innerHTML=welcome(p,draft.step)
    else if(page==='practice') main.innerHTML=practice(stage)
    else if(wizardPages.includes(page)) main.innerHTML=create(page,draft)
    else if(page==='join') main.innerHTML=join()
    else main.innerHTML=overview(page,state,checked)
    if(focus){
        main.focus({preventScroll:true})
        window.scrollTo(0,0)
    }
}

async function request(path,body,freshLogin=false){
    const init={headers:{'X-Setup-CSRF':csrf || ''}}
    if(body!==undefined) {
        init.method='POST'
        init.headers['Content-Type']='application/json'
        init.body=JSON.stringify(body)
    }
    const response=await fetch(api+path,init)
    if(!response.ok){
        const message=await response.text()
        if(response.status===401) {
            if(!freshLogin) disconnect('Session ended','Your session expired or the wizard restarted. Get a new one-time link.')
            else disconnect('Session unavailable','The link was accepted, but the browser could not keep the session. Allow site cookies and storage, then get a new link.')
        }
        throw Error(message)
    }
    return response
}
function disconnect(title,message){
    expired=true
    csrf=null
    try { sessionStorage.removeItem('ndx.csrf') } catch {}
    document.querySelector('dialog').close()
    main.innerHTML=`<div class="sheet card wrap"><h1>${esc(title)}</h1><p>${esc(message)}</p>
        <p>On the computer running <code>ndx-setup</code>, find the private link in the terminal that started it. Open the entire link, including the part after <code>#</code>. Keep it private.</p>
        <p>Each link works once for ten minutes. Return to your original tab if you already signed in. Restart the wizard with the same profile for a new link.</p>
        <details><summary>Connecting from a different computer?</summary>
        <p>For SSH access, replace HOST with the setup computer and PORT with the port in its printed link. Run this on your workstation and leave it open.</p>
        <code>ssh -N -L 127.0.0.1:PORT:127.0.0.1:PORT HOST</code>
        <p>Then open the full printed link. If your administrator provides a private HTTPS address, request its complete sign-in link instead of using the bare address.</p></details></div>`
    main.focus()
}
async function refresh(){
    const previous=state.profile, service=state.runtime, start=revision
    const next=await (await request('state')).json()
    if(busy || start!==revision) return
    state=next
    const p=next.profile
    if(p.phase!==previous.phase || p.generation!==previous.generation) {
        checked=0
        if(!['practice','home'].includes(page))page=p.phase==='empty'?'home':'open'
        render()
    } else if(page==='open' && (deferred || p.pending!==previous.pending ||
            p.message!==previous.message || p.listenerReady!==previous.listenerReady ||
            next.runtime.message!==service.message || next.runtime.installed!==service.installed ||
            next.runtime.staged!==service.staged)){
        // Retry on the first poll after focus leaves the form, even if the
        // response is now identical to the last one.
        deferred=!!main.querySelector('form:focus-within')
        if(!deferred) render(false)
    }
    // Remaining time changes even when the profile is unchanged. Keep typed
    // verification codes and confirmation checkboxes intact while updating it.
    if(page==='open') {
        const seen=main.querySelector('#last-seen')
        if(seen) seen.textContent=p.lastSeen?date(p.lastSeen):'None observed'
        const invite=main.querySelector('#invite-validity')
        if(invite) invite.textContent=expires(p.inviteExpires)
        const bundle=main.querySelector('#bundle-validity')
        if(bundle) {
            bundle.textContent=expires(p.expires)
            main.querySelector('#bundle-expired').hidden=p.expires*1000>Date.now()
        }
    }
}

async function mutate(name,body={}){
    if(busy || expired) return
    error()
    busy=true
    revision++
    main.inert=true
    progress.textContent='Working…'
    try {
        const result=await (await request('action/'+name,body)).json()
        if(practiceActions.includes(name)) {
            stage=result
        } else {
            state=result
            checked=['install','check','test','restart'].includes(name)? Math.floor(Date.now()/1000) : 0
            if(name==='create') {
                draft={}
                sessionStorage.removeItem(draftKey)
            }
            page=state.profile.phase==='empty'?'home':'open'
        }
        main.inert=false
        render()
    } catch(e){
        if(!expired)error(e.message)
        if(['install','check','test','restart','stop'].includes(name)){
            checked=0
            try {
                state=await (await request('state')).json()
                page='open'
                render(false)
            } catch {}
        }
    } finally {
        main.inert=false
        busy=false
        progress.textContent=''
    }
}

document.addEventListener('click',async event=>{
    const btn=event.target.closest('button')
    if(!btn)return
    const {help,go,action}=btn.dataset
    if(help) return showHelp(help)
    if(!state || busy || expired) return
    if(action) return mutate(action)
    if(btn.id==='copy-dir'){
        const field=main.querySelector('#recovery-dir')
        const result=main.querySelector('#copy-result')
        try {
            await navigator.clipboard.writeText(field.value)
            result.textContent='Path copied.'
        } catch {
            field.focus()
            field.select()
            result.textContent='Path selected. Use Ctrl+C, Command+C or your device’s Copy command.'
        }
        return
    }
    if(btn.id==='copy'){
        const invite=main.querySelector('#invite')
        try {
            await navigator.clipboard.writeText(invite.value)
            btn.textContent='Copied'
        } catch {
            invite.focus()
            invite.select()
            error('Copy the selected invitation using your keyboard.')
        }
    }
    if(go){
        error()
        if(page==='practice' && go!=='practice') await mutate('reset')
        page=go==='create' && page==='home' && draft.step ? draft.step : go
        render()
    }
})
main.addEventListener('change',event=>{
    if(event.target.name==='goal') main.querySelector('#remote').hidden=event.target.value!=='remote'
})
main.addEventListener('submit',event=>{
    event.preventDefault()
    if(busy)return
    const form=event.target
    const data=Object.fromEntries(new FormData(form))
    if(data.confirm) data.confirm=true
    if(form.dataset.step){
        Object.assign(draft,data,{step:form.dataset.step})
        sessionStorage.setItem(draftKey,JSON.stringify(draft))
        page=form.dataset.step
        render()
    } else {
        const name=form.dataset.action
        if(name==='invite') data.port=Number(data.port)
        if(name==='create') Object.assign(data,{name:draft.name,site:draft.site,device:draft.device})
        mutate(name,data)
    }
})

// Use a fetch stream to keep the CSRF token out of URLs. SSE frames contain
// only short, non-secret practice stage names.
async function stream(){
    while(!expired) {
        try {
            const response=await request('events')
            const reader=response.body.pipeThrough(new TextDecoderStream()).getReader()
            let buffer=''
            for(;;){
                const {done,value}=await reader.read()
                if(done)break
                buffer+=value
                const frames=buffer.split('\n\n')
                buffer=frames.pop()
                for(const frame of frames){
                    const next=frame.slice(6)
                    if(next!==stage) {
                        stage=next
                        if(page==='practice' && !busy)render()
                    }
                }
            }
        } catch {
            if(!expired && page==='practice')error('Practice progress interrupted. Reconnecting…')
        }
        if(!expired) await new Promise(resolve=>setTimeout(resolve,1500))
    }
}

async function init(){
    const fragment=location.hash.slice(1)
    history.replaceState(null,'','/')
    try{
        if(fragment) {
            const res=await fetch(api+'session',{method:'POST',body:fragment})
            if(res.status===401) return disconnect('Link no longer valid','The link was used, has expired or is incomplete.')
            if(!res.ok) return disconnect('Sign-in failed','Check the setup address and make sure your remote connection is configured correctly.')
            csrf=await res.json()
        }
        try {
            if(fragment) sessionStorage.setItem('ndx.csrf',csrf)
            else csrf=sessionStorage.getItem('ndx.csrf')
        } catch {
            return disconnect('Browser storage unavailable','Allow site storage for this wizard, then sign in again.')
        }
        if(!csrf) return disconnect('Open your one-time link','This address is missing the private sign-in link.')
        state=await (await request('state',undefined,!!fragment)).json()
        draftKey='ndx.draft.'+state.dir
        draft=JSON.parse(sessionStorage.getItem(draftKey)||'{}')
        render(false)
        stream()
        const poll=async()=>{
            if(expired)return
            if(!busy && page!=='practice'){
                try {await refresh()} catch(e){ if(!expired) error('Could not refresh local state. Check that ndx-setup is running.') }
            }
            setTimeout(poll,2500)
        }
        setTimeout(poll,2500)
    }catch{
        if(!expired) disconnect('Could not open setup','Check that the wizard is running and your connection is available.')
    }
}
init()
