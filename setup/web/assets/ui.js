// SPDX-License-Identifier: Apache-2.0
// All network, runtime and user strings go through esc before HTML interpolation.
export const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({
    '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'
})[c])

const icons = {
    arrow: 'M5 12h14m-7-7 7 7-7 7',
    shield: 'M12 2 3 6v6c0 5 5 8 9 10 4-2 9-5 9-10V6z M8 12l3 3 5-6',
    reader: 'M4 17V5h16v12M2 17h20l-2 3H4z M10 11h4',
    server: 'M3 4h18v7H3zM3 14h18v6H3zM6 7.5h2M6 17h2',
}
export const icon = name => `<svg viewBox="0 0 24 24" aria-hidden="true" stroke="currentColor" stroke-width="1.8" fill="none" stroke-linejoin="round" stroke-linecap="round"><path d="${icons[name]}"/></svg>`
export const go = (target,text,cls='primary') => `<button type="button" class="${cls}" data-go="${target}">${text}</button>`
export const action = (name,text,cls='primary') => `<button type="button" class="${cls}" data-action="${name}">${text}</button>`
export const term = (key, text=key) => `<button type="button" class="plain" data-help="${key}">${text}</button>`
export const tip = text => `<div class="tip">${text}</div>`
export const warning = text => `<div class="warning">${text}</div>`
export const submit = label => `<button class="primary" type="submit">${label} ${icon('arrow')}</button>`
export const confirm = label => `<label class="check"><input name="confirm" type="checkbox" required>${label}</label>`
export const summary = rows => `<dl>${rows.map(([k,v,id])=>`<div><dt>${k}</dt><dd${id?` id="${id}"`:""}>${esc(v || '—')}</dd></div>`).join('')}</dl>`
export const date = t => t ? new Date(t*1000).toLocaleString([], {dateStyle:'medium',timeStyle:'long'}) : 'Unknown'
export const expires = t => {
    const mins = Math.ceil((t*1000-Date.now())/60000)
    const remaining = mins>0 ? (mins>=60 ? Math.floor(mins/60)+' h ' : '')+mins%60+' min left' : 'expired'
    return `${date(t)} · ${remaining}`
}
export function sheet(title, body, label, back='home') {
    return `<div class="wrap"><div class="top">${go(back,'← '+(back==='home'?'Home':'Back'),'plain')}
      <span class="badge mint">${label}</span></div><section class="sheet card"><h1>${title}</h1>${body}</section></div>`
}
export function topology(reader,provider,link,active) {
    return `<div class="diagram" role="group" aria-label="Inspect the network">
        <button type="button" data-help="Reader">${icon('reader')}${esc(reader)}</button>
        <button type="button" class="edge plain ${active?'':'off'}" data-help="${active?'Grant':'Revocation'}">${link}</button>
        <button type="button" data-help="Provider">${icon('server')}${esc(provider)}</button>
    </div>`
}
