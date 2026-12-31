// SPDX-License-Identifier: Apache-2.0
import {esc, go, sheet, action, icon, topology, term, tip, warning} from './ui.js'

const glossary = {
    'Authority':'The owner controls admission and signs each network update. In this setup the owner generates and retains copies of device credentials.',
    'Bundle':'A signed snapshot of membership and permissions. Both devices verify each update in order. Each snapshot lasts at most 24 hours.',
    'Capability':'A specific right to perform an action. A grant can allow reading inventory without giving access to other services.',
    'Device identity':'A persistent identifier for one enrolled device. Compare identities with your peer to check which device you are authorising.',
    'Directory':'A server that distributes current signed network information. Mode 0 works without one.',
    'Enrolment':'The owner registers a device with an identity and credentials. Permission to read a service is granted separately.',
    'Generation':'The sequence number of a signed update. Older updates cannot replace a newer verified generation.',
    'Grant':'Permission for a named reader to use a specific service on a provider. The reverse direction needs its own permission.',
    'Identity check':'Compare the code on the two trusted screens directly or over a separate trusted channel. If they differ, cancel the invitation.',
    'Inventory':'An example read-only service. It lets you verify an encrypted request without exposing real files.',
    'IPv6':'A network addressing system. Each enrolled device receives a private address on the overlay.',
    'Mode 0':'Devices receive signed bundles directly. Open both wizards to renew before expiry. There is no unattended renewal.',
    'Mode 1':'A single directory server manages online distribution. This wizard explains the model but only provisions Mode 0.',
    'Mode 2':'A group of directory servers keeps distribution available during failures. Provisioning this model is a future feature.',
    'Overlay':'A private network built on existing connections. In this wizard both devices need direct local network access.',
    'Provider':'The device offering a service. In this setup the network owner provides a read-only inventory example.',
    'Reader':'The device authorised to request inventory. Joining as a reader does not grant permission to manage the network.',
    'Recovery':'Two of three independently held share and key pairs can restore the root authority. Keep a separate backup of current operating state.',
    'Revocation':'A signed removal of a device and its grants. A disconnected device learns about removal only once it receives the update.',
    'Site':'A group of devices with a shared location label and private IPv6 subnet. Both devices in this setup belong to the same site.',
    'Trust pin':'A record of the network identity and most recent accepted update. Never reset it to bypass a failed verification.',
    'WireGuard':'The encrypted tunnel that carries messages between enrolled devices. NDX-IP adds service permissions and identity checks.',
}
const dialog = document.querySelector('dialog')
const help = document.querySelector('#help')
export function showHelp(key){
    if (key==='learn') {
        help.innerHTML = `<h2 id="help-title">Learning centre</h2><div class="stack">
        <h3>How two devices connect</h3>
        ${topology('Reader','Provider','Read inventory',true)}
        <p>Select a device or the arrow to learn its role. The owner signs a ${term('Bundle','bundle')} with the identities and one directional ${term('Grant','grant')}. The reader can then request the provider’s sample inventory.</p>
        <h3>Try the command line</h3>
        <p>Run an isolated exercise with <code>ndxctl demo --pipes</code>. To see how a real network is provisioned, follow these examples in a separate, private directory.</p>
        <details><summary>Example provisioning commands</summary><code>ndxctl init --recovery
ndxctl enroll default provider
ndxctl enroll default reader
ndxctl grant reader provider
ndxctl bundle build</code><p>These commands create private files. Keep them separate from this wizard’s profile.</p></details>
        <h3>When something goes wrong</h3>
        <p>Check both devices are on the same LAN, compare clocks and open both wizards. Check whether a signed update is pending. A ${term('Trust pin','trust pin')} protects you from old updates.</p>
        <a href="https://www.wireguard.com/presentations/" rel="noopener noreferrer" target="_blank">WireGuard video presentations ↗</a>
        <small>Optional, opens an external site. All lessons here work offline.</small>
        <small>Typefaces · <a href="/fonts/PlusJakartaSans-OFL.txt" target="_blank" rel="noopener">Plus Jakarta Sans</a> and <a href="/fonts/JetBrainsMono-OFL.txt" target="_blank" rel="noopener">JetBrains Mono</a></small>
        </div>`
    } else if (key==='glossary') {
        help.innerHTML = `<h2 id="help-title">Glossary</h2><label>Search terms<input type="search" autocomplete="off"></label><dl></dl><p role="status"></p>`
        const input=help.querySelector('input')
        input.oninput=()=>{
            const matches = Object.entries(glossary).filter(row=>row.join(' ').toLowerCase().includes(input.value.trim().toLowerCase()))
            help.querySelector('dl').innerHTML = matches.map(([k,v])=>`<div><dt>${k}</dt><dd>${v}</dd></div>`).join('')
            help.querySelector('p').textContent=matches.length ? '' : 'No matches. Clear the search to see all terms.'
        }
        input.oninput()
    } else {
        help.innerHTML = `<h2 id="help-title">${esc(key)}</h2><div class="stack"><p>${esc(glossary[key])}</p>
          <div class="actions">${term('glossary','All terms')}${term('learn','Learning centre')}</div></div>`
    }
    if (!dialog.open) dialog.showModal()
    dialog.scrollTop=0
    ;(help.querySelector('input') || dialog.querySelector('.close')).focus()
}

export function welcome(p,draft) {
    const empty = p.phase==='empty'
    const choice = (target,title,text,disabled=false)=>`
        <button class="choice card" data-go="${target}" ${disabled?'disabled':''}>
            <span><span class="title">${title}</span>${text}</span>${disabled?'':icon('arrow')}
        </button>`
    return `<div class="landing">
      <section>
        <h1>${empty?'Set up your first private network':'Your private network'}</h1>
        <p class="lead">Connect two devices on your local network and choose exactly what they can share.</p>
        <figure>
          <img src="/network.svg" width="640" height="280" alt="Example of a computer connecting to a service over an encrypted tunnel">
          <figcaption>${icon('shield')} The setup page stays on this computer. You control when devices connect.</figcaption>
        </figure>
      </section>
      <section class="stack" aria-label="Choose a task">
        ${empty?'':choice('open',p.phase==='active'?'Open my network':'Resume setup',esc(p.name || p.device))}
        <div class="start card">
          <div class="split"><h2>Explore NDX-IP</h2><span class="badge mint">Safe sandbox</span></div>
          <p>Try an encrypted connection and see what happens when you grant or remove access. Your network stays untouched.</p>
          ${go('practice','Start guided demo '+icon('arrow'))}
        </div>
        ${empty?choice('create',draft?'Resume network draft':'Create a network','Set up this computer as the owner and invite another device.')
          +choice('join','Join a network','Use a one-time invitation from someone you trust.')
          +choice('open','Open my network','No network saved here yet. Create or join one to see its status.',true)
          :tip('This profile already has a network. To start another, launch ndx-setup with a separate <code>-dir</code>.')}
      </section>
    </div>`
}

const lessons = {
    idle:['Try a private connection','Two temporary devices will communicate over encrypted pipes on this machine. No real devices will be enrolled.','Create practice devices'],
    running:['Running the exercise…','Waiting for the local network processes to verify the next step.'],
    enrolled:['Devices need permission','The reader and provider now have temporary identities. A grant will allow just one action, reading the provider’s inventory.','Grant read access'],
    granted:['Check the other direction','The signed bundle authorises the reader. What if the provider tries to read from the reader?','Try a reverse request'],
    denied:['Reverse request denied','The provider cannot initiate the same request in reverse. Now try the authorised direction.','Read inventory'],
    connected:['Encrypted read succeeded','The reader received inventory over HTTP/2 through WireGuard and hybrid TLS. The stream is open. Remove the reader to see what happens.','Revoke practice reader'],
    revoked:['Access removed','Removal closed the live stream. The reader could not reconnect, and the provider rejected an older signed bundle. The temporary network is gone.','Run again'],
    failed:['Practice stopped','The exercise timed out or a network check failed. Restart the demo. If it fails again, check that the binary can launch a child process and use local pipes.','Retry demo']
}
export function practice(stage){
    const [title,text,button] = lessons[stage]
    const active=['granted','denied','connected'].includes(stage)
    const start=['idle','revoked','failed'].includes(stage)
    return sheet(title,`
        ${stage==='failed'?warning(text):`<p class="lead">${text}</p>`}
        ${!['failed','running'].includes(stage)?topology('Reader','Provider',active?'Inventory grant':stage==='revoked'?'Revoked':'No grant',active):''}
        <small>Practice only · Select a device or the link to learn more. CLI equivalent for the whole demo: <code>ndxctl demo --pipes</code></small>
        <div class="actions">
          ${button?action(start?'practice':'advance',button):''}
          ${stage==='revoked'?go('home','Finish',''):stage==='idle'?'':action('reset','Reset practice','plain')}
        </div>`,'Sandbox')
}
