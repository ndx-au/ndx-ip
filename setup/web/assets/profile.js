// SPDX-License-Identifier: Apache-2.0
import {esc, go, action, sheet, term, summary, topology, date, expires, tip, warning, submit, confirm} from './ui.js'

const deviceField = (name,label,example,value='') => `<label>${label}
  <input name="${name}" class="mono" value="${esc(value)}" placeholder="${example}" required maxlength="31" pattern="[a-z]([a-z0-9\\-]{0,29}[a-z0-9])?" autocapitalize="off" spellcheck="false">
  <small>Start with a lowercase letter. Use up to 31 lowercase letters, numbers or hyphens. End with a letter or number.</small>
</label>`

export function create(page,draft){
    const {name,site,device}=draft
    const step = ['create','devices','review'].indexOf(page)+1
    const label = `Create · ${step} of 3`
    const bar = `<progress max="3" value="${step}" aria-label="Step ${step} of 3"></progress>`
    if(page==='create') return sheet('Name your network',bar+`
      <form class="stack" data-step="devices">
        <label>What would you like to do?
          <select name="goal">
            <option value="local">Connect two devices on the same LAN</option>
            <option value="remote" ${draft.goal==='remote'?'selected':''}>Connect devices across different networks</option>
          </select>
        </label>
        <div class="warning" id="remote" ${draft.goal==='remote'?'':'hidden'}>
          This wizard supports two devices on one local network. A relay may be needed across networks. Continue only if you can put both devices on the same LAN.
        </div>
        <label>Network name<input name="name" value="${esc(name)}" placeholder="My home network" maxlength="64" required pattern=".*\\S.*"><small>Use a familiar name, up to 64 characters.</small></label>
        ${tip(`Recommended · ${term('Mode 0')} uses signed updates. Open both wizards to renew at least once every 24 hours. For unattended networks, learn about ${term('Mode 1')} and ${term('Mode 2')}.`)}
        <small>No keys are created until you review the plan. This tab remembers completed draft steps.</small>
        ${submit('Choose devices')}
      </form>`,label)
    if(page==='devices') return sheet('Set up your first device',bar+`
      <p>The first computer owns the network and provides a sample ${term('Inventory','inventory')} service. Both devices will belong to the same ${term('Site','site')}.</p>
      <form class="stack" data-step="review">
        ${deviceField('site','Site name','home',site ?? 'default')}
        ${deviceField('device','Name of this computer','home-server',device)}
        ${submit('Review network')}
      </form>`,label,'create')
    return sheet('Review your network',bar+`
      ${summary([['Network',name],['Mode','0 · signed bundles'],['Site',site],['Owner and provider',device]])}
      <p>This computer creates the ${term('Authority','network authority')}. It will generate and retain both devices’ private credentials. Only invite someone who trusts this computer.</p>
      ${warning('Use encrypted local storage. Prepare three independent custodians for the recovery keys. Save the current network state separately.')}
      <form class="stack" data-action="create">
        ${confirm('I understand key custody and can store the recovery material securely.')}
        ${submit('Create network')}
      </form>`,label,'devices')
}

export function join(){
    return sheet('Join a network',`
      <p>On the owner’s computer, choose <strong>Create invitation</strong>. Transfer the one-time invitation privately and paste it here.</p>
      <form class="stack" data-action="join">
        <label>Invitation<textarea name="invitation" required autocomplete="off" spellcheck="false" maxlength="2048"></textarea></label>
        ${deviceField('device','Name of this reader','laptop')}
        ${warning('The network owner will generate and retain a copy of your device credentials. Join only if you trust the owner.')}
        ${confirm('I trust the owner to manage this device’s credentials.')}
        ${submit('Request access')}
      </form>`,'Reader')
}

function backup(dir,host){
    return sheet('Prepare for recovery',`
      <p>Your recovery files are on <strong id="recovery-host">${esc(host || 'the computer running ndx-setup')}</strong>. If you are using another computer, connect to the setup host first.</p>
      <label>Private directory on the setup host
        <input id="recovery-dir" class="mono" readonly spellcheck="false" value="${esc(dir)}/issuer" aria-describedby="copy-result">
      </label>
      <div class="actions"><button type="button" id="copy-dir">Copy path</button><small id="copy-result" role="status"></small></div>
      <ol>
        <li>Move <code>share-1.json.key</code>, <code>share-2.json.key</code> and <code>share-3.json.key</code> to three separate custodians.</li>
        <li>Store each encrypted <code>share-N.json</code> separately from its key. Any two pairs can recover the root.</li>
        <li>Back up <code>recovery.json</code>, <code>root.ndx</code> and <code>pin.json</code> on independent media.</li>
      </ol>
      ${tip(`${term('Recovery')} only restores the root. Keep a separate encrypted backup of the current profile and trust pins after every update. Never distribute <code>profile.json</code>.`)}
      <form class="stack" data-action="backup">
        ${confirm('I have stored the files separately and prepared a private backup.')}
        <small>This records your declaration. It cannot verify the backups.</small>
        ${submit('Continue to invitation')}
      </form>`,'Owner · Recovery')
}

function pairing(p,addresses) {
    const message=p.message ? warning(esc(p.message)) : ''
    if(p.phase==='ready') return sheet('Invite a second device',`
      ${message}<p>Choose the address on the local network shared by both machines. The invitation opens a temporary pairing listener for up to five minutes.</p>
      ${summary([['Network',p.name],['Provider',p.device],['Site',p.site]])}
      ${addresses?.length ? `<form class="stack" data-action="invite">
        <label>Local IPv4 address<select name="address" class="mono" required>${addresses.map(a=>`<option>${esc(a)}</option>`).join('')}</select></label>
        <label>Pairing TCP port<input name="port" type="number" min="1024" max="65535" value="${p.port||51822}" required>
          <small>Default 51822. Choose another port between 1024 and 65535 if it is in use.</small>
        </label>
        ${tip('Allow inbound TCP on the selected address and port from the reader only. Keep this rule for signed updates and use stable LAN addresses. Setup tests the local listener and leaves firewall settings unchanged.')}
        ${submit('Create invitation')}
      </form>` : warning('No private IPv4 interface found. Connect to the LAN and refresh this page.')}
      ${go('home','Finish later','plain')}`,'Owner · Pairing')
    const cancel = action('cancel','Cancel invitation','plain')
    const expiry = `<small>Invitation · <span id="invite-validity">${esc(expires(p.inviteExpires))}</span></small>`
    if(p.phase==='inviting' && !p.listenerReady) return sheet('Waiting for the listener',`
      ${message}
      <p>The wizard is retrying the local connection to ${esc(p.address)} on TCP port ${p.port}. Check that the address is available or cancel and choose another port.</p>
      ${expiry}${cancel}`,'Owner · Pairing')
    if(p.phase==='inviting') return sheet('Share the invitation',`
      ${message}
      ${summary([['Local TCP listener',`Ready on ${p.address}:${p.port}`],['Reader connection','Waiting for first contact']])}
      ${tip(`The local check passed. If the reader times out, check that the owner’s firewall allows TCP to <code>${esc(p.address)}:${p.port}</code> from the reader’s IP address. Keep the port open for signed updates.`)}
      <p>Open NDX-IP Setup on the other device. Choose <strong>Join a network</strong> and paste this invitation there. Keep both wizards running.</p>
      <label>One-time invitation<textarea id="invite" class="mono" readonly spellcheck="false">${esc(p.invitation)}</textarea></label>
      ${expiry}
      <div class="actions"><button class="primary" id="copy">Copy invitation</button>${cancel}</div>
      ${tip('Waiting for the reader to request access. This screen will update automatically.')}`,'Owner · Pairing')
    const owner = p.role==='owner'
    const reader = owner?p.peer:p.device
    const provider = owner?p.device:p.peer
    return sheet('Verify the reader',`
      ${message}
      <p>${esc(reader)} is asking to read inventory on ${esc(provider)} in ${esc(p.name)}. No reverse access is granted.</p>
      ${topology(reader,provider,'Proposed read',true)}
      ${owner ? `<form class="stack" data-action="approve">
        <label>Code on the reader’s screen<input name="code" autocomplete="off" class="mono" maxlength="64" required spellcheck="false"></label>
        ${confirm('I recognise this reader and approve this one-way grant.')}
        ${submit('Approve access')}
      </form>` : `<p>Show this ${term('Identity check','identity code')} to the owner in person or over a separate trusted channel.</p>
        <div class="stage">${esc(p.code)}</div>
        <p>Waiting for approval. The owner will generate and keep your device credentials.</p>`}
      ${expiry}
      ${cancel}`,'Identity check')
}

function servicePanel(r,p,checked){
    const installed=r.installed
    const bsd=r.manager==='rc.d'
    const staged=bsd && r.staged
    const observed = checked ? date(checked) : 'No recent check'
    const status = r.running ? 'Running at last check' : installed?'Installed · check required':staged?'Prepared · installation required':'No installation detected'
    return `
      <h2>Background services</h2>
      ${summary([['Local broker',status],['Last local check',observed],['Inventory read',r.reachable?'Verified at last check':'Unverified']])}
      ${r.message?tip(esc(r.message)):''}
      <details ${installed?'':'open'}><summary>Installation plan${bsd?' · OpenBSD rc.d':r.manager==='systemd'?' · Linux with systemd':''}</summary>
        ${bsd?tip('Preparation only writes a local service script. Review and install it from an OpenBSD terminal, then check services here.'):''}
        <ol>${(r.steps||[]).map(step=>`<li>${bsd?`<code>${esc(step)}</code>`:esc(step)}</li>`).join('')}</ol>
        <p>Install on both computers. Check the reader can still read inventory after closing and reopening the wizard, then repeat after reboot.</p>
      </details>
      ${!r.supported ? warning('Use Linux with a systemd user session or OpenBSD with rc.d for persistent services.') :
       installed || staged ? `<div class="actions">${action('test',p.role==='owner'?'Test reverse denial':'Test inventory read')}${action('check','Check services','')}${installed?go('restart','Restart…','plain'):''}</div>` :
       bsd ? `<form class="stack" data-action="install">${confirm('I approve preparing the service files on this OpenBSD host.')}${submit('Prepare OpenBSD service')}</form>` :
       `<form class="stack" data-action="install">${confirm('I approve enabling these user services on this computer.')}${submit('Install and start services')}</form>`}
    `
}

function confirmation(page,p) {
    const reader=esc(p.peer)
    const [title,text,choice] = {
      restart:['Restart local services','This interrupts active connections while the broker loads the latest signed configuration.','Restart services'],
      renew:['Renew the bundle','Both wizards must be open and online. Signing a new generation restarts the installed broker and interrupts active connections.','Sign and send update'],
      revoke:['Remove the reader',`This permanently revokes ${reader} and every grant for this device. Disconnected devices learn about removal only when updated. Keep the owner online to deliver the withdrawal.`,'Revoke device']
    }[page]
    return sheet(title,`
      ${warning(text)}
      <form class="stack" data-action="${page}">
        ${confirm('I understand and approve this change.')}
        <div class="actions">${submit(choice)}${go('open','Cancel','plain')}</div>
      </form>`,'Confirm change','open')
}

export function overview(page,state,checked){
    const {dir,addresses,profile:p,runtime:r}=state
    if(p.phase==='backup') return backup(dir,state.host)
    if(['ready','inviting','verifying'].includes(p.phase)) return pairing(p,addresses)
    if(p.phase==='empty') return join()
    if(p.phase==='active' && page!=='open') return confirmation(page,p)
    const owner=p.role==='owner',active=p.phase==='active'
    const reader=owner?p.peer:p.device,provider=owner?p.device:p.peer
    const expired = p.expires*1000<=Date.now()
    return sheet(esc(p.name),`
      ${p.message?warning(esc(p.message)):''}
      ${topology(reader,provider,active?'Inventory grant':'Revoked',active)}
      <p>${active?'Enrolled · The arrow shows permission. Run a test from the reader to verify a connection.':'Device removed · The signed withdrawal covers every grant to this reader.'}</p>
      ${summary([['This device',p.device],['Site',p.site],['Update port',p.port?`TCP ${p.port}`:'Unknown'],['Bundle generation',p.generation],['Bundle validity',expires(p.expires),'bundle-validity'],['Last wizard sync',p.lastSeen?date(p.lastSeen):'None observed','last-seen'],['Recovery',owner?(p.recoveryReady?'Preparation declared':'Incomplete'):'Managed by owner']])}
      <details><summary>Device identities</summary>${summary([[esc(p.device),p.deviceID],[esc(p.peer),p.peerID]])}</details>
      ${p.pending?warning('Pending acknowledgement. Keep both wizards open to retry the signed update.'):''}
      <div id="bundle-expired" class="warning" ${expired?'':'hidden'}>The bundle has expired. Renew together. If an intermediate generation expired before delivery, arrange re-enrolment with the owner. Never reset a trust pin.</div>
      ${active?tip(`Open both wizards to renew the ${term('Bundle','signed bundle')} before expiry. Keep a separate encrypted backup after each change.`):''}
      ${active&&owner?`<div class="actions">${p.pending?'':go('renew','Renew bundle…','')}${go('revoke','Remove device…','danger')}</div>`:''}
      ${active?'<hr>'+servicePanel(r,p,checked):`
        ${r.message?tip(esc(r.message)):''}
        ${warning('Verify that the old services have stopped on both devices. A failed update or inactive watcher can leave them running.')}
        ${r.supported?`<form class="stack" data-action="stop">
          ${confirm('I approve stopping the local setup services.')}
          ${submit('Stop local services and verify')}
        </form>`:''}
      `}
    `,owner?'Owner · Mode 0':'Reader · Mode 0')
}
