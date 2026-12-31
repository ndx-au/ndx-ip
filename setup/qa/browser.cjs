// SPDX-License-Identifier: Apache-2.0
// Run with Node 22+, playwright and Chromium installed:
// node setup/qa/browser.cjs /absolute/path/to/ndx-setup
// Uses isolated profiles under TMPDIR and never installs systemd services.
const os = require('node:os'),
  path = require('node:path')
const { chromium } = require('playwright')
const net = require('node:net')
const { spawn } = require('node:child_process')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const events = require('events')
if (!process.argv[2] || !path.isAbsolute(process.argv[2]))
  throw Error('Expected absolute path to ndx-setup')
fs.accessSync(process.argv[2], fs.constants.X_OK)
const d = fs.mkdtempSync(path.join(os.tmpdir(), 'ndx-setup-'))
const children = []
let browser,
  a,
  b,
  errors = 0
const cmd = process.argv[2]
const api = '/api/setup/v1/'
const log = (s) => console.log(new Date().toISOString(), s)
async function start(name, width) {
  const proc = spawn(cmd, ['-no-browser', '-dir', d + '/' + name], {
    stdio: ['ignore', 'pipe', 'ignore'],
  })
  children.push(proc)
  const [line] = await Promise.race([
    events.once(proc.stdout, 'data', { signal: AbortSignal.timeout(15000) }),
    events.once(proc, 'exit').then(() => {
      throw Error('wizard quit early')
    }),
  ])
  const url = line.toString().trim(),
    origin = new URL(url).origin
  assert.equal(new URL(url).hostname, '127.0.0.1')
  assert.equal((await fetch(origin + api + 'state')).status, 401)
  assert.equal(
    (
      await fetch(origin + api + 'session', {
        method: 'POST',
        headers: { origin: 'https://external.invalid' },
        body: 'invalid',
      })
    ).status,
    403,
  )
  const ctx = await browser.newContext({ viewport: { width, height: 900 } })
  const p = await ctx.newPage()
  p.proc = proc
  p.on('pageerror', (e) => {
    errors++
    log('JS error ' + e.name)
  })
  p.on('request', (r) => {
    if (!r.url().startsWith(origin + '/')) {
      errors++
      log('unexpected request')
    }
  })
  p.setDefaultTimeout(12000)
  if (name === 'owner') {
    await p.goto(origin)
    await p.getByRole('heading', { name: 'Open your one-time link' }).waitFor()
    await p.locator('main summary').click()
    await p.getByText(/ssh -N -L/).waitFor()
    assert(!(await p.locator('main').textContent()).includes('cookies'))
    await p.goto('about:blank')
    await p.goto(origin + '/#bogus-login-attempt')
    await p.getByRole('heading', { name: 'Link no longer valid' }).waitFor()
    assert.equal(new URL(p.url()).hash, '')
    assert(!(await p.locator('main').textContent()).includes('bogus-login-attempt'))
    await p.goto('about:blank')
  }
  if (name === 'rejected-session') {
    // Simulate a browser discarding Set-Cookie on a fresh sign-in.
    await p.route('**/api/setup/v1/state', route => route.fulfill({status: 401, body: ''}))
    await p.goto(url)
    await p.getByRole('heading', { name: 'Session unavailable' }).waitFor()
    await p.getByText(/Allow site cookies/).waitFor()
    assert.equal(new URL(p.url()).hash, '')
    return p
  }
  await p.goto(url)
  await p.locator('[data-go=practice]').waitFor()
  assert.equal(new URL(p.url()).hash, '')
  assert.equal(
    (
      await fetch(origin + api + 'session', {
        method: 'POST',
        headers: { origin },
        body: new URL(url).hash.slice(1),
      })
    ).status,
    401,
  )
  assert.equal(await p.evaluate(async () => (await fetch('/api/setup/v1/state')).status), 401)
  return p
}
const button = (p, s) => p.getByRole('button', { name: s, exact: true }).click()
const click = (p, s) => p.locator(s).click()
const go = (p, s) => click(p, '[data-go=' + s + ']')
const submit = (p) => click(p, 'form button[type=submit]')
const agree = async (p) => {
  await p.locator('[name=confirm]').check()
  await submit(p)
}
const fill = (p, s, v) => p.locator('[name=' + s + ']').fill(v)
const status = async (p) =>
  p.evaluate(
    async () =>
      await (
        await fetch('/api/setup/v1/state', {
          headers: { 'X-Setup-CSRF': sessionStorage.getItem('ndx.csrf') },
        })
      ).json(),
  )
const until = async (p, condition) => {
  for (let i = 0; i < 55; i++) {
    const x = await status(p)
    if (condition(x)) return x
    await p.waitForTimeout(200)
  }
  throw Error('condition failed: ' + condition)
}
const stop = async (p) => {
  await p.context().close()
  const done = events.once(p.proc, 'exit')
  p.proc.kill()
  await done
}
const overflow = async (p, s) => {
  if (await p.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1)) {
    errors++
    log('overflow ' + s)
  }
}
async function run() {
  browser = await chromium.launch({ headless: true })
  const blocked = await start('rejected-session', 375)
  await overflow(blocked, 'session help')
  await stop(blocked)
  a = await start('owner', 1320)
  b = await start('reader', 375)
  log('unauthorized 401, foreign origin 403, consumed fragment replay 401, cookie alone 401')
  await overflow(b, 'home')
  await click(a, 'header [data-help=glossary]')
  await fillSearch('unmatched-test-string')
  async function fillSearch(t) {
    await a.locator('dialog input').fill(t)
  }
  await a.getByText(/No matches/).waitFor()
  await fillSearch('of membership')
  await a.locator('dialog dt').getByText('Bundle').waitFor()
  await a.keyboard.press('Escape')
  if (await a.locator('dialog').isVisible()) await a.keyboard.press('Escape')
  await go(a, 'practice')
  for (const title of [
    'Create practice devices',
    'Grant read access',
    'Try a reverse request',
    'Read inventory',
    'Revoke practice reader',
    'Finish',
  ])
    await button(a, title)
  assert.equal((await status(a)).profile.phase, 'empty')
  assert(!fs.existsSync(d + '/owner/issuer'))
  log('glossary and full demo completed, untouched profile')
  await go(a, 'create')
  await fill(a, 'name', 'Practice LAN')
  await submit(a)
  await fill(a, 'device', 'NotValid')
  await submit(a)
  assert(await a.locator('input[name=device]:invalid').count())
  await fill(a, 'site', 'lab')
  await fill(a, 'device', 'server')
  await submit(a)
  await submit(a)
  assert.equal((await status(a)).profile.phase, 'empty')
  await agree(a)
  await a.locator('form[data-action=backup]').waitFor()
  const issuer = d + '/owner/issuer'
  assert.equal(await a.locator('#recovery-host').innerText(), os.hostname())
  assert.equal(await a.locator('#recovery-dir').inputValue(), issuer)
  await a.bringToFront()
  await a.context().grantPermissions(['clipboard-read', 'clipboard-write'])
  await button(a, 'Copy path')
  await a.getByText('Path copied.').waitFor()
  assert.equal(await a.evaluate(() => navigator.clipboard.readText()), issuer)
  await a.evaluate(() => {
    Object.defineProperty(navigator, 'clipboard', { value: undefined })
  })
  await button(a, 'Copy path')
  await a.getByText(/Path selected/).waitFor()
  assert.equal(await a.evaluate(() => {
    const field = document.activeElement
    return field.value.slice(field.selectionStart, field.selectionEnd)
  }), issuer)
  log('missing and invalid login guidance, setup hostname, clipboard and manual selection')
  for (const file of [
    'root.ndx',
    'pin.json',
    'recovery.json',
    'share-1.json',
    'share-2.json',
    'share-3.json',
    'share-1.json.key',
    'share-2.json.key',
    'share-3.json.key',
  ]) {
    const path = d + '/owner/issuer/' + file
    assert.equal(fs.statSync(path).mode & 0o077, 0)
  }
  await stop(a)
  a = await start('owner', 1320)
  await go(a, 'open')
  await agree(a)
  await a.getByText('Invite a second device').waitFor()
  log(
    'owner create, invalid label and consent controls, private recovery files, restart and resume',
  )
  // The wizard offers private LAN addresses. Restrict the test to loopback,
  // which the provisioning API also accepts. Do not bind to the real LAN.
  const reserved = net.createServer()
  reserved.listen(0, '127.0.0.1')
  await events.once(reserved, 'listening')
  const port = reserved.address().port
  await new Promise((resolve) => reserved.close(resolve))
  const select = a.locator('[name=address]')
  if (await select.count()) {
    await select.evaluate((s) => s.add(new Option('127.0.0.1', '127.0.0.1')))
    await select.selectOption('127.0.0.1')
    assert.equal(await a.locator('[name=port]').inputValue(), '51822')
    await fill(a, 'port', '1023')
    await submit(a)
    assert(await a.locator('input[name=port]:invalid').count())
    await fill(a, 'port', String(port))
    await submit(a)
  } else {
    const st = await a.evaluate(
      async (port) =>
        (
          await fetch('/api/setup/v1/action/invite', {
            method: 'POST',
            headers: {
              'X-Setup-CSRF': sessionStorage.getItem('ndx.csrf'),
              'Content-Type': 'application/json',
            },
            body: JSON.stringify({ address: '127.0.0.1', port }),
          })
        ).status,
      port,
    )
    assert.equal(st, 200)
  }
  const invitation = await a.locator('#invite').inputValue()
  await a.getByText(`Ready on 127.0.0.1:${port}`).waitFor()
  assert.equal((await status(a)).profile.listenerReady, true)
  log('loopback invitation issued and local TCP readiness verified')
  await go(b, 'join')
  await fill(b, 'invitation', invitation)
  await fill(b, 'device', 'laptop')
  await agree(b)
  const code = await b.locator('.stage').innerText()
  await overflow(b, 'code')
  assert(code.length > 1)
  await fill(a, 'code', 'wrong')
  await agree(a)
  await a
    .locator('#notice')
    .getByText(/does not match/)
    .waitFor()
  assert.equal((await status(a)).profile.code, '')
  await a.reload()
  await go(a, 'open')
  await fill(a, 'code', code)
  await agree(a)
  log('wrong-code retry after reload')
  await b.getByText('Background services').waitFor()
  await overflow(b, 'active')
  // Exercise platform-specific rendering with a synthetic report only.
  const stages = await b.evaluate(async () => {
    const { overview } = await import('/profile.js')
    const state = { profile: { phase: 'active', role: 'reader', expires: 9999999999 },
      runtime: { manager: 'rc.d', supported: true, steps: ['Check the staged script'] } }
    const prepare = overview('open', state, 0)
    state.runtime.staged = true
    return [prepare, overview('open', state, 0)]
  })
  assert.match(stages[0], /Prepare OpenBSD service/)
  assert.match(stages[1], /Prepared · installation required/)
  assert.match(stages[1], /Check services/)
  assert.doesNotMatch(stages[1], /Running at last check/)
  const p = (await until(a, (s) => s.profile.phase === 'active' && !s.profile.pending)).profile
  const q = await status(b)
  assert(!q.runtime.running && !q.runtime.reachable)
  assert(
    p.deviceID === q.profile.peerID &&
      p.peerID === q.profile.deviceID &&
      q.profile.generation === p.generation,
  )
  assert(!fs.existsSync(d + '/reader/issuer'))
  log(
    'matched identities, wrong code rejected, approval and ACK, broker unavailable truthfully indicated',
  )
  const replay = await start('replay', 1000)
  await go(replay, 'join')
  await fill(replay, 'invitation', invitation)
  await fill(replay, 'device', 'unexpected')
  const refused = replay.waitForResponse((r) => r.url().endsWith('/action/join'))
  await agree(replay)
  assert.equal((await refused).status(), 400)
  assert.equal((await status(replay)).profile.phase, 'empty')
  await replay.context().clearCookies()
  await replay.reload()
  await replay.getByRole('heading', { name: 'Session ended' }).waitFor()
  await stop(replay)
  log('consumed invitation refused')
  await a.locator('[data-go=renew]').waitFor()
  await go(a, 'renew')
  await agree(a)
  await until(a, (s) => s.profile.generation === p.generation + 1 && !s.profile.pending)
  await until(b, (s) => s.profile.generation === p.generation + 1)
  await stop(a)
  a = await start('owner', 1320)
  await go(a, 'open')
  await until(a, (s) => s.profile.deviceID === p.deviceID && s.profile.lastSeen)
  log('renewal both confirmed and owner identity persisted on restart')
  await go(a, 'revoke')
  await agree(a)
  await until(a, (s) => s.profile.phase === 'revoked' && !s.profile.pending)
  await until(b, (s) => s.profile.phase === 'revoked')
  await b.getByText(/Device removed/).waitFor()
  await overflow(b, 'revoked')
  log('revocation converged both sides')
  for (const x of [a, b]) {
    await x.reload()
    await go(x, 'open')
    await x.getByText(/Device removed/).waitFor()
    const paused = await x.evaluate(
      async () =>
        await (
          await fetch('/api/setup/v1/action/stop', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'X-Setup-CSRF': sessionStorage.getItem('ndx.csrf'),
            },
            body: JSON.stringify({ confirm: true }),
          })
        ).status,
    )
    assert.equal(paused, 200)
    assert(!(await status(x)).runtime.running)
  }
  log('confirmed stop is idempotent on uninstalled profiles')
  assert.equal(errors, 0)
  log('done')
}
run()
  .catch((e) => {
    // Avoid logging launch links, pairing material or raw browser responses.
    console.error(
      'Browser smoke failed',
      e.name,
      e.stack
        .split('\n')
        .filter((z) => z.includes('browser.cjs:'))
        .join('\n'),
    )
    process.exitCode = 1
  })
  .finally(async () => {
    await Promise.all(
      children.map(async (p) => {
        if (p.exitCode !== null || p.signalCode !== null) return
        const done = events.once(p, 'exit')
        p.kill()
        await done
      }),
    )
    if (browser) await browser.close()
    fs.rmSync(d, { recursive: true, force: true })
  })
