// Wasl worker host for Render.
// Runs the Wasl worker (the same code the Vercel gateway used to push into its sandbox) and relays
// the gateway's requests to it. It holds no secrets: every call must carry a Vercel OIDC token
// issued to the Wasl project, which is checked against Vercel's published keys. The Wasl project
// sends the worker code and the saved state on start, and pulls the state back to its private
// Vercel Blob store on every sync, so a restart of the free instance loses at most a few minutes.
import http from 'node:http'
import crypto from 'node:crypto'
import {spawn, execFileSync} from 'node:child_process'
import {gzipSync, gunzipSync} from 'node:zlib'
import {mkdirSync, writeFileSync, readFileSync, existsSync, readdirSync, statSync, rmSync} from 'node:fs'
import {join, dirname} from 'node:path'
import {DatabaseSync} from 'node:sqlite'

const ROOT = process.cwd()
const APP = join(ROOT, 'wasl-r33-channels')
const DATA = join(ROOT, 'data')
const PORT = Number(process.env.PORT || 10000)
const WORKER = 'http://127.0.0.1:3064'
const TEAM_SLUG = String(process.env.WASL_VERCEL_TEAM_SLUG || '')
const TEAM_ID = String(process.env.WASL_VERCEL_TEAM_ID || '')
const PROJECT_ID = String(process.env.WASL_VERCEL_PROJECT_ID || '')
const SYNC_URL = String(process.env.WASL_SYNC_URL || '')
const OWNER_SETUP_SHA = String(process.env.WASL_OWNER_SETUP_SHA || '')
const ISSUERS = new Set(['https://oidc.vercel.com/' + TEAM_SLUG, 'https://oidc.vercel.com'])
if (process.env.WASL_TEST_ISSUER && !process.env.RENDER) ISSUERS.add(process.env.WASL_TEST_ISSUER) // local tests only

const log = (...a) => console.log(new Date().toISOString(), '[host]', ...a)
const wait = ms => new Promise(r => setTimeout(r, ms))
if (!TEAM_SLUG || !TEAM_ID || !PROJECT_ID || !SYNC_URL) throw Error('host settings missing')

// ---------- Vercel OIDC check ----------
const jwks = new Map()
async function keyFor(iss, kid) {
  const k = iss + '#' + kid
  if (jwks.has(k)) return jwks.get(k)
  const r = await fetch(iss + '/.well-known/jwks', {signal: AbortSignal.timeout(10000)})
  if (!r.ok) throw Error('jwks ' + r.status)
  for (const jwk of (await r.json()).keys || []) jwks.set(iss + '#' + jwk.kid, crypto.createPublicKey({key: jwk, format: 'jwk'}))
  return jwks.get(k)
}
const b64json = s => JSON.parse(Buffer.from(s, 'base64url').toString())
async function verified(req) {
  try {
    const m = String(req.headers.authorization || '').match(/^Bearer ([\w-]+)\.([\w-]+)\.([\w-]+)$/)
    if (!m) return false
    const head = b64json(m[1]), claims = b64json(m[2])
    if (head.alg !== 'RS256' || !ISSUERS.has(claims.iss)) return false
    const now = Math.floor(Date.now() / 1000)
    if (!(claims.exp > now) || (claims.nbf && claims.nbf > now + 60)) return false
    if (claims.project_id !== PROJECT_ID || claims.owner_id !== TEAM_ID) return false
    const key = await keyFor(claims.iss, head.kid)
    if (!key) return false
    return crypto.verify('RSA-SHA256', Buffer.from(m[1] + '.' + m[2]), key, Buffer.from(m[3], 'base64url'))
  } catch { return false }
}

// ---------- state ----------
const SKIP = /(^|\/)(\.backups|uploads|models|tmp|logs?)(\/|$)|\.log(\.\d+)?$|-wal$|-shm$|-journal$/
const skippedLogged = new Set()
function walk(dir, base = dir, out = []) {
  if (!existsSync(dir)) return out
  for (const name of readdirSync(dir)) {
    const p = join(dir, name), rel = p.slice(base.length + 1)
    if (SKIP.test(rel)) continue
    const s = statSync(p)
    if (s.isDirectory()) walk(p, base, out)
    // Databases are copied with VACUUM INTO, so they may be large; other files over 3 MB stay out.
    // A database over that limit used to be left out without a word, and a restart then lost every account.
    else if (s.isFile() && (s.size < 3 * 1024 * 1024 || (/\.sqlite$/.test(rel) && s.size < 64 * 1024 * 1024))) out.push(rel)
    else if (s.isFile() && !skippedLogged.has(rel)) { skippedLogged.add(rel); log('state file too large, not saved:', rel, s.size) }
  }
  return out
}
function packState() {
  const files = []
  for (const rel of walk(DATA).sort()) {
    let content
    if (/\.sqlite$/.test(rel)) {
      const snap = join(ROOT, '.snap-' + crypto.randomUUID() + '.sqlite')
      try {
        const db = new DatabaseSync(join(DATA, rel))
        db.exec("VACUUM INTO '" + snap.replace(/'/g, "''") + "'")
        db.close()
        content = readFileSync(snap)
      } finally { rmSync(snap, {force: true}) }
    } else {
      // A WhatsApp key file can be removed between the folder walk and this read; skip it instead of failing the whole save.
      try { content = readFileSync(join(DATA, rel)) } catch (e) { if (e?.code === 'ENOENT') continue; throw e }
    }
    if (/\.sqlite$/.test(rel)) log('saving database', rel, content.length, 'bytes')
    files.push({p: rel, b: content.toString('base64')})
  }
  const body = Buffer.from(JSON.stringify({v: 1, files}))
  return {hash: crypto.createHash('sha256').update(body).digest('hex'), packed: gzipSync(body)}
}
function unpackState(packed) {
  const state = JSON.parse(gunzipSync(packed).toString())
  for (const f of state.files) {
    const p = join(DATA, f.p)
    if (!p.startsWith(DATA + '/')) continue
    mkdirSync(dirname(p), {recursive: true})
    writeFileSync(p, Buffer.from(f.b, 'base64'))
  }
  return state.files.length
}
let ackedHash = '', ackedAt = 0, pending = null
const SAVE_EVERY_MS = 55 * 60 * 1000 // Blob's free tier allows about 2,000 writes a month

// A WhatsApp link lives in creds.json files under the data folder. Render can move a free instance
// with only a few seconds' notice, too short for the shutdown save, so a new or changed link is
// saved within a minute instead of waiting for the hourly save: at once when a link appears, and
// at most every 20 minutes while an existing link keeps updating.
let urgent = false, credsSeen = new Set(), lastUrgentAt = 0
const URGENT_REPEAT_MS = 20 * 60 * 1000
function credsFiles() {
  try { return walk(DATA).filter(rel => /(^|\/)creds\.json$/.test(rel)) } catch { return [] }
}
function checkCreds() {
  if (!initialized || urgent) return
  const files = credsFiles()
  const fresh = files.some(rel => !credsSeen.has(rel))
  const changed = files.some(rel => { try { return statSync(join(DATA, rel)).mtimeMs > ackedAt } catch { return false } })
  if (fresh || (changed && Date.now() - lastUrgentAt > URGENT_REPEAT_MS)) {
    urgent = true; lastUrgentAt = Date.now()
    log('whatsapp link changed, saving now')
    sync('link')
  }
}

// ---------- worker ----------
let initialized = false, child = null, stopping = false, restarts = 0
function writeCode(files) {
  rmSync(APP, {recursive: true, force: true})
  for (const [name, content] of Object.entries(files)) {
    const p = join(APP, name)
    if (!p.startsWith(APP + '/')) continue
    mkdirSync(dirname(p), {recursive: true})
    writeFileSync(p, typeof content === 'string' ? content : Buffer.from(content.b64, 'base64'))
  }
}
// Files the worker imports that only ever lived in the old Vercel sandbox get a stand-in from fallbacks/.
function addFallbacks() {
  const dir = join(ROOT, 'fallbacks')
  if (!existsSync(dir)) return
  for (const name of readdirSync(dir)) {
    if (!existsSync(join(APP, name))) { writeFileSync(join(APP, name), readFileSync(join(dir, name))); log('fallback added:', name) }
  }
}
// Names only (never contents): which relative imports the worker code points to that the bundle lacks.
function reportMissingImports() {
  try {
    const names = readdirSync(APP, {recursive: true}).map(String).filter(n => /\.(m?js)$/.test(n))
    log('code files:', names.sort().join(' '))
    const missing = new Set()
    for (const n of names) {
      const src = readFileSync(join(APP, n), 'utf8')
      for (const m of src.matchAll(/(?:from|import)\s*\(?\s*['"](\.{1,2}\/[^'"]+)['"]/g)) {
        const target = join(dirname(join(APP, n)), m[1])
        if (!existsSync(target)) missing.add(target.slice(APP.length + 1) + ' <- ' + n)
      }
    }
    log('missing imports:', missing.size ? [...missing].join(', ') : 'none')
  } catch (e) { log('import check failed', String(e?.message || e).slice(0, 100)) }
}
function installMissing() {
  const pj = join(APP, 'package.json')
  if (!existsSync(pj)) return
  const deps = JSON.parse(readFileSync(pj, 'utf8')).dependencies || {}
  const missing = Object.entries(deps).filter(([n]) => !existsSync(join(ROOT, 'node_modules', n, 'package.json'))).map(([n, v]) => n + '@' + v)
  if (!missing.length) return
  log('installing', missing.join(' '))
  execFileSync('npm', ['install', '--no-save', '--no-audit', '--no-fund', '--omit=dev', ...missing], {cwd: ROOT, stdio: 'inherit'})
}
// Key for the private reply self-test: made fresh at every start, known only to this host and its worker.
const SELFTEST_KEY = crypto.randomBytes(32).toString('hex')
function startWorker() {
  const env = {...process.env, WASL_DATA_DIR: 'data', WASL_SELFTEST_KEY: SELFTEST_KEY}
  delete env.PORT
  child = spawn(process.execPath, [join(APP, 'server.js')], {cwd: ROOT, env, stdio: 'inherit'})
  child.on('exit', (code, sig) => {
    log('worker exited', code, sig)
    child = null
    if (stopping) return
    restarts++
    setTimeout(startWorker, Math.min(30000, 2000 * restarts))
  })
}
async function workerUp() {
  try { const r = await fetch(WORKER + '/health', {signal: AbortSignal.timeout(3000)}); return r.ok } catch { return false }
}

// ---------- HTTP ----------
function readBody(req, limit) {
  return new Promise((ok, bad) => {
    const parts = []; let n = 0
    req.on('data', c => { n += c.length; if (n > limit) { bad(Error('too large')); req.destroy() } else parts.push(c) })
    req.on('end', () => ok(Buffer.concat(parts)))
    req.on('error', bad)
  })
}
const json = (res, code, obj) => { res.writeHead(code, {'content-type': 'application/json'}); res.end(JSON.stringify(obj)) }
const server = http.createServer(async (req, res) => {
  try {
    const path = new URL(req.url, 'http://x').pathname
    if (path === '/healthz') return json(res, 200, {ok: true, initialized, worker: initialized && await workerUp()})
    if (!(await verified(req))) { res.writeHead(401); return res.end() }

    if (path === '/status') return json(res, 200, {initialized, worker: initialized && await workerUp(), savedAt: ackedAt})
    if (path === '/init' && req.method === 'POST') {
      if (initialized) return json(res, 200, {ok: true, already: true})
      const msg = JSON.parse(gunzipSync(await readBody(req, 40 * 1024 * 1024)).toString())
      mkdirSync(DATA, {recursive: true})
      let restored = 0
      if (msg.state) { restored = unpackState(Buffer.from(msg.state, 'base64')); ackedHash = packState().hash; ackedAt = Date.now() }
      credsSeen = new Set(credsFiles())
      if (OWNER_SETUP_SHA && /^[a-f0-9]{64}$/.test(OWNER_SETUP_SHA) && !existsSync(join(DATA, '.wasl-owner-setup-sha256'))) writeFileSync(join(DATA, '.wasl-owner-setup-sha256'), OWNER_SETUP_SHA)
      writeCode(msg.files)
      addFallbacks()
      reportMissingImports()
      installMissing()
      initialized = true
      startWorker()
      log('initialized:', Object.keys(msg.files).length, 'code files,', restored, 'state files')
      return json(res, 200, {ok: true, restored})
    }
    if (path === '/state' && req.method === 'GET') {
      if (!initialized) return json(res, 409, {error: 'not initialized'})
      const force = new URL(req.url, 'http://x').searchParams.get('force') === '1'
      if (!force && !urgent && Date.now() - ackedAt < SAVE_EVERY_MS) { res.writeHead(204); return res.end() }
      const s = packState()
      if (s.hash === ackedHash) { res.writeHead(204); return res.end() }
      pending = s.hash
      res.writeHead(200, {'content-type': 'application/octet-stream', 'x-state-hash': s.hash})
      return res.end(s.packed)
    }
    if (path === '/state-ack' && req.method === 'POST') {
      const msg = JSON.parse((await readBody(req, 4096)).toString() || '{}')
      if (msg.hash && msg.hash === pending) { ackedHash = msg.hash; ackedAt = Date.now(); urgent = false; credsSeen = new Set(credsFiles()) }
      return json(res, 200, {ok: true})
    }
    if (path === '/selftest' && req.method === 'POST') {
      if (!initialized) return json(res, 409, {error: 'not initialized'})
      const body = (await readBody(req, 64 * 1024)).toString() || '{}'
      for (let i = 0; i < 90 && !(await workerUp()); i++) await wait(1000)
      const r = await fetch(WORKER + '/__selftest', {method: 'POST', headers: {'Content-Type': 'application/json', 'X-Wasl-Selftest': SELFTEST_KEY}, body, signal: AbortSignal.timeout(270000)})
      res.writeHead(r.status, {'content-type': 'application/json'}); return res.end(await r.text())
    }
    if (path === '/relay' && req.method === 'POST') {
      if (!initialized) return json(res, 409, {error: 'not initialized'})
      const msg = JSON.parse((await readBody(req, 1024 * 1024)).toString() || '{}')
      const route = String(msg.path || '')
      if (!/^\/[A-Za-z0-9/_-]{1,120}$/.test(route)) { res.writeHead(400); return res.end() }
      const method = msg.method === 'GET' ? 'GET' : 'POST'
      const headers = {Origin: WORKER, 'Content-Type': 'application/json'}
      if (msg.session) headers['X-Wasl-Session'] = String(msg.session)
      if (msg.webhookToken) headers['X-Wasl-Event-Token'] = String(msg.webhookToken)
      for (let i = 0; i < 90 && !(await workerUp()); i++) await wait(1000)
      const r = await fetch(WORKER + route, {method, headers, body: method === 'POST' ? JSON.stringify(msg.body || {}) : undefined, signal: AbortSignal.timeout(230000)})
      return json(res, 200, {status: r.status, body: await r.text()})
    }
    res.writeHead(404); res.end()
  } catch (e) {
    log('request error', String(e?.message || e).slice(0, 120))
    if (!res.headersSent) res.writeHead(502)
    res.end()
  }
})

// The Wasl project does the work on each sync call: it sends the code and saved state when this
// host is new, and saves the state back otherwise. Calling it every few minutes also brings
// inbound traffic back here, which keeps the free instance from sleeping.
async function sync(reason) {
  try {
    const r = await fetch(SYNC_URL + (SYNC_URL.includes('?') ? '&' : '?') + 'reason=' + encodeURIComponent(reason), {signal: AbortSignal.timeout(200000)})
    log('sync', reason, r.status)
  } catch (e) { log('sync failed', reason, String(e?.message || e).slice(0, 100)) }
}
async function main() {
  server.listen(PORT, '0.0.0.0', () => log('listening on', PORT))
  for (let i = 0; !initialized && !stopping; i++) {
    await sync('boot')
    if (!initialized) await wait(Math.min(60000, 5000 * (i + 1)))
  }
  setInterval(() => sync('timer'), 8 * 60 * 1000).unref()
  setInterval(checkCreds, 30 * 1000).unref()
}
async function shutdown(sig) {
  if (stopping) return
  stopping = true
  log('shutting down', sig)
  if (initialized) await Promise.race([sync('shutdown'), wait(25000)])
  try { child?.kill('SIGTERM') } catch {}
  setTimeout(() => process.exit(0), 2000)
}
process.on('SIGTERM', () => shutdown('SIGTERM'))
process.on('SIGINT', () => shutdown('SIGINT'))
main().catch(e => { log('fatal', String(e?.message || e)); process.exit(1) })
