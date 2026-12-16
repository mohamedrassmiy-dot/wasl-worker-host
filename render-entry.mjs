// Wasl worker host for Render.
// Runs the Wasl worker (the same code the Vercel gateway used to push into its sandbox),
// relays gateway requests to it, keeps the free instance awake, and saves the worker's data
// (database, WhatsApp session, keys) encrypted to the Wasl project on Vercel so a restart loses nothing.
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
const TOKEN = String(process.env.WASL_RELAY_TOKEN || '')
const BACKUP_KEY = String(process.env.WASL_BACKUP_KEY || '')
const BUNDLE_URL = String(process.env.WASL_BUNDLE_URL || '')
const STATE_URL = String(process.env.WASL_STATE_URL || '')
const SELF_URL = String(process.env.RENDER_EXTERNAL_URL || '')
const SETUP_CODE = String(process.env.WASL_OWNER_SETUP_CODE || '')
const BACKUP_EVERY_MS = 60 * 60 * 1000
const MAX_BACKUP = 4 * 1024 * 1024

const log = (...a) => console.log(new Date().toISOString(), '[host]', ...a)
const wait = ms => new Promise(r => setTimeout(r, ms))
if (!TOKEN || TOKEN.length < 32) throw Error('WASL_RELAY_TOKEN missing')
if (!BACKUP_KEY || BACKUP_KEY.length < 32) throw Error('WASL_BACKUP_KEY missing')

const key = crypto.createHash('sha256').update(BACKUP_KEY).digest()
function seal(buf) {
  const iv = crypto.randomBytes(12)
  const c = crypto.createCipheriv('aes-256-gcm', key, iv)
  const body = Buffer.concat([c.update(buf), c.final()])
  return Buffer.concat([Buffer.from('WSL1'), iv, c.getAuthTag(), body])
}
function open(buf) {
  if (buf.subarray(0, 4).toString() !== 'WSL1') throw Error('bad backup header')
  const d = crypto.createDecipheriv('aes-256-gcm', key, buf.subarray(4, 16))
  d.setAuthTag(buf.subarray(16, 32))
  return Buffer.concat([d.update(buf.subarray(32)), d.final()])
}

// ---------- state backup / restore ----------
const SKIP = /(^|\/)(\.backups|uploads|models|tmp|logs?)(\/|$)|\.log(\.\d+)?$|-wal$|-shm$|-journal$/
function walk(dir, base = dir, out = []) {
  if (!existsSync(dir)) return out
  for (const name of readdirSync(dir)) {
    const p = join(dir, name), rel = p.slice(base.length + 1)
    if (SKIP.test(rel)) continue
    const s = statSync(p)
    if (s.isDirectory()) walk(p, base, out)
    else if (s.isFile() && s.size < 3 * 1024 * 1024) out.push(rel)
  }
  return out
}
function packState() {
  const files = []
  for (const rel of walk(DATA)) {
    let content
    if (/\.sqlite$/.test(rel)) {
      const snap = join(ROOT, '.snap-' + crypto.randomUUID() + '.sqlite')
      try {
        const db = new DatabaseSync(join(DATA, rel))
        db.exec("VACUUM INTO '" + snap.replace(/'/g, "''") + "'")
        db.close()
        content = readFileSync(snap)
      } finally { rmSync(snap, {force: true}) }
    } else content = readFileSync(join(DATA, rel))
    files.push({p: rel, b: content.toString('base64')})
  }
  return gzipSync(Buffer.from(JSON.stringify({v: 1, at: Date.now(), files})))
}
let lastHash = ''
async function saveState(reason) {
  if (!STATE_URL) return
  try {
    const packed = packState()
    const hash = crypto.createHash('sha256').update(packed).digest('hex')
    if (hash === lastHash) return
    const sealed = seal(packed)
    if (sealed.length > MAX_BACKUP) { log('backup too large, skipped', sealed.length); return }
    const r = await fetch(STATE_URL, {method: 'PUT', headers: {'x-wasl-relay-token': TOKEN, 'content-type': 'application/octet-stream'}, body: sealed, signal: AbortSignal.timeout(60000)})
    if (!r.ok) throw Error('HTTP ' + r.status)
    lastHash = hash
    log('state saved', reason, sealed.length, 'bytes')
  } catch (e) { log('state save failed', reason, String(e?.message || e).slice(0, 120)) }
}
async function restoreState() {
  if (!STATE_URL) return false
  for (let i = 0; i < 3; i++) {
    try {
      const r = await fetch(STATE_URL, {headers: {'x-wasl-relay-token': TOKEN}, signal: AbortSignal.timeout(60000)})
      if (r.status === 404) { log('no saved state yet, starting fresh'); return false }
      if (!r.ok) throw Error('HTTP ' + r.status)
      const state = JSON.parse(gunzipSync(open(Buffer.from(await r.arrayBuffer()))).toString())
      for (const f of state.files) {
        const p = join(DATA, f.p)
        if (!p.startsWith(DATA + '/')) continue
        mkdirSync(dirname(p), {recursive: true})
        writeFileSync(p, Buffer.from(f.b, 'base64'))
      }
      log('state restored', state.files.length, 'files from', new Date(state.at).toISOString())
      return true
    } catch (e) { log('state restore failed', String(e?.message || e).slice(0, 120)); await wait(5000) }
  }
  throw Error('could not restore saved state; refusing to start empty over it')
}

// ---------- worker code ----------
async function loadBundle() {
  for (let i = 0; i < 5; i++) {
    try {
      const r = await fetch(BUNDLE_URL, {headers: {'x-wasl-relay-token': TOKEN}, signal: AbortSignal.timeout(120000)})
      if (!r.ok) throw Error('HTTP ' + r.status)
      const bundle = JSON.parse(gunzipSync(Buffer.from(await r.arrayBuffer())).toString())
      rmSync(APP, {recursive: true, force: true})
      for (const [name, content] of Object.entries(bundle.files)) {
        const p = join(APP, name)
        if (!p.startsWith(APP + '/')) continue
        mkdirSync(dirname(p), {recursive: true})
        writeFileSync(p, typeof content === 'string' ? content : Buffer.from(content.b64, 'base64'))
      }
      log('worker code loaded', Object.keys(bundle.files).length, 'files')
      return bundle
    } catch (e) { log('bundle load failed', String(e?.message || e).slice(0, 120)); await wait(5000 * (i + 1)) }
  }
  throw Error('worker code unavailable')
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

// ---------- worker process ----------
let child = null, stopping = false, restarts = 0
function startWorker() {
  const env = {...process.env, WASL_DATA_DIR: 'data'}
  for (const k of ['PORT', 'WASL_RELAY_TOKEN', 'WASL_BACKUP_KEY', 'WASL_OWNER_SETUP_CODE']) delete env[k]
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

// ---------- relay server ----------
function readBody(req, limit) {
  return new Promise((ok, bad) => {
    const parts = []; let n = 0
    req.on('data', c => { n += c.length; if (n > limit) { bad(Error('too large')); req.destroy() } else parts.push(c) })
    req.on('end', () => ok(Buffer.concat(parts)))
    req.on('error', bad)
  })
}
function same(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b))
  return x.length === y.length && crypto.timingSafeEqual(x, y)
}
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x')
    if (url.pathname === '/healthz') {
      const up = await workerUp()
      res.writeHead(up ? 200 : 503, {'content-type': 'application/json'})
      return res.end(JSON.stringify({ok: up}))
    }
    if (url.pathname !== '/relay' || req.method !== 'POST') { res.writeHead(404); return res.end() }
    if (!same(req.headers['x-wasl-relay-token'] || '', TOKEN)) { res.writeHead(401); return res.end() }
    const msg = JSON.parse((await readBody(req, 1024 * 1024)).toString() || '{}')
    const path = String(msg.path || '')
    if (!/^\/[A-Za-z0-9/_-]{1,120}$/.test(path)) { res.writeHead(400); return res.end() }
    const method = msg.method === 'GET' ? 'GET' : 'POST'
    const headers = {Origin: WORKER, 'Content-Type': 'application/json'}
    if (msg.session) headers['X-Wasl-Session'] = String(msg.session)
    if (msg.webhookToken) headers['X-Wasl-Event-Token'] = String(msg.webhookToken)
    for (let i = 0; i < 60 && !(await workerUp()); i++) await wait(1000)
    const r = await fetch(WORKER + path, {method, headers, body: method === 'POST' ? JSON.stringify(msg.body || {}) : undefined, signal: AbortSignal.timeout(230000)})
    const text = await r.text()
    res.writeHead(200, {'content-type': 'application/json'})
    res.end(JSON.stringify({status: r.status, body: text}))
  } catch (e) {
    log('relay error', String(e?.message || e).slice(0, 120))
    if (!res.headersSent) res.writeHead(502)
    res.end()
  }
})

async function main() {
  mkdirSync(DATA, {recursive: true})
  await restoreState()
  if (SETUP_CODE && !existsSync(join(DATA, '.wasl-owner-setup-sha256'))) {
    writeFileSync(join(DATA, '.wasl-owner-setup-sha256'), crypto.createHash('sha256').update(SETUP_CODE).digest('hex'))
  }
  await loadBundle()
  installMissing()
  startWorker()
  server.listen(PORT, '0.0.0.0', () => log('listening on', PORT))
  setInterval(() => saveState('hourly'), BACKUP_EVERY_MS).unref()
  setTimeout(() => saveState('first'), 10 * 60 * 1000).unref()
  // A free Render instance sleeps after 15 minutes without inbound requests; the WhatsApp link
  // is outbound only, so the host calls its own public address every 10 minutes.
  if (SELF_URL) setInterval(() => fetch(SELF_URL + '/healthz', {signal: AbortSignal.timeout(20000)}).catch(() => {}), 10 * 60 * 1000).unref()
}
async function shutdown(sig) {
  if (stopping) return
  stopping = true
  log('shutting down', sig)
  await saveState('shutdown')
  try { child?.kill('SIGTERM') } catch {}
  setTimeout(() => process.exit(0), 3000)
}
process.on('SIGTERM', () => shutdown('SIGTERM'))
process.on('SIGINT', () => shutdown('SIGINT'))
main().catch(e => { log('fatal', String(e?.message || e)); process.exit(1) })
