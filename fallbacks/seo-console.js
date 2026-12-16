// Fallback for the Wasl worker's SEO console. The original file only ever existed inside the old
// Vercel sandbox, so it is not in the worker bundle; the host copies this one in when it is missing.
// It keeps the platform SEO settings in the worker's own database.
function forbidden() { const e = Error('غير مسموح'); e.status = 403; e.statusCode = 403; return e }
const FIELDS = ['siteTitle', 'siteDescription', 'keywords', 'ogImage', 'canonicalBase', 'robots', 'googleVerification', 'bingVerification', 'organizationName', 'twitter']
function clean(v) { return String(v ?? '').replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, 600) }
function load(db) {
  try { const r = db.prepare('SELECT data FROM wasl_seo_settings WHERE id=1').get(); return r ? JSON.parse(r.data) : {} } catch { return {} }
}
export function initSeoConsole(db) {
  db.exec('CREATE TABLE IF NOT EXISTS wasl_seo_settings(id INTEGER PRIMARY KEY CHECK(id=1), data TEXT NOT NULL, updated INTEGER NOT NULL)')
}
export function seoPublic(db) {
  const s = load(db), out = {}
  for (const k of FIELDS) if (s[k]) out[k] = s[k]
  return {settings: out}
}
export function seoSettings(db, actor) {
  if (actor?.role !== 'super_admin') throw forbidden()
  return {settings: load(db), fields: FIELDS}
}
export function saveSeoSettings(db, actor, body) {
  if (actor?.role !== 'super_admin') throw forbidden()
  const src = body?.settings && typeof body.settings === 'object' ? body.settings : (body || {})
  const next = {...load(db)}
  for (const k of FIELDS) if (k in src) next[k] = clean(src[k])
  db.prepare('INSERT INTO wasl_seo_settings(id,data,updated) VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data, updated=excluded.updated').run(JSON.stringify(next), Math.floor(Date.now() / 1000))
  return {ok: true, settings: next}
}
export function seoAudit(db, actor) {
  if (actor?.role !== 'super_admin') throw forbidden()
  const s = load(db)
  const checks = [
    {id: 'title', ok: !!s.siteTitle && s.siteTitle.length <= 60, label: 'عنوان الموقع موجود وطوله مناسب'},
    {id: 'description', ok: !!s.siteDescription && s.siteDescription.length >= 50 && s.siteDescription.length <= 160, label: 'وصف الموقع بين 50 و160 حرف'},
    {id: 'canonical', ok: /^https:\/\//.test(s.canonicalBase || ''), label: 'الرابط الأساسي يبدأ بـ https'},
    {id: 'ogImage', ok: /^https:\/\//.test(s.ogImage || ''), label: 'صورة المشاركة موجودة'},
  ]
  return {checks, score: Math.round(100 * checks.filter(c => c.ok).length / checks.length)}
}
