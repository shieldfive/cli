// Standalone, offline integration exercise: node scripts/slow-line-check.mjs [--mbit 0.4] [--old]
import { mkdtemp, mkdir, writeFile, readFile, rm, symlink } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { resolve, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { execFileSync } from 'node:child_process'
import { randomBytes, createHash } from 'node:crypto'
import { createServer } from 'node:https'
import { Agent, fetch as wireFetch } from 'undici'
import { unwrapKeyB64, wrapKeyB64 } from '../src/uploadCrypto.mjs'
import { referenceDecrypt } from '../test/v1Reference.mjs'
const args = process.argv.slice(2)
const mbit = Number(args.includes('--mbit') ? args[args.indexOf('--mbit') + 1] : 0.4)
if (!(mbit > 0) || !Number.isFinite(mbit)) throw Error('--mbit must be positive')
// 0.11.3 plus the WebDAV fix, the last version with nine sends at once.
const OLD = 'de95794'
const temp = await mkdtemp(join(tmpdir(), 'sf-slow-'))
const originalFetch = globalThis.fetch
let server, agent, ticker, reporter
const hash = b => createHash('sha256').update(b).digest('hex')
try {
  let modulePath = resolve('src/migrate.mjs')
  if (args.includes('--old')) {
    const files = execFileSync('git', ['ls-tree', '-r', '--name-only', OLD, 'src'], { encoding: 'utf8' }).trim().split('\n')
    for (const file of files) {
      await mkdir(join(temp, file, '..'), { recursive: true })
      await writeFile(join(temp, file), execFileSync('git', ['show', `${OLD}:${file}`]))
    }
    await symlink(resolve('node_modules'), join(temp, 'node_modules'), 'dir')
    modulePath = join(temp, 'src/migrate.mjs')
  }
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=pod-local.backblazeb2.com', '-addext', 'subjectAltName=DNS:pod-local.backblazeb2.com', '-keyout', join(temp, 'key'), '-out', join(temp, 'cert')], { stdio: 'ignore' })
  const rootKey = randomBytes(32), sessions = new Map(), expected = new Set(), active = new Set()
  let bytes = 0, missed = 0, verified = 0, origin
  const folderKeys = new Map()
  const source = join(temp, 'input'); await mkdir(source)
  for (let i = 0; i < 3; i++) { const b = randomBytes(15 * 1024 ** 2); expected.add(hash(b)); await writeFile(join(source, `${i}.bin`), b) }
  const json = (res, body, status = 200) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)) }
  server = createServer({ key: await readFile(join(temp, 'key')), cert: await readFile(join(temp, 'cert')) }, async (req, res) => {
    try {
      if (req.url.startsWith('/storage/')) {
        const id = req.url.split('/')[2], chunks = [], entry = { req, res }
        req.pause(); req.socket.pause(); active.add(entry)
        entry.finish = () => { if (!active.delete(entry)) return; const s = sessions.get(id); s.parts.set(Number(req.headers['x-bz-part-number'] || 1), Buffer.concat(chunks)); json(res, { fileId: id }) }
        entry.left = Number(req.headers['content-length'])
        req.on('aborted', () => active.delete(entry))
        entry.chunks = chunks
        return
      }
      const chunks = []; for await (const c of req) chunks.push(c)
      const body = chunks.length ? JSON.parse(Buffer.concat(chunks)) : {}
      if (req.url.startsWith('/api/folders/tree')) return json(res, { tree: [] })
      if (req.url === '/api/folders/index') return json(res, { folders: [] })
      if (req.url === '/api/folders/capacity') return json(res, { remaining: 100 })
      if (req.url === '/api/folders/create') folderKeys.set(body.id, unwrapKeyB64({ wrappingKeyB64: rootKey.toString('base64'), wrappedKeyB64: body.fk_wrapped, ivB64: body.fk_iv }))
      if (req.url === '/api/folders/create') return json(res, { folder: { id: body.id, name: body.name_encrypted, parent_id: null, fk_wrapped: body.fk_wrapped, fk_iv: body.fk_iv } })
      if (req.url === '/api/files/create-upload-session') {
        const id = body.clientUploadId; sessions.set(id, { body, parts: new Map() })
        return json(res, { uploadKind: 'large', fileId: id, b2FileId: id, uploadUrl: `${origin}/storage/${id}`, authToken: 'local', chunkSize: 5 * 1024 ** 2, proofKey: 'ab'.repeat(32) })
      }
      if (req.url === '/api/files/upload-part-url') return json(res, { uploadUrl: `${origin}/storage/${body.fileId}`, authToken: 'local' })
      if (req.url === '/api/files/complete-upload') {
        const s = sessions.get(body.fileId)
        const stored = Buffer.concat([...s.parts].sort((a,b) => a[0]-b[0]).map(x => x[1]))
        const key = unwrapKeyB64({ wrappingKeyB64: folderKeys.get(s.body.folderId) ?? rootKey.toString('base64'), wrappedKeyB64: s.body.csk_wrapped, ivB64: s.body.csk_iv })
        const envelope = wrapKeyB64({ wrappingKeyB64: rootKey.toString('base64'), keyToWrapB64: key })
        const { plaintext } = await referenceDecrypt({ stored, rootKey, cskWrapped: envelope.wrapped, cskIv: envelope.iv })
        if (!expected.delete(hash(plaintext))) throw Error('SHA-256 mismatch')
        verified++; return json(res, { ok: true, fileId: body.fileId })
      }
      json(res, { error: `Unexpected ${req.url}` }, 404)
    } catch (e) { console.error(e); json(res, { error: e.message }, 500) }
  })
  await new Promise((ok, no) => { server.once('error', no); server.listen(0, '127.0.0.1', ok) })
  origin = `https://pod-local.backblazeb2.com:${server.address().port}`
  agent = new Agent({ connect: { ca: await readFile(join(temp, 'cert')), lookup: (_host, options, cb) => cb(null, options.all ? [{ address: '127.0.0.1', family: 4 }] : '127.0.0.1', 4) }, headersTimeout: 0, bodyTimeout: 0 })
  // Loaded first: upload.mjs only uses a fetch that was replaced after it.
  const { runPush } = await import(pathToFileURL(modulePath))
  globalThis.fetch = async (url, init = {}) => {
    if (new URL(url).origin !== origin) throw Error(`Offline guard: ${url}`)
    try { return await wireFetch(url, { ...init, dispatcher: agent }) }
    catch (e) { if (init.signal?.aborted || /timeout|deadline/i.test(`${e} ${e.cause}`)) missed++; throw e }
  }
  // Pull from paused streams in small grants. One shared bucket, no per-upload rate multiplication.
  const rate = mbit * 1e6 / 8, cap = Math.max(1, rate / 10)
  let tokens = 0, last = performance.now()
  ticker = setInterval(() => {
    const now = performance.now(); tokens = Math.min(cap, tokens + (now-last) * rate / 1000); last = now
    for (const e of active) {
      e.req.socket.resume()
      const n = Math.min(Math.floor(tokens), e.req.readableLength)
      if (n > 0) { const b = e.req.read(n); if (b) { e.chunks.push(b); tokens -= b.length; bytes += b.length; e.left -= b.length } }
      // All there: a paused stream never says so by itself.
      if (e.left <= 0) { e.req.socket.resume(); e.finish(); continue }
      e.req.socket.pause()
    }
  }, 10)
  const started = Date.now()
  reporter = setInterval(() => console.log(`sends at once: ${active.size}, bytes: ${bytes}, missed deadlines: ${missed}`), 1000)
  const result = await runPush({ source, apiBaseUrl: origin, accessToken: 'local', rootKey, account: 'local', statePath: join(temp, 'state'), thumbnails: false, log() {}, status() {}, progressEveryMs: 0 })
  console.log(`SLOW LINE ${mbit} Mbit/s: ${verified} of 3 files, ${missed} missed deadlines, ${((Date.now()-started)/60000).toFixed(2)} minutes`)
  if (verified !== 3 || expected.size || result.uploaded !== 3) throw Error(JSON.stringify(result))
} finally {
  clearInterval(ticker); clearInterval(reporter); globalThis.fetch = originalFetch
  server?.closeAllConnections(); if (server?.listening) await new Promise(r => server.close(r))
  await agent?.close(); await rm(temp, { recursive: true, force: true })
}
