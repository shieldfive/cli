import assert from 'node:assert/strict'
import { mkdtemp, writeFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { uploadFile } from '../src/upload.mjs'

const id = '01928c3a-1b2c-7d3e-8f40-123456789abc'
const api = 'https://api.test'
const pod = 'https://pod-test.backblaze.com/b2api/v4/b2_upload_file/test'
async function fixture(t, direct = false) {
  const dir = await mkdtemp(join(tmpdir(), 'slow-line-'))
  t.after(() => rm(dir, { recursive: true, force: true }))
  const path = join(dir, 'file')
  await writeFile(path, Buffer.alloc(24))
  const previous = process.env.SF_UPLOAD_CONCURRENCY
  process.env.SF_UPLOAD_CONCURRENCY = '3'
  t.after(() => { if (previous === undefined) delete process.env.SF_UPLOAD_CONCURRENCY; else process.env.SF_UPLOAD_CONCURRENCY = previous })
  t.mock.method(globalThis, 'setTimeout', (fn) => { queueMicrotask(fn); return 0 })
  const controllers = new WeakMap()
  t.mock.method(AbortSignal, 'timeout', () => {
    const controller = new AbortController()
    controllers.set(controller.signal, controller)
    return controller.signal
  })
  const calls = [], landed = [], manifests = [], messages = []
  let storage = async (url, init) => {
    landed.push([Number(init.headers['X-Bz-Part-Number']), init.headers['X-Bz-Content-Sha1']])
    return Response.json({ fileId: 'receipt' })
  }
  t.mock.method(globalThis, 'fetch', async (input, init = {}) => {
    const url = String(input)
    calls.push(url)
    if (new URL(url).host === 'storage.test' || url === pod) return storage(url, init)
    const route = new URL(url).pathname
    if (route.endsWith('/create-upload-session')) return Response.json({ uploadKind: direct ? 'direct' : 'large', fileId: id, uploadUrl: 'https://storage.test/seed', authToken: 'token', chunkSize: direct ? 32 : 8, b2FileId: 'large', proofKey: 'ab'.repeat(32) })
    if (route.endsWith('/upload-part-url')) return Response.json({ uploadUrl: 'https://storage.test/fresh', authToken: 'fresh' })
    if (route.endsWith('/upload-native-target')) return Response.json({ uploadUrl: pod, authorizationToken: 'native', objectKey: 'object' })
    if (route.endsWith('/complete-upload')) manifests.push(JSON.parse(init.body))
    else assert.ok(route.endsWith('/delete'), `unexpected request ${url}`)
    return Response.json({ ok: true })
  })
  return { calls, landed, manifests, messages, setStorage: (fn) => { storage = fn }, stall: (signal) => new Promise((resolve, reject) => {
    signal.addEventListener('abort', () => reject(signal.reason), { once: true })
    controllers.get(signal)?.abort(new DOMException('deadline', 'TimeoutError'))
  }), send: () => uploadFile({ apiBaseUrl: api, accessToken: 'token', rootKey: new Uint8Array(32), name: 'file', path, size: 24, rowId: id, onRetry: (m) => messages.push(m) }) }
}

test('crowded deadline preserves all three tries and an ordered complete manifest', async (t) => {
  const f = await fixture(t)
  let tries = 0, release
  const others = new Promise((resolve) => { release = resolve })
  f.setStorage(async (url, init) => {
    const n = Number(init.headers['X-Bz-Part-Number'])
    if (n === 1) {
      tries++
      if (tries === 1) { await others; return f.stall(init.signal) }
      if (tries <= 3) return new Response('', { status: 503 })
    } else release()
    f.landed.push([n, init.headers['X-Bz-Content-Sha1']])
    return Response.json({})
  })
  await f.send()
  assert.equal(tries, 4)
  assert.deepEqual(f.landed.map(([n]) => n).sort(), [1, 2, 3])
  assert.deepEqual(f.manifests[0].partSha1Array, [...f.landed].sort((a, b) => a[0] - b[0]).map(([, hash]) => hash))
})

test('unanswering storage has bounded tries and releases places for the next file', async (t) => {
  const f = await fixture(t)
  let attempts = 0
  f.setStorage((url, init) => { assert.ok(++attempts <= 30, 'unbounded retries'); return f.stall(init.signal) })
  await assert.rejects(f.send(), /ETIMEDOUT/)
  assert.ok(attempts >= 3 && attempts <= 30)
  f.setStorage(async () => Response.json({}))
  await f.send()
  assert.equal(f.manifests.length, 1)
})

test('queued parts request addresses only after their turn begins', async (t) => {
  const f = await fixture(t)
  // A file whose deadlines are all missed lowers the shared uplink to one place.
  f.setStorage((url, init) => f.stall(init.signal))
  await assert.rejects(f.send(), /ETIMEDOUT/)
  f.calls.length = 0
  let release, entered
  const ready = new Promise((resolve) => { entered = resolve })
  const gate = new Promise((resolve) => { release = resolve })
  let first = true
  f.setStorage(async () => { if (first) { first = false; entered(); await gate } return Response.json({}) })
  const sending = f.send()
  await ready
  // Long enough for the other parts to be encrypted and to queue.
  for (let i = 0; i < 200; i++) await new Promise((resolve) => setImmediate(resolve))
  const requested = f.calls.filter((url) => url.endsWith('/upload-part-url')).length
  release()
  await sending
  assert.equal(requested, 0)
})

test('direct deadline immediately switches to the backup route', async (t) => {
  const f = await fixture(t, true)
  f.setStorage((url, init) => url === pod ? Promise.resolve(Response.json({ fileId: 'receipt' })) : f.stall(init.signal))
  await f.send()
  assert.equal(f.calls.filter((url) => new URL(url).host === 'storage.test').length, 1)
  assert.ok(f.calls.some((url) => url === pod))
  assert.equal(f.manifests.length, 1)
})
