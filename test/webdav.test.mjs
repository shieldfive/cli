import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { stat } from 'node:fs/promises'
import http from 'node:http'
import { Readable } from 'node:stream'
import { test } from 'node:test'
import { encryptNameV6 } from '@shieldfive/crypto/vault'
import { newRowBoundId } from '../src/upload.mjs'
import { spoolBody } from '../src/webdav/content.mjs'

import { fixture } from './helpers/webdav.mjs'

const name = 'vidéo & 日本語.mp4'
const file = '/testing/' + encodeURIComponent(name)

async function status(f, path, method, expected, options) {
  const res = await f.request(path, method, options)
  assert.equal(res.status, expected, `${method} ${path}`)
  return res
}

test('encrypted DAV passes multipart upload, ranged video, copy, move, overwrite, and trash', async (t) => {
  const f = await fixture()
  t.after(() => f.stop())
  const bytes = randomBytes(6 * 1024 * 1024)
  assert.equal((await stat(f.credentials)).mode & 0o777, 0o600)
  await status(f, '/testing', 'MKCOL', 201)
  await status(f, file, 'PUT', 201, { body: bytes })
  assert.equal(f.calls.filter((c) => c.endpoint === '/api/files/upload-part-url').length, 2)
  const { ciphertext } = f.files.values().next().value
  assert.ok(ciphertext.length > bytes.length)
  assert.equal(ciphertext.includes(bytes.subarray(0, 100)), false)
  assert.ok(!JSON.stringify(f.calls).includes(name))
  const head = await status(f, file, 'HEAD', 200)
  assert.equal(Number(head.headers.get('content-length')), bytes.length)
  assert.ok(Number.isFinite(Date.parse(head.headers.get('last-modified'))))
  assert.equal((await head.arrayBuffer()).byteLength, 0)
  const tail = await status(f, file, 'GET', 206, { headers: { Range: 'bytes=-48' } })
  assert.equal(tail.headers.get('content-type'), 'video/mp4')
  assert.equal(tail.headers.get('etag'), head.headers.get('etag'))
  assert.deepEqual(Buffer.from(await tail.arrayBuffer()), bytes.subarray(-48))
  assert.equal(f.downloads.length, 2)
  assert.ok(f.downloads[1].start > 5 * 1024 * 1024)
  const cross = await status(f, file, 'GET', 206, { headers: { Range: 'bytes=5242876-5242884' } })
  assert.deepEqual(Buffer.from(await cross.arrayBuffer()), bytes.subarray(5242876, 5242885))
  assert.equal(f.downloads.length, 3) // header and overlapping frame reused
  const bad = await status(f, file, 'GET', 416, { headers: { Range: 'bytes=88888888-' } })
  assert.equal(bad.headers.get('content-range'), `bytes */${bytes.length}`)
  await status(f, file, 'GET', 304, { headers: { 'If-None-Match': tail.headers.get('etag') } })
  const listing = await status(f, '/testing/', 'PROPFIND', 207, { headers: { Depth: '1' } })
  assert.match(await listing.text(), /vidéo &amp; 日本語.mp4/)
  const props = await status(f, file, 'PROPFIND', 207, {
    headers: { Depth: '0' },
    body: '<propfind xmlns="DAV:"><prop><getetag/><x:foo xmlns:x="urn:custom"/></prop></propfind>',
  })
  assert.match(await props.text(), /urn:custom.*404 Not Found/)
  await status(f, file, 'COPY', 201, { headers: { Destination: f.url + 'copy' } })
  await status(f, '/copy', 'MOVE', 201, { headers: { Destination: '/moved', Overwrite: 'F' } })
  const copy = await status(f, '/moved', 'GET', 200)
  assert.deepEqual(Buffer.from(await copy.arrayBuffer()), bytes)
  assert.notEqual(copy.headers.get('etag'), tail.headers.get('etag'))
  await status(f, '/moved', 'PUT', 204, { body: Readable.from([Buffer.from('chunked'), Buffer.from(' body')]), duplex: 'half' })
  assert.equal(await (await status(f, '/moved', 'GET', 200)).text(), 'chunked body')
  await status(f, '/empty', 'PUT', 201, { body: '' })
  assert.equal((await (await status(f, '/empty', 'GET', 200)).arrayBuffer()).byteLength, 0)
  await status(f, '/moved', 'DELETE', 204)
  await status(f, '/moved', 'GET', 404)
  const bin = [...f.folders.values()].find((x) => x.is_bin)
  assert.equal([...f.files.values()].filter((x) => x.folder_id === bin.id).length, 2)
  assert.ok(!f.calls.some((c) => c.endpoint === '/api/files/delete'))
})

test('concurrent PUTs preserve the bytes at each destination', async (t) => {
  const f = await fixture({ batch: true })
  t.after(() => f.stop())
  assert.equal((await f.request('/input', 'MKCOL')).status, 201)
  assert.equal((await f.request('/input/first', 'PUT', { body: 'first' })).status, 201)
  const writes = Array.from({ length: 10 }, (_, i) =>
    f.request('/input/file-' + i, 'PUT', { body: 'payload-' + i }))
  const replies = await Promise.all(writes)
  assert.ok(replies.every((response) => response.status === 201))
  assert.equal((await f.request('/input', 'MOVE', { headers: { Destination: '/moved' } })).status, 201)
  const result = await f.request('/moved/file-9', 'GET')
  assert.equal(await result.text(), 'payload-9')
})

test('concurrent GETs batch distinct grants and share the same-file redemption', async (t) => {
  const f = await fixture()
  t.after(() => f.stop())
  await status(f, '/a', 'PUT', 201, { body: 'alpha' })
  await status(f, '/b', 'PUT', 201, { body: 'beta' })
  const paths = ['/a', '/b', '/a']
  const responses = await Promise.all(paths.map((path) => status(f, path, 'GET', 200)))
  assert.deepEqual(await Promise.all(responses.map((response) => response.text())), ['alpha', 'beta', 'alpha'])
  const grants = f.calls.filter(({ endpoint }) => endpoint === '/api/files/download')
  assert.equal(grants.length, 1)
  assert.deepEqual(new Set(grants[0].payload.fileIds), new Set(f.files.keys()))
})

test('redundant MKCOL and a sibling PUT do not wait for a long upload', async (t) => {
  let entered
  let release
  const started = new Promise((resolve) => { entered = resolve })
  const held = new Promise((resolve) => { release = resolve })
  const f = await fixture({ beforeSession: ({ sizeBytes }) => {
    if (sizeBytes === 4) {
      entered()
      return held
    }
  } })
  t.after(() => f.stop())
  assert.equal((await f.request('/input', 'MKCOL')).status, 201)
  const slow = f.request('/input/long', 'PUT', { body: 'hold' })
  try {
    await started
    assert.equal((await f.request('/input', 'MKCOL', { signal: AbortSignal.timeout(30_000) })).status, 405)
    assert.equal((await f.request('/input/short', 'PUT', { body: 'x', signal: AbortSignal.timeout(30_000) })).status, 201)
  } finally {
    release()
    assert.equal((await slow).status, 201)
  }
})

test('Finder can finish an AppleDouble write before closing a sibling chunked PUT', async (t) => {
  const f = await fixture()
  t.after(() => f.stop())
  const lock = async (path, signal) => {
    const response = await status(f, path, 'LOCK', 200, {
      signal,
      headers: { Depth: '0' },
      body: '<lockinfo xmlns="DAV:"><lockscope><exclusive/></lockscope><locktype><write/></locktype></lockinfo>',
    })
    await response.text()
    return response.headers.get('lock-token')
  }
  const zero = await status(f, '/photo', 'PUT', 201, { body: '' })
  const photoLock = await lock('/photo')
  let started
  const received = new Promise((resolve) => { started = resolve })
  let finish
  const closed = new Promise((resolve) => { finish = resolve })
  const signal = AbortSignal.timeout(30_000)
  const upload = f.request('/photo', 'PUT', {
    headers: { If: '(' + photoLock + ')', 'X-Expected-Entity-Length': '5' },
    body: Readable.from((async function* () {
      yield 'ph'
      started()
      await closed
      yield 'oto'
    })()),
    signal,
  })
  try {
    await received
    await status(f, '/._photo', 'PUT', 201, { body: '', signal })
    const sidecarLock = await lock('/._photo', signal)
    await status(f, '/._photo', 'PUT', 204, {
      headers: { If: '(' + sidecarLock + ')' }, body: 'metadata', signal,
    })
    await status(f, '/._photo', 'UNLOCK', 204, { headers: { 'Lock-Token': sidecarLock }, signal })
  } finally {
    finish()
    const replacement = await upload
    assert.equal(replacement.status, 204)
    assert.notEqual(replacement.headers.get('etag'), zero.headers.get('etag'))
    assert.ok(replacement.headers.get('last-modified'))
  }
  await status(f, '/photo', 'UNLOCK', 204, { headers: { 'Lock-Token': photoLock } })
  assert.equal(await (await status(f, '/photo', 'GET', 200)).text(), 'photo')
  assert.equal(await (await status(f, '/._photo', 'GET', 200)).text(), 'metadata')
})

test('loopback rejects foreign Host, browser traffic, and writes in read-only mode', async (t) => {
  const f = await fixture({ readOnly: true })
  t.after(() => f.stop())
  const request = (headers) => new Promise((resolve, reject) => {
    const req = http.request(f.url, { headers }, (res) => { res.resume(); resolve(res.statusCode) })
    req.on('error', reject).end()
  })
  assert.equal(await request({ Host: 'rebound.example', Authorization: f.authorization }), 421)
  assert.equal(await request({ Origin: 'https://other.example', Authorization: f.authorization }), 403)
  assert.equal(await request({ 'Sec-Fetch-Site': 'same-origin', Authorization: f.authorization }), 403)
  assert.equal(await request({ 'X-Forwarded-Host': 'other.example', Authorization: f.authorization }), 403)
  assert.equal(await request({}), 401)
  await status(f, '/never-upload', 'PUT', 405, { body: 'secret' })
  await status(f, '/', 'PROPFIND', 403)
  assert.equal(f.calls.length, 0)
})

test('DAV authenticates ciphertext chunks before returning plaintext', async (t) => {
  const f = await fixture()
  t.after(() => f.stop())
  await status(f, '/tamper', 'PUT', 201, { body: 'known content' })
  const { ciphertext } = f.files.values().next().value
  ciphertext[ciphertext.length - 1] ^= 1
  const get = await status(f, '/tamper', 'GET', 502)
  assert.equal(await get.text(), '')
})

test('an aborted PUT never becomes a ready vault file and can be replayed', async (t) => {
  const f = await fixture()
  t.after(() => f.stop())
  const bytes = randomBytes(6 * 1024 * 1024)
  const failed = http.request(new URL('interrupted', f.url), {
    method: 'PUT', headers: { Authorization: f.authorization, 'Content-Length': bytes.length },
  })
  failed.on('error', () => {})
  failed.write(bytes.subarray(0, 5 * 1024 * 1024 + 128 * 1024))
  try {
    const until = Date.now() + 10_000
    while (![...f.files.values()].some((row) => row.parts.size)) {
      if (Date.now() > until) throw new Error('upload never reached the first storage part')
      await new Promise((resolve) => setTimeout(resolve, 20))
    }
  } finally {
    failed.destroy()
  }
  await status(f, '/interrupted', 'GET', 404)
  await status(f, '/interrupted', 'PUT', 201, { body: bytes })
  assert.equal([...f.files.values()].filter((row) => row.ciphertext).length, 1)
  assert.deepEqual(Buffer.from(await (await status(f, '/interrupted', 'GET', 200)).arrayBuffer()), bytes)
})

test('Depth 1 consumes all cursor pages and reuses a warmed directory', async (t) => {
  const f = await fixture({ pageSize: 2 })
  t.after(() => f.stop())
  for (const name of ['page-one-a', 'page-one-b', 'page-two']) {
    const id = newRowBoundId()
    const envelope = await encryptNameV6({ rowId: id, name, folderKey: f.rootKey })
    f.files.set(id, {
      id, name: JSON.stringify(envelope), size_declared: 1, folder_id: null, ciphertext: Buffer.alloc(1),
    })
  }
  for (let i = 0; i < 2; i++) {
    const xml = await (await status(f, '/', 'PROPFIND', 207, { headers: { Depth: '1' } })).text()
    assert.equal((xml.match(/<D:response>/g) ?? []).length, 4)
    assert.match(xml, /page-two/)
  }
  assert.equal(f.calls.filter((call) => call.endpoint === '/api/files').length, 2)
})

test('encrypted spool replays its exact length and rejects bodies over the cap', async () => {
  const source = randomBytes(1024 * 1024 + 17)
  const signal = new AbortController().signal
  const spool = await spoolBody([source.subarray(0, 7), source.subarray(7)], signal, source.length)
  try {
    assert.equal(spool.size, source.length)
    const chunks = []
    for await (const chunk of spool.read()) chunks.push(chunk)
    assert.deepEqual(Buffer.concat(chunks), source)
  } finally {
    await spool.close()
  }
  await assert.rejects(spoolBody([source], signal, source.length - 1), { davStatus: 413 })
})

test('encrypted offset segments and dead properties survive a bridge restart', async (t) => {
  const f = await fixture({ separateProcess: true })
  t.after(() => f.stop())
  const id = randomBytes(32).toString('hex')
  const body = randomBytes(128 * 1024 + 19)
  const offset = 65_541
  const headers = { 'Upload-Id': id }
  const append = (start, bytes, expected = 204) => status(f, '/resume', 'PATCH', expected, {
    headers: { ...headers, 'Upload-Offset': String(start) }, body: bytes,
  })
  const first = await append(0, body.subarray(0, offset))
  assert.equal(first.headers.get('upload-offset'), String(offset))
  await status(f, '/resume', 'HEAD', 404)
  await status(f, '/', 'PROPPATCH', 207, { body:
    '<D:propertyupdate xmlns:D="DAV:" xmlns:T="urn:test"><D:set><D:prop><T:name>persisted</T:name></D:prop></D:set></D:propertyupdate>',
  })
  await f.restart(true)
  assert.match(await (await status(f, '/', 'PROPFIND', 207, { headers: { Depth: '0' } })).text(), /persisted/)
  assert.equal((await status(f, '/resume', 'PATCH', 204, { headers })).headers.get('upload-offset'), String(offset))
  await append(0, body.subarray(offset), 409)
  await append(offset, body.subarray(offset))
  await status(f, '/resume', 'PATCH', 201, {
    headers: { ...headers, 'Upload-Offset': String(body.length), 'Upload-Length': String(body.length), 'Upload-Complete': 'true' },
  })
  assert.deepEqual(Buffer.from(await (await status(f, '/resume', 'GET', 200)).arrayBuffer()), body)
})

test('interrupted overwrite before swap keeps the original path and bytes', async (t) => {
  let reachedSwap
  let release
  const reached = new Promise((resolve) => { reachedSwap = resolve })
  const blocked = new Promise((resolve) => { release = resolve })
  let uploadStarted
  const started = new Promise((resolve) => { uploadStarted = resolve })
  const f = await fixture({
    separateProcess: true,
    beforeSession(payload) {
      if (payload.sizeBytes === 10_000_000) uploadStarted()
    },
    async beforeMove(payload) {
      if (payload.items.length !== 2) return
      reachedSwap()
      await blocked
    },
  })
  t.after(() => f.stop())
  await status(f, '/overwrite', 'PUT', 201, { body: 'old bytes' })
  // An incomplete request cannot reach the two-row swap.
  const interrupted = http.request(new URL('overwrite', f.url), {
    method: 'PUT', headers: { Authorization: f.authorization, 'Content-Length': 10_000_000 },
  })
  interrupted.on('error', () => {})
  interrupted.write(Buffer.alloc(1024, 97))
  await started
  await f.restart(true)
  interrupted.destroy()
  const original = await status(f, '/overwrite', 'GET', 200)
  assert.equal(await original.text(), 'old bytes')
  // While the swap is pending, concurrent readers still resolve the old name.
  const result = status(f, '/overwrite', 'PUT', 204, { body: 'complete replacement' })
  try {
    await reached
    assert.equal(await (await status(f, '/overwrite', 'GET', 200)).text(), 'old bytes')
  } finally {
    release()
  }
  await result
  assert.equal(await (await status(f, '/overwrite', 'GET', 200)).text(), 'complete replacement')
})

test('explicit LAN credentials protect DAV and foreign absolute destinations are rejected', async (t) => {
  const { request } = await import('undici')
  const { serveWebDav } = await import('../src/webdav/http.mjs')
  const controller = new AbortController()
  const options = {
    bind: '0.0.0.0', username: 'nas', password: 'a-strong-fixture-password',
    rootKey: Buffer.alloc(32), signal: controller.signal,
  }
  await assert.rejects(serveWebDav({ ...options, password: undefined }), /both WebDAV credentials/)
  let ready
  const listening = new Promise((resolve) => { ready = resolve })
  const task = serveWebDav({
    ...options,
    onReady: ready,
    makeVault: () => ({ root: { id: 'root', folder: true }, children: async () => new Map() }),
  })
  t.after(() => {
    controller.abort()
    return task
  })
  const { url, credentials, generated } = await Promise.race([listening, task])
  assert.equal(credentials, undefined)
  assert.equal(generated, undefined)
  const endpoint = url.replace('0.0.0.0', '127.0.0.1')
  const authorization = 'Basic ' + Buffer.from('nas:a-strong-fixture-password').toString('base64')
  assert.equal((await request(endpoint, { method: 'OPTIONS', headers: { authorization: 'Basic Zm9vOmJhcg==' } })).statusCode, 401)
  assert.equal((await request(endpoint, { method: 'OPTIONS', headers: { authorization } })).statusCode, 200)
  const withHeaders = async (headers) =>
    (await request(endpoint, { method: 'OPTIONS', headers: { authorization, ...headers } })).statusCode
  assert.equal(await withHeaders({ referer: endpoint + 'folder?x=1' }), 200)
  assert.equal(await withHeaders({ host: 'nas.example:8765', referer: 'http://nas.example:8765/' }), 200)
  for (const referer of [
    'http://foreign.example/', 'http://nas.example:8766/', 'https://nas.example:8765/',
    'http://nas.example:8765@foreign.example/', 'http://nas.example:8765.evil.example/',
    '/relative', 'null', 'http://[', ['http://nas.example:8765/', 'http://foreign.example/'],
  ]) {
    assert.equal(await withHeaders({ host: 'nas.example:8765', referer }), 403, String(referer))
  }
  assert.equal(await withHeaders({ referer: endpoint, origin: new URL(endpoint).origin }), 403)
  assert.equal(await withHeaders({ referer: endpoint, 'sec-fetch-site': 'same-origin' }), 403)
  assert.equal(await withHeaders({ referer: endpoint, forwarded: 'host=nas.example' }), 403)
  assert.equal((await request(endpoint, { method: 'OPTIONS', headers: { authorization, 'X-Forwarded-Host': 'nas.example' } })).statusCode, 403)
  assert.equal((await request(endpoint + 'file', { method: 'MOVE', headers: {
    authorization, Destination: 'https://other.example/file',
  } })).statusCode, 400)
})
