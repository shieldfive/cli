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
