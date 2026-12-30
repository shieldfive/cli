import assert from 'node:assert/strict'
import { request as plainRequest } from 'node:http'
import { test } from 'node:test'

import { parseRequest } from '../src/agent/protocol.mjs'
import { isSystemFile } from '../src/webdav/sessionFiles.mjs'
import { digestHeader, fixture } from './helpers/webdav.mjs'

const put = (f, path, body) => f.request(path, 'PUT', { body, headers: { 'Content-Length': String(Buffer.byteLength(body)) } })
const text = async (f, path) => (await f.request(path, 'GET')).text()
const move = (f, from, to) => f.request(from, 'MOVE', { headers: { Destination: new URL(to, f.url).href } })
const list = async (f, path = '/') => {
  const body = await (await f.request(path, 'PROPFIND', { headers: { Depth: '1' } })).text()
  return [...body.matchAll(/<D:href>([^<]+)</g)].map((m) => decodeURIComponent(m[1])).sort()
}

test('a mounted drive signs in with Digest only', async () => {
  const f = await fixture({ mount: true })
  try {
    assert.equal((await f.request('/', 'OPTIONS')).status, 200)
    const refused = async (Authorization, method = 'GET') => {
      const response = await f.request('/', method, { headers: { Authorization } })
      await response.body?.cancel()
      assert.equal(response.status, 401)
      assert.match(response.headers.get('www-authenticate'), /^Digest /)
    }
    await refused(f.authorization)
    await refused(digestHeader({ ...f, password: 'wrong' }, 'GET', '/'))
    await refused(digestHeader({ ...f, nonce: 'old' }, 'GET', '/'))
    await refused(digestHeader(f, 'GET', '/'), 'DELETE') // signed for another request
    await refused(digestHeader(f, 'GET', '/other'))
    await refused('Digest ')
  } finally { await f.stop() }
})

test('a large file sent without a password is taken in full before the challenge', async () => {
  const f = await fixture({ mount: true })
  try {
    let sent = 0
    let answer
    const piece = Buffer.alloc(1024 * 1024)
    await new Promise((resolve, reject) => {
      const req = plainRequest(new URL('/large.bin', f.url), { method: 'PUT', headers: { 'Content-Length': 12 * piece.length } }, (res) => {
        answer = { status: res.statusCode, sent }
        res.resume().on('end', resolve)
      })
      req.on('error', reject)
      void (async () => {
        for (let i = 0; i < 12; i++) {
          sent++
          await new Promise((done) => req.write(piece, done))
          await new Promise((done) => setTimeout(done, 5))
        }
        req.end()
      })()
    })
    assert.deepEqual(answer, { status: 401, sent: 12 })
    assert.equal(f.files.size, 0)
  } finally { await f.stop() }
})

// What macOS writes beside a file: header, one entry, its data.
const appleDouble = (data) => {
  const head = Buffer.alloc(38)
  head.writeUInt32BE(0x00051607, 0)
  head.writeUInt32BE(0x00020000, 4)
  head.writeUInt16BE(1, 24)
  head.writeUInt32BE(9, 26)
  head.writeUInt32BE(38, 30)
  head.writeUInt32BE(Buffer.byteLength(data), 34)
  return head.toString('latin1') + data
}

test('the system\'s hidden files stay out of the vault, real files reach it', async () => {
  const f = await fixture({ mount: true })
  const uploads = () => f.calls.filter((call) => call.endpoint === '/api/files/create-upload-session').length
  try {
    assert.equal((await put(f, '/a.txt', 'one')).status, 201)
    for (const body of ['first', 'second']) await put(f, '/._a.txt', appleDouble(body))
    assert.equal((await put(f, '/.DS_Store', '')).status, 201)
    assert.equal(await text(f, '/._a.txt'), appleDouble('second'))
    assert.equal(await text(f, '/.DS_Store'), '')
    assert.deepEqual(await list(f), ['/', '/.DS_Store', '/._a.txt', '/a.txt'])
    const part = await f.request('/._a.txt', 'GET', { headers: { Range: 'bytes=39-41' } })
    assert.deepEqual([part.status, await part.text()], [206, 'eco'])

    assert.equal((await move(f, '/._a.txt', '/._b.txt')).status, 201)
    assert.equal((await move(f, '/a.txt', '/b.txt')).status, 201)
    assert.equal((await f.request('/.DS_Store', 'DELETE')).status, 204)
    assert.deepEqual(await list(f), ['/', '/._b.txt', '/b.txt'])
    assert.deepEqual([uploads(), f.files.size], [1, 1])
    assert.equal(await text(f, '/b.txt'), 'one')
  } finally { await f.stop() }
})

test('a file is never lost between the vault and the session files', async () => {
  const f = await fixture({ mount: true })
  try {
    // Renaming a real file to a hidden name keeps it in the vault.
    await put(f, '/real.txt', 'real')
    await put(f, '/._x', 'companion')
    assert.equal((await move(f, '/real.txt', '/._x')).status, 204)
    assert.equal(await text(f, '/._x'), 'real')
    // Giving a session file a normal name puts it in the vault.
    await put(f, '/._draft', 'draft')
    assert.equal((await move(f, '/._draft', '/draft.txt')).status, 201)
    await put(f, '/._newer', 'newer')
    assert.equal((await move(f, '/._newer', '/draft.txt')).status, 204)
    // A new bridge has only what is in the vault.
    await f.restart()
    assert.deepEqual([await text(f, '/._x'), await text(f, '/draft.txt')], ['real', 'newer'])
  } finally { await f.stop() }
})

test('without a mount nothing changes', async () => {
  const f = await fixture()
  try {
    await put(f, '/._a.txt', 'kept')
    assert.equal(f.files.size, 1)
  } finally { await f.stop() }
})

test('only names macOS makes itself count as system files', () => {
  assert.deepEqual(['.DS_Store', '._a', '.env', '.gitignore', 'a._b'].map(isSystemFile), [true, true, false, false, false])
})

test('the agent passes a mount on, and refuses one with a chosen address or password', () => {
  const parse = (args) => parseRequest(JSON.stringify({ id: '1', op: 'webdav', args: { port: 0, ...args } }))
  assert.equal(parse({ mount: true }).args.mount, true)
  assert.equal('mount' in parse({}).args, false)
  assert.throws(() => parse({ mount: true, bind: '0.0.0.0' }), /this computer/)
  assert.throws(() => parse({ mount: true, username: 'a', password: 'b' }), /own credentials/)
})
