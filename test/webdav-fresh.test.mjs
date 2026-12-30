import assert from 'node:assert/strict'
import { test } from 'node:test'
import { withSessionFiles } from '../src/webdav/sessionFiles.mjs'
import { fixture } from './helpers/webdav.mjs'

test('ordinary dot underscore data reaches durable storage', async () => {
  const saved = []
  const vault = withSessionFiles({ async put(...args) { saved.push(args) } })
  await vault.put({ id: 'root' }, '._notes', [Buffer.from('notes')], 5, new AbortController().signal)
  assert.equal(saved.length, 1)
})

const put = (f, path, body, headers = {}) => f.request(path, 'PUT', {
  body, headers: { 'Content-Length': String(Buffer.byteLength(body)), ...headers },
})
const listings = (f) => f.calls.filter((call) => call.endpoint === '/api/files').length

for (const [header, value] of [['If-Match', (etag) => etag], ['If', (etag) => `([${etag}])`]]) test(`${header}: a version another device has replaced is refused at once, not after a minute`, async () => {
  const f = await fixture()
  try {
    assert.equal((await put(f, '/a.txt', 'one')).status, 201)
    const etag = (await f.request('/a.txt', 'HEAD')).headers.get('etag')
    const [row] = f.files.values()
    row.folder_id = 'the-other-devices-bin'
    const uploads = f.files.size
    assert.equal((await put(f, '/a.txt', 'two', { [header]: value(etag) })).status, 412)
    assert.equal(f.files.size, uploads)
  } finally { await f.stop() }
})

test('many plain writes into one folder do not load it again each time', async () => {
  const f = await fixture()
  try {
    await put(f, '/first.txt', 'x')
    const before = listings(f)
    for (let i = 0; i < 40; i++) assert.equal((await put(f, `/file-${i}.txt`, 'x', i % 2 ? { 'If-None-Match': '*' } : {})).status, 201)
    assert.equal(listings(f), before)
  } finally { await f.stop() }
})
