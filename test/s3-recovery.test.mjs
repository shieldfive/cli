import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { test } from 'node:test'

import { programFixture } from './helpers/program.mjs'
import { keysOf, prefixesOf, s3Client } from './helpers/s3client.mjs'

const B = '/shieldfive'
const md5 = (data) => createHash('md5').update(data).digest('hex')
async function start(t, options, vaultOptions) {
  const f = await programFixture(options)
  t.after(() => f.stop())
  return { f, s3: s3Client(await f.s3(vaultOptions)) }
}

test('copies, and changes only the metadata of a file copied onto itself', async (t) => {
  const { f, s3 } = await start(t)
  await s3('PUT', `${B}/a b`, { body: 'data', headers: { 'x-amz-meta-mtime': '1' } })
  assert.equal((await s3('PUT', `${B}/c`, { headers: { 'x-amz-copy-source': `${B}/a%20b` } })).status, 200)
  assert.equal((await s3('GET', `${B}/c`)).headers['x-amz-meta-mtime'], '1')
  const uploads = f.files.size
  await s3('PUT', `${B}/c`, { headers: { 'x-amz-copy-source': `${B}/c`, 'x-amz-metadata-directive': 'REPLACE', 'x-amz-meta-mtime': '2' } })
  const got = await s3('GET', `${B}/c`)
  assert.equal(got.headers['x-amz-meta-mtime'], '2')
  assert.equal(got.text, 'data')
  assert.equal(got.headers.etag, `"${md5('data')}"`)
  assert.equal(f.files.size, uploads)
})

test('conditional requests', async (t) => {
  const { s3 } = await start(t)
  const { headers: { etag } } = await s3('PUT', `${B}/x`, { body: 'data', headers: { 'if-none-match': '*' } })
  assert.equal((await s3('PUT', `${B}/x`, { body: 'no', headers: { 'if-none-match': '*' } })).code, 'PreconditionFailed')
  assert.equal((await s3('PUT', `${B}/x`, { body: 'no', headers: { 'if-match': '"other"' } })).code, 'PreconditionFailed')
  assert.equal((await s3('GET', `${B}/x`, { headers: { 'if-none-match': etag } })).status, 304)
  assert.equal((await s3('GET', `${B}/x`, { headers: { 'if-match': '"other"' } })).status, 412)
  assert.equal((await s3('PUT', `${B}/x`, { body: 'yes', headers: { 'if-match': etag } })).status, 200)
})

test('recovers from a slow server, a failed storage upload and a lost answer', async (t) => {
  const { f, s3 } = await start(t)
  f.state.limit = 1
  f.state.failPuts = 2
  f.state.failFinalize = 1
  const body = randomBytes(1000)
  assert.equal((await s3('PUT', `${B}/x`, { body })).status, 200)
  assert.deepEqual((await s3('GET', `${B}/x`)).bytes, body)
  assert.equal(f.files.size, 1)
  // A big body cannot be sent twice from here: the program is told to retry.
  f.state.failPuts = 1
  const big = await s3('PUT', `${B}/big`, { body: randomBytes(9 * 1024 * 1024) })
  assert.equal(big.code, 'SlowDown')
  assert.equal(f.files.size, 1)
  assert.equal((await s3('GET', `${B}/big`)).code, 'NoSuchKey')
})

test('says so when space is used up or a file is too large, without a retry loop', async (t) => {
  const { s3 } = await start(t, { budget: 3000 })
  const full = await s3('PUT', `${B}/x`, { body: randomBytes(5000) })
  assert.equal(full.status, 403)
  assert.equal(full.code, 'QuotaExceeded')
  const large = await s3('PUT', `${B}/x`, {
    payload: 'STREAMING-UNSIGNED-PAYLOAD-TRAILER', body: '0\r\n\r\n', headers: { 'x-amz-decoded-content-length': '5000000000' },
  })
  assert.equal(large.code, 'EntityTooLarge')
})

test('a file from another app is listed, and says when it will open', async (t) => {
  const { f, s3 } = await start(t)
  await s3('PUT', `${B}/x`, { body: 'data' })
  f.lock([...f.files.keys()][0])
  const again = s3Client(await f.s3())
  assert.deepEqual(keysOf(await again('GET', B)), ['x'])
  const got = await again('GET', `${B}/x`)
  assert.equal(got.status, 403)
  assert.match(got.message, /after you next unlock your vault/)
})

test('reads a file whose bytes only come through ShieldFive', async (t) => {
  const { f, s3 } = await start(t)
  const body = randomBytes(9 * 1024 * 1024)
  await s3('PUT', `${B}/x`, { body })
  f.state.stream.add([...f.files.keys()][0])
  assert.deepEqual((await s3('GET', `${B}/x`)).bytes, body)
  assert.deepEqual((await s3('GET', `${B}/x`, { headers: { range: 'bytes=8000000-8000009' } })).bytes, body.subarray(8000000, 8000010))
  assert.equal(f.calls.filter((call) => call.endsWith('/download')).length, 1)
})

test('two files with one name: the newest is the one a program sees', async (t) => {
  const { f, s3 } = await start(t)
  // An overwrite cut short after the new file was stored.
  const vault = await f.vault()
  await vault.put(vault.root, 'x', ['old'], 3, AbortSignal.timeout(5000))
  await new Promise((resolve) => setTimeout(resolve, 5))
  await vault.put(vault.root, 'x', ['new!'], 4, AbortSignal.timeout(5000))
  const again = s3Client(await f.s3())
  assert.equal((await again('GET', `${B}/x`)).text, 'new!')
  assert.deepEqual(keysOf(await again('GET', B)), ['x'])
  // Deleting the name removes both: the old one must not come back.
  await again('DELETE', `${B}/x`)
  assert.deepEqual(keysOf(await again('GET', B)), [])
  assert.equal((await f.tree(f.trashId)).length, 2)
  assert.ok(s3)
})

test('parallel uploads into a new folder make that folder once', async (t) => {
  const { f, s3 } = await start(t)
  await Promise.all(Array.from({ length: 12 }, (_, i) => s3('PUT', `${B}/new/deep/${i}`, { body: String(i) })))
  assert.equal((await f.tree(f.topIds[0])).filter((path) => path.endsWith('/')).length, 2)
})

test('operations it does not have are refused by name', async (t) => {
  const { s3 } = await start(t)
  for (const query of [{ acl: '' }, { tagging: '' }, { versions: '' }, { policy: '' }]) assert.equal((await s3('GET', B, { query })).code, 'NotImplemented')
  assert.equal((await s3('GET', '/other')).code, 'NoSuchBucket')
  assert.equal((await s3('PUT', '/other')).code, 'AccessDenied')
  assert.equal((await s3('DELETE', B)).code, 'BucketNotEmpty')
  assert.match((await s3('GET', '/')).text, /<Name>shieldfive<\/Name>/)
})
