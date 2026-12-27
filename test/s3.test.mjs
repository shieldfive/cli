import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { readdir } from 'node:fs/promises'
import { test } from 'node:test'
import { crc32 } from 'node:zlib'

import { programFixture } from './helpers/program.mjs'
import { keysOf, prefixesOf, s3Client } from './helpers/s3client.mjs'

const B = '/shieldfive'
const md5 = (data) => createHash('md5').update(data).digest('hex')
async function start(t, options, vaultOptions) {
  const f = await programFixture(options)
  t.after(() => f.stop())
  return { f, s3: s3Client(await f.s3(vaultOptions)) }
}

test('stores, lists, reads, replaces and removes a file', async (t) => {
  const { f, s3 } = await start(t)
  const first = randomBytes(6 * 1024 * 1024)
  const put = await s3('PUT', `${B}/a/b/one.bin`, { body: first, headers: { 'x-amz-meta-mtime': '1.5', 'content-type': 'text/x-test' } })
  assert.equal(put.status, 200)
  assert.equal(put.headers.etag, `"${md5(first)}"`)
  const got = await s3('GET', `${B}/a/b/one.bin`)
  assert.deepEqual(got.bytes, first)
  assert.equal(got.headers.etag, put.headers.etag)
  assert.equal(got.headers['x-amz-meta-mtime'], '1.5')
  assert.equal(got.headers['content-type'], 'text/x-test')
  // Across the 5 MiB chunk border, from the end, and past the end.
  const range = async (value) => s3('GET', `${B}/a/b/one.bin`, { headers: { range: value } })
  const middle = await range('bytes=5242870-5242890')
  assert.equal(middle.status, 206)
  assert.deepEqual(middle.bytes, first.subarray(5242870, 5242891))
  assert.deepEqual((await range('bytes=-10')).bytes, first.subarray(-10))
  assert.equal((await range('bytes=9999999-')).code, 'InvalidRange')
  const head = await s3('HEAD', `${B}/a/b/one.bin`)
  assert.equal(head.headers['content-length'], String(first.length))

  await s3('PUT', `${B}/a/b/one.bin`, { body: 'second' })
  assert.equal((await s3('GET', `${B}/a/b/one.bin`)).text, 'second')
  assert.deepEqual(await f.tree(f.topIds[0]), ['a/', 'a/b/', 'a/b/one.bin'])
  // Replaced files go to the Bin, never away.
  assert.deepEqual(await f.tree(f.trashId), ['one.bin'])
  assert.equal((await s3('DELETE', `${B}/a/b/one.bin`)).status, 204)
  assert.equal((await s3('DELETE', `${B}/a/b/one.bin`)).status, 204)
  assert.equal((await s3('GET', `${B}/a/b/one.bin`)).code, 'NoSuchKey')
  assert.deepEqual(await f.tree(f.trashId), ['one.bin', 'one.bin'])
  // What reached storage is not the file.
  for (const { ciphertext } of f.files.values()) assert.equal(ciphertext.indexOf('second'), -1)
})

test('keeps details across a restart, and works without them', async (t) => {
  const { f, s3 } = await start(t)
  await s3('PUT', `${B}/x`, { body: 'data', headers: { 'x-amz-meta-mtime': '7' } })
  const again = s3Client(await f.s3())
  const kept = await again('HEAD', `${B}/x`)
  assert.equal(kept.headers['x-amz-meta-mtime'], '7')
  assert.equal(kept.headers.etag, `"${md5('data')}"`)
  // Nothing readable about the file is on disk.
  const [name] = await readdir(f.stateDirectory)
  assert.match(name, /^[0-9a-f]{64}$/)
})

test('refuses wrong keys and changed requests', async (t) => {
  const { f, s3 } = await start(t)
  assert.equal((await s3('GET', `${B}/x`, { secret: 'wrong' })).code, 'SignatureDoesNotMatch')
  assert.equal((await s3('GET', `${B}/x`, { id: 'SFOTHER' })).code, 'InvalidAccessKeyId')
  assert.equal((await s3('GET', `${B}/x`, { date: new Date(Date.now() - 20 * 60_000) })).code, 'RequestTimeTooSkewed')
  assert.equal((await s3('PUT', `${B}/x`, { body: 'good', tamper: 'evil' })).code, 'XAmzContentSHA256Mismatch')
  assert.equal((await s3('PUT', `${B}/x`, { body: 'good', headers: { 'content-md5': Buffer.from(md5('evil'), 'hex').toString('base64') } })).code, 'BadDigest')
  assert.equal(await (await fetch((await f.s3()).endpoint + '/shieldfive')).status, 403)
  // None of them stored anything, or left an upload behind.
  assert.equal(f.files.size, 0)
})

test('a revoked key stops within seconds and says why', async (t) => {
  const { f, s3 } = await start(t)
  await s3('PUT', `${B}/x`, { body: 'data' })
  f.state.revoked = true
  // Anything that needs the server fails at once.
  const write = await s3('PUT', `${B}/y`, { body: 'data' })
  assert.equal(write.status, 403)
  assert.equal(write.code, 'InvalidAccessKeyId')
  assert.match(write.message, /revoked or has expired/)
  assert.equal((await s3('GET', `${B}/x`)).code, 'InvalidAccessKeyId')
  assert.equal((await s3('GET', B)).code, 'InvalidAccessKeyId')
  await assert.rejects(f.vault(), { code: 'key_refused' })
})

test('listings notice a revoked key without any other request', async (t) => {
  const { f, s3 } = await start(t)
  assert.equal((await s3('GET', B)).status, 200)
  f.state.revoked = true
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() + 11_000 })
  assert.equal((await s3('GET', B)).code, 'InvalidAccessKeyId')
})

test('a read-only key reads and changes nothing', async (t) => {
  const f = await programFixture()
  t.after(() => f.stop())
  const writer = s3Client(await f.s3())
  await writer('PUT', `${B}/x`, { body: 'data' })
  for (const readOnly of ['flag', 'key']) {
    if (readOnly === 'key') f.scopes.splice(1)
    const s3 = s3Client(await f.s3({ readOnly: readOnly === 'flag' }))
    assert.equal((await s3('GET', `${B}/x`)).text, 'data')
    const upload = { query: { uploads: '' } }
    for (const [method, path, options] of [
      ['PUT', '/y', { body: 'z' }], ['PUT', '/x', { body: 'z' }], ['PUT', '/dir/', {}], ['DELETE', '/x'], ['DELETE', '/none'], ['POST', '/y', upload],
      ['PUT', '/y', { headers: { 'x-amz-copy-source': `${B}/x` } }],
      ['PUT', '/x', { headers: { 'x-amz-copy-source': `${B}/x`, 'x-amz-metadata-directive': 'REPLACE' } }],
    ]) assert.equal((await s3(method, B + path, options)).code, 'AccessDenied', `${readOnly} ${method} ${path}`)
    const many = await s3('POST', B, { query: { delete: '' }, body: '<Delete><Object><Key>x</Key></Object></Delete>' })
    assert.match(many.text, /<Error><Key>x<\/Key><Code>AccessDenied/)
    assert.equal((await s3('GET', `${B}/x`)).text, 'data')
  }
  assert.equal(f.files.size, 1)
})

test('a key to one folder sees only that folder', async (t) => {
  const { f, s3 } = await start(t)
  const inside = await f.addFolder('inside', f.topIds[0])
  await f.addFolder('secret', f.privateId)
  const again = s3Client(await f.s3())
  assert.deepEqual(prefixesOf(await again('GET', B, { query: { delimiter: '/' } })), ['inside/'])
  assert.deepEqual(keysOf(await again('GET', B)), ['inside/'])
  for (const path of ['/Private/x', '/../Private/x', '/%2e%2e/x', '/inside/../../Private/x']) {
    assert.notEqual((await again('GET', B + path)).status, 200, path)
  }
  // Even a server that is asked directly refuses a folder outside.
  const vault = await f.vault()
  const outside = { ...vault.root, id: f.privateId, virtual: false }
  await assert.rejects(vault.put(outside, 'x', ['data'], 4, AbortSignal.timeout(5000)), { davStatus: 404 })
  assert.ok(inside && s3)
})

test('a key to several folders shows them side by side and takes files only inside them', async (t) => {
  const { s3 } = await start(t, { folders: ['Docs', 'Photos'] })
  assert.deepEqual(prefixesOf(await s3('GET', B, { query: { delimiter: '/' } })), ['Docs/', 'Photos/'])
  assert.equal((await s3('PUT', `${B}/Docs/a`, { body: 'x' })).status, 200)
  for (const path of ['/loose', '/New/a']) {
    const refused = await s3('PUT', B + path, { body: 'x' })
    assert.equal(refused.code, 'AccessDenied')
    assert.match(refused.message, /inside one of the folders/)
  }
  // The key's own folders stay.
  assert.equal((await s3('DELETE', `${B}/Photos/`)).status, 204)
  assert.deepEqual(prefixesOf(await s3('GET', B, { query: { delimiter: '/' } })), ['Docs/', 'Photos/'])
})

test('keeps unusual names, and refuses the ones a vault cannot hold', async (t) => {
  const { f, s3 } = await start(t)
  const names = ['résumé 日本語 🎉.txt', 'a+b & c=d%20?#.txt', "quote's \"x\" <y>.txt", ' lead and trail ', '~tilde!*().txt', 'e\u0301', 'é', 'Case', 'case', '.hidden', 'x'.repeat(255)]
  for (const name of names) assert.equal((await s3('PUT', `${B}/dir/${name}`, { body: name })).status, 200, name)
  for (const name of names) assert.equal((await s3('GET', `${B}/dir/${name}`)).text, name)
  const listed = keysOf(await s3('GET', B, { query: { 'list-type': '2', 'encoding-type': 'url' } })).map(decodeURIComponent)
  const bytes = names.map((name) => Buffer.from(`dir/${name}`)).sort(Buffer.compare).map(String)
  assert.deepEqual(listed, bytes)
  assert.deepEqual((await f.tree(f.topIds[0])).slice(1), bytes.toSorted())
  for (const name of ['a//b', 'back\\slash', 'nul\u0000', 'line\nbreak']) {
    assert.equal((await s3('PUT', `${B}/${name}`, { body: 'x' })).code, 'InvalidArgument', JSON.stringify(name))
  }
  // Addresses cannot carry these; a request body can.
  const dots = await s3('POST', B, { query: { delete: '' }, body: '<Delete><Object><Key>../up</Key></Object><Object><Key>./x</Key></Object></Delete>' })
  assert.equal(dots.text.match(/InvalidArgument/g).length, 2)
})

test('lists in pages, both versions, with and without folders', async (t) => {
  const { s3 } = await start(t)
  const keys = ['a.txt', 'a/1', 'a/2', 'b/c/1', 'b/d', 'z']
  await Promise.all(keys.map((key) => s3('PUT', `${B}/${key}`, { body: key })))
  await s3('PUT', `${B}/empty/`)
  const all = ['a.txt', 'a/1', 'a/2', 'b/c/1', 'b/d', 'empty/', 'z']
  for (const v2 of [true, false]) {
    for (const [delimiter, expected] of [['', all], ['/', ['a.txt', 'a/', 'b/', 'empty/', 'z']]]) {
      const found = []
      for (let next, pages = 0; pages < 10; pages++) {
        const page = await s3('GET', B, { query: { 'max-keys': '2', ...(delimiter && { delimiter }), ...(v2 && { 'list-type': '2' }), ...(next && { [v2 ? 'continuation-token' : 'marker']: next }) } })
        found.push(...[...keysOf(page), ...prefixesOf(page)].sort())
        next = /<Next(?:ContinuationToken|Marker)>(.*?)</.exec(page.text)?.[1]
        if (!next) break
      }
      assert.deepEqual(found, expected, `v2=${v2} delimiter=${delimiter}`)
    }
  }
  assert.deepEqual(keysOf(await s3('GET', B, { query: { prefix: 'a' } })), ['a.txt', 'a/1', 'a/2'])
  assert.deepEqual(keysOf(await s3('GET', B, { query: { prefix: 'b/c/' } })), ['b/c/1'])
  assert.deepEqual(keysOf(await s3('GET', B, { query: { prefix: 'none/' } })), [])
  assert.deepEqual(prefixesOf(await s3('GET', B, { query: { delimiter: 'c' } })), ['b/c'])
  const removed = await s3('POST', B, { query: { delete: '' }, body: `<Delete>${all.map((k) => `<Object><Key>${k}</Key></Object>`).join('')}</Delete>` })
  assert.equal(removed.text.match(/<Deleted>/g).length, all.length)
  // Emptied folders stay, as empty folders.
  assert.deepEqual(keysOf(await s3('GET', B)), ['a/', 'b/c/'])
})

test('multipart: parts in any order, again, listed, completed and cancelled', async (t) => {
  const { f, s3 } = await start(t)
  const data = randomBytes(12 * 1024 * 1024)
  const size = 5 * 1024 * 1024
  const path = `${B}/dir/big.bin`
  const begin = async () => /<UploadId>(.*?)</.exec((await s3('POST', path, { query: { uploads: '' }, headers: { 'x-amz-meta-mtime': '3' } })).text)[1]
  const uploadId = await begin()
  const part = (n, body = data.subarray((n - 1) * size, n * size)) => s3('PUT', path, { query: { partNumber: String(n), uploadId }, body })
  await part(3)
  await part(1, Buffer.from('wrong, sent again below'))
  const etags = [null, ...(await Promise.all([part(1), part(2), part(3)])).map(({ headers }) => headers.etag)]
  assert.equal((await s3('GET', path, { query: { uploadId } })).text.match(/<Part>/g).length, 3)
  const finish = (numbers) => s3('POST', path, {
    query: { uploadId }, body: `<CompleteMultipartUpload>${numbers.map((n) => `<Part><PartNumber>${n}</PartNumber><ETag>${etags[n].replaceAll('"', '&quot;')}</ETag></Part>`).join('')}</CompleteMultipartUpload>`,
  })
  assert.equal((await finish([2, 1])).code, 'InvalidPartOrder')
  const done = await finish([1, 2, 3])
  assert.equal(done.status, 200)
  assert.match(done.text, /<ETag>&quot;[0-9a-f]{32}-3&quot;/)
  const got = await s3('GET', path)
  assert.deepEqual(got.bytes, data)
  assert.equal(got.headers['x-amz-meta-mtime'], '3')
  assert.equal((await finish([1, 2, 3])).code, 'NoSuchUpload')
  const cancelled = await begin()
  assert.equal((await s3('DELETE', path, { query: { uploadId: cancelled } })).status, 204)
  assert.equal((await s3('PUT', path, { query: { partNumber: '1', uploadId: cancelled }, body: 'x' })).code, 'NoSuchUpload')
  assert.equal([...f.files.values()].length, 1)
})

test('aws-chunked bodies with a trailing checksum, as current AWS SDKs send them', async (t) => {
  const { f, s3 } = await start(t)
  const sum = (text) => Buffer.from(crc32(text).toString(16).padStart(8, '0'), 'hex').toString('base64')
  const send = (checksum) => s3('PUT', `${B}/x`, {
    payload: 'STREAMING-UNSIGNED-PAYLOAD-TRAILER', body: `5\r\nhello\r\n0\r\nx-amz-checksum-crc32:${checksum}\r\n\r\n`,
    headers: { 'content-encoding': 'aws-chunked', 'x-amz-decoded-content-length': '5', 'x-amz-trailer': 'x-amz-checksum-crc32' },
  })
  assert.equal((await send(sum('other'))).code, 'BadDigest')
  assert.equal(f.files.size, 0)
  assert.equal((await send(sum('hello'))).status, 200)
  const got = await s3('GET', `${B}/x`)
  assert.equal(got.text, 'hello')
  assert.equal(got.headers['content-encoding'], undefined)
})
