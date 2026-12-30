import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createHash } from 'node:crypto'
import { writeFile, unlink } from 'node:fs/promises'
import { withUploadRetry, uploadFile, deleteUpload } from '../src/upload.mjs'
import { refreshAccessToken } from '../src/auth.mjs'
import { concat, referenceDecrypt } from './v1Reference.mjs'
import { networkRequest, resolveToken } from '../src/network.mjs'
import { createSessionTokens } from '../src/sync.mjs'

// Advance only retry sleeps; no network or wall-clock waiting.
function clock(t) {
  let now = 0
  t.mock.method(Date, 'now', () => now)
  t.mock.method(Math, 'random', () => 0)
  t.mock.method(globalThis, 'setTimeout', (fn, ms) => {
    now += ms
    queueMicrotask(fn)
    return 0
  })
  return () => now
}
for (const code of ['ENETUNREACH', 'ENOTFOUND', 'ECONNRESET', 'ETIMEDOUT']) {
  test(`two minute ${code} outage preserves the attempt budget`, async t => {
    const now = clock(t)
    let calls = 0
    const result = await withUploadRetry(async () => {
      calls++
      return networkRequest('https://offline.invalid', {}, 'Get upload credentials', 30000,
        async () => {
          if (now() < 120000) throw Object.assign(new Error('offline'), { code })
          return 'connected'
        })
    }, undefined, 3)
    assert.equal(result, 'connected')
    assert.ok(calls > 3)
    assert.equal(now(), 120000)
  })
}
test('persistent outage eventually rejects with its network diagnostic', async t => {
  const now = clock(t)
  await assert.rejects(withUploadRetry(() => networkRequest('https://offline.invalid', {}, 'Create upload session', 30000,
    async () => { throw Object.assign(new Error('offline'), { code: 'ENETUNREACH' }) }), undefined, 3), /ENETUNREACH/)
  assert.ok(now() >= 1800000)
  assert.ok(now() < 1900000)
})
for (const error of [
  { status: 401 }, { status: 402 }, { status: 413 },
  { uploadNetworkError: true, networkCode: 'TLS CERT_HAS_EXPIRED' },
  { uploadNetworkError: true, networkCode: 'ENOTFOUND', storageFailure: true },
]) {
  test(`bounded failure ${JSON.stringify(error)}`, async t => {
    const now = clock(t)
    let calls = 0
    await assert.rejects(withUploadRetry(async () => { calls++; throw Object.assign(new Error('refused'), error) }, undefined, 3))
    assert.ok(calls <= 3)
    assert.ok(now() < 120000)
  })
}
test('cleanup opt-out never waits out an outage', async t => {
  const now = clock(t)
  await assert.rejects(withUploadRetry(async () => { throw Object.assign(new Error('offline'), { uploadNetworkError: true }) }, undefined, 2, undefined, { waitOutOutage: false }))
  assert.ok(now() < 120000)
})
test('the sign-in runs out while offline: renewed when the connection is back', async t => {
  const now = clock(t)
  let refreshes = 0
  const fetchImpl = async () => {
    refreshes++
    if (now() < 120_000) throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ENETUNREACH' } })
    return Response.json({ access_token: 'fresh', refresh_token: 'next', expires_in: 3600 })
  }
  const tokens = createSessionTokens({ accessToken: 'expired', refreshToken: 'refresh', expiresAt: 1, now,
    refresh: token => refreshAccessToken({ supabaseUrl: 'https://auth.invalid', anonKey: 'k', refreshToken: token, fetchImpl }) })
  assert.equal(await withUploadRetry(() => tokens(), undefined, 3), 'fresh')
  assert.ok(refreshes > 3)
})
test('a sign-in the server refuses to renew fails at once', async t => {
  const now = clock(t)
  const tokens = createSessionTokens({ accessToken: 'expired', refreshToken: 'refresh', expiresAt: 1, now,
    refresh: token => refreshAccessToken({ supabaseUrl: 'https://auth.invalid', anonKey: 'k', refreshToken: token,
      fetchImpl: async () => Response.json({}, { status: 400 }) }) })
  await assert.rejects(withUploadRetry(() => tokens()), /HTTP 400/)
  assert.ok(now() < 1000)
})

for (const outageCode of ['ENETUNREACH', 'ENOTFOUND', 'ECONNRESET', 'ETIMEDOUT'])
for (const phase of ['create-upload-session', 'upload-part-url', 'storage', 'complete-upload', 'direct', 'blocked-storage', 'everything']) {
  test(`fake-fetch integrated outage: ${phase} ${outageCode}`, async t => {
    const now = clock(t)
    const path = new URL(`./outage-fixture-${process.pid}-${phase}-${outageCode}.bin`, import.meta.url)
    await writeFile(path, Buffer.from('abcdefghijklmnopqrst'))
    t.after(() => unlink(path))
    const id = '01928c3a-1b2c-7d3e-8f40-123456789abc'
    const stored = new Map()
    let sessions = 0, start, manifest, createBody, completed = false
    const committed = new Set()
    const bodies = []
    t.mock.method(globalThis, 'fetch', async (url, init) => {
      const route = new URL(url).pathname.split('/').at(-1)
      // The computer itself is offline, in the middle of the file.
      if (phase === 'everything' && stored.size >= 1) {
        start ??= now()
        if (now() - start < 120000) throw Object.assign(new Error('offline'), { code: outageCode })
      }
      const target = ['direct', 'blocked-storage'].includes(phase) ? 'storage' : phase
      if (route === target && (route !== 'storage' || stored.size >= (phase === 'direct' ? 0 : 1))) {
        start ??= now()
        if (now() - start < 120000) {
          if (route === 'complete-upload') { completed = true; bodies.push(init.body); committed.add(JSON.parse(init.body).fileId) }
          throw Object.assign(new Error('offline'), { code: outageCode })
        }
      }
      if (route === 'delete') return Response.json({ ok: true })
      if (route === 'uptime' && phase === 'blocked-storage') return Response.json({ ok: true })
      if (route === 'uptime') throw Object.assign(new Error('offline'), { code: 'ENETUNREACH' })
      if (route === 'create-upload-session') {
        sessions++
        createBody = JSON.parse(init.body)
        return Response.json({ fileId: id, uploadKind: phase === 'direct' ? 'direct' : 's3-multipart', nativeDirect: false, uploadUrl: 'https://storage.invalid/storage', b2FileId: 'one', chunkSize: phase === 'direct' ? 100 : 8, proofKey: 'ab'.repeat(32) })
      }
      if (route === 'upload-part-url') return Response.json({ uploadKind: phase === 'direct' ? 'direct' : 's3-multipart', uploadUrl: `https://storage.invalid/storage?part=${JSON.parse(init.body).partNumber ?? 1}` })
      if (route === 'storage') {
        const part = new URL(url).searchParams.get('part') ?? '1'
        assert.equal(stored.has(part), false)
        const bytes = Buffer.from(init.body)
        stored.set(part, bytes)
        return new Response(null, { headers: { ETag: createHash('md5').update(bytes).digest('hex') } })
      }
      if (route === 'complete-upload') {
        manifest = JSON.parse(init.body)
        committed.add(manifest.fileId)
        for (const body of bodies) assert.equal(body, init.body)
        completed = true
        return Response.json({ ok: true })
      }
      throw new Error(`unexpected route ${route}`)
    })
    const uploading = uploadFile({ apiBaseUrl: 'https://api.invalid', accessToken: 'token', rootKey: new Uint8Array(32).fill(1), name: 'outage.bin', path, size: 20, rowId: id, thumbnail: null })
    if (phase === 'storage' || phase === 'direct' || phase === 'blocked-storage') {
      await assert.rejects(uploading, new RegExp(outageCode))
      assert.ok(now() < 120000, 'storage transport failures remain bounded')
      if (phase === 'blocked-storage') assert.equal(sessions, 1, 'API successfully created the session while storage was blocked')
      return
    }
    await uploading
    assert.equal(sessions, 1)
    assert.equal(completed, true)
    assert.equal(committed.size, 1, 'completion replays address one logical file')
    const { plaintext } = await referenceDecrypt({ stored: concat([...stored.entries()].sort((a,b) => Number(a[0])-Number(b[0])).map(([, bytes]) => bytes)),
      rootKey: new Uint8Array(32).fill(1), cskWrapped: createBody.csk_wrapped, cskIv: createBody.csk_iv })
    assert.deepEqual(Buffer.from(plaintext), Buffer.from('abcdefghijklmnopqrst'))
    assert.equal(stored.size, phase === 'direct' ? 1 : 3)
    assert.deepEqual(manifest.partSha1Array, [...stored.entries()].sort((a,b) => Number(a[0])-Number(b[0])).map(([,bytes]) => createHash('sha1').update(bytes).digest('hex')))
    assert.ok(now() >= 120000)
  })
}

test('real deleteUpload bounds offline cleanup', async t => {
  const now = clock(t)
  let calls = 0
  t.mock.method(globalThis, 'fetch', async () => { calls++; throw Object.assign(new Error('offline'), { code: 'ENETUNREACH' }) })
  await assert.rejects(deleteUpload({ apiBaseUrl: 'https://api.invalid', accessToken: 'token', fileId: 'one' }))
  assert.equal(calls, 2)
  assert.ok(now() < 120000)
})

// Exercise classification through the public API, rather than fabricated flags.
import { createUploadSession } from '../src/upload.mjs'
for (const refusal of [401, 402, 413, 'CERT_HAS_EXPIRED']) {
  test(`create session refusal stays bounded: ${refusal}`, async t => {
    const now = clock(t)
    let calls = 0
    t.mock.method(globalThis, 'fetch', async () => {
      calls++
      if (typeof refusal === 'string') throw Object.assign(new Error('certificate refused'), { code: refusal })
      return Response.json({}, { status: refusal })
    })
    await assert.rejects(createUploadSession({
      apiBaseUrl: 'https://api.invalid', accessToken: 'token',
      rootKey: new Uint8Array(32).fill(1), name: 'refused.bin', size: 20,
      rowId: '01928c3a-1b2c-7d3e-8f40-123456789abc',
    }), typeof refusal === 'number' ? new RegExp(`HTTP ${refusal}`) : /TLS CERT_HAS_EXPIRED/)
    assert.equal(calls, typeof refusal === 'number' ? 1 : 7)
    assert.ok(now() < 120000)
  })
}

// Exercise the actual CLI formatter without invoking sign-in or a subprocess.
import { readFile } from 'node:fs/promises'
import { runInNewContext } from 'node:vm'
test('CLI upload failure reports file and sets exit code 2', async t => {
  const now = clock(t)
  let failure
  try {
    await withUploadRetry(() => networkRequest('https://api.invalid', {}, 'Create upload session', 30000,
      async () => { throw Object.assign(new Error('offline'), { code: 'ENETUNREACH' }) }))
  } catch (error) { failure = error }
  assert.ok(now() >= 1800000)
  assert.match(failure.message, /ENETUNREACH/)
  const source = await readFile(new URL('../src/cli.mjs', import.meta.url), 'utf8')
  const formatter = source.slice(source.indexOf('function printPushSummary('), source.indexOf('\nasync function cmdDoctor'))
  const output = []
  const fakeProcess = {}
  const print = runInNewContext(`${formatter}\nprintPushSummary`, { stderr: text => output.push(text), process: fakeProcess })
  print({ failedCount: 1, failed: [{ message: `outage.bin: ${failure.message}` }], changedCount: 0,
    skippedEmptyCount: 0, uploaded: 0, total: 1, bytesUploaded: 0, alreadyThere: 0, foldersCreated: 0 })
  assert.equal(fakeProcess.exitCode, 2)
  assert.match(output.join(''), /outage\.bin.*ENETUNREACH/)
})
