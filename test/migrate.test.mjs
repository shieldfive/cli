// sf push (migrate.mjs): folder tree, resume, retries and run-level stops,
// against a stub of the folder and verify endpoints with an injected uploader.

import assert from 'node:assert/strict'
import { createHash, webcrypto } from 'node:crypto'
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { afterEach, beforeEach, test } from 'node:test'
import { fetch as undiciFetch } from 'undici'

import { decryptName, parseNameEnvelope } from '@shieldfive/crypto/vault'

import { isRunFatal, isTransient, runPush, scanTree } from '../src/migrate.mjs'
import { base64ToBytes, bytesToBase64, hashMetadataV4, unwrapKeyB64 } from '../src/uploadCrypto.mjs'

const rootKey = webcrypto.getRandomValues(new Uint8Array(32))
let dir
let realFetch
let server

function stubServer() {
  const folders = new Map()
  const ready = new Set()
  const calls = { create: 0, verify: [] }
  globalThis.fetch = async (url, init = {}) => {
    const path = new URL(url).pathname
    const body = init.body ? JSON.parse(init.body) : null
    const json = (o, status = 200) => new Response(JSON.stringify(o), { status })
    if (path === '/api/folders/tree') {
      const nodes = [...folders.values()].map((f) => ({ ...f, children: [] }))
      const byId = new Map(nodes.map((n) => [n.id, n]))
      const roots = []
      for (const n of nodes) (n.parent_id ? byId.get(n.parent_id).children : roots).push(n)
      return json({ tree: roots })
    }
    if (path === '/api/folders/create') {
      calls.create += 1
      const row = { id: body.id, name: body.name_encrypted, parent_id: body.parentFolderId, is_bin: false, fk_wrapped: body.fk_wrapped, fk_iv: body.fk_iv }
      folders.set(body.id, row)
      return json({ folder: row })
    }
    if (path === '/api/files') return json({ files: [], pagination: { hasMore: false } })
    if (path === '/api/mobile/media/verify') {
      calls.verify.push(body.fileIds)
      return json({ verified: body.fileIds.filter((id) => ready.has(id)) })
    }
    return json({ error: 'not stubbed' }, 404)
  }
  return { folders, ready, calls }
}

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'sf-migrate-'))
  realFetch = globalThis.fetch
  server = stubServer()
})
afterEach(async () => {
  globalThis.fetch = realFetch
  await rm(dir, { recursive: true, force: true })
})

async function makeTree() {
  const src = join(dir, 'Dropbox')
  await mkdir(join(src, 'Photos', '2024'), { recursive: true })
  await mkdir(join(src, 'Empty dir'))
  await writeFile(join(src, 'a.txt'), 'a')
  await writeFile(join(src, 'Photos', '2024', 'Café.jpg'), 'jpg') // decomposed é
  await writeFile(join(src, 'Photos', 'zero.bin'), '')
  await writeFile(join(src, '.DS_Store'), 'x')
  await symlink('/etc/hosts', join(src, 'link'))
  return src
}

function fakeUploader(record, { failTimes = new Map(), fail = new Map() } = {}) {
  return async (args) => {
    const n = failTimes.get(args.name) ?? 0
    if (n > 0) {
      failTimes.set(args.name, n - 1)
      const err = new Error('HTTP 503')
      err.status = 503
      throw err
    }
    if (fail.has(args.name)) throw fail.get(args.name)
    record.push(args)
    server.ready.add(args.rowId)
    return { fileId: args.rowId }
  }
}

const quiet = { log: () => {}, status: () => {}, progressEveryMs: 0 }

test('scanTree lists dirs parents-first and skips dotfiles and symlinks', async () => {
  const src = await makeTree()
  const scan = await scanTree(src)
  assert.deepEqual(scan.dirs, ['Empty dir', 'Photos', 'Photos/2024'])
  assert.deepEqual(scan.files.map((f) => f.rel).sort(), ['Photos/2024/Café.jpg', 'Photos/zero.bin', 'a.txt'])
  assert.deepEqual(scan.skipped.dotfiles, ['.DS_Store'])
  assert.deepEqual(scan.skipped.symlinks, ['link'])
})

test('push recreates the tree with folder keys the root key unwraps, and NFC names', async () => {
  const src = await makeTree()
  const uploads = []
  const statePath = join(dir, 'state.json')
  const s = await runPush({ source: src, apiBaseUrl: 'https://x.test', accessToken: 't', rootKey, account: 'a@x', statePath, uploadFn: fakeUploader(uploads), ...quiet })
  assert.equal(s.uploaded, 3)
  assert.equal(server.folders.size, 4) // Dropbox, Empty dir, Photos, Photos/2024

  const top = [...server.folders.values()].find((f) => f.parent_id === null)
  const topKey = unwrapKeyB64({ wrappingKeyB64: bytesToBase64(rootKey), wrappedKeyB64: top.fk_wrapped, ivB64: top.fk_iv })
  assert.equal(await decryptName({ envelope: parseNameEnvelope(top.name), folderKey: rootKey, rowId: top.id }), 'Dropbox')

  const photosId = JSON.parse(await readFile(statePath, 'utf8')).folders.Photos
  const photos = server.folders.get(photosId)
  assert.equal(photos.parent_id, top.id)
  const photosKey = unwrapKeyB64({ wrappingKeyB64: topKey, wrappedKeyB64: photos.fk_wrapped, ivB64: photos.fk_iv })
  assert.equal(await decryptName({ envelope: parseNameEnvelope(photos.name), folderKey: base64ToBytes(topKey), rowId: photos.id }), 'Photos')

  const jpg = uploads.find((u) => u.name.startsWith('Caf'))
  assert.equal(jpg.name, 'Café.jpg') // NFC
  const y2024 = server.folders.get(jpg.folderId)
  const y2024Key = unwrapKeyB64({ wrappingKeyB64: photosKey, wrappedKeyB64: y2024.fk_wrapped, ivB64: y2024.fk_iv })
  assert.equal(bytesToBase64(jpg.folderKey), y2024Key)
  assert.equal(uploads.find((u) => u.name === 'a.txt').folderId, top.id)
})

test('a rerun skips finished files and uploads only new files on a server with an HTML fallback', async () => {
  const fetch = globalThis.fetch
  globalThis.fetch = (url, init) => new URL(url).pathname === '/api/files/push-inventory'
    ? new Response('<!doctype html><title>ShieldFive</title>', { headers: { 'Content-Type': 'text/html; charset=utf-8' } })
    : fetch(url, init)
  const src = await makeTree()
  const statePath = join(dir, 'state.json')
  const first = []
  await runPush({ source: src, apiBaseUrl: 'https://x.test', accessToken: 't', rootKey, account: 'a@x', statePath, uploadFn: fakeUploader(first), ...quiet })
  await writeFile(join(src, 'Photos', 'new.txt'), 'new')
  const second = []
  const s = await runPush({ source: src, apiBaseUrl: 'https://x.test', accessToken: 't', rootKey, account: 'a@x', statePath, uploadFn: fakeUploader(second), ...quiet })
  assert.deepEqual(second.map((u) => u.name), ['new.txt'])
  assert.equal(s.alreadyThere, 3)
  assert.equal(server.calls.create, 4) // no folder made twice
})

test('eight concurrent completions get unique upload numbers and count each file once', { timeout: 30_000 }, async () => {
  const source = join(dir, 'Concurrent')
  await mkdir(source)
  await writeFile(join(source, 'existing.txt'), 'old')
  const args = {
    source, apiBaseUrl: 'https://x.test', accessToken: 't', rootKey,
    account: 'a@x', statePath: join(dir, 'state.json'), ...quiet,
  }
  const uploads = []
  const upload = fakeUploader(uploads)
  await runPush({ ...args, uploadFn: upload })
  uploads.length = 0

  const concurrency = 8
  const names = Array.from({ length: concurrency }, (_, i) => `new-${i}.txt`)
  await Promise.all(names.map((name) => writeFile(join(source, name), 'new')))
  let release
  const allStarted = new Promise((resolve) => { release = resolve })
  let started = 0
  const logs = []
  const progress = []
  const result = await runPush({
    ...args, concurrency,
    uploadFn: async (file) => {
      if (++started === concurrency) release()
      await allStarted
      file.onPlaintextChunk(Buffer.from('new'))
      return upload(file)
    },
    log: (line) => logs.push(line),
    progress: (line) => progress.push(line),
  })

  const entries = logs.map((line) => {
    const [, ordinal, name] = /^\[(\d+)\/8\] uploaded (new-\d+\.txt) /.exec(line)
    return { ordinal: Number(ordinal), name }
  })
  assert.deepEqual(entries.map(({ ordinal }) => ordinal).sort((a, b) => a - b), [1, 2, 3, 4, 5, 6, 7, 8])
  assert.deepEqual(entries.map(({ name }) => name).sort(), names)
  assert.deepEqual(uploads.map(({ name }) => name).sort(), names)
  assert.equal(result.total, 9)
  assert.equal(result.uploaded, 8)
  assert.equal(result.alreadyThere, 1)
  assert.equal(result.notStarted, 0)
  assert.equal(result.bytesUploaded, 24)
  assert.deepEqual(result.failed, [])
  assert.match(progress.find((line) => line.startsWith('Starting uploads:')), /1\/9 done/)
  assert.equal(progress.at(-1), '9/9 done (8 uploaded this run, 1 already in the vault, 0 failed)')
})

test('push batches lost finalize replies from concurrent workers', async () => {
  const src = join(dir, 'source')
  await mkdir(src)
  await Promise.all(['a.txt', 'b.txt'].map((name) => writeFile(join(src, name), name)))
  const statePath = join(dir, 'state.json')
  let release
  const bothStarted = new Promise((resolve) => { release = resolve })
  const ids = []
  const uploadFn = async ({ rowId }) => {
    ids.push(rowId)
    server.ready.add(rowId)
    if (ids.length === 2) release()
    await bothStarted
    throw Object.assign(new TypeError('fetch failed'), { finalizeOutcomeUnknown: true })
  }
  const summary = await runPush({
    source: src, apiBaseUrl: 'https://x.test', accessToken: 't', rootKey, account: 'a@x',
    statePath, uploadFn, concurrency: 2, ...quiet,
  })
  assert.equal(summary.uploaded, 2)
  assert.deepEqual(summary.failed, [])
  assert.deepEqual(server.calls.verify, [ids])
  const state = JSON.parse(await readFile(statePath, 'utf8'))
  assert.deepEqual(state.pending, {})
})

test('transient failures are retried; a full vault stops the run', async () => {
  assert.equal(isTransient(Object.assign(new Error('x'), { status: 503 })), true)
  assert.equal(isTransient(Object.assign(new Error('x'), { status: 400 })), false)
  assert.equal(isTransient(new TypeError('fetch failed')), true)
  assert.equal(isTransient(new Error('create-upload-session returned file id x')), false)
  assert.equal(isRunFatal(Object.assign(new Error('x'), { status: 413, serverCode: 'storage_limit_exceeded' })), true)
  assert.equal(isRunFatal(Object.assign(new Error('x'), { status: 413, serverCode: 'too_many_parts' })), false)

  const src = join(dir, 'src')
  await mkdir(src)
  await writeFile(join(src, 'one'), '1')
  const uploads = []
  const s = await runPush({
    source: src, apiBaseUrl: 'https://x.test', accessToken: 't', rootKey, account: 'a@x', statePath: join(dir, 's.json'),
    uploadFn: fakeUploader(uploads, { failTimes: new Map([['one', 1]]) }), ...quiet,
  })
  assert.equal(s.uploaded, 1)

  await writeFile(join(src, 'two'), '2')
  const full = Object.assign(new Error('Upgrade to upload more'), { status: 402 })
  const s2 = await runPush({
    source: src, apiBaseUrl: 'https://x.test', accessToken: 't', rootKey, account: 'a@x', statePath: join(dir, 's.json'),
    uploadFn: fakeUploader([], { fail: new Map([['two', full]]) }), ...quiet,
  })
  assert.equal(s2.stoppedBy, full)
})

test('another account never reuses the state file', async () => {
  const src = await makeTree()
  const statePath = join(dir, 'state.json')
  await runPush({ source: src, apiBaseUrl: 'https://x.test', accessToken: 't', rootKey, account: 'a@x', statePath, uploadFn: fakeUploader([]), ...quiet })
  const again = []
  await runPush({ source: src, apiBaseUrl: 'https://x.test', accessToken: 't', rootKey, account: 'b@x', statePath, uploadFn: fakeUploader(again), ...quiet })
  assert.equal(again.length, 3)
})

test('an aborted run starts nothing new', async () => {
  const src = await makeTree()
  const controller = new AbortController()
  const uploads = []
  const uploader = async (args) => {
    controller.abort()
    return fakeUploader(uploads)(args)
  }
  const s = await runPush({ source: src, apiBaseUrl: 'https://x.test', accessToken: 't', rootKey, account: 'a@x', statePath: join(dir, 's.json'), uploadFn: uploader, concurrency: 1, signal: controller.signal, ...quiet })
  assert.equal(uploads.length, 1)
  assert.equal(s.interrupted, true)
  assert.equal(s.notStarted, 2)
})

test('a vault folder deleted between runs is made again and its files re-uploaded', async () => {
  const src = await makeTree()
  const statePath = join(dir, 'state.json')
  await runPush({ source: src, apiBaseUrl: 'https://x.test', accessToken: 't', rootKey, account: 'a@x', statePath, uploadFn: fakeUploader([]), ...quiet })
  const state = JSON.parse(await readFile(statePath, 'utf8'))
  server.folders.delete(state.folders['Photos/2024'])
  const again = []
  await runPush({ source: src, apiBaseUrl: 'https://x.test', accessToken: 't', rootKey, account: 'a@x', statePath, uploadFn: fakeUploader(again), ...quiet })
  assert.deepEqual(again.map((u) => u.name), ['Caf\u00e9.jpg'])
})

test('a file that changes while it uploads is reported, and the next run uploads it, also at the same size', async () => {
  for (const next of ['changed, longer', 'two']) {
    const src = await mkdtemp(join(dir, 'src-'))
    await writeFile(join(src, 'f.txt'), 'one')
    const statePath = join(src, '..', `${basename(src)}.json`)
    const run = (uploadFn) => runPush({ source: src, apiBaseUrl: 'https://x.test', accessToken: 't', rootKey, account: 'a@x', statePath, uploadFn, ...quiet })
    const s = await run(async (args) => {
      const out = await fakeUploader([])(args)
      await new Promise((done) => setTimeout(done, 20)) // a new mtime
      await writeFile(args.path, next)
      return out
    })
    assert.deepEqual(s.changed, ['f.txt'])
    const again = []
    await run(fakeUploader(again))
    assert.deepEqual(again.map((u) => u.name), ['f.txt'], next)
    const third = []
    await run(fakeUploader(third))
    assert.deepEqual(third, [])
  }
})

test('a folder create whose answer was lost is retried with the same id', async () => {
  const src = join(dir, 'src')
  await mkdir(join(src, 'sub'), { recursive: true })
  const inner = globalThis.fetch
  const ids = []
  let dropped = false
  globalThis.fetch = async (url, init) => {
    if (new URL(url).pathname === '/api/folders/create') {
      ids.push(JSON.parse(init.body).id)
      if (!dropped) {
        dropped = true
        await inner(url, init) // the server makes it...
        throw new TypeError('fetch failed') // ...the answer is lost
      }
    }
    return inner(url, init)
  }
  await runPush({ source: src, apiBaseUrl: 'https://x.test', accessToken: 't', rootKey, account: 'a@x', statePath: join(dir, 's.json'), uploadFn: fakeUploader([]), ...quiet })
  assert.equal(ids[0], ids[1])
  assert.equal(server.folders.size, 2)
})

test('keeps an unconfirmed finalization in the checkpoint for the next run', async () => {
  const src = join(dir, 'source')
  await mkdir(src)
  await writeFile(join(src, 'a.txt'), 'a')
  const statePath = join(dir, 'state.json')
  const args = {
    source: src, apiBaseUrl: 'https://x.test', accessToken: 't', rootKey,
    account: 'a@x', statePath, ...quiet,
  }
  const uploadAttempts = []
  const summary = await runPush({
    ...args,
    uploadFn: async ({ rowId }) => {
      uploadAttempts.push(rowId)
      throw Object.assign(new Error('Complete upload could not reach the server'), {
        uploadNetworkError: true, finalizeOutcomeUnknown: true,
      })
    },
  })
  assert.equal(summary.failed.length, 1)
  assert.equal(uploadAttempts.length, 1)
  const pending = JSON.parse(await readFile(statePath, 'utf8')).pending['a.txt']
  assert.equal(pending.fileId, uploadAttempts[0])
  server.ready.add(pending.fileId)
  const uploads = []
  const resumed = await runPush({ ...args, uploadFn: fakeUploader(uploads) })
  assert.equal(resumed.alreadyThere, 1)
  assert.deepEqual(uploads, [])
})

test('native small-file workers ramp up and back off after congestion', async () => {
  const src = join(dir, 'photos')
  await mkdir(src)
  await Promise.all(Array.from({ length: 60 }, (_, index) =>
    writeFile(join(src, `photo-${String(index).padStart(2, '0')}.jpg`), 'photo'),
  ))
  let active = 0
  let peak = 0
  let congested = false
  let postCongestion = 0
  let postPeak = 0
  const result = await runPush({
    source: src, apiBaseUrl: 'https://x.test', accessToken: 't', rootKey,
    account: 'a@x', statePath: join(dir, 'state.json'), thumbnails: false, ...quiet,
    uploadFn: async ({ directUpload }) => {
      active++
      peak = Math.max(peak, active)
      if (congested) {
        postCongestion++
        postPeak = Math.max(postPeak, active)
      }
      directUpload.mode = 'native'
      if (!congested && active === 8) {
        congested = true
        directUpload.onCongestion()
      }
      await new Promise((resolve) => setTimeout(resolve, 160))
      active--
    },
  })
  assert.equal(result.uploaded, 60)
  assert.equal(peak, 8)
  assert.ok(postCongestion > 3)
  assert.equal(postPeak, 3)
})

test('batched inventory paginates once, resumes with one summary, and invalidates on a same-count rename', async () => {
  const src = join(dir, 'Inventory')
  const statePath = join(dir, 'manifest.json')
  await mkdir(src)
  await writeFile(join(src, 'same.txt'), 'old')
  const args = { source: src, apiBaseUrl: 'https://x.test', accessToken: 't', rootKey, account: 'a@x', statePath, ...quiet }
  const fetch = globalThis.fetch
  const uploads = []
  const upload = fakeUploader(uploads)
  const remote = []
  let summaries = 0
  let pages = 0
  globalThis.fetch = async (url, init) => {
    if (new URL(url).pathname !== '/api/files/push-inventory') return (init?.dispatcher ? undiciFetch : fetch)(url, init)
    const { folderIds, summary, after } = JSON.parse(init.body)
    const rows = remote.filter(({ folder_id }) => folderIds.includes(folder_id))
    if (summary) {
      summaries++
      let digest = 0n
      for (const { id, folder_id, name_hash, size_declared } of rows) {
        const hash = createHash('md5').update(`${id}:${folder_id}:${name_hash ?? ''}:${size_declared ?? ''}`).digest('hex')
        digest ^= BigInt(`0x${hash}`)
      }
      return Response.json({ count: rows.length, revision: digest.toString(2).padStart(128, '0') })
    }
    pages++
    return Response.json({ files: rows.filter(({ id }) => !after || id > after).sort((a, b) => a.id < b.id ? -1 : 1).slice(0, 4000) })
  }
  args.uploadFn = async (file) => {
    await upload(file)
    remote.push({
      id: file.rowId, folder_id: file.folderId,
      name_hash: hashMetadataV4(file.name.toLowerCase(), bytesToBase64(rootKey)),
      size_declared: file.size,
    })
  }

  assert.equal((await runPush(args)).uploaded, 1)
  assert.equal(pages, 0)
  assert.equal((await runPush(args)).alreadyThere, 1)
  assert.equal(summaries, 2)
  assert.equal(pages, 0)

  const folder_id = uploads[0].folderId
  remote.push(...Array.from({ length: 4000 }, (_, i) => ({
    id: `00000000-0000-4000-8000-${String(i).padStart(12, '0')}`,
    folder_id, name_hash: null, size_declared: null,
  })))
  assert.equal((await runPush(args)).alreadyThere, 1)
  assert.equal(pages, 2)

  remote[0].name_hash = 'renamed'
  assert.equal((await runPush(args)).uploaded, 1)
  assert.equal(pages, 4)
  assert.equal((await runPush(args)).alreadyThere, 1)
  assert.equal(pages, 4)
})

test('sf push retries a same-size edit with a new checkpoint before finalizing', async () => {
  const source = join(dir, 'input')
  const path = join(source, 'one.txt')
  await mkdir(source)
  await writeFile(path, 'first!')
  const fallbackFetch = globalThis.fetch
  const created = [], discarded = [], finalized = []
  globalThis.fetch = async (url, init) => {
    switch (new URL(url).pathname) {
      case '/api/files/create-upload-session': {
        const { clientUploadId } = JSON.parse(init.body)
        created.push(clientUploadId)
        return Response.json({ uploadKind: 'direct', fileId: clientUploadId, uploadUrl: 'https://storage.test/put', proofKey: 'ab'.repeat(32) })
      }
      case '/put':
        if (created.length === 1) await writeFile(path, 'second')
        return new Response(null)
      case '/api/files/delete':
        discarded.push(...JSON.parse(init.body).ids)
        return Response.json({})
      case '/api/files/complete-upload':
        finalized.push(JSON.parse(init.body).fileId)
        return Response.json({ ok: true })
      default:
        return fallbackFetch(url, init)
    }
  }
  const statePath = join(dir, 'state.json')
  const result = await runPush({
    source, statePath, apiBaseUrl: 'https://x.test', accessToken: 't',
    rootKey, account: 'a@x', thumbnails: false, ...quiet,
  })
  assert.equal(result.uploaded, 1)
  assert.equal(created.length, 2)
  assert.deepEqual(discarded, [created[0]])
  assert.deepEqual(finalized, [created[1]])
  const state = JSON.parse(await readFile(statePath, 'utf8'))
  assert.equal(state.files['one.txt'].fileId, created[1])
})
