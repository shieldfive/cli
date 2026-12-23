// Folder keys name their folder. A key sealed for another folder still reads,
// and nothing is written under it. Seals from older apps are never refused.

import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import { encryptNameV6 } from '@shieldfive/crypto/vault'

import { runPush } from '../src/migrate.mjs'
import { runTidy } from '../src/tidy.mjs'
import { newRowBoundId } from '../src/upload.mjs'
import * as keys from '../src/uploadCrypto.mjs'
import { fixture } from './helpers/webdav.mjs'

const { base64ToBytes, bytesToBase64, generateRandomKeyB64, hashMetadataV4, unwrapKeyB64, wrapKeyB64 } = keys
const { folderKeyMisplaced, sealFolderKey } = keys
const MISMATCH = /key of this vault folder does not match the folder/

const fill = (start) => Uint8Array.from({ length: 32 }, (_, i) => start + i)

test('the seal matches the fixed vector in shieldfive/crypto and opens like any other', () => {
  const parentKeyB64 = bytesToBase64(fill(0x10))
  const folderKeyB64 = bytesToBase64(fill(0x40))
  const folderId = '01890a5d-ac96-774b-bcce-b302099a8057'
  const seal = sealFolderKey({ parentKeyB64, folderId, folderKeyB64 })
  assert.deepEqual(seal, {
    wrapped: 'yIyn6LGSLx/5YM4yOJVOv8x0Y/69Drq/xhJLQZclrAYzqInjlCMQHF0UevHD9P/8',
    iv: 'FinF7bqfqmorJDiJ',
  })
  assert.equal(unwrapKeyB64({ wrappingKeyB64: parentKeyB64, wrappedKeyB64: seal.wrapped, ivB64: seal.iv }), folderKeyB64)
  const misplaced = (id, ivB64) => folderKeyMisplaced({ parentKeyB64, folderId: id, folderKeyB64, ivB64 })
  assert.equal(misplaced(folderId, seal.iv), false)
  assert.equal(misplaced(newRowBoundId(), seal.iv), true)
  assert.equal(misplaced(folderId, bytesToBase64(randomBytes(12))), false)
})

/** Exchange the sealed keys of two sibling folders. */
function exchange(a, b) {
  const { fk_wrapped, fk_iv } = a
  Object.assign(a, { fk_wrapped: b.fk_wrapped, fk_iv: b.fk_iv })
  Object.assign(b, { fk_wrapped, fk_iv })
}

function stubVault(t, rootKey) {
  const folders = new Map()
  const moved = []
  const real = globalThis.fetch
  t.after(() => { globalThis.fetch = real })
  globalThis.fetch = async (url, init = {}) => {
    const path = new URL(url).pathname
    const body = init.body ? JSON.parse(init.body) : null
    const json = (o, status = 200) => new Response(JSON.stringify(o), { status })
    if (path === '/api/folders/tree') {
      const nest = (parent) => [...folders.values()].filter((f) => f.parent_id === parent).map((f) => ({ ...f, children: nest(f.id) }))
      return json({ tree: nest(null) })
    }
    if (path === '/api/folders/create') {
      const row = { id: body.id, name: body.name_encrypted, name_hash: body.nameHash, parent_id: body.parentFolderId ?? null, is_bin: body.isBin === true, fk_wrapped: body.fk_wrapped, fk_iv: body.fk_iv }
      folders.set(row.id, row)
      return json({ folder: row })
    }
    if (path === '/api/folders/move') {
      for (const it of body.items) {
        moved.push(it.id)
        Object.assign(folders.get(it.id), { parent_id: body.newParentId, name: it.name_encrypted, fk_wrapped: it.fk_wrapped, fk_iv: it.fk_iv })
      }
      return json({ success: true })
    }
    if (path === '/api/folders/index') return json({ folders: [...folders.values()] })
    if (path === '/api/folders/with-files') return json({ withFiles: [] })
    if (path === '/api/files') return json({ files: [], pagination: { hasMore: false } })
    if (path === '/api/mobile/media/verify') return json({ verified: [] })
    return json({ error: 'not stubbed' }, 404)
  }
  const add = async (name, parent, seal, extra = {}) => {
    const id = newRowBoundId()
    const parentKeyB64 = parent?.key ?? bytesToBase64(rootKey)
    const key = generateRandomKeyB64()
    const w = seal({ parentKeyB64, folderId: id, folderKeyB64: key, wrappingKeyB64: parentKeyB64, keyToWrapB64: key })
    const env = await encryptNameV6({ name, folderKey: base64ToBytes(parentKeyB64), rowId: id })
    folders.set(id, { id, name: JSON.stringify(env), name_hash: hashMetadataV4(name.toLowerCase(), bytesToBase64(rootKey)), parent_id: parent?.id ?? null, is_bin: false, is_media: false, fk_wrapped: w.wrapped, fk_iv: w.iv, ...extra })
    return { id, key, row: folders.get(id) }
  }
  return { folders, moved, add }
}

const quiet = { log: () => {}, status: () => {}, progressEveryMs: 0 }

test('push uploads nothing into such a folder, says why, and finishes the others', async (t) => {
  const rootKey = randomBytes(32)
  const vault = stubVault(t, rootKey)
  const dir = await mkdtemp(join(tmpdir(), 'sf-folder-keys-'))
  t.after(() => rm(dir, { recursive: true, force: true }))
  const source = join(dir, 'Docs')
  for (const [sub, file] of [['a', 'one'], ['b', 'two'], ['c', 'three']]) {
    await mkdir(join(source, sub), { recursive: true })
    await writeFile(join(source, sub, file), file)
  }
  const uploads = []
  const push = () => runPush({
    source, apiBaseUrl: 'https://x.test', accessToken: 't', rootKey, account: 'a@x', statePath: join(dir, 'state.json'),
    uploadFn: async (args) => { uploads.push(args.name); return { fileId: args.rowId } }, ...quiet,
  })
  assert.equal((await push()).uploaded, 3)

  const saved = JSON.parse(await readFile(join(dir, 'state.json'), 'utf8'))
  exchange(vault.folders.get(saved.folders.a), vault.folders.get(saved.folders.b))
  for (const sub of ['a', 'b', 'c']) await writeFile(join(source, sub, 'new'), sub)
  await mkdir(join(source, 'a', 'below'))
  await writeFile(join(source, 'a', 'below', 'deep'), 'deep')
  uploads.length = 0
  const before = vault.folders.size
  const run = await push()
  assert.deepEqual(uploads, ['new'])
  assert.deepEqual(run.failed.map((f) => f.rel).sort(), ['a/below/deep', 'a/new', 'b/new'])
  for (const f of run.failed) assert.match(f.message, MISMATCH)
  assert.equal(vault.folders.size, before)

  // Nothing is lost: once the keys are back, the next run uploads the rest.
  exchange(vault.folders.get(saved.folders.a), vault.folders.get(saved.folders.b))
  assert.equal((await push()).uploaded, 3)
})

test('push goes on into folders from older apps, also when siblings share one sealed key', async (t) => {
  const rootKey = randomBytes(32)
  const vault = stubVault(t, rootKey)
  const dir = await mkdtemp(join(tmpdir(), 'sf-folder-keys-'))
  t.after(() => rm(dir, { recursive: true, force: true }))
  const top = await vault.add('Docs', null, wrapKeyB64)
  const a = await vault.add('a', top, wrapKeyB64)
  const b = await vault.add('b', top, wrapKeyB64)
  Object.assign(b.row, { fk_wrapped: a.row.fk_wrapped, fk_iv: a.row.fk_iv })
  const source = join(dir, 'Docs')
  for (const sub of ['a', 'b']) {
    await mkdir(join(source, sub), { recursive: true })
    await writeFile(join(source, sub, sub), sub)
  }
  const statePath = join(dir, 'state.json')
  const uploads = []
  const args = { source, apiBaseUrl: 'https://x.test', accessToken: 't', rootKey, account: 'a@x', statePath, ...quiet }
  await runPush({ ...args, uploadFn: async (u) => { uploads.push(u); return { fileId: u.rowId } } })
  const first = JSON.parse(await readFile(statePath, 'utf8'))
  await writeFile(statePath, JSON.stringify({ ...first, rootFolderId: top.id, folders: { a: a.id, b: b.id }, files: {}, pending: {} }))
  uploads.length = 0
  const run = await runPush({ ...args, uploadFn: async (u) => { uploads.push(u); return { fileId: u.rowId } } })
  assert.deepEqual(run.failed, [])
  assert.deepEqual(uploads.map((u) => u.folderId).sort(), [a.id, b.id].sort())
})

test('tidy leaves such a folder in place and moves the rest', async (t) => {
  const rootKey = randomBytes(32)
  const vault = stubVault(t, rootKey)
  await vault.add('Bin', null, wrapKeyB64, { is_bin: true })
  const media = await vault.add('Media', null, wrapKeyB64, { is_media: true })
  const seals = [sealFolderKey, sealFolderKey, wrapKeyB64]
  const system = []
  for (const seal of seals) system.push(await vault.add('@eaDir', media, seal))
  exchange(system[0].row, system[1].row)
  const said = []
  await runTidy({ apiBaseUrl: 'https://x.test', accessToken: 't', rootKey, media: true, apply: true, confirm: async () => true, status: (m) => said.push(m), listGapMs: 0, moveGapMs: 0 })
  assert.deepEqual(vault.moved, [system[2].id])
  assert.equal(said.filter((m) => MISMATCH.test(m)).length, 2)
})

test('WebDAV reads such a folder and answers 403 with the reason to every write', async (t) => {
  const f = await fixture()
  t.after(() => f.stop())
  const status = async (path, method, expected, options) => {
    const res = await f.request(path, method, options)
    assert.equal(res.status, expected, `${method} ${path}`)
    return res
  }
  for (const name of ['a', 'b', 'c']) await status(`/${name}`, 'MKCOL', 201)
  await status('/a/file', 'PUT', 201, { body: 'in a' })
  const [a, b] = [...f.folders.values()]
  exchange(a, b)
  for (const file of f.files.values()) file.folder_id = b.id // the file goes with its key
  await f.restart()

  assert.equal(await (await status('/b/file', 'GET', 200)).text(), 'in a')
  const writes = f.calls.length
  for (const [path, method, options] of [
    ['/b/new', 'PUT', { body: 'x' }],
    ['/b/dir', 'MKCOL'],
    ['/b/file', 'MOVE', { headers: { Destination: '/b/renamed' } }],
    ['/c', 'MOVE', { headers: { Destination: '/b/c' } }],
    ['/b', 'MOVE', { headers: { Destination: '/renamed' } }],
    ['/b', 'DELETE'],
  ]) {
    const res = await status(path, method, 403, options)
    assert.match(await res.text(), MISMATCH)
  }
  assert.deepEqual(f.calls.slice(writes).filter((c) => /create|move/.test(c.endpoint)), [])
  // A file can still be moved out, and other folders work as before.
  await status('/b/file', 'MOVE', 201, { headers: { Destination: '/c/file' } })
  assert.equal(await (await status('/c/file', 'GET', 200)).text(), 'in a')
})
