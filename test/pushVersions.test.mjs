// A file that changed is uploaded, even when an older version in the vault has
// the same name and size.
import assert from 'node:assert/strict'
import { createHash, webcrypto } from 'node:crypto'
import { mkdir, mkdtemp, rename, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import { runPush } from '../src/migrate.mjs'
import { bytesToBase64, hashMetadataV4 } from '../src/uploadCrypto.mjs'

const rootKey = webcrypto.getRandomValues(new Uint8Array(32))
const nameHash = (name) => hashMetadataV4(name.toLowerCase(), bytesToBase64(rootKey))
const tick = () => new Promise((done) => setTimeout(done, 20)) // a new mtime

// `inventory: false` is an older server that only has the per-folder index.
async function world(t, { inventory }) {
  const folders = new Map()
  const files = new Map()
  const real = globalThis.fetch
  const dir = await mkdtemp(join(tmpdir(), 'sf-versions-'))
  t.after(async () => {
    globalThis.fetch = real
    await rm(dir, { recursive: true, force: true })
  })
  globalThis.fetch = async (url, init = {}) => {
    const u = new URL(url)
    const body = init.body ? JSON.parse(init.body) : null
    const json = (o, status = 200) => new Response(JSON.stringify(o), { status })
    if (u.pathname === '/api/folders/tree') return json({ tree: [...folders.values()].map((f) => ({ ...f, children: [] })) })
    if (u.pathname === '/api/folders/create') {
      const folder = { id: body.id, name: body.name_encrypted, parent_id: body.parentFolderId, is_bin: false, fk_wrapped: body.fk_wrapped, fk_iv: body.fk_iv }
      folders.set(body.id, folder)
      return json({ folder })
    }
    if (u.pathname === '/api/files/push-inventory' && inventory) {
      const rows = [...files.values()].filter((f) => body.folderIds.includes(f.folder_id)).sort((a, b) => (a.id < b.id ? -1 : 1))
      if (!body.summary) return json({ files: rows.filter((f) => !body.after || f.id > body.after) })
      let sum = 0n
      for (const f of rows) sum ^= BigInt(`0x${createHash('md5').update(`${f.id}:${f.folder_id}:${f.name_hash}:${f.size_declared}`).digest('hex')}`)
      return json({ count: rows.length, revision: sum.toString(2).padStart(128, '0') })
    }
    if (u.pathname === '/api/folders/file-index') return json({ files: [...files.values()].filter((f) => f.folder_id === u.searchParams.get('folderId')) })
    return json({}, 404)
  }
  const src = join(dir, 'src')
  await mkdir(src)
  const push = async (after = async () => {}) => {
    const sent = []
    await runPush({
      source: src, apiBaseUrl: 'https://x.test', accessToken: 't', rootKey, account: 'a', statePath: join(dir, 's.json'),
      uploadFn: async (a) => {
        sent.push(a.name)
        files.set(a.rowId, { id: a.rowId, folder_id: a.folderId, name_hash: nameHash(a.name), size_declared: a.size })
        await after(a)
        return { fileId: a.rowId }
      },
      log() {}, status() {}, progressEveryMs: 0, concurrency: 1,
    })
    return sent
  }
  return { src, push }
}

for (const inventory of [true, false]) {
  const server = inventory ? 'inventory' : 'file index'
  test(`a same-size change during the upload is uploaded by the next run (${server})`, async (t) => {
    const { src, push } = await world(t, { inventory })
    await writeFile(join(src, 'db.sqlite'), 'AAAA')
    assert.deepEqual(await push(async (a) => { await tick(); await writeFile(a.path, 'BBBB') }), ['db.sqlite'])
    assert.deepEqual(await push(), ['db.sqlite'])
    assert.deepEqual(await push(), [])
  })

  test(`every same-size edit is uploaded, not matched to an older version (${server})`, async (t) => {
    const { src, push } = await world(t, { inventory })
    for (const text of ['AAAA', 'BBBB', 'CCCC', 'DDDD']) {
      await writeFile(join(src, 'db.sqlite'), text)
      assert.deepEqual(await push(), ['db.sqlite'], text)
      assert.deepEqual(await push(), [], text)
      await tick()
    }
  })

  test(`a name that differs only in case is matched only when it is the same file (${server})`, async (t) => {
    const { src, push } = await world(t, { inventory })
    await writeFile(join(src, 'a.txt'), 'one-')
    await push()
    await rename(join(src, 'a.txt'), join(src, 'step'))
    await rename(join(src, 'step'), join(src, 'A.TXT'))
    assert.deepEqual(await push(), [], 'only renamed')
    await tick()
    await writeFile(join(src, 'A.TXT'), 'two-')
    assert.deepEqual(await push(), ['A.TXT'])
  })
}
