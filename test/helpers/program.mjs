// A stand-in for /api/agent/v1 and storage, holding a small vault made with the
// real crypto, and a program key to part of it. Shapes and rules follow
// shieldfive/web app/api/agent/v1.
import { createHash, createHmac, randomBytes, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtemp, rm } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { createIdentity } from '@shieldfive/crypto/identity'
import {
  createGrantCredential, deriveGrantWrapKey, deriveNameKeyForEnvelope, encryptNameV6, formatConnectionString,
  grantBearerToken, wrapKeyForGrant,
} from '@shieldfive/crypto/vault'

import { createProgramVault } from '../../src/program/vault.mjs'
import { s3Credentials, serveS3 } from '../../src/s3/http.mjs'
import { newRowBoundId } from '../../src/upload.mjs'
import { base64ToBytes, bytesToBase64, generateRandomKeyB64, sealFolderKey } from '../../src/uploadCrypto.mjs'

export async function programFixture({ scopes = ['read', 'organize', 'write'], folders: top = ['Backups'], scopeAll = false, budget = 2 ** 41, v7 = true } = {}) {
  const identity = await createIdentity({ userId: 'fixture', masterSecret: randomBytes(32) })
  const publicKey = identity.publicBundle.mlKemPublicKey
  const rootKeyB64 = generateRandomKeyB64()
  const folders = new Map()
  const files = new Map()
  const keys = new Map()
  const calls = []
  const state = { revoked: false, failPuts: 0, failFinalize: 0, finalizeAnswers: [], finalizeWait: 0, hideFolders: 0, renewed: [], urlLife: 300_000, limit: 0, used: 0, putBytes: 0, stream: new Set() }
  const credential = createGrantCredential({ grantId: randomUUID(), mlKemPublicKey: publicKey })
  const wrapKey = await deriveGrantWrapKey(credential.secret, credential.grantId)
  const wraps = []
  const now = () => new Date().toISOString()

  async function addFolder(name, parentId = null, { shared = false, inTrash = false, choose = false } = {}) {
    const id = newRowBoundId()
    const parentKeyB64 = parentId ? keys.get(parentId) : rootKeyB64
    const keyB64 = generateRandomKeyB64()
    keys.set(id, keyB64)
    const envelope = await encryptNameV6({ rowId: id, name, folderKey: base64ToBytes(parentKeyB64) })
    const fk = sealFolderKey({ parentKeyB64, folderId: id, folderKeyB64: keyB64 })
    folders.set(id, { id, parentId, name: JSON.stringify(envelope), nameV7: null, fkWrapped: fk.wrapped, fkIv: fk.iv, inTrash, shared, updatedAt: now() })
    if (choose) topIds.push(id)
    if (shared || inTrash) {
      const nameKey = await deriveNameKeyForEnvelope({ envelope, parentKey: base64ToBytes(parentKeyB64), rowId: id })
      for (const [kind, key] of [['folder', base64ToBytes(keyB64)], ['name', nameKey]]) {
        wraps.push({ kind, objectId: id, ...await wrapKeyForGrant({ grantWrapKey: wrapKey, grantId: credential.grantId, kind, objectId: id, key }) })
      }
    }
    return id
  }
  const topIds = []
  const trashId = await addFolder('Bin of this key', null, { inTrash: true })
  for (const name of top) topIds.push(await addFolder(name, null, { shared: true }))
  // In the vault, outside the key.
  const privateId = await addFolder('Private')

  const scopeOf = (id) => {
    for (let folder = folders.get(id); folder; folder = folders.get(folder.parentId)) {
      if (folder.id === trashId) return 'trash'
      if (folder.shared) return 'scope'
    }
    return null
  }

  const server = createServer(async (req, res) => {
    const url = new URL(req.url, 'http://x')
    const json = (status, body, headers = {}) => res.writeHead(status, { 'content-type': 'application/json', ...headers }).end(JSON.stringify(body))
    const [, area, id] = /^\/(storage)\/([^/]+)$/.exec(url.pathname) ?? []
    if (area) {
      const file = files.get(id)
      if (req.method === 'PUT') {
        const chunks = []
        let size = 0
        for await (const chunk of req) {
          size += chunk.length
          chunks.push(chunk)
        }
        if (req.headers.authorization) return res.writeHead(400).end()
        if (state.failPuts > 0) {
          state.failPuts--
          return res.writeHead(503).end()
        }
        if (size !== file.sizeBytes) return res.writeHead(400).end()
        state.putBytes += size
        file.ciphertext = Buffer.concat(chunks)
        return res.writeHead(200).end()
      }
      const [start, end] = req.headers.range.slice(6).split('-').map(Number)
      calls.push(`range ${start}-${end}`)
      return res.writeHead(206, { 'content-range': `bytes ${start}-${end}/${file.ciphertext.length}` }).end(file.ciphertext.subarray(start, end + 1))
    }
    const path = url.pathname.replace('/api/agent/v1', '')
    calls.push(`${req.method} ${path.replace(/[0-9a-f-]{36}/, ':id')}`)
    const text = await new Response(req).text()
    const body = text ? JSON.parse(text) : {}
    if (state.revoked || req.headers.authorization !== `Bearer ${grantBearerToken(credential)}`) return json(401, { code: 'grant_invalid' })
    if (state.limit > 0) {
      state.limit--
      return json(429, { code: 'rate_limited' }, { 'retry-after': '1' })
    }
    const visible = (row, folderId) => ({ ...row, inTrash: scopeOf(folderId) === 'trash' })
    const page = (rows, key) => {
      const limit = Number(url.searchParams.get('limit'))
      const after = url.searchParams.get('after') ?? ''
      const sorted = rows.sort((a, b) => a.id < b.id ? -1 : 1).filter((row) => row.id > after).slice(0, limit)
      return json(200, { [key]: sorted, next: sorted.length === limit ? sorted.at(-1).id : null })
    }
    const need = (scope) => scopes.includes(scope) || void json(403, { code: 'missing_scope', scope })
    const [, kind, itemId, action] = /^\/(files|folders)(?:\/([^/]+))?(?:\/(\w+))?$/.exec(path) ?? []
    if (path === '/grant') {
      return json(200, {
        grant: {
          id: credential.grantId, scopes, scopeAll, scopeFolderIds: scopeAll ? [] : topIds, trashFolderId: scopes.includes('organize') ? trashId : null,
          expiresAt: new Date(Date.now() + 864e5).toISOString(), ...(scopes.includes('write') && { mlKemPublicKey: bytesToBase64(publicKey) }),
        },
        keys: wraps,
      })
    }
    if (req.method === 'GET' && kind === 'folders') {
      const hidden = state.hideFolders > 0 ? (state.hideFolders--, [...folders.keys()].at(-1)) : null
      return page([...folders.values()].filter((f) => scopeOf(f.id) && f.id !== hidden).map(({ shared, ...f }) => ({ ...visible(f, f.id), isScopeRoot: shared || f.id === trashId })), 'folders')
    }
    if (req.method === 'GET' && kind === 'files' && !itemId) {
      return page([...files.values()].filter((f) => f.ready && (scopeOf(f.folderId) || (scopeAll && !f.folderId)))
        .map(({ ciphertext, sizeBytes, ...f }) => ({ ...visible(f, f.folderId), ciphertextSize: ciphertext.length })), 'files')
    }
    if (path === '/files') {
      if (!need('write')) return
      if (scopeOf(body.folderId) !== 'scope') return json(404, { code: 'not_found' })
      if (state.used + body.sizeBytes > budget) return json(429, { code: 'write_budget_exhausted' })
      if (body.sizeBytes > 5e9) return json(400, { code: 'file_too_large' })
      const { plaintextBytes, contentType, nameV7, ...row } = body
      files.set(body.id, { ...row, nameV7: v7 ? nameV7 : null, contentType, size: plaintextBytes, createdAt: now() })
      return json(200, { fileId: body.id, uploadUrl: `http://${req.headers.host}/storage/${body.id}`, proofKey: '11'.repeat(32) })
    }
    if (path === '/folders') {
      if (!need('organize')) return
      if (scopeOf(body.parentId) !== 'scope') return json(404, { code: 'not_found' })
      folders.set(body.id, { ...body, nameV7: null, updatedAt: now() })
      return json(201, { ok: true })
    }
    if (action === 'finalize') {
      const file = files.get(itemId)
      await new Promise((resolve) => setTimeout(resolve, state.finalizeWait))
      // As the server does once it has refused the bytes: the row is spent.
      const refusal = state.finalizeAnswers.shift()
      if (refusal) {
        file.spent = true
        return json(refusal, { code: 'finalize_failed' })
      }
      if (file.ready || file.spent) return json(409, { code: 'conflict', stored: !file.spent })
      const head = file.ciphertext.subarray(0, file.size ? 1741 + 20 + Math.min(file.size, 5 * 1024 * 1024) : 1741)
      const frame = Buffer.from([3, 3])
      const proof = Buffer.concat([frame, createHmac('sha256', Buffer.from('11'.repeat(32), 'hex')).update(frame).update(head).digest()]).toString('base64')
      if (body.proof !== proof || body.ciphertextHash !== createHash('sha1').update(file.ciphertext).digest('hex')) return json(400, { code: 'finalize_failed' })
      file.ready = true
      state.used += file.sizeBytes
      if (state.failFinalize > 0) {
        state.failFinalize--
        return req.socket.destroy()
      }
      return json(200, { fileId: itemId })
    }
    if (action === 'download') {
      const file = files.get(itemId)
      if (!file?.ready || !(scopeOf(file.folderId) || scopeAll && !file.folderId)) return json(404, { code: 'not_found' })
      if (state.stream.has(itemId)) return res.writeHead(200, { 'content-type': 'application/octet-stream' }).end(file.ciphertext)
      state.renewed.push(url.searchParams.get('renew'))
      return json(200, { url: `http://${req.headers.host}/storage/${itemId}`, expiresAt: Date.now() + state.urlLife, renew: 'paid' })
    }
    if (req.method === 'DELETE' && kind === 'files') {
      if (files.get(itemId)?.ready) return json(404, { code: 'not_found' })
      files.delete(itemId)
      return json(200, { ok: true })
    }
    const update = (item, target) => {
      const map = item.kind === 'folder' ? folders : files
      const row = map.get(item.id)
      if (!row || !(scopeOf(item.kind === 'folder' ? row.id : row.folderId) || scopeAll && !row.folderId) || row.shared) return 'not_found'
      const { kind: _, ...fields } = item
      map.set(item.id, { ...row, pqkFkWrapped: item.cskWrapped ? null : row.pqkFkWrapped, ...fields, nameV7: null, ...target })
      return null
    }
    if (path === '/trash') {
      if (!need('organize')) return
      return json(200, { results: body.items.map((item) => {
        const code = update(item, item.kind === 'folder' ? { parentId: trashId } : { folderId: trashId })
        return code ? { id: item.id, ok: false, code } : { id: item.id, ok: true }
      }) })
    }
    if (req.method === 'PATCH') {
      if (!need('organize')) return
      const code = update({ ...body, id: itemId, kind: kind === 'folders' ? 'folder' : 'file' }, {})
      return code ? json(404, { code }) : json(200, { ok: true })
    }
    return json(404, { code: 'not_found' })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const apiBaseUrl = `http://127.0.0.1:${server.address().port}`
  const stateDirectory = await mkdtemp(join(tmpdir(), 'shieldfive-program-test-'))
  let controller = new AbortController()
  let task = Promise.resolve()

  const fixture = {
    apiBaseUrl, credential, scopes, connection: formatConnectionString(credential), folders, files, keys, calls, state, topIds, trashId, privateId, addFolder, stateDirectory,
    vault: (options) => createProgramVault({ credential, apiBaseUrl, signal: controller.signal, ...options }),
    /** Start (or restart) sf serve s3 in this process. */
    async s3(options) {
      controller.abort()
      await task
      controller = new AbortController()
      const vault = await fixture.vault(options)
      const ready = await new Promise((resolve, reject) => {
        task = serveS3({ vault, credentials: s3Credentials(credential), signal: controller.signal, stateDirectory, onReady: resolve })
        task.catch(reject)
      })
      return Object.assign(ready, { vault })
    },
    /** Names below a folder as the owner's app would read them. */
    async tree(id) {
      const { decryptName, parseNameEnvelope } = await import('@shieldfive/crypto/vault')
      const read = (row, parent) => decryptName({ envelope: parseNameEnvelope(row.name), folderKey: base64ToBytes(keys.get(parent)), rowId: row.id })
      const { unwrapKeyB64 } = await import('../../src/uploadCrypto.mjs')
      const found = []
      for (const row of files.values()) if (row.folderId === id && row.ready) found.push(await read(row, id))
      for (const row of [...folders.values()].filter((f) => f.parentId === id)) {
        keys.set(row.id, unwrapKeyB64({ wrappingKeyB64: keys.get(id), wrappedKeyB64: row.fkWrapped, ivB64: row.fkIv }))
        const name = await read(row, id)
        found.push(name + '/', ...(await fixture.tree(row.id)).map((child) => `${name}/${child}`))
      }
      return found.sort()
    },
    /** What the vault holds of a file another app added: no wrap for this key. */
    lock(id) { Object.assign(files.get(id), { pqkFkWrapped: null, pqkFkIv: null }) },
    async stop() {
      controller.abort()
      await task
      server.closeAllConnections()
      await new Promise((resolve) => server.close(resolve))
      await rm(stateDirectory, { recursive: true, force: true })
    },
  }
  return fixture
}

