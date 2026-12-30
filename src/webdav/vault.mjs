import { encryptNameV6, encryptNameV7 } from '@shieldfive/crypto/vault'
import { deriveMlKemKeypair } from '@shieldfive/crypto/pq-hybrid-v1'
import { setTimeout as delay } from 'node:timers/promises'

import { _internals } from '../migrate.mjs'
import { resolveToken } from '../network.mjs'
import { decryptStoredName } from '../names.mjs'
import { createUploadBatch, newRowBoundId, uploadStream } from '../upload.mjs'
import { FOLDER_KEY_MISMATCH, base64ToBytes, bytesToBase64, folderKeyMisplaced, generateRandomKeyB64, hashMetadataV4, sealFolderKey, unwrapKeyB64, wrapKeyB64 } from '../uploadCrypto.mjs'
import { DavError, openBody, rechunk } from './content.mjs'

const { apiJson, flattenTree } = _internals
const CACHE_MS = 60_000
const MAX_CACHED_ENTRIES = 150_000
const MAX_DIRECTORY_ROWS = 150_000
const MAX_CACHED_CIPHER_BYTES = 32 * 1024 * 1024
const MAX_CACHED_CIPHER_RANGES = 256

export function validName(name) {
  return typeof name === 'string' && name !== '' && name !== '.' && name !== '..' &&
    !/[/\\\u0000-\u001f\ufffe\uffff]/u.test(name)
}

function fileMtime(id, fallback) {
  return id[14] === '7' ? Number.parseInt(id.slice(0, 8) + id.slice(9, 13), 16) : Date.parse(fallback)
}

export function createVault({ apiBaseUrl, accessToken, rootKey, signal, fetchImpl = fetch }) {
  // Avoid retaining a second encoded copy of the root key over the bridge lifetime.
  const keyOf = (folder) => folder.key ?? bytesToBase64(rootKey)
  const root = { id: null, folder: true, name: '' }
  const uploadBatch = createUploadBatch(apiBaseUrl, accessToken)
  const caches = new Map()
  const pending = new Map()
  const authorized = new Map()
  const cipherRanges = new Map()
  let cachedCipherBytes = 0
  let cachedEntries = 0
  let tree
  let nameV7Enabled = false
  let secret
  let listSlot = 0

  const api = async (path, body) => {
    signal.throwIfAborted()
    return apiJson(apiBaseUrl, accessToken, path, body && { method: 'POST', body })
  }
  async function getTree() {
    if (!tree || tree.until <= Date.now()) {
      const current = {
        until: Date.now() + CACHE_MS,
        data: Promise.all([
          api('/api/folders/tree?nameV7=1'),
          api('/api/vault/name-v7').catch(() => null),
        ]).then(([response, capability]) => {
          nameV7Enabled = capability?.enabled === true
          return flattenTree(response.tree)
        }),
      }
      tree = current
      try {
        await current.data
      } catch (error) {
        if (tree === current) tree = null
        throw error
      }
      current.until = Date.now() + CACHE_MS
      return current.data
    }
    return tree.data
  }

  function evict(id) {
    const cache = caches.get(id)
    if (!cache) return
    cachedEntries -= cache.count
    caches.delete(id)
  }

  function trim() {
    while (cachedEntries > MAX_CACHED_ENTRIES || caches.size > 256) {
      evict(caches.keys().next().value)
    }
  }

  async function loadChildren(parent, previous) {
    const result = new Map()
    const previousById = new Map()
    for (const entry of previous?.values() ?? []) {
      if (entry) previousById.set(entry.id, entry)
    }
    const parentKey = keyOf(parent)
    const rootKeyB64 = bytesToBase64(rootKey)
    let scanned = 0
    const add = async (row, folder) => {
      signal.throwIfAborted()
      if (++scanned > MAX_DIRECTORY_ROWS) throw new DavError(507)
      const old = previousById.get(row.id)
      const name = old?.row.name === row.name && old?.row.name_v7 === row.name_v7
        ? old.name
        : await decryptStoredName(row.name, parentKey, rootKeyB64, row.id, row.name_v7)
      if (!validName(name)) return
      if (result.has(name)) {
        result.set(name, null)
        return
      }
      const entry = {
        id: row.id, name, folder, parent, row,
        mtime: folder ? Date.parse(row.updated_at) : fileMtime(row.id, row.created_at),
        size: folder ? 0 : row.size_declared == null ? null : Number(row.size_declared),
      }
      if (folder) Object.assign(entry, openFolder(row, parent))
      result.set(name, entry)
    }

    for (const row of (await getTree()).values()) {
      if (!row.is_bin && (row.parent_id ?? null) === parent.id) await add(row, true)
    }
    let cursor
    do {
      const query = new URLSearchParams({ limit: nameV7Enabled ? '500' : '100' })
      if (nameV7Enabled) query.set('nameV7', '1')
      if (parent.id) query.set('folderId', parent.id)
      if (cursor) query.set('cursor', cursor)
      // Stay below the owner file-list quota even when walking many pages.
      const slot = Math.max(listSlot, Date.now())
      listSlot = slot + 220
      if (slot > Date.now()) await delay(slot - Date.now(), undefined, { signal })
      const page = await api(`/api/files?${query}`)
      for (const row of page.files) await add(row, false)
      const next = page.pagination.hasMore ? page.pagination.nextCursor : null
      if (page.pagination.hasMore && (!next || next === cursor)) throw new DavError(502)
      cursor = next
    } while (cursor)
    return result
  }

  async function children(parent, { fresh = false } = {}) {
    if (!parent.folder) throw new DavError(409)
    const id = parent.id
    const cached = caches.get(id)
    if (!fresh && cached?.until > Date.now()) {
      caches.delete(id)
      caches.set(id, cached)
      return cached.entries
    }
    if (pending.has(id)) return pending.get(id).load
    const changes = new Map()
    const load = loadChildren(parent, cached?.entries).then((entries) => {
      signal.throwIfAborted()
      for (const [name, entry] of changes) {
        if (entry) entries.set(name, entry)
        else entries.delete(name)
      }
      evict(id)
      caches.set(id, { entries, count: entries.size, until: Date.now() + CACHE_MS })
      cachedEntries += entries.size
      trim()
      return entries
    }).finally(() => pending.delete(id))
    pending.set(id, { load, changes })
    return load
  }

  function update(parent, name, entry) {
    pending.get(parent.id)?.changes.set(name, entry)
    const cache = caches.get(parent.id)
    if (!cache) return
    const entries = cache.entries
    if (entry) entries.set(name, entry)
    else entries.delete(name)
    cachedEntries += entries.size - cache.count
    cache.count = entries.size
    trim()
  }

  function unwrap(row, prefix, parentKey) {
    return unwrapKeyB64({ wrappingKeyB64: parentKey, wrappedKeyB64: row[`${prefix}_wrapped`], ivB64: row[`${prefix}_iv`] })
  }

  // A key sealed for another folder still opens what is in the folder, but
  // nothing is written under it or below it.
  function openFolder(row, parent) {
    const parentKeyB64 = keyOf(parent)
    const key = unwrap(row, 'fk', parentKeyB64)
    const refused = parent.refused || folderKeyMisplaced({ parentKeyB64, folderId: row.id, folderKeyB64: key, ivB64: row.fk_iv })
    return { key, refused }
  }

  function requireOwnKey(...folders) {
    if (folders.some((folder) => folder.refused)) throw new DavError(403, FOLDER_KEY_MISMATCH)
  }

  async function sealedFields({ id, name, parent, key, prefix }) {
    requireOwnKey(parent)
    const parentKey = keyOf(parent)
    const parentBytes = base64ToBytes(parentKey)
    try {
      const envelope = await encryptNameV6({ rowId: id, name, folderKey: parentBytes })
      const wrapped = prefix === 'fk'
        ? sealFolderKey({ parentKeyB64: parentKey, folderId: id, folderKeyB64: key })
        : wrapKeyB64({ wrappingKeyB64: parentKey, keyToWrapB64: key })
      return {
        name_encrypted: JSON.stringify(envelope),
        nameHash: hashMetadataV4(name.toLowerCase(), bytesToBase64(rootKey)),
        [`${prefix}_wrapped`]: wrapped.wrapped,
        [`${prefix}_iv`]: wrapped.iv,
      }
    } finally {
      parentBytes.fill(0)
    }
  }

  async function mkdir(parent, name, isBin = false) {
    const id = newRowBoundId()
    const key = generateRandomKeyB64()
    const fields = await sealedFields({ id, name, parent, key, prefix: 'fk' })
    const { folder: row } = await api('/api/folders/create', {
      id, ...fields, parentFolderId: parent.id, isBin,
    })
    tree = null
    if (row.id !== id && !(isBin && row.is_bin)) {
      evict(parent.id)
      throw new DavError(409)
    }
    const entry = { id: row.id, folder: true, name, parent, ...(row.id === id ? { key } : openFolder(row, parent)), row, mtime: Date.parse(row.updated_at), size: 0 }
    // A freshly created directory is empty. This also keeps recursive COPY
    // from reloading the folder tree and file index after every MKCOL.
    if (!isBin) {
      caches.set(entry.id, { entries: new Map(), count: 0, until: Date.now() + CACHE_MS })
      update(parent, name, entry)
    }
    return entry
  }

  async function move(entry, parent, name, { trash = false } = {}) {
    const prefix = entry.folder ? 'fk' : 'csk'
    const id = entry.id
    if (entry.folder) requireOwnKey(entry)
    authorized.delete(id)
    const key = entry.folder ? entry.key : unwrap(entry.row, prefix, keyOf(entry.parent))
    const fields = await sealedFields({ id, name, parent, key, prefix })
    const resource = entry.folder ? 'folders' : 'files'
    const result = await api(`/api/${resource}/move`, {
      newParentId: parent.id, items: [{ id, ...fields }],
    })
    if (result.moved !== 1 || result.refused?.length) throw new DavError(409)
    if (entry.folder) {
      tree = null
      // Cached child entries hold references to this folder as their parent.
      evict(entry.id)
    }
    update(entry.parent, entry.name, null)
    if (!trash) update(parent, name, {
      ...entry, name, parent, row: { ...entry.row, ...fields, name: fields.name_encrypted },
      mtime: entry.folder ? Date.now() : entry.mtime,
    })
  }

  async function swap(old, staged, parent, name, backupName) {
    if (old.folder !== staged.folder) throw new DavError(409)
    if (old.folder) requireOwnKey(old, staged)
    const prefix = old.folder ? 'fk' : 'csk'
    const fieldsFor = async (entry, nextName) => {
      const key = entry.folder ? entry.key : unwrap(entry.row, prefix, keyOf(entry.parent))
      return { id: entry.id, ...await sealedFields({ id: entry.id, name: nextName, parent, key, prefix }) }
    }
    const items = [await fieldsFor(old, backupName), await fieldsFor(staged, name)]
    const resource = old.folder ? 'folders' : 'files'
    const renamed = (entry, nextName, fields) => ({
      ...entry, name: nextName, parent, row: { ...entry.row, ...fields, name: fields.name_encrypted },
    })
    const backup = renamed(old, backupName, items[0])
    try {
      const result = await api(`/api/${resource}/move`, { newParentId: parent.id, items })
      if (result.moved !== 2 || result.refused?.length) throw new DavError(409)
    } catch (error) {
      // A transport error can follow a committed transaction. Reload on the
      // next lookup instead of guessing which names the server committed.
      evict(parent.id)
      evict(staged.parent.id)
      throw error
    } finally {
      authorized.delete(old.id)
      authorized.delete(staged.id)
      if (old.folder) {
        tree = null
        evict(old.id)
        evict(staged.id)
      }
    }
    update(staged.parent, staged.name, null)
    update(parent, backupName, backup)
    update(parent, name, renamed(staged, name, items[1]))
    // The destination is already committed. Keep a recoverable backup under
    // its temporary name if Bin cleanup fails.
    await trash(backup).catch(() => {})
  }

  let bin
  async function findBin() {
    const row = [...(await getTree()).values()].find((node) => node.is_bin && !node.parent_id)
    return row ? { id: row.id, folder: true, ...openFolder(row, root) } : mkdir(root, 'Bin', true)
  }
  async function trash(entry) {
    if (entry.folder) requireOwnKey(entry)
    const current = bin ??= findBin()
    try {
      await move(entry, await current, entry.name, { trash: true })
    } catch (error) {
      if (bin === current) bin = null
      throw error
    }
  }

  async function put(parent, name, source, size, requestSignal) {
    const uploadSignal = AbortSignal.any([signal, requestSignal])
    const check = () => uploadSignal.throwIfAborted()
    check()
    requireOwnKey(parent)
    const parentKey = parent.id ? base64ToBytes(keyOf(parent)) : null
    const uploadKey = Buffer.from(rootKey)
    try {
      const { fileId, ...row } = await uploadStream({
        uploadBatch, apiBaseUrl, accessToken, rootKey: uploadKey, name, size,
        folderId: parent.id, folderKey: parentKey,
        assertSource: check, beforeSession: check, beforeStorage: check, takenAt: null,
        async *chunks(chunkSize) {
          let count = 0
          for await (const chunk of rechunk(source, chunkSize)) {
            check()
            count += chunk.length
            if (count > size) throw new DavError(400)
            yield chunk
          }
          if (count !== size) throw new DavError(400)
        },
      })
      if (nameV7Enabled && row.name) {
        try {
          const replacement = JSON.stringify(await encryptNameV7({
            name, folderKey: parentKey ?? uploadKey, rowId: fileId,
          }))
          const result = await api('/api/vault/name-v7', {
            kind: 'file', rows: [{ id: fileId, parent: parent.id, legacy: row.name, replacement }],
          })
          if (result.migrated === 1) row.name_v7 = replacement
        } catch {
          // The committed upload keeps its legacy name if the sidecar write fails.
        }
      }
      const entry = { id: fileId, folder: false, name, parent, size, mtime: fileMtime(fileId), row }
      update(parent, name, entry)
      return entry
    } finally {
      parentKey?.fill(0)
      uploadKey.fill(0)
    }
  }

  let queuedGrants = new Map()
  let grantTimer
  let bulkAvailable = true
  let retryGrantsAt = 0

  const singleGrant = (id) => api(`/api/files/download?fileId=${encodeURIComponent(id)}`)

  async function flushGrants() {
    clearTimeout(grantTimer)
    grantTimer = undefined
    const entries = queuedGrants
    queuedGrants = new Map()
    const fileIds = [...entries.keys()]
    try {
      if (bulkAvailable) {
        let response
        for (let attempt = 0; ; attempt++) {
          const wait = retryGrantsAt - Date.now()
          if (wait > 0) await delay(wait, undefined, { signal })
          signal.throwIfAborted()
          try {
            response = await apiJson(apiBaseUrl, accessToken, '/api/files/download', {
              method: 'POST', body: { fileIds }, htmlAsMissing: true,
            })
            break
          } catch (error) {
            if ([404, 405].includes(error.status)) {
              bulkAvailable = false
              break
            }
            if (error.status !== 429 || attempt >= 1) throw error
            retryGrantsAt = Math.max(retryGrantsAt, Date.now() + Math.min(error.retryAfterMs ?? 60_000, 60_000))
          }
        }
        if (response) {
          const { results } = response
          if (!Array.isArray(results) || results.length !== fileIds.length ||
              results.some((item, index) => item?.fileId !== fileIds[index] ||
                !Number.isInteger(item.status) || item.status < 200 || item.status > 599)) {
            throw new DavError(502)
          }
          for (const { fileId, status, body } of results) {
            const { resolve, reject } = entries.get(fileId)
            if (status === 200) resolve(body)
            else reject(new DavError(status))
          }
          return
        }
      }
      for (const [fileId, { resolve }] of entries) resolve(singleGrant(fileId))
    } catch (error) {
      for (const { reject } of entries.values()) reject(error)
    }
  }

  function queueGrant(id) {
    if (!bulkAvailable) return singleGrant(id)
    return new Promise((resolve, reject) => {
      queuedGrants.set(id, { resolve, reject })
      if (queuedGrants.size === 10) void flushGrants()
      else grantTimer ??= setTimeout(() => void flushGrants(), 50)
    })
  }

  const pendingGrants = new Map()
  async function authorize(entry, requestSignal) {
    signal.throwIfAborted()
    requestSignal.throwIfAborted()
    const cached = authorized.get(entry.id)
    if (cached?.expiresAt > Date.now() + 10_000 && cached.encryption.folderId === entry.parent.id) return cached
    authorized.delete(entry.id)
    let grant = pendingGrants.get(entry.id)
    if (!grant) {
      grant = redeemGrant(entry).finally(() => pendingGrants.delete(entry.id))
      pendingGrants.set(entry.id, grant)
    }
    const result = await grant
    requestSignal.throwIfAborted()
    return result
  }

  async function redeemGrant(entry) {
    const payload = await queueGrant(entry.id)
    const proxy = new URL(payload.url)
    if (proxy.origin !== new URL(apiBaseUrl).origin || proxy.pathname !== '/api/files/download/direct' ||
      proxy.username || proxy.password) throw new DavError(502)
    proxy.searchParams.set('stream', 'json')
    proxy.searchParams.set('edge', 'json')
    const response = await fetchImpl(proxy, {
      redirect: 'error', signal: AbortSignal.any([signal, AbortSignal.timeout(30_000)]),
      headers: { Authorization: `Bearer ${await resolveToken(accessToken)}` },
    })
    if (!response.ok || !['edge', 'storage'].includes(response.headers.get('x-sf-delivery'))) {
      await response.body?.cancel()
      throw new DavError(502)
    }
    const { url, expiresAt } = await response.json()
    const edge = new URL(url)
    if (edge.protocol !== 'https:' || edge.username || edge.password) throw new DavError(502)
    if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) throw new DavError(502)
    const granted = { edge, expiresAt, encryption: payload.encryption }
    signal.throwIfAborted()
    authorized.set(entry.id, granted)
    if (authorized.size > 256) authorized.delete(authorized.keys().next().value)
    return granted
  }

  async function open(entry, requestSignal) {
    if (entry.size === null) throw new DavError(501)
    let auth = await authorize(entry, requestSignal)
    const { encryption } = auth
    if ((encryption.folderId ?? null) !== entry.parent.id) throw new DavError(409)
    const key = base64ToBytes(unwrap({
      csk_wrapped: encryption.cskWrapped, csk_iv: encryption.cskIv,
    }, 'csk', keyOf(entry.parent)))
    const cipherSize = encryption.ciphertextSize
    const cacheKey = (start, length) => `${entry.id}:${cipherSize}:${start}:${length}`
    try {
      if (!Number.isSafeInteger(cipherSize) || cipherSize <= 0) throw new DavError(502)
      return await openBody({
        cipherSize, size: entry.size, id: entry.id, key,
        getSecret() {
          secret ??= deriveMlKemKeypair(rootKey).then(({ secretKey }) => {
            if (signal.aborted) {
              secretKey.fill(0)
              signal.throwIfAborted()
            }
            return secretKey
          })
          return secret
        },
        async readRange(start, end) {
          requestSignal.throwIfAborted()
          const size = end - start + 1
          const rangeKey = cacheKey(start, size)
          const cached = cipherRanges.get(rangeKey)
          if (cached) {
            cipherRanges.delete(rangeKey)
            cipherRanges.set(rangeKey, cached)
            return cached
          }
          if (auth.expiresAt <= Date.now() + 10_000) auth = await authorize(entry, requestSignal)
          const res = await fetchImpl(auth.edge, {
            redirect: 'error', signal: AbortSignal.any([signal, requestSignal, AbortSignal.timeout(120_000)]),
            headers: { Range: `bytes=${start}-${end}`, 'Accept-Encoding': 'identity' },
          })
          if (res.status !== 206 || res.headers.get('content-range') !== `bytes ${start}-${end}/${cipherSize}`) {
            await res.body?.cancel()
            throw new DavError(502)
          }
          let used = 0
          const bytes = Buffer.allocUnsafe(size)
          for await (const chunk of res.body) {
            if (chunk.length > size - used) throw new DavError(502)
            bytes.set(chunk, used)
            used += chunk.length
          }
          if (used !== size) throw new DavError(502)
          return bytes
        },
        cacheVerifiedRange(start, bytes) {
          if (requestSignal.aborted || signal.aborted) return
          const size = bytes.byteLength
          const rangeKey = cacheKey(start, size)
          // Small overlapping DAV reads often touch the same encrypted frame.
          if (cipherRanges.has(rangeKey) || size > MAX_CACHED_CIPHER_BYTES) return
          while (cachedCipherBytes + size > MAX_CACHED_CIPHER_BYTES ||
                 cipherRanges.size >= MAX_CACHED_CIPHER_RANGES) {
            const oldest = cipherRanges.keys().next().value
            cachedCipherBytes -= cipherRanges.get(oldest).byteLength
            cipherRanges.delete(oldest)
          }
          cipherRanges.set(rangeKey, bytes)
          cachedCipherBytes += size
        },
      })
    } finally {
      key.fill(0)
    }
  }

  signal.addEventListener('abort', () => {
    caches.clear()
    authorized.clear()
    cipherRanges.clear()
    cachedCipherBytes = 0
    tree = null
    void secret?.then((key) => key.fill(0), () => {})
    bin = null
  }, { once: true })

  return { root, children, mkdir, move, swap, trash, put, open }
}
