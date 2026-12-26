// The part of a vault that one program key opens, with the same operations as
// webdav/vault.mjs, so the WebDAV and S3 servers run on either.
//
// Keys come from the program key's own wraps and the folder-key chain below
// them, never from the vault password: this process cannot open anything outside
// the folders the key was made for. The server refuses the rest on its own.

import { createHash, randomBytes } from 'node:crypto'
import { mkdtemp, open as openFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'

import { encryptStreamPqHybridV1 } from '@shieldfive/crypto/streams/pq-hybrid-v1'
import {
  buildUploadProofV3, decryptName, decryptNameWithKey, deriveGrantWrapKey, encryptNameV7,
  parseNameEnvelope, publicKeyFingerprint, unwrapKeyForGrant,
} from '@shieldfive/crypto/vault'
import { request } from 'undici'

import { newRowBoundId } from '../upload.mjs'
import {
  FOLDER_KEY_MISMATCH, V1_CHUNK_SIZE, base64ToBytes, bytesToBase64, computeV3EmptyUploadProof, folderKeyMisplaced,
  generateRandomKeyB64, sealFolderKey, toReadableStream, unwrapKeyB64, uuidToBytes, wrapKeyB64,
} from '../uploadCrypto.mjs'
import { DavError, openBody } from '../webdav/content.mjs'
import { validName } from '../webdav/vault.mjs'
import { createProgramApi } from './api.mjs'
import { createNamePool } from './namePool.mjs'

const VIEW_MS = 60_000
const CHECK_MS = 10_000
const HEADER_BYTES = 1741
const FRAME_OVERHEAD = 20
const MAX_CIPHER_BYTES = 5_000_000_000
/** Bodies this small are kept until stored, so a failed upload is sent again. */
const REPLAY_BYTES = 8 * 1024 * 1024
const SMALL_CIPHER = 8 * 1024 * 1024
const TRASH_BATCH = 50

const cipherLength = (size) => HEADER_BYTES + size + FRAME_OVERHEAD * Math.ceil(size / V1_CHUNK_SIZE)
/** The largest file one upload can hold. */
export const MAX_FILE_BYTES = MAX_CIPHER_BYTES - HEADER_BYTES - FRAME_OVERHEAD * Math.ceil(MAX_CIPHER_BYTES / V1_CHUNK_SIZE)

export const LOCKED_FILE =
  'This file was added by an app that did not know about this program key. It opens after you next unlock your vault at shieldfive.com.'

// Uploads by AI assistants recorded the ciphertext size (4 MiB chunks) as the
// file's size. openBody checks the result against the signed file header.
function sizeOf({ size, ciphertextSize, cipherVersion }) {
  if (cipherVersion !== 3 || !ciphertextSize || size !== ciphertextSize) return size
  const chunk = 4 * 1024 * 1024
  return size - HEADER_BYTES - FRAME_OVERHEAD * Math.ceil((size - HEADER_BYTES) / (chunk + FRAME_OVERHEAD))
}

export const RENAMED_FOLDER =
  'A folder of this program key was renamed. Unlock your vault once at shieldfive.com, then try again.'
export const MISSING_FOLDER =
  'A folder of this program key is in the Bin or was removed. Restore it, or make a new key.'

const idTime = (id, fallback) => id[14] === '7' ? Number.parseInt(id.slice(0, 8) + id.slice(9, 13), 16) : Date.parse(fallback)
const attempt = (fn) => { try { return fn() } catch { return null } }

export async function createProgramVault({ credential, apiBaseUrl, signal, fetchImpl, putObject = request, readOnly = false }) {
  const api = createProgramApi({ credential, apiBaseUrl, signal, fetchImpl })
  const loopback = ['localhost', '127.0.0.1'].includes(new URL(apiBaseUrl).hostname)
  const names = createNamePool()
  const wrapKey = await deriveGrantWrapKey(credential.secret, credential.grantId)
  const wraps = new Map()
  let refused = null
  let checkedAt = 0
  let checking
  let grant
  let recipient
  let view
  let loading
  // Changes made here while a listing is on its way are applied to it again.
  let journal = null
  let version = 0

  async function guarded(work) {
    if (refused) throw refused
    try {
      return await work()
    } catch (error) {
      if (error.code === 'key_refused') refused = error
      throw error
    }
  }

  async function readGrant() {
    const answer = await guarded(api.grant)
    if (answer.grant.id !== credential.grantId) throw new DavError(502, 'The server answered for a different key.')
    grant = answer.grant
    checkedAt = Date.now()
    if (grant.scopes.includes('write') && grant.mlKemPublicKey) {
      const key = base64ToBytes(grant.mlKemPublicKey)
      // Fixed when the key was made: a server cannot swap in another recipient.
      if (publicKeyFingerprint(key) !== credential.publicKeyFingerprint) {
        throw new DavError(502, 'The vault key the server sent does not match this program key. Nothing was uploaded.')
      }
      recipient = key
    }
    await Promise.all(answer.keys.map(async (row) => {
      const id = `${row.kind}:${row.objectId}`
      if (wraps.get(id)?.wrapped === row.wrapped) return
      const key = await unwrapKeyForGrant({
        grantWrapKey: wrapKey, grantId: grant.id, kind: row.kind, objectId: row.objectId, wrapped: row,
      }).catch(() => null)
      if (key) wraps.set(id, { wrapped: row.wrapped, key })
    }))
    return grant
  }

  /** Fails when the key was revoked. Asks the server at most every 10 seconds. */
  async function live() {
    if (refused) throw refused
    if (Date.now() - checkedAt < CHECK_MS) return
    await (checking ??= readGrant().finally(() => { checking = null }))
  }

  const wrapped = (kind, id) => wraps.get(`${kind}:${id}`)?.key

  async function nameOf(row, parentKey, own) {
    if (own) {
      const nameKey = wrapped('name', row.id)
      const envelope = parseNameEnvelope(row.name)
      if (!nameKey || !envelope) return null
      return decryptNameWithKey({ envelope, nameKey, rowId: row.id }).catch(() => null)
    }
    const fast = parseNameEnvelope(row.nameV7)
    if (fast?.v === 7) {
      const name = await decryptName({ envelope: fast, folderKey: parentKey, rowId: row.id }).catch(() => null)
      if (name !== null) return name
    }
    return names.decrypt({ raw: row.name, key: parentKey, rowId: row.id })
  }

  const newFolder = (fields) => ({ folder: true, size: 0, files: new Map(), folders: new Map(), ...fields })
  const childrenOf = (entry) => entry.folder ? entry.parent.folders : entry.parent.files
  function attach(entry) {
    const map = childrenOf(entry)
    const same = (map.get(entry.name) ?? []).filter(({ id }) => id !== entry.id)
    // Folders: the oldest first. Files: the newest first, so that an overwrite
    // cut short between "new one stored" and "old one in the Bin" reads as done.
    same.push(entry)
    same.sort((a, b) => (entry.folder ? 1 : -1) * (a.mtime - b.mtime || (a.id < b.id ? -1 : 1)))
    map.set(entry.name, same)
  }
  function detach(entry) {
    const map = childrenOf(entry)
    const rest = (map.get(entry.name) ?? []).filter(({ id }) => id !== entry.id)
    if (rest.length) map.set(entry.name, rest)
    else map.delete(entry.name)
  }

  // A name this key cannot read, or that a program cannot use. Leaving the item
  // out would tell a sync tool that it was deleted.
  const standIn = (id) => `Unreadable name ${id}`
  function split(name) {
    const dot = name.lastIndexOf('.')
    return dot > 0 ? [name.slice(0, dot), name.slice(dot)] : [name, '']
  }
  /** Different items with one name stay apart: the first keeps the name. */
  function setApart(entries) {
    const taken = new Set(entries.map(({ name }) => name))
    const seen = new Set()
    for (const entry of entries) {
      if (seen.has(entry.name)) {
        const [stem, end] = entry.folder ? [entry.name, ''] : split(entry.name)
        const short = `${stem} (${entry.id.slice(-6)})${end}`
        entry.realName = entry.name
        entry.name = taken.has(short) ? `${stem} (${entry.id})${end}` : short
        taken.add(entry.name)
      }
      seen.add(entry.name)
    }
  }

  async function load(again = false) {
    // Files first: a file moved into a new folder meanwhile finds that folder.
    const [, fileRows] = await guarded(() => Promise.all([readGrant(), api.files()]))
    const folderRows = (await guarded(api.folders)).filter((row) => !row.inTrash)
    const root = newFolder({ id: null, name: '', virtual: true })
    const byId = new Map()
    const known = new Set(folderRows.map(({ id }) => id))
    const waiting = new Map()
    let unreadable = 0
    for (const row of folderRows) {
      // A chosen folder inside another chosen one stays in its place.
      const parent = row.isScopeRoot && !known.has(row.parentId) ? null : row.parentId
      if (!waiting.has(parent)) waiting.set(parent, [])
      waiting.get(parent).push(row)
    }
    const lone = !grant.scopeAll && grant.scopeFolderIds.length === 1 ? grant.scopeFolderIds[0] : null
    const nameOrStandIn = async (row, parent) => {
      const name = parent.virtual || parent.key ? await nameOf(row, parent.key, parent.virtual) : null
      if (validName(name)) return name
      unreadable++
      return standIn(row.id)
    }
    const oldestFirst = (a, b) => a.mtime - b.mtime || (a.id < b.id ? -1 : 1)
    let level = [root]
    while (level.length) {
      const groups = await Promise.all(level.map((parent) => Promise.all((waiting.get(parent.id) ?? []).map(async (row) => {
        const top = parent.virtual
        const key = top ? wrapped('folder', row.id) : parent.key && attempt(() => base64ToBytes(unwrapKeyB64({
          wrappingKeyB64: parent.keyB64, wrappedKeyB64: row.fkWrapped, ivB64: row.fkIv,
        })))
        const name = row.id === lone ? 'Folder' : await nameOrStandIn(row, parent)
        // Its key is here and its name is not: the owner renamed it since. Under
        // any other name a sync tool would take the real one for deleted.
        if (top && key && name === standIn(row.id)) throw new DavError(403, RENAMED_FOLDER)
        const keyB64 = key && bytesToBase64(key)
        return newFolder({
          id: row.id, name, parent, row, key, keyB64, top: row.isScopeRoot, mtime: idTime(row.id, row.updatedAt),
          refused: parent.refused || !key || (!top && folderKeyMisplaced({ parentKeyB64: parent.keyB64, folderId: row.id, folderKeyB64: keyB64, ivB64: row.fkIv })),
        })
      }))))
      level = groups.flat()
      for (const group of groups) setApart(group.sort(oldestFirst))
      for (const entry of level) {
        byId.set(entry.id, entry)
        attach(entry)
      }
    }
    const files = await Promise.all(fileRows.filter((row) => !row.inTrash).map(async (row) => {
      const parent = row.folderId ? byId.get(row.folderId) : root
      if (!parent) return null
      const name = await nameOrStandIn(row, parent)
      return { id: row.id, folder: false, name, parent, row, size: sizeOf(row), mtime: idTime(row.id, row.createdAt) }
    }))
    // Something changed between the two lists. An incomplete one is never shown.
    if (files.includes(null) || byId.size !== folderRows.length) {
      if (again) throw new DavError(503, 'The vault is changing. Try again.')
      await delay(1000, undefined, { signal })
      return load(true)
    }
    const siblings = new Map()
    for (const file of files) {
      if (!siblings.has(file.parent)) siblings.set(file.parent, [])
      siblings.get(file.parent).push(file)
    }
    // Files: the newest keeps the name, so an overwrite cut short reads as done.
    for (const group of siblings.values()) setApart(group.sort((a, b) => oldestFirst(b, a)))
    for (const file of files) {
      byId.set(file.id, file)
      attach(file)
    }
    if (!grant.scopeAll && !grant.scopeFolderIds.every((id) => byId.get(id)?.key)) throw new DavError(403, MISSING_FOLDER)
    // A key for one folder starts inside that folder.
    return { root: lone ? byId.get(lone) : root, byId, unreadable }
  }

  async function refresh() {
    if (refused) throw refused
    if (view?.until > Date.now()) {
      await live()
      return view
    }
    loading ??= (async () => {
      const started = Date.now()
      journal = []
      try {
        const fresh = await load()
        for (const change of journal) change(fresh)
        // A vault that takes long to list is listed less often.
        fresh.until = Date.now() + Math.max(VIEW_MS, (Date.now() - started) * 10)
        view = fresh
        return fresh
      } finally {
        journal = null
        loading = null
      }
    })()
    return loading
  }
  function change(apply) {
    version++
    if (view) apply(view)
    journal?.push(apply)
  }
  // The same folder in whichever listing is current.
  const inView = (target, folder) => folder.virtual ? target.root : target.byId.get(folder.id)
  const place = (entry) => change((target) => {
    const parent = inView(target, entry.parent)
    if (!parent) return
    const own = target.byId.get(entry.id)
    if (own) detach(own)
    const placed = own ? Object.assign(own, { name: entry.name, realName: undefined, parent, row: entry.row }) : { ...entry, parent }
    target.byId.set(entry.id, placed)
    attach(placed)
  })
  const remove = (entry) => change((target) => {
    const own = target.byId.get(entry.id)
    if (!own) return
    detach(own)
    target.byId.delete(entry.id)
  })

  function requireWritable(...folders) {
    if (readOnly || !grant.scopes.includes('write')) throw new DavError(403, 'This program key can only read.')
    for (const folder of folders) {
      if (folder.virtual) throw new DavError(403, 'Files and folders go inside one of the folders this program key opens, not next to them.')
      if (folder.refused) throw new DavError(403, FOLDER_KEY_MISMATCH)
    }
  }

  const sealName = (id, name, key) => names.seal({ name, key, rowId: id })
  const rewrap = (keyB64, folder) => wrapKeyB64({ wrappingKeyB64: folder.keyB64, keyToWrapB64: keyB64 })

  /** The keys of a file: `csk` as csk_wrapped holds it, `content` as opens it. */
  function fileKeys({ row, parent }) {
    if (parent.virtual) {
      const csk = wrapped('file', row.id)
      const content = row.cipherVersion === 3 ? wrapped('file_pq', row.id) : csk
      return { csk: csk && bytesToBase64(csk), content: content && bytesToBase64(content) }
    }
    const open = (value, iv) => value && attempt(() => unwrapKeyB64({ wrappingKeyB64: parent.keyB64, wrappedKeyB64: value, ivB64: iv }))
    const csk = open(row.cskWrapped, row.cskIv)
    return { csk, content: row.cipherVersion === 3 ? open(row.pqkFkWrapped, row.pqkFkIv) : csk }
  }

  /** What a file or folder needs to live in `folder` under `name`. */
  async function sealFor(entry, folder, name) {
    const sealed = await sealName(entry.id, name, folder.key)
    if (entry.folder) {
      if (!entry.keyB64) throw new DavError(403, LOCKED_FILE)
      const fk = sealFolderKey({ parentKeyB64: folder.keyB64, folderId: entry.id, folderKeyB64: entry.keyB64 })
      return { name: sealed, fkWrapped: fk.wrapped, fkIv: fk.iv }
    }
    const { csk, content } = fileKeys(entry)
    if (!csk) throw new DavError(403, LOCKED_FILE)
    const key = rewrap(csk, folder)
    const pq = entry.row.cipherVersion === 3 && content ? rewrap(content, folder) : null
    return { name: sealed, cskWrapped: key.wrapped, cskIv: key.iv, ...(pq && { pqkFkWrapped: pq.wrapped, pqkFkIv: pq.iv }) }
  }

  async function mkdir(parent, name) {
    requireWritable(parent)
    const id = newRowBoundId()
    const keyB64 = generateRandomKeyB64()
    const key = base64ToBytes(keyB64)
    const fk = sealFolderKey({ parentKeyB64: parent.keyB64, folderId: id, folderKeyB64: keyB64 })
    const fields = { name: await sealName(id, name, parent.key), fkWrapped: fk.wrapped, fkIv: fk.iv }
    await guarded(() => api.createFolder({ id, parentId: parent.id, ...fields }))
    const entry = newFolder({ id, name, parent, key, keyB64, row: { id, parentId: parent.id, ...fields }, mtime: Date.now() })
    place(entry)
    return view?.byId.get(id) ?? entry
  }

  async function move(entry, parent, name) {
    requireWritable(parent)
    if (entry.top) throw new DavError(403, 'A program key cannot rename or move the folder it was made for.')
    if (entry.folder && entry.refused) throw new DavError(403, FOLDER_KEY_MISMATCH)
    let fields
    if (entry.parent.id === parent.id) {
      fields = { name: await sealName(entry.id, name, parent.key) }
      await guarded(() => entry.folder ? api.patchFolder(entry.id, fields) : api.patchFile(entry.id, fields))
    } else {
      fields = await sealFor(entry, parent, name)
      await guarded(() => entry.folder
        ? api.patchFolder(entry.id, { parentId: parent.id, ...fields })
        : api.patchFile(entry.id, { folderId: parent.id, ...fields }))
    }
    place({ ...entry, name, realName: undefined, parent, row: { ...entry.row, pqkFkWrapped: null, ...(entry.parent.id === parent.id && entry.row), ...fields, nameV7: null } })
  }

  let binned = []
  let binTimer
  async function flushBin() {
    clearTimeout(binTimer)
    binTimer = undefined
    const batch = binned.splice(0, TRASH_BATCH)
    if (binned.length) binTimer = setTimeout(flushBin, 0)
    try {
      const { results } = await guarded(() => api.trash(batch.map(({ item }) => item)))
      batch.forEach(({ item, resolve, reject }) => {
        const result = results.find(({ id }) => id === item.id)
        // Gone already: what the caller wanted.
        if (result?.ok || result?.code === 'not_found') resolve()
        else reject(new DavError(result?.code === 'conflict' ? 409 : 502))
      })
    } catch (error) {
      for (const { reject } of batch) reject(error)
    }
  }
  /** Into this key's own folder in the Bin. Nothing is ever deleted for good. */
  async function trash(entry) {
    requireWritable()
    if (entry.top) throw new DavError(403, 'A program key cannot remove the folder it was made for.')
    const key = wrapped('folder', grant.trashFolderId)
    if (!key) throw new DavError(403, 'This program key has no folder in your Bin.')
    const bin = { key, keyB64: bytesToBase64(key) }
    const item = { kind: entry.folder ? 'folder' : 'file', id: entry.id, ...await sealFor(entry, bin, entry.realName ?? entry.name) }
    await new Promise((resolve, reject) => {
      binned.push({ item, resolve, reject })
      if (binned.length >= TRASH_BATCH) void flushBin()
      else binTimer ??= setTimeout(flushBin, 100)
    })
    remove(entry)
  }

  /** Put `staged` in the place of `old`. There is no moment without a file. */
  async function swap(old, staged, parent, name) {
    if (old.folder !== staged.folder) throw new DavError(409)
    await move(staged, parent, name)
    await trash(old)
  }

  /** One upload of one encryption of the file. */
  async function store({ parent, name, source, size, uploadSignal }) {
    const id = newRowBoundId()
    const sizeBytes = cipherLength(size)
    const envelopeKey = new Uint8Array(randomBytes(32))
    const { ciphertext, combinedKey } = await encryptStreamPqHybridV1(toReadableStream(source), {
      recipientPublicKey: recipient, envelopeKey, plaintextSize: size, chunkSize: V1_CHUNK_SIZE, fileId: uuidToBytes(id),
    })
    const csk = rewrap(bytesToBase64(envelopeKey), parent)
    const pq = rewrap(bytesToBase64(combinedKey), parent)
    envelopeKey.fill(0)
    const row = {
      id, folderId: parent.id, cipherVersion: 3, name: await sealName(id, name, parent.key),
      nameV7: JSON.stringify(await encryptNameV7({ rowId: id, name, folderKey: parent.key })),
      cskWrapped: csk.wrapped, cskIv: csk.iv, pqkFkWrapped: pq.wrapped, pqkFkIv: pq.iv,
    }
    const contentType = 'application/octet-stream'
    const session = await guarded(() => api.startUpload({ ...row, sizeBytes, plaintextBytes: size, contentType }))
    try {
      const target = new URL(session.uploadUrl)
      if (target.protocol !== 'https:' && !loopback) throw new DavError(502, 'Storage returned an insecure address.')
      const sha1 = createHash('sha1')
      // The upload proof covers the header and the first encrypted chunk.
      const head = Buffer.allocUnsafe(HEADER_BYTES + (size ? FRAME_OVERHEAD + Math.min(size, V1_CHUNK_SIZE) : 0))
      let sent = 0
      let sourceError
      async function* body() {
        try {
          for await (const chunk of ciphertext) {
            uploadSignal.throwIfAborted()
            if (sent < head.length) head.set(chunk.subarray(0, head.length - sent), sent)
            sent += chunk.length
            sha1.update(chunk)
            yield chunk
          }
          if (sent !== sizeBytes) throw new DavError(502)
        } catch (error) {
          sourceError = error
          throw error
        }
      }
      const res = await putObject(target, {
        method: 'PUT', body: body(), signal: uploadSignal, headersTimeout: 300_000, bodyTimeout: 300_000,
        headers: { 'content-type': contentType, 'content-length': String(sizeBytes) },
      }).catch((error) => { throw sourceError ?? error })
      await res.body.dump()
      if (res.statusCode >= 300) throw Object.assign(new DavError(503, 'Storage did not accept the file. Try again.'), { again: true })
      const proof = size
        ? await buildUploadProofV3({ proofKeyHex: session.proofKey, ciphertext: head })
        : computeV3EmptyUploadProof({ proofKeyHex: session.proofKey, header: head })
      await guarded(() => api.finalizeUpload(id, { proof, ciphertextHash: sha1.digest('hex') }))
    } catch (error) {
      if (!signal.aborted) await api.cancelUpload(id).catch(() => {})
      if (uploadSignal.aborted) throw error
      throw error instanceof DavError ? error
        : Object.assign(new DavError(503, 'The upload to storage was interrupted. Try again.'), { cause: error, again: true })
    } finally {
      combinedKey.fill(0)
    }
    const entry = { id, folder: false, name, parent, row, size, mtime: idTime(id) }
    place(entry)
    return entry
  }

  /**
   * Store a file. `source` is an iterable of bytes, or a function that returns
   * one, which allows a second try. An error thrown by the source means nothing
   * is stored.
   */
  async function put(parent, name, source, size, requestSignal) {
    requireWritable(parent)
    if (size > MAX_FILE_BYTES) throw new DavError(413, 'ShieldFive takes files up to 5 GB from a program key.')
    if (!recipient) throw new DavError(403, 'Open your vault once at shieldfive.com, then make a new program key.')
    const uploadSignal = AbortSignal.any([signal, requestSignal])
    async function* exact(input) {
      let count = 0
      for await (const chunk of input) {
        uploadSignal.throwIfAborted()
        count += chunk.length
        if (count > size) throw new DavError(400)
        yield chunk
      }
      if (count !== size) throw new DavError(400)
    }
    let replay = typeof source === 'function' ? source : null
    if (!replay && size <= REPLAY_BYTES) {
      const chunks = []
      for await (const chunk of exact(source)) chunks.push(Buffer.from(chunk))
      replay = () => chunks
    }
    for (let tries = 1; ; tries++) {
      try {
        return await store({ parent, name, source: exact(replay ? replay() : source), size, uploadSignal })
      } catch (error) {
        if (!replay || !error.again || tries >= 3 || uploadSignal.aborted) throw error
        await delay(1000 * tries, undefined, { signal: uploadSignal })
      }
    }
  }

  const sources = new Map()
  // Proof that a file was charged to the owner's download limit today, so that a
  // long read is not charged again for each new address.
  const paid = new Map()
  /** Reads ranges of a file's ciphertext. Shared by every reader of the file. */
  async function ciphertextOf(entry) {
    const cached = sources.get(entry.id)
    if (cached?.until > Date.now() + 10_000) return cached.load
    const source = { until: Infinity }
    source.load = (async () => {
      const { url, expiresAt, renew, body } = await guarded(() => api.download(entry.id, paid.get(entry.id)))
      if (renew) paid.set(entry.id, renew)
      if (paid.size > 1000) paid.delete(paid.keys().next().value)
      source.until = expiresAt ?? Date.now() + 300_000
      if (body) return spooled(body, source)
      const target = new URL(url)
      if (target.protocol !== 'https:' && !loopback) throw new DavError(502)
      return (start, end, readSignal) => readRange(target, start, end, readSignal)
    })()
    sources.set(entry.id, source)
    source.load.catch(() => sources.delete(entry.id))
    if (sources.size > 256) sources.delete(sources.keys().next().value)
    return source.load
  }

  async function readRange(url, start, end, readSignal) {
    for (let tries = 1; ; tries++) {
      try {
        const res = await (fetchImpl ?? fetch)(url, {
          redirect: 'error', signal: AbortSignal.any([signal, readSignal, AbortSignal.timeout(120_000)]),
          headers: { Range: `bytes=${start}-${end}`, 'Accept-Encoding': 'identity' },
        })
        if (res.status !== 206) {
          await res.body?.cancel()
          throw new DavError(502)
        }
        const bytes = Buffer.from(await res.arrayBuffer())
        if (bytes.length !== end - start + 1) throw new DavError(502)
        return bytes
      } catch (error) {
        if (signal.aborted || readSignal.aborted || tries >= 3) throw error
        await delay(500 * tries, undefined, { signal: readSignal })
      }
    }
  }

  // A file that came in through a document request has no address we may use
  // (web docs/program-keys.md), so its ciphertext is streamed to a private file.
  async function spooled(body, source) {
    const directory = await mkdtemp(join(tmpdir(), 'shieldfive-file-'))
    const handle = await openFile(join(directory, 'ciphertext'), 'wx+', 0o600)
    const close = async () => {
      await handle.close().catch(() => {})
      await rm(directory, { recursive: true, force: true })
    }
    try {
      for await (const chunk of body) await handle.writeFile(chunk)
    } catch (error) {
      await close()
      throw error
    }
    let readers = 0
    const expire = () => readers ? setTimeout(expire, 60_000).unref() : void close()
    setTimeout(expire, Math.max(0, source.until - Date.now())).unref()
    signal.addEventListener('abort', () => void close(), { once: true })
    return async (start, end) => {
      readers++
      try {
        const bytes = Buffer.allocUnsafe(end - start + 1)
        const { bytesRead } = await handle.read(bytes, 0, bytes.length, start)
        if (bytesRead !== bytes.length) throw new DavError(502)
        return bytes
      } finally {
        readers--
      }
    }
  }

  async function open(entry, requestSignal) {
    const { content } = fileKeys(entry)
    if (!content) throw new DavError(403, LOCKED_FILE)
    const cipherSize = entry.row.ciphertextSize ?? cipherLength(entry.size)
    await ciphertextOf(entry)
    // Looked up for every range: a long read outlives one address.
    const range = async (...args) => (await ciphertextOf(entry))(...args)
    // One request for a small file instead of two.
    let whole
    const read = async (start, end) => {
      if (cipherSize > SMALL_CIPHER) return range(start, end, requestSignal)
      whole ??= range(0, cipherSize - 1, requestSignal)
      return (await whole).subarray(start, end + 1)
    }
    const key = base64ToBytes(content)
    try {
      return await openBody({ readRange: read, cipherSize, size: entry.size, id: entry.id, key, combined: true })
    } finally {
      key.fill(0)
    }
  }

  signal.addEventListener('abort', () => {
    clearTimeout(binTimer)
    for (const { key } of wraps.values()) key.fill(0)
    wraps.clear()
    wrapKey.fill(0)
    void names.close()
  }, { once: true })

  await refresh()
  return {
    get root() { return view.root },
    get version() { return version },
    get unreadable() { return view.unreadable },
    get writable() { return !readOnly && grant.scopes.includes('write') },
    get expiresAt() { return grant.expiresAt },
    refresh, live, mkdir, move, swap, trash, put, open,
    /** By name, as a WebDAV client sees a folder. A folder hides a file of its name. */
    async children(folder) {
      const current = inView(await refresh(), folder)
      if (!current?.folder) throw new DavError(409)
      const entries = new Map()
      for (const map of [current.files, current.folders]) for (const [name, same] of map) entries.set(name, same[0])
      return entries
    },
  }
}
