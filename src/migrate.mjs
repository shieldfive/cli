// ShieldFive CLI — `sf push`: copy a whole folder tree into the vault, the way a
// migration from Dropbox or Google Drive needs it.
//
//   - The tree is recreated in the vault under one new top-level folder named
//     after the source folder. Folder names and keys are made exactly as the
//     web app's "Upload folder" makes them (a fresh folder key wrapped by the
//     parent's key, a v6 name sealed to the folder's row id).
//   - Rerunnable. A state file (outside the source folder, so a read-only
//     export works) records the vault folder made for each directory and each
//     file once its upload is final. A rerun skips those and uploads the rest.
//     Before a file starts, its row id is recorded as pending, so a run killed
//     during finalize is settled on the next run by asking the server whether
//     that row is ready, rather than uploading the file twice.
//   - Transient failures (network, 5xx, 408, 429) are retried with backoff. A
//     full vault or a refused session stops the run; other per-file failures
//     are reported and the run goes on.
//
// No key is ever written to disk: folder keys are unwrapped from the server's
// folder tree with the vault root key on every run.

import { createHash } from 'node:crypto'
import { lstat, mkdir, open, readFile, readdir, rename } from 'node:fs/promises'
import { homedir } from 'node:os'
import { basename, join, relative, resolve, sep } from 'node:path'

import { encryptNameV6 } from '@shieldfive/crypto/vault'

import {
  EmptyFileUnsupportedError,
  UploadSourceChangedError,
  isRetryableStatus,
  newRowBoundId,
  responseError,
  storageFailureLimit,
  retryDelayMs,
  uploadFile,
  createUploadBatch,
} from './upload.mjs'
import {
  FOLDER_KEY_MISMATCH,
  base64ToBytes,
  bytesToBase64,
  folderKeyMisplaced,
  generateRandomKeyB64,
  hashMetadataV4,
  sealFolderKey,
  unwrapKeyB64,
} from './uploadCrypto.mjs'
import { makeThumbnail, mediaKindOf, thumbnailSupport } from './thumbnail.mjs'
import { networkRequest, readJson, resolveToken } from './network.mjs'
import { showName, terminalText } from './terminalText.mjs'

const STATE_VERSION = 1
const DEFAULT_CONCURRENCY = 3
const MAX_CONCURRENCY = 8
const NATIVE_DIRECT_MAX_BYTES = 5 * 1024 ** 2
const NATIVE_RAMP_SUCCESSES = 3
const NATIVE_COOLDOWN_MS = 30_000
const MAX_FILE_ATTEMPTS = 8
const VERIFY_BATCH = 100

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

export function resolvePushConcurrency(env = process.env) {
  const raw = Number.parseInt(env.SF_PUSH_CONCURRENCY ?? '', 10)
  if (Number.isInteger(raw) && raw >= 1) return Math.min(raw, MAX_CONCURRENCY)
  return DEFAULT_CONCURRENCY
}

export function defaultStatePath(source, home = homedir(), { media = false } = {}) {
  // --media keeps its own record: the same source pushed to Drive and to Media
  // is two different copies.
  const id = createHash('sha256').update(resolve(source) + (media ? '\0media' : '')).digest('hex').slice(0, 32)
  return join(home, '.shieldfive', 'push', `${id}.json`)
}

// Names go to the vault in NFC, the form browsers and the other apps use, so a
// name read from a macOS disk in decomposed form looks the same in the vault.
const vaultName = (name) => name.normalize('NFC')

// Walk the source. lstat, never stat: a symlink is listed as skipped, never
// followed (it could point outside the folder). Dotfiles (.DS_Store, .git,
// .env, ...) are skipped unless includeDotfiles. Directories are returned
// parents first; relative paths use '/'.
// Folders a NAS or OS keeps for itself, never the user's files. A Synology
// share has an @eaDir next to every photo folder holding one subfolder per
// photo (its index thumbnails), so pushing a photo library from one used to
// create thousands of empty vault folders and run into the per-account folder
// limit before a single photo of the folder went up.
export const SYSTEM_DIR_NAMES = [
  '@eaDir',
  '#recycle',
  '#snapshot',
  '@Recycle',
  '@Recently-Snapshot',
  '@sharebin',
  '$RECYCLE.BIN',
  'System Volume Information',
  'lost+found',
  '@SynoResource',
  '@SynoEAStream',
  '@tmp',
  '.DS_Store',
  '.AppleDouble',
  '.Trashes',
  '.Spotlight-V100',
  '.fseventsd',
  '.TemporaryItems',
]
const SYSTEM_DIRS = new Set(SYSTEM_DIR_NAMES.map((n) => n.toLowerCase()))
export const isSystemDir = (name) => SYSTEM_DIRS.has(name.toLowerCase())

// The server's per-account folder ceiling (folders_row_and_name_caps.sql).
export const tidyHint = (media, source) => (media ? '`sf tidy --media --dry-run`' : `\`sf tidy "${source}" --dry-run\``)

export async function scanTree(source, { includeDotfiles = false } = {}) {
  const dirs = []
  const files = []
  const skipped = { symlinks: [], dotfiles: [], other: [], system: [] }
  async function walk(dir, rel) {
    const names = (await readdir(dir)).sort()
    for (let i = 0; i < names.length; i += 16) {
      const entries = await Promise.all(names.slice(i, i + 16).map(async (name) => {
        const path = join(dir, name)
        const relPath = rel ? `${rel}/${name}` : name
        const info = name.startsWith('.') && !includeDotfiles ? null : await lstat(path)
        return { name, path, relPath, info }
      }))
      for (const { name, path, relPath, info } of entries) {
        if (!info) skipped.dotfiles.push(relPath)
        else if (info.isSymbolicLink()) skipped.symlinks.push(relPath)
        else if (info.isDirectory()) {
          if (isSystemDir(name)) skipped.system.push(relPath)
          else {
            dirs.push(relPath)
            await walk(path, relPath)
          }
        } else if (info.isFile()) {
          files.push({ rel: relPath, dir: rel, name, path, size: info.size, mtimeMs: info.mtimeMs })
        } else skipped.other.push(relPath)
      }
    }
  }
  await walk(source, '')
  dirs.sort((a, b) => a.split('/').length - b.split('/').length || (a < b ? -1 : 1))
  return { dirs, files, skipped }
}

const signatureOf = ({ size, mtimeMs }) => `${size}:${mtimeMs}`

export async function loadState(statePath, { account, source }) {
  const fresh = { version: STATE_VERSION, account, source, rootFolderId: null, folders: {}, files: {}, pending: {} }
  let raw
  try {
    raw = await readFile(statePath, 'utf8')
  } catch (err) {
    if (err.code === 'ENOENT') return fresh
    throw err
  }
  const parsed = JSON.parse(raw)
  // Another account's ids mean nothing here: start over for this one.
  if (!parsed || parsed.version !== STATE_VERSION || parsed.account !== account || parsed.source !== source) return fresh
  return {
    ...fresh,
    rootFolderId: parsed.rootFolderId ?? null,
    folders: parsed.folders ?? {},
    files: parsed.files ?? {},
    pending: parsed.pending ?? {},
    inventory: parsed.inventory ?? null,
  }
}

// Write to a temp sibling, fsync, rename: a crash never leaves half a file.
// 0600: it lists file names and vault ids.
export async function saveState(statePath, state) {
  await mkdir(join(statePath, '..'), { recursive: true, mode: 0o700 })
  const tmp = `${statePath}.tmp`
  const handle = await open(tmp, 'w', 0o600)
  try {
    await handle.chmod(0o600)
    await handle.writeFile(JSON.stringify(state))
    await handle.sync()
  } finally {
    await handle.close()
  }
  await rename(tmp, statePath)
}

async function apiJson(apiBaseUrl, accessToken, path, { method = 'GET', body, htmlAsMissing = false } = {}) {
  const operation = `${method} ${path.split('?')[0]}`
  const res = await networkRequest(new URL(path, apiBaseUrl), {
    method,
    headers: {
      Authorization: `Bearer ${await resolveToken(accessToken)}`,
      ...(body ? { 'Content-Type': 'application/json' } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  }, operation)
  // Older web builds can serve their navigational fallback for an unknown API.
  if (htmlAsMissing && res.ok && /^text\/html\b/i.test(res.headers.get('content-type') ?? '')) {
    void res.body?.cancel().catch(() => {})
    throw responseError(operation, res, undefined, { status: 404 })
  }
  const json = await readJson(res, operation)
  if (!res.ok) throw responseError(operation, res, json, {
    fallbackRetryAfterMs: res.status === 429 && path === '/api/mobile/media/verify' ? 60_000 : undefined,
  })
  return json
}

export function isTransient(err) {
  if (err?.status === undefined) {
    // Network / transport failures only (fetch throws TypeError 'fetch failed').
    return (
      err?.name === 'TypeError' ||
      err?.name === 'TimeoutError' ||
      err?.uploadNetworkError === true ||
      /fetch failed|ECONNRESET|ETIMEDOUT|EPIPE|ENOTFOUND|EAI_AGAIN|socket|network/i.test(err?.message ?? '')
    )
  }
  return isRetryableStatus(err.status)
}

// A refusal that every remaining file would meet too: stop the run.
export function isRunFatal(err) {
  return !err?.storageFailure && (
    err?.code === 'session_revoked' || err?.code === 'locked' ||
    err?.status === 401 ||
    err?.status === 402 ||
    err?.status === 412 ||
    err?.serverCode === 'folderLimitReached' ||
    (err?.status === 413 && err?.serverCode !== 'too_many_parts') ||
    (err?.status === 403 && (err.serverCode === 'mfa_required' || /mfa|step/i.test(err.message ?? '')))
  )
}

async function withRetry(fn, { onRetry = () => {}, attempts = MAX_FILE_ATTEMPTS } = {}) {
  let sourceRetried = false
  for (let attempt = 1; ; attempt += 1) {
    try {
      return await fn(attempt)
    } catch (err) {
      if (err instanceof UploadSourceChangedError && attempt < attempts && !sourceRetried) {
        sourceRetried = true
        onRetry(err, attempt, 0)
        continue
      }
      if (attempt >= attempts || err?.finalizeOutcomeUnknown || err?.uploadRetriesExhausted || err?.storageFailure || !isTransient(err) || isRunFatal(err)) throw err
      const delay = retryDelayMs(attempt, err.retryAfterMs)
      onRetry(err, attempt, delay)
      await sleep(delay)
    }
  }
}

function flattenTree(nodes, out = new Map()) {
  for (const n of nodes ?? []) {
    out.set(n.id, n)
    flattenTree(n.children, out)
  }
  return out
}

// The folder's key, unwrapped down the chain from the root key; null when the
// folder is gone or sits in the Bin (a binned folder is not a place to resume
// into: the user threw it away).
const refusedFolders = new WeakMap() // key cache -> ids whose key belongs to another folder
const folderKeyRefused = (id, cache) => refusedFolders.get(cache)?.has(id) === true

function folderKeyFor(id, byId, rootKeyB64, cache) {
  if (cache.has(id)) return cache.get(id)
  const node = byId.get(id)
  let key = null
  if (node && !node.is_bin && node.fk_wrapped && node.fk_iv) {
    const parentKey = node.parent_id ? folderKeyFor(node.parent_id, byId, rootKeyB64, cache) : rootKeyB64
    if (parentKey) {
      try {
        key = unwrapKeyB64({ wrappingKeyB64: parentKey, wrappedKeyB64: node.fk_wrapped, ivB64: node.fk_iv })
        // It still reads what is in the folder; callers that write check
        // folderKeyRefused. Everything below such a folder counts too.
        if (folderKeyRefused(node.parent_id, cache) || folderKeyMisplaced({ parentKeyB64: parentKey, folderId: id, folderKeyB64: key, ivB64: node.fk_iv })) {
          if (!refusedFolders.has(cache)) refusedFolders.set(cache, new Set())
          refusedFolders.get(cache).add(id)
        }
      } catch {
        key = null
      }
    }
  }
  cache.set(id, key)
  return key
}

// Build the create request once; retries resend the same id and body, and the
// server answers a repeated create whose first answer was lost with the folder
// it already made, so a retry never makes a second folder.
async function prepareFolder({ rootKeyB64, name, parentId, parentKeyB64, isMedia = false }) {
  const id = newRowBoundId()
  const envelope = await encryptNameV6({ name, folderKey: base64ToBytes(parentKeyB64), rowId: id })
  const folderKey = generateRandomKeyB64()
  const wrapped = sealFolderKey({ parentKeyB64, folderId: id, folderKeyB64: folderKey })
  const body = {
    id,
    name_encrypted: JSON.stringify(envelope),
    nameHash: hashMetadataV4(name.toLowerCase(), rootKeyB64),
    parentFolderId: parentId,
    fk_wrapped: wrapped.wrapped,
    fk_iv: wrapped.iv,
    ...(isMedia ? { isMedia: true } : {}),
  }
  return { id, key: folderKey, body, parentKeyB64 }
}

function useExistingMedia(f, prepared) {
  const key = unwrapKeyB64({ wrappingKeyB64: prepared.parentKeyB64, wrappedKeyB64: f.fk_wrapped, ivB64: f.fk_iv })
  return { id: f.id, key, refused: folderKeyMisplaced({ parentKeyB64: prepared.parentKeyB64, folderId: f.id, folderKeyB64: key, ivB64: f.fk_iv }) }
}

async function sendFolder({ apiBaseUrl, accessToken, prepared }) {
  let res
  try {
    res = await apiJson(apiBaseUrl, accessToken, '/api/folders/create', { method: 'POST', body: prepared.body })
  } catch (err) {
    // 409 "already exists". For Media (one per account) the folder is there:
    // look it up and use it. For any other folder, a retry of our own create
    // whose answer was lost: if the tree has our id under the right parent,
    // it is made.
    if (err?.status === 409 && err.serverCode === 'folderExists') {
      const tree = await apiJson(apiBaseUrl, accessToken, '/api/folders/tree')
      const nodes = [...flattenTree(tree.tree).values()]
      if (prepared.body.isMedia) {
        const m = nodes.find((n) => n.is_media && !n.parent_id)
        if (m) return useExistingMedia(m, prepared)
      } else {
        const mine = nodes.find((n) => n.id === prepared.id && (n.parent_id ?? null) === prepared.body.parentFolderId)
        if (mine) return { id: prepared.id, key: prepared.key }
      }
    }
    throw err
  }
  // The Media folder is one per account. If another client made it first, the
  // server answers with that one: use it, with its own key.
  if (prepared.body.isMedia && res?.folder?.is_media && res.folder.id !== prepared.id) return useExistingMedia(res.folder, prepared)
  if (res?.folder?.id !== prepared.id) throw new Error('the server answered the folder create with a different folder')
  return { id: prepared.id, key: prepared.key }
}

async function verifyReady({ apiBaseUrl, accessToken, ids, progress }) {
  const unique = [...new Set(ids)]
  const ready = new Set()
  progress?.(`Checking unfinished uploads: 0/${unique.length}`)
  for (let i = 0; i < unique.length; i += VERIFY_BATCH) {
    const batch = unique.slice(i, i + VERIFY_BATCH)
    const asked = new Set(batch)
    const res = await withRetry(async () => {
      const result = await apiJson(apiBaseUrl, accessToken, '/api/mobile/media/verify', {
        method: 'POST', body: { fileIds: batch },
      })
      if (!Array.isArray(result?.verified)) throw new Error('Invalid verification response.')
      return result
    })
    for (const id of res.verified) if (asked.has(id)) ready.add(id)
    progress?.(`Checking unfinished uploads: ${i + batch.length}/${unique.length}`)
  }
  return ready
}

const INVENTORY_PATH = '/api/files/push-inventory'
const INVENTORY_PAGE_SIZE = 4000

function addInventoryRow(totals, { id, folder_id, name_hash, size_declared }) {
  const hash = createHash('md5').update(`${id}:${folder_id}:${name_hash ?? ''}:${size_declared ?? ''}`).digest('hex')
  totals.count += 1
  totals.revision ^= BigInt(`0x${hash}`)
}

function inventoryVersion(totals) {
  return JSON.stringify(totals.map(({ count, revision }) => [count, revision.toString(2).padStart(128, '0')]))
}

async function checkInventory({ apiBaseUrl, accessToken, folderIds, createdThisRun, state, scan, signal, progress }) {
  const ids = [...new Set([...folderIds.values()].map(({ id }) => id))].sort()
  const scope = createHash('sha256').update(ids.join(',')).digest('hex')
  const batches = []
  const batchOf = new Map()
  for (let i = 0; i < ids.length; i += 400) {
    const batch = ids.slice(i, i + 400)
    for (const id of batch) batchOf.set(id, batches.length)
    batches.push(batch)
  }
  const request = (folderIds, summary, after) => withRetry(() => apiJson(
    apiBaseUrl, accessToken, INVENTORY_PATH, { method: 'POST', body: { folderIds, summary, after }, htmlAsMissing: summary },
  ))
  const summaries = async () => {
    const result = []
    for (const batch of batches) {
      if (signal?.aborted) return null
      const { count, revision } = await request(batch, true)
      if (!Number.isSafeInteger(count) || count < 0 || !/^[01]{128}$/.test(revision)) {
        throw new Error('Invalid upload inventory summary')
      }
      result.push({ count, revision: BigInt(`0b${revision}`) })
    }
    return result
  }
  let totals
  try {
    totals = await summaries()
  } catch (err) {
    if (err.status === 404 || err.status === 405) return null
    throw err
  }
  if (totals === null) return null
  const version = inventoryVersion(totals)
  const checkpoint = state.inventory
  if (checkpoint?.scope === scope && checkpoint.version === version &&
      scan.files.every((f) => Object.hasOwn(state.files, f.rel) || checkpoint.unmatched?.[f.rel] === f.size)) {
    return { scope, totals, batchOf }
  }

  progress(`Checking existing uploads in ${ids.length} vault folders…`)
  const rows = new Map()
  const names = new Map()
  let listed = 0
  const listedTotals = batches.map(() => ({ count: 0, revision: 0n }))
  for (const [index, batch] of batches.entries()) {
    if (totals[index].count === 0) continue
    let after
    do {
      if (signal?.aborted) return null
      const { files } = await request(batch, false, after)
      if (!Array.isArray(files) || files.length > INVENTORY_PAGE_SIZE) {
        throw new Error('Invalid upload inventory page')
      }
      for (const row of files) {
        if (typeof row.id !== 'string' || batchOf.get(row.folder_id) !== index || (after && row.id <= after)) {
          throw new Error('Invalid upload inventory cursor')
        }
        after = row.id
        addInventoryRow(listedTotals[index], row)
        rows.set(row.id, row)
        if (!createdThisRun.has(row.folder_id) && row.name_hash && row.size_declared != null) {
          names.set(`${row.folder_id}:${row.name_hash}:${row.size_declared}`, row.id)
        }
      }
      listed += files.length
      if (files.length < INVENTORY_PAGE_SIZE) break
      progress(`Checked ${listed} existing uploads…`)
    } while (after)
  }
  const stable = version === inventoryVersion(listedTotals)
  return { rows, names, scope, totals: stable ? totals : null, batchOf }
}

const fmtBytes = (n) => {
  const u = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  while (n >= 1000 && i < u.length - 1) {
    n /= 1000
    i += 1
  }
  return `${i ? n.toFixed(1) : n} ${u[i]}`
}

/**
 * Push `source` into the vault. Returns a summary; never throws for a single
 * file's failure (those are in summary.failed), only for run-level problems.
 */
export async function runPush({
  source,
  apiBaseUrl,
  accessToken,
  rootKey,
  account,
  media = false,
  thumbnails = true,
  statePath = defaultStatePath(source, homedir(), { media }),
  includeDotfiles = false,
  makeThumbnailFn = makeThumbnail,
  thumbnailSupportFn = thumbnailSupport,
  concurrency,
  uploadFn = uploadFile,
  log = (m) => process.stdout.write(`${terminalText(m)}\n`),
  status = (m) => process.stderr.write(`${terminalText(m)}\n`),
  signal,
  progressEveryMs = 10_000,
  progress = status,
}) {
  source = resolve(source)
  // Notes worth showing even where progress lines are not (through the agent).
  const notes = []
  const adaptive = concurrency === undefined && !process.env.SF_PUSH_CONCURRENCY
  concurrency ??= resolvePushConcurrency()
  let uploadMode
  let nativeLimit = concurrency
  let cleanNative = 0
  let cooldownUntil = 0
  const workers = Array.from({ length: adaptive ? MAX_CONCURRENCY : concurrency }, () => ({
    get mode() { return uploadMode },
    set mode(mode) { uploadMode = mode },
    reuseTargets: true,
    onCongestion() {
      cleanNative = 0
      nativeLimit = concurrency
      cooldownUntil = Date.now() + NATIVE_COOLDOWN_MS
    },
  }))
  {
    const inner = status
    status = (m) => {
      if (/^note:|already in the vault/.test(m)) notes.push(m)
      inner(m)
    }
  }
  const rootKeyB64 = bytesToBase64(rootKey)
  progress('Scanning local folders and files…')
  const scan = await scanTree(source, { includeDotfiles })
  const totalBytes = scan.files.reduce((s, f) => s + f.size, 0)
  progress(
    `found ${scan.files.length} files (${fmtBytes(totalBytes)}) in ${scan.dirs.length} folders` +
      (scan.skipped.dotfiles.length ? `; skipping ${scan.skipped.dotfiles.length} hidden (use --include-dotfiles to send them)` : '') +
      (scan.skipped.symlinks.length ? `; skipping ${scan.skipped.symlinks.length} symlinks` : '') +
      (scan.skipped.other.length ? `; skipping ${scan.skipped.other.length} special files` : '') +
      (scan.skipped.system.length ? `; skipping ${scan.skipped.system.length} NAS/system folders (like @eaDir, #recycle)` : ''),
  )
  for (const p of scan.skipped.symlinks.slice(0, 5)) log(`skipped ${showName(p)}: symbolic link (not followed)`)
  for (const p of scan.skipped.other.slice(0, 5)) log(`skipped ${showName(p)}: not a regular file`)

  for (const kind of ['symlinks', 'other']) {
    if (scan.skipped[kind].length > 5) log(`and ${scan.skipped[kind].length - 5} more ${kind}`)
  }
  if (!scan.files.length && scan.skipped.dotfiles.length) log('Nothing to upload: only hidden entries left out')

  const state = await loadState(statePath, { account, source })
  const save = (() => {
    let chain = Promise.resolve()
    let queued
    // Coalesce checkpoint requests made before the next write starts. A worker
    // still waits for its pending row to reach disk before it uploads anything.
    return () => {
      if (queued) return queued
      queued = chain.catch(() => {}).then(() => {
        queued = undefined
        return saveState(statePath, state)
      })
      chain = queued
      return queued
    }
  })()

  // Folders: resume into the ones recorded, create the rest.
  const tree = await withRetry(() => apiJson(apiBaseUrl, accessToken, '/api/folders/tree?nameV7=1'))
  const byId = flattenTree(tree.tree)
  const keyCache = new Map()
  const folderIds = new Map() // rel dir ('' = top) -> { id, key }
  const createdThisRun = new Set()

  // --media: the top of the source is the account's Media folder itself (files
  // at the top land in the gallery; subfolders become Media subfolders).
  const mediaNode = media ? [...byId.values()].find((n) => n.is_media && !n.parent_id) : null
  if (mediaNode && state.rootFolderId !== mediaNode.id) {
    state.rootFolderId = mediaNode.id
    state.folders = {}
    state.files = {}
    state.pending = {}
  }

  const childNames = new Map() // parent id -> Map(name -> node)
  // Folder name hashes from /api/folders/index (one call): finding a child by
  // name then decrypts only the one or two folders whose hash matches, not
  // every sibling (~90 ms a name). Older servers: decrypt every sibling.
  let hashOf
  const folderHashes = async () => {
    if (hashOf !== undefined) return hashOf
    try {
      const idx = await withRetry(() => apiJson(apiBaseUrl, accessToken, '/api/folders/index'))
      hashOf = new Map((idx.folders ?? []).map((f) => [f.id, f.name_hash]))
    } catch (err) {
      if (err?.status !== 404 && err?.status !== 405) throw err
      hashOf = null
    }
    return hashOf
  }
  const findChild = async (parentId, want) => {
    const { decryptStoredName } = await import('./thumbnailBackfill.mjs')
    const parentKey = folderKeyFor(parentId, byId, rootKeyB64, keyCache)
    if (!parentKey) return null
    const hashes = await folderHashes()
    if (hashes) {
      const h = hashMetadataV4(want.toLowerCase(), rootKeyB64)
      for (const n of byId.values()) {
        if (n.parent_id !== parentId || n.is_bin || hashes.get(n.id) !== h) continue
        try {
          if ((await decryptStoredName(n.name, parentKey, rootKeyB64, n.id, n.name_v7))?.normalize('NFC') === want) return n
        } catch {}
      }
      return null
    }
    if (!childNames.has(parentId)) {
      const names = new Map()
      for (const n of byId.values()) {
        if (n.parent_id !== parentId || n.is_bin) continue
        try {
          const nm = (await decryptStoredName(n.name, parentKey, rootKeyB64, n.id, n.name_v7))?.normalize('NFC')
          if (nm && !names.has(nm)) names.set(nm, n)
        } catch {}
      }
      childNames.set(parentId, names)
    }
    return childNames.get(parentId).get(want) ?? null
  }

  // One such folder fails its own files; the rest of the push goes on.
  const refuseMismatch = (rel, folder) => {
    if (!folder?.refused) return folder
    throw Object.assign(new Error(`${showName(rel || basename(source))}: ${FOLDER_KEY_MISMATCH}`), { serverCode: 'folderKeyMismatch' })
  }

  const ensure = async (rel, name, parent, { create = true } = {}) => {
    const recorded = rel === '' ? state.rootFolderId : state.folders[rel]
    const node = recorded ? byId.get(recorded) : null
    if (node && (node.parent_id ?? null) === (parent?.id ?? null)) {
      const key = folderKeyFor(recorded, byId, rootKeyB64, keyCache)
      if (key) {
        folderIds.set(rel, { id: recorded, key, refused: folderKeyRefused(recorded, keyCache) })
        return false
      }
    }
    const topMedia = media && rel === ''
    // Not recorded here (a fresh machine, a deleted state file, another
    // client): a subfolder with this name already under the parent is the one
    // to use, so a rerun never makes a second copy.
    if (rel !== '' && parent) {
      const existing = await findChild(parent.id, vaultName(name).normalize('NFC'))
      if (existing) {
        const key = folderKeyFor(existing.id, byId, rootKeyB64, keyCache)
        if (key) {
          folderIds.set(rel, { id: existing.id, key, refused: folderKeyRefused(existing.id, keyCache) })
          state.folders[rel] = existing.id
          for (const k of Object.keys(state.files)) {
            const cut = k.lastIndexOf('/')
            if ((cut === -1 ? '' : k.slice(0, cut)) === rel) delete state.files[k]
          }
          await save()
          return false
        }
      }
    }
    if (!create) return false
    if (folderLimitError) throw folderLimitError
    refuseMismatch(rel.slice(0, Math.max(0, rel.lastIndexOf('/'))), parent)
    const prepared = await prepareFolder({
      rootKeyB64,
      name: topMedia ? 'Media' : vaultName(name),
      parentId: parent?.id ?? null,
      parentKeyB64: parent?.key ?? rootKeyB64,
      isMedia: topMedia,
    })
    let made
    try {
      made = await withRetry(
        () => sendFolder({ apiBaseUrl, accessToken, prepared }),
        { onRetry: (e, _attempt, d) => status(`creating folder ${showName(rel || name)}: ${e.message}; retrying in ${Math.round(d / 1000)} s`) },
      )
    } catch (err) {
      const what = topMedia ? 'your Media folder' : `the folder "${rel || name}"`
      const atLimit = err.serverCode === 'folderLimitReached' || (err.status === 409 && /maximum number of folders/i.test(err.message))
      const hint = atLimit ? ` Upgrade if available, or free up folder space and rerun this push. Use ${tidyHint(media, source)} to find empty NAS folders from earlier pushes.` : ''
      const e = new Error(`could not create ${what} in your vault: ${hint ? 'your vault reached its folder limit.' : err.message}${hint}`)
      Object.assign(e, { status: err.status, serverCode: atLimit ? 'folderLimitReached' : err.serverCode, cause: err })
      if (atLimit) folderLimitError = e
      throw e
    }
    folderIds.set(rel, made)
    if (made.id === prepared.id) createdThisRun.add(made.id)
    if (rel === '') {
      state.rootFolderId = made.id
      // A new top folder means nothing recorded under the old one is there.
      state.folders = {}
      state.files = {}
      state.pending = {}
    } else {
      state.folders[rel] = made.id
      // The folder was (re)made, so files recorded in the old one are not in
      // this one: forget them so they upload again.
      for (const key of Object.keys(state.files)) {
        const cut = key.lastIndexOf('/')
        if ((cut === -1 ? '' : key.slice(0, cut)) === rel) delete state.files[key]
      }
    }
    await save()
    return true
  }

  let folderLimitError = null
  let lastProgress = Date.now()
  // Map reusable destinations for inventory without creating new folders.
  await ensure('', basename(source), null, { create: false })
  for (const rel of scan.dirs) {
    if (signal?.aborted) break
    const cut = rel.lastIndexOf('/')
    const parent = folderIds.get(cut < 0 ? '' : rel.slice(0, cut))
    if (!parent) continue
    await ensure(rel, rel.slice(cut + 1), parent, { create: false })
  }
  const reusableFolders = folderIds.size
  const needed = scan.dirs.length + 1 - reusableFolders
  if (needed > 0) progress(`Checking vault capacity for ${needed} new folder${needed === 1 ? '' : 's'}…`)
  const capacity = needed > 0
    ? await apiJson(apiBaseUrl, accessToken, '/api/folders/capacity', { htmlAsMissing: true }).catch(() => null)
    : null
  if (capacity && needed > capacity.remaining) {
    status(`Warning: this import needs ${needed} new folders. Your ${capacity.plan} plan allows ${capacity.limit} total and has room for ${capacity.remaining} more. Files in folders that fit will still upload.`)
  }

  if (byId.size >= 9_000) {
    status(`note: your vault has ${byId.size} folders. Use ${tidyHint(media, source)} to find empty NAS folders from earlier pushes.`)
  }
  const topCreated = await ensure('', basename(source), null)
  refuseMismatch('', folderIds.get(''))
  if (media) status(topCreated ? 'created your Media folder; uploading into it' : 'uploading into Media')
  else status(`${topCreated ? 'created' : 'resuming into'} vault folder "${showName(vaultName(basename(source)))}"`)

  // Serialize path creation, keep successful destinations for other workers,
  // and let workers upload while other destinations are created.
  let folderWork = Promise.resolve()
  const resolveFolder = (rel) => {
    const existing = folderIds.get(rel)
    if (existing) return Promise.resolve(existing)
    const work = folderWork.then(async () => {
      const ensurePath = async (path) => {
        signal?.throwIfAborted()
        if (folderIds.has(path)) return folderIds.get(path)
        const cut = path.lastIndexOf('/')
        const parent = path ? await ensurePath(cut < 0 ? '' : path.slice(0, cut)) : null
        if (await ensure(path, path ? path.slice(cut + 1) : basename(source), parent) && path) summary.foldersCreated++
        return folderIds.get(path)
      }
      return ensurePath(rel)
    })
    folderWork = work.catch(() => {})
    return work
  }

  const summary = { notes, total: scan.files.length, uploaded: 0, alreadyThere: 0, failed: [], changed: [], skippedEmpty: [], bytesUploaded: 0, foldersCreated: 0, stoppedBy: null, interrupted: false }
  const interrupted = () => ({ ...summary, interrupted: true, notStarted: summary.total - summary.alreadyThere })
  if (signal?.aborted) return interrupted()

  // Settle uploads a previous run started but may not have seen finish.
  const pendingEntries = Object.entries(state.pending)
  if (pendingEntries.length) {
    const ready = await verifyReady({ apiBaseUrl, accessToken, ids: pendingEntries.map(([, p]) => p.fileId), progress })
    for (const [rel, p] of pendingEntries) {
      if (ready.has(p.fileId)) state.files[rel] = { signature: p.signature, fileId: p.fileId }
      delete state.pending[rel]
    }
    await save()
  }

  const inventory = await checkInventory({ apiBaseUrl, accessToken, folderIds, createdThisRun, state, scan, signal, progress })
  if (signal?.aborted) return interrupted()
  const todo = []
  const validated = new Set()
  // Name and size cannot tell two versions of a file apart. A file this machine
  // has a record of, but which changed since, is always uploaded. And one vault
  // file stands for one local file: "a.txt" and "A.TXT" share a name hash.
  const editedSince = (f) => Object.hasOwn(state.files, f.rel) && state.files[f.rel].signature !== signatureOf(f)
  const taken = new Set(scan.files.filter((f) => Object.hasOwn(state.files, f.rel)).map((f) => state.files[f.rel].fileId))
  // Nor is a vault file whose recorded version differs from this one a match.
  const recorded = new Map(Object.values(state.files).map((r) => [r.fileId, r.signature]))
  const sameFile = (hit, f) => hit && !taken.has(hit) && !editedSince(f) &&
    (!recorded.has(hit) || recorded.get(hit) === signatureOf(f))
  let byNameOnly = 0
  for (const f of scan.files) {
    const done = Object.hasOwn(state.files, f.rel) ? state.files[f.rel] : null
    const target = folderIds.get(f.dir)
    const row = inventory?.rows?.get(done?.fileId)
    const nameHash = inventory?.rows ? hashMetadataV4(vaultName(f.name).toLowerCase(), rootKeyB64) : null
    const matches = target && row?.folder_id === target.id &&
      (row.name_hash == null || row.name_hash === nameHash) &&
      (row.size_declared == null || Number(row.size_declared) === f.size)
    if (target && done?.signature === signatureOf(f) && (!inventory?.rows || matches)) {
      if (inventory?.rows) validated.add(f.rel)
      summary.alreadyThere += 1
      continue
    }
    if (target && inventory?.rows) {
      const hit = inventory.names.get(`${target.id}:${nameHash}:${f.size}`)
      if (sameFile(hit, f)) {
        taken.add(hit)
        byNameOnly += 1
        state.files[f.rel] = { signature: signatureOf(f), fileId: hit }
        validated.add(f.rel)
        summary.alreadyThere += 1
        continue
      }
    }
    todo.push(f)
  }
  if (inventory?.rows) {
    // Drop stale records for paths absent from this scan as well. A later
    // scan may include them under different dotfile/system-file options.
    for (const [rel, done] of Object.entries(state.files)) {
      if (validated.has(rel)) continue
      const dir = rel.slice(0, Math.max(0, rel.lastIndexOf('/')))
      const row = inventory.rows.get(done.fileId)
      const localName = rel.slice(rel.lastIndexOf('/') + 1)
      if (!row || row.folder_id !== folderIds.get(dir)?.id ||
          (row.size_declared != null && String(row.size_declared) !== done.signature?.split(':', 1)[0]) ||
          (row.name_hash != null && row.name_hash !== hashMetadataV4(vaultName(localName).toLowerCase(), rootKeyB64))) {
        delete state.files[rel]
      }
    }
    state.inventory = inventory.totals ? {
      scope: inventory.scope,
      version: inventoryVersion(inventory.totals),
      unmatched: Object.fromEntries(todo.map(({ rel, size }) => [rel, size])),
    } : null
    await save()
  } else if (!inventory) {
    state.inventory = null
  }
  // Not in this machine's record (a fresh machine, the agent, a deleted state
  // file, an older CLI): a file of the same name and size already in the
  // vault folder is the same file. Use it instead of uploading a second copy.
  // Only folders that existed before this run can hold one.
  const byDir = new Map()
  if (!inventory) {
    for (const f of todo) {
      const target = folderIds.get(f.dir)
      if (!target || createdThisRun.has(target.id)) continue
      if (!byDir.has(f.dir)) byDir.set(f.dir, [])
      byDir.get(f.dir).push(f)
    }
  }
  if (byDir.size) {
    const { decryptStoredName } = await import('./thumbnailBackfill.mjs')
    const found = new Set()
    let checked = 0
    progress(`Checking existing uploads in ${byDir.size} vault folders…`)
    for (const [dirRel, files] of byDir) {
      if (signal?.aborted) return interrupted()
      if (progressEveryMs && Date.now() - lastProgress >= progressEveryMs) {
        progress(`Checked ${checked}/${byDir.size} vault folders for existing uploads`)
        lastProgress = Date.now()
      }
      checked++
      const { id, key } = folderIds.get(dirRel)
      const vault = new Map()
      // By keyed name hash and plaintext size: no decrypting. Older servers
      // without /api/folders/file-index: list and decrypt each name.
      let indexed = true
      try {
        const res = await withRetry(() => apiJson(apiBaseUrl, accessToken, `/api/folders/file-index?folderId=${id}`))
        for (const v of res.files ?? []) {
          if (v.name_hash && v.size_declared != null) vault.set(`${v.name_hash}\u0000${Number(v.size_declared)}`, v.id)
        }
      } catch (err) {
        if (err?.status !== 404 && err?.status !== 405) throw err
        indexed = false
      }
      if (!indexed) {
        let cursor = null
        do {
          const q = new URLSearchParams({ limit: '100', folderId: id, nameV7: '1' })
          if (cursor) q.set('cursor', cursor)
          const res = await withRetry(() => apiJson(apiBaseUrl, accessToken, `/api/files?${q}`))
          for (const v of res.files ?? []) {
            let nm = null
            try {
              nm = await decryptStoredName(v.name, key, rootKeyB64, v.id, v.name_v7)
            } catch {}
            if (nm && v.size_declared != null) vault.set(`${hashMetadataV4(nm.normalize('NFC').toLowerCase(), rootKeyB64)}\u0000${Number(v.size_declared)}`, v.id)
          }
          cursor = res.pagination?.hasMore ? res.pagination.nextCursor : null
        } while (cursor)
      }
      for (const f of files) {
        const hit = vault.get(`${hashMetadataV4(vaultName(f.name).toLowerCase(), rootKeyB64)}\u0000${f.size}`)
        if (sameFile(hit, f)) {
          taken.add(hit)
          state.files[f.rel] = { signature: signatureOf(f), fileId: hit }
          found.add(f)
        }
      }
    }
    if (found.size) {
      for (let i = todo.length - 1; i >= 0; i -= 1) if (found.has(todo[i])) todo.splice(i, 1)
      summary.alreadyThere += found.size
      await save()
      byNameOnly += found.size
    }
  }
  if (byNameOnly) status(`${byNameOnly} files are already in the vault with the same name and size; skipping them (their contents were not compared)`)
  if (summary.alreadyThere) status(`${summary.alreadyThere} files already uploaded by an earlier run; skipping them`)
  let previewNoteShown = false
  const notePreviewSkipped = () => {
    if (previewNoteShown) return
    previewNoteShown = true
    status('note: some files will upload without previews because an encoder was unavailable or could not finish')
  }
  const support = thumbnails && todo.some((f) => mediaKindOf(f.name))
    ? await thumbnailSupportFn().catch(() => ({ image: false, video: false }))
    : { image: false, video: false }
  const todoBytes = todo.reduce((s, f) => s + f.size, 0)
  const countFormat = new Intl.NumberFormat('en-US')
  const count = (value) => countFormat.format(value)
  const counts = () =>
    `${count(summary.uploaded + summary.alreadyThere)}/${count(summary.total)} done ` +
    `(${count(summary.uploaded)} uploaded this run, ${count(summary.alreadyThere)} already in the vault, ${count(summary.failed.length)} failed)`
  progress(`Starting uploads: ${counts()}. ${todo.length} queued, up to ${workers.length} at a time.`)

  let inFlightBytes = 0
  const started = Date.now()
  let lastUploadProgress = started
  let lastWatchdogNotice = started
  const watchdogMs = 2 * 60_000
  const timer = progressEveryMs
    ? setInterval(() => {
        const now = Date.now()
        if (now - Math.max(lastUploadProgress, lastWatchdogNotice) >= watchdogMs) {
          lastWatchdogNotice = now
          progress(`No upload progress for ${Math.floor((now - lastUploadProgress) / 60_000)} min. Upload workers are still running.`)
        }
        const secs = (now - started) / 1000
        const sent = summary.bytesUploaded + inFlightBytes
        progress(
          `progress: ${counts()}, ${fmtBytes(sent)} of ${fmtBytes(todoBytes)} read` +
            (secs > 0 ? `, ${fmtBytes(sent / secs)}/s read` : ''),
        )
      }, progressEveryMs)
    : null
  timer?.unref?.()

  let next = 0
  const storageFailures = storageFailureLimit()
  const stopping = () => summary.stoppedBy || signal?.aborted

  const uploadBatch = createUploadBatch(apiBaseUrl, accessToken)
  // Coalesce lost finalize replies from concurrent upload workers. The server
  // already checks storage concurrently, so send only one batch at a time.
  let pendingChecks = []
  let checkingFinalizes = false
  async function settleFinalizes() {
    checkingFinalizes = true
    while (pendingChecks.length) {
      await sleep(20)
      const batch = pendingChecks
      pendingChecks = []
      const ready = await verifyReady({
        apiBaseUrl, accessToken, ids: batch.map(({ fileId }) => fileId), progress,
      }).catch(() => new Set())
      for (const { fileId, resolve } of batch) resolve(ready.has(fileId))
    }
    checkingFinalizes = false
  }
  function checkFinalize(fileId) {
    return new Promise((resolve) => {
      pendingChecks.push({ fileId, resolve })
      if (!checkingFinalizes) void settleFinalizes()
    })
  }

  const uploadOne = async (f, directUpload) => {
    const before = await lstat(f.path).catch(() => null)
    if (!before?.isFile()) {
      summary.failed.push({ rel: f.rel, message: 'file disappeared or is no longer a regular file' })
      progress(`failed ${showName(f.rel)}: file disappeared or is no longer a regular file`)
      return
    }
    let entry = { ...f, size: before.size, mtimeMs: before.mtimeMs }
    let folder
    try {
      folder = refuseMismatch(f.dir, await resolveFolder(f.dir))
    } catch (err) {
      if (!['folderLimitReached', 'folderKeyMismatch'].includes(err.serverCode)) throw err
      summary.failed.push({ rel: f.rel, message: err.message })
      return
    }
    const kind = thumbnails ? mediaKindOf(f.name) : null
    const makePreview = () => kind && support[kind]
      ? makeThumbnailFn({ path: f.path, name: f.name, size: entry.size }).catch(() => null)
      : null
    let thumbnail = await makePreview()
    let refreshSource = false
    if (kind && !thumbnail) notePreviewSkipped()
    let progressed = 0
    try {
      await withRetry(
        async () => {
          if (refreshSource) {
            signal?.throwIfAborted()
            const current = await lstat(f.path)
            if (!current.isFile()) throw new UploadSourceChangedError()
            entry = { ...f, size: current.size, mtimeMs: current.mtimeMs }
            thumbnail = await makePreview()
            refreshSource = false
          }
          const fileId = newRowBoundId()
          state.pending[f.rel] = { fileId, signature: signatureOf(entry) }
          await save()
          progressed = 0
          try {
            await uploadFn({
              apiBaseUrl,
              accessToken,
              rootKey,
              name: vaultName(f.name),
              path: f.path,
              size: entry.size,
              rowId: fileId,
              folderId: folder.id,
              folderKey: base64ToBytes(folder.key),
              thumbnail,
              directUpload,
              uploadBatch,
              onRetry: (message) => progress(`${showName(f.rel)}: ${message}`),
              onPartUploaded: () => { lastUploadProgress = Date.now() },
              onPlaintextChunk: (c) => {
                progressed += c.length
                inFlightBytes += c.length
              },
            })
          } catch (err) {
            inFlightBytes -= progressed
            progressed = 0
            // Finalize may have landed even though its answer was lost.
            const landed =
              err?.finalizeOutcomeUnknown &&
              await checkFinalize(fileId)
            if (!landed) {
              // Keep the pending record when we cannot tell: the next run asks again.
              if (!err?.finalizeOutcomeUnknown) {
                delete state.pending[f.rel]
                await save()
              }
              throw err
            }
          }
          inFlightBytes -= progressed
          if (inventory?.totals && inventory.batchOf.has(folder.id)) {
            addInventoryRow(inventory.totals[inventory.batchOf.get(folder.id)], {
              id: fileId, folder_id: folder.id, size_declared: entry.size,
              name_hash: hashMetadataV4(vaultName(f.name).toLowerCase(), rootKeyB64),
            })
            state.inventory.version = inventoryVersion(inventory.totals)
            if (state.inventory.unmatched) delete state.inventory.unmatched[f.rel]
          }
          state.files[f.rel] = { signature: signatureOf(entry), fileId }
          delete state.pending[f.rel]
          await save()
        },
        {
          onRetry: (e, _attempt, d) => {
            refreshSource = e instanceof UploadSourceChangedError
            if (refreshSource) status(`${showName(f.rel)}: the source changed; retrying with a fresh upload session`)
            else status(`${showName(f.rel)}: ${e.message.slice(0, 200)}; retrying in ${Math.round(d / 1000)} s`)
          },
        },
      )
    } catch (err) {
      if (err instanceof EmptyFileUnsupportedError) {
        summary.skippedEmpty.push(f.rel)
        log(`skipped ${showName(f.rel)}: empty file, and this server does not accept empty files`)
        return
      }
      if (isRunFatal(err)) {
        summary.stoppedBy ??= err
        return
      }
      summary.failed.push({ rel: f.rel, message: err.message })
      progress(`failed ${showName(f.rel)}: ${err.message}`)
      summary.stoppedBy ??= storageFailures.record(err)
      return
    }
    storageFailures.record()
    if (adaptive && entry.size <= NATIVE_DIRECT_MAX_BYTES && uploadMode === 'native' &&
        Date.now() >= cooldownUntil && nativeLimit < workers.length && ++cleanNative >= NATIVE_RAMP_SUCCESSES) {
      nativeLimit++
      cleanNative = 0
    }
    const completed = ++summary.uploaded
    lastUploadProgress = Date.now()
    summary.bytesUploaded += entry.size
    const after = await lstat(f.path).catch(() => null)
    if (!after || signatureOf(after) !== signatureOf(entry)) {
      // What was read is in the vault; the file on disk is different now. The
      // record keeps the signature of what was read, so the next run sees the
      // change and uploads the new version, even at the same size.
      summary.changed.push(f.rel)
      log(`uploaded ${showName(f.rel)}, but it changed while uploading; run again to upload the new version`)
    } else {
      log(`[${completed}/${todo.length}] uploaded ${showName(f.rel)} (${fmtBytes(entry.size)})`)
    }
  }

  const inFlight = new Set()
  const idle = [...workers]
  try {
    while (inFlight.size || (!stopping() && next < todo.length)) {
      while (!stopping() && next < todo.length) {
        const f = todo[next]
        const limit = uploadMode === 'native' && f.size <= NATIVE_DIRECT_MAX_BYTES
          ? nativeLimit
          : concurrency
        if (inFlight.size >= limit) break
        next++
        const worker = idle.pop()
        const task = uploadOne(f, worker).catch((err) => {
          summary.stoppedBy ??= err
        }).finally(() => {
          idle.push(worker)
          inFlight.delete(task)
        })
        inFlight.add(task)
      }
      if (inFlight.size) await Promise.race(inFlight)
    }
  } finally {
    if (timer) clearInterval(timer)
  }
  // Preserve empty source directories after files have had the available
  // capacity. A full vault may still have accepted files in existing folders.
  if (!stopping() && !folderLimitError) {
    try {
      await resolveFolder('')
      for (const rel of scan.dirs) {
        await resolveFolder(rel).catch((err) => {
          if (err.serverCode !== 'folderKeyMismatch') throw err
          status(`could not create ${showName(rel)} in ${err.message}`)
        })
      }
    } catch (err) {
      if (err.serverCode !== 'folderLimitReached' && !signal?.aborted) throw err
    }
  }
  if (folderLimitError) {
    const skipped = summary.failed.filter(item => item.message === folderLimitError.message).length
    status(`Folder limit reached. Uploaded ${summary.uploaded} file${summary.uploaded === 1 ? '' : 's'} and skipped ${skipped} that needed new folders. ${folderLimitError.message}`)
    summary.stoppedBy ??= folderLimitError
  }
  summary.interrupted = Boolean(signal?.aborted)
  summary.notStarted = todo.length - next
  progress(counts())
  return summary
}

export const _internals = { flattenTree, folderKeyFor, folderKeyRefused, signatureOf, relative, sep, apiJson, withRetry }
