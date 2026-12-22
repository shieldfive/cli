import { once } from 'node:events'
import { decryptName, encryptNameV7, parseNameEnvelope } from '@shieldfive/crypto/vault'
import { _internals } from './migrate.mjs'
import { base64ToBytes, bytesToBase64, decryptMetadataV4 } from './uploadCrypto.mjs'
import { terminalJson } from './terminalText.mjs'

const { apiJson, folderKeyFor, withRetry } = _internals
const ENDPOINT = '/api/vault/name-v7'

export async function decryptStoredName(stored, parentKeyB64, rootKeyB64, rowId, nameV7) {
  const folderKey = parentKeyB64 ? base64ToBytes(parentKeyB64) : null
  const sidecar = parseNameEnvelope(nameV7)
  const legacy = parseNameEnvelope(stored)
  for (const envelope of [sidecar?.v === 7 ? sidecar : null, legacy]) {
    if (!folderKey || !envelope || (envelope.v === 4 && rowId?.[14] === '7')) continue
    try {
      return await decryptName({ envelope, folderKey, rowId })
    } catch {}
  }
  if (legacy?.v === 4 && rowId?.[14] !== '7' && rootKeyB64 !== parentKeyB64) {
    try {
      return await decryptMetadataV4(legacy, rootKeyB64)
    } catch {}
  }
  return null
}

async function* pages(request, kind, folderId) {
  let cursor
  do {
    const params = new URLSearchParams({ kind })
    if (cursor) params.set('cursor', cursor)
    if (folderId) params.set('folderId', folderId)
    const page = await request(`${ENDPOINT}?${params}`)
    if (page.enabled !== true) throw new Error('Vault name listing is disabled for this account')
    yield page.rows
    cursor = page.nextCursor
  } while (cursor)
}

export async function runNames({ apiBaseUrl, accessToken, rootKey, folderId, migrate = false, output }) {
  const request = (path, options) => withRetry(() => apiJson(apiBaseUrl, accessToken, path, options))
  const folders = new Map()
  for await (const page of pages(request, 'folder')) {
    for (const row of page) folders.set(row.id, row)
  }

  const rootKeyB64 = bytesToBase64(rootKey)
  const keyCache = new Map()
  const summary = { listed: 0, v7: 0, migrated: 0, unreadable: 0 }
  async function processPage(kind, page) {
    const writes = []
    for (let offset = 0; offset < page.length; offset += 32) {
      // Only run concurrent HKDF reads for rows that already have a sidecar.
      // Legacy Argon2id can allocate tens of MB per derivation.
      const chunk = page.slice(offset, offset + 32)
      const entries = chunk.map((row) => {
        const parent = (kind === 'folder' ? row.parent_id : row.folder_id) ?? null
        const key = parent ? folderKeyFor(parent, folders, rootKeyB64, keyCache) : rootKeyB64
        return { row, parent, key }
      })
      const decoded = await Promise.all(entries.map(({ row, key }) => {
        const envelope = parseNameEnvelope(row.name_v7)
        if (!key || envelope?.v !== 7) return null
        return decryptName({ envelope, folderKey: base64ToBytes(key), rowId: row.id }).catch(() => null)
      }))
      for (const [index, { row, parent, key }] of entries.entries()) {
        const v7 = decoded[index]
        const name = v7 ?? (key ? await decryptStoredName(row.name, key, rootKeyB64, row.id) : null)
        summary.listed++
        if (v7 !== null) summary.v7++
        if (name === null) summary.unreadable++
        if (output && !output.write(terminalJson({ kind, id: row.id, parent, name }) + '\n')) {
          await once(output, 'drain')
        }
        const legacy = migrate && row.name_v7 === null ? parseNameEnvelope(row.name) : null
        if (name && key && (legacy?.v === 4 || legacy?.v === 6)) {
          const replacement = await encryptNameV7({ name, folderKey: base64ToBytes(key), rowId: row.id })
          writes.push({ id: row.id, parent, legacy: row.name, replacement: JSON.stringify(replacement) })
        }
      }
    }
    for (let offset = 0; offset < writes.length; offset += 200) {
      const result = await request(ENDPOINT, {
        method: 'POST',
        body: { kind, rows: writes.slice(offset, offset + 200) },
      })
      summary.migrated += result.migrated
    }
  }

  if (folderId) {
    if (!folders.has(folderId)) throw new Error('Vault folder not found')
  } else {
    let folderPage = []
    for (const row of folders.values()) {
      folderPage.push(row)
      if (folderPage.length === 1000) {
        await processPage('folder', folderPage)
        folderPage = []
      }
    }
    await processPage('folder', folderPage)
  }
  for await (const page of pages(request, 'file', folderId)) await processPage('file', page)
  return summary
}
