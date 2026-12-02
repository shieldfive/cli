import { createHash, randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { readFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { Readable } from 'node:stream'
import { request as httpRequest } from 'undici'

import { serveWebDav } from '../../src/webdav/http.mjs'
import { createVault } from '../../src/webdav/vault.mjs'

const CHUNK = 5 * 1024 * 1024

export async function fixture({ readOnly = false, pageSize = 100 } = {}) {
  const rootKey = randomBytes(32)
  const files = new Map()
  const folders = new Map()
  const calls = []
  const downloads = []
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, apiBaseUrl)
    const endpoint = url.pathname
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    const bytes = Buffer.concat(chunks)
    const payload = bytes.length && !endpoint.startsWith('/storage/') ? JSON.parse(bytes) : {}
    calls.push({ endpoint, payload })
    function json(body, status = 200) {
      res.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(body))
    }
    function row(collection, parent, id, fields) {
      const prefix = collection === folders ? 'fk' : 'csk'
      return {
        id, [prefix + '_wrapped']: fields[prefix + '_wrapped'], [prefix + '_iv']: fields[prefix + '_iv'],
        [collection === folders ? 'parent_id' : 'folder_id']: parent,
        name: fields.name_encrypted, created_at: new Date().toISOString(), updated_at: new Date().toISOString(),
      }
    }
    if (endpoint.startsWith('/storage/')) {
      const [, , id, part] = endpoint.split('/')
      files.get(id).parts.set(Number(part), bytes)
      return res.writeHead(200, { ETag: '"' + createHash('md5').update(bytes).digest('hex') + '"' }).end()
    }
    if (endpoint === '/api/folders/tree') {
      function tree(parent) {
        return [...folders.values()].filter((f) => f.parent_id === parent).map((f) => ({ ...f, children: tree(f.id) }))
      }
      return json({ tree: tree(null) })
    }
    if (endpoint === '/api/folders/create') {
      const folder = { ...row(folders, payload.parentFolderId, payload.id, payload), is_bin: payload.isBin }
      folders.set(folder.id, folder)
      return json({ folder })
    }
    if (endpoint === '/api/files/upload-capabilities') return json({ emptyCipherV3: true })
    if (endpoint === '/api/files/create-upload-session') {
      const fileId = payload.clientUploadId
      const multipart = payload.sizeBytes > CHUNK
      files.set(fileId, {
        ...row(files, payload.folderId, fileId, payload), parts: new Map(), size_declared: payload.sizeBytes,
      })
      return json({
        fileId, uploadKind: multipart ? 's3-multipart' : 'direct', proofKey: '11'.repeat(32),
        b2FileId: 'staged-id', uploadUrl: apiBaseUrl + '/storage/' + fileId + '/1',
      })
    }
    if (endpoint === '/api/files/upload-part-url') {
      return json({ uploadKind: payload.kind, uploadUrl: apiBaseUrl + '/storage/' + payload.fileId + '/' + payload.partNumber })
    }
    if (endpoint === '/api/files/complete-upload') {
      const f = files.get(payload.fileId)
      f.ciphertext = Buffer.concat([...f.parts.keys()].sort((a, b) => a - b).map((part) => f.parts.get(part)))
      f.parts.clear()
      return json({ fileId: f.id })
    }
    if (endpoint === '/api/files/delete') {
      for (const id of payload.ids) {
        // Only pending cleanup may use this route.
        if (files.get(id)?.ciphertext) return json({}, 403)
        files.delete(id)
      }
      return json({})
    }
    if (endpoint === '/api/files') {
      const rows = [...files.values()].filter((f) => f.folder_id === url.searchParams.get('folderId') && f.ciphertext)
      const offset = Number(url.searchParams.get('cursor') ?? 0)
      const limit = pageSize
      const hasMore = offset + limit < rows.length
      return json({
        files: rows.slice(offset, offset + limit).map(({ parts, ciphertext, ...f }) => f),
        pagination: { hasMore, nextCursor: hasMore ? String(offset + limit) : null },
      })
    }
    if (endpoint === '/api/files/download') {
      const f = files.get(url.searchParams.get('fileId'))
      if (!f?.ciphertext) return json({}, 404)
      return json({
        url: apiBaseUrl + '/api/files/download/direct?token=' + f.id,
        encryption: { cskWrapped: f.csk_wrapped, cskIv: f.csk_iv, folderId: f.folder_id, ciphertextSize: f.ciphertext.length },
      })
    }
    if (endpoint === '/api/files/move' || endpoint === '/api/folders/move') {
      const collection = endpoint.includes('folders') ? folders : files
      for (const fields of payload.items) {
        const original = collection.get(fields.id)
        collection.set(fields.id, { ...original, ...row(collection, payload.newParentId, fields.id, fields), created_at: original.created_at })
      }
      return json({ moved: payload.items.length })
    }
    return json({}, 404)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const apiBaseUrl = `http://127.0.0.1:${server.address().port}`
  const controller = new AbortController()
  let onReady
  const ready = new Promise((resolve) => { onReady = resolve })
  const task = serveWebDav({
    apiBaseUrl, accessToken: 'test-bearer', rootKey, signal: controller.signal, onReady, readOnly,
    makeVault(options) {
      return createVault({
        ...options,
        async fetchImpl(url, init) {
          if (url.pathname === '/api/files/download/direct') {
            if (init.headers.Authorization !== 'Bearer test-bearer') return new Response(null, { status: 401 })
            return Response.json({
              url: `https://test-edge.invalid/${url.searchParams.get('token')}`, expiresAt: Date.now() + 300_000,
            }, { headers: { 'X-SF-Delivery': 'edge' } })
          }
          if (init.headers.Authorization) throw new Error('Vault token sent to edge')
          const f = files.get(url.pathname.slice(1))
          const [start, end] = init.headers.Range.slice(6).split('-').map(Number)
          downloads.push({ id: f.id, start, end })
          return new Response(f.ciphertext.subarray(start, end + 1), {
            status: 206,
            headers: { 'Content-Range': `bytes ${start}-${end}/${f.ciphertext.length}` },
          })
        },
      })
    },
  })
  const { url, credentials } = await Promise.race([ready, task])
  const { username, password } = JSON.parse(await readFile(credentials))
  const authorization = 'Basic ' + Buffer.from(username + ':' + password).toString('base64')
  return {
    apiBaseUrl, url, credentials, username, password, authorization, files, folders, calls, downloads, rootKey,
    async request(path, method, init = {}) {
      const { statusCode, headers, body } = await httpRequest(new URL(path, url), {
        ...init, method, headers: { Authorization: authorization, ...init.headers },
      })
      const stream = method === 'HEAD' || [204, 304].includes(statusCode) ? null : Readable.toWeb(body)
      return new Response(stream, { status: statusCode, headers })
    },
    async stop() {
      controller.abort()
      await task
      server.closeAllConnections()
      await new Promise((resolve) => server.close(resolve))
      rootKey.fill(0)
    },
  }
}
