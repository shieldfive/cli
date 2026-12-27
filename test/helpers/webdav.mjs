import { fork } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { createServer } from 'node:http'
import { Readable } from 'node:stream'
import { request as httpRequest } from 'undici'

import { serveWebDav } from '../../src/webdav/http.mjs'
import { createVault } from '../../src/webdav/vault.mjs'

const CHUNK = 5 * 1024 * 1024

const md5 = (text) => createHash('md5').update(text).digest('hex')
/** What a WebDAV client answers to the bridge's Digest challenge. */
export function digestHeader({ username, password, nonce }, method, uri) {
  const nc = '00000001'
  const cnonce = randomBytes(8).toString('hex')
  const response = md5([md5(`${username}:ShieldFive:${password}`), nonce, nc, cnonce, 'auth', md5(`${method}:${uri}`)].join(':'))
  return `Digest username="${username}", realm="ShieldFive", nonce="${nonce}", uri="${uri}", qop=auth, nc=${nc}, cnonce="${cnonce}", response="${response}", algorithm=MD5`
}

export async function fixture({ readOnly = false, pageSize = 100, beforeSession, beforeMove, batch = false, separateProcess = false, lan = false, mount = false, space } = {}) {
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
    if (endpoint.startsWith('/fixture/edge/')) {
      const file = files.get(endpoint.split('/').at(-1))
      const [start, end] = req.headers.range.slice(6).split('-').map(Number)
      return res.writeHead(206, { 'Content-Range': `bytes ${start}-${end}/${file.ciphertext.length}` })
        .end(file.ciphertext.subarray(start, end + 1))
    }
    if (endpoint.startsWith('/storage/')) {
      const [, , id, part] = endpoint.split('/')
      files.get(id).parts.set(Number(part), bytes)
      return res.writeHead(200, { ETag: '"' + createHash('md5').update(bytes).digest('hex') + '"' }).end()
    }
    if (endpoint === '/api/subscription' && space) return json(space(), space().status ?? 200)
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
      async function create(item) {
        await beforeSession?.(item)
        const fileId = item.clientUploadId
        const multipart = item.sizeBytes > CHUNK
        files.set(fileId, {
          ...row(files, item.folderId, fileId, item), parts: new Map(), size_declared: item.sizeBytes,
        })
        return {
          fileId, uploadKind: multipart ? 's3-multipart' : 'direct', proofKey: '11'.repeat(32),
          b2FileId: 'staged-id', uploadUrl: apiBaseUrl + '/storage/' + fileId + '/1',
        }
      }
      if (batch) {
        res.setHeader('X-ShieldFive-Upload-Batch-Max', '10')
        if (payload.items) {
          const results = []
          for (const item of payload.items) results.push({ status: 200, body: await create(item) })
          return json({ results })
        }
      }
      return json(await create(payload))
    }
    if (endpoint === '/api/files/upload-part-url') {
      return json({ uploadKind: payload.kind, uploadUrl: apiBaseUrl + '/storage/' + payload.fileId + '/' + payload.partNumber })
    }
    if (endpoint === '/api/files/complete-upload') {
      function complete(item) {
        const f = files.get(item.fileId)
        f.ciphertext = Buffer.concat([...f.parts.keys()].sort((a, b) => a - b).map((part) => f.parts.get(part)))
        f.parts.clear()
        return { fileId: f.id }
      }
      if (batch && payload.items) {
        return json({ results: payload.items.map((item) => ({ status: 200, ok: true, ...complete(item) })) })
      }
      return json(complete(payload))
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
      const grant = (fileId) => {
        const f = files.get(fileId)
        if (!f?.ciphertext) return { fileId, status: 404, body: {} }
        return { fileId, status: 200, body: {
          url: apiBaseUrl + '/api/files/download/direct?token=' + f.id,
          encryption: { cskWrapped: f.csk_wrapped, cskIv: f.csk_iv, folderId: f.folder_id, ciphertextSize: f.ciphertext.length },
        } }
      }
      if (req.method === 'POST') return json({ results: payload.fileIds.map(grant) })
      const { body, status } = grant(url.searchParams.get('fileId'))
      return json(body, status)
    }
    if (endpoint === '/api/files/move' || endpoint === '/api/folders/move') {
      await beforeMove?.(payload)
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
  let controller
  let task
  let child
  let connection
  const lanCredentials = lan ? { username: 'rclone-fixture', password: randomBytes(24).toString('hex') } : null
  const stateDirectory = await mkdtemp(join(tmpdir(), 'shieldfive-dav-fixture-'))
  async function startBridge() {
    const propertyDirectory = join(stateDirectory, 'props')
    const uploadDirectory = join(stateDirectory, 'uploads')
    if (separateProcess) {
      child = fork(new URL('./webdav-process.mjs', import.meta.url), { execArgv: [] })
      task = once(child, 'exit')
      const ready = once(child, 'message').then(([info]) => info)
      child.send({ apiBaseUrl, key: rootKey.toString('base64'), propertyDirectory, uploadDirectory })
      const info = await Promise.race([ready, task.then(() => { throw new Error('Bridge exited before listening') })])
      return setConnection(info)
    }
    controller = new AbortController()
    let onReady
    const ready = new Promise((resolve) => { onReady = resolve })
    task = serveWebDav({
      propertyDirectory, uploadDirectory,
      ...(lanCredentials && { bind: '0.0.0.0', ...lanCredentials }),
      apiBaseUrl, accessToken: 'test-bearer', rootKey, signal: controller.signal, onReady, readOnly, mount,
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
    return setConnection(await Promise.race([ready, task]))
  }
  async function setConnection({ url, credentials }) {
    const { username, password } = lanCredentials ?? JSON.parse(await readFile(credentials))
    if (lan) url = url.replace('0.0.0.0', '127.0.0.1')
    const authorization = 'Basic ' + Buffer.from(username + ':' + password).toString('base64')
    connection = { url, credentials, username, password, authorization }
    if (mount) {
      const { headers, body } = await httpRequest(url, { method: 'OPTIONS' })
      await body.dump()
      connection.nonce = /nonce="([^"]+)"/.exec(headers['www-authenticate'])[1]
    }
    return connection
  }
  async function stopBridge(crash = false) {
    if (child) child.kill(crash ? 'SIGKILL' : 'SIGTERM')
    else controller.abort()
    await task
  }
  await startBridge()
  return {
    apiBaseUrl, ...connection, files, folders, calls, downloads, rootKey, stateDirectory,
    async restart(crash = false) {
      await stopBridge(crash)
      if (crash && separateProcess) await rm(dirname(connection.credentials), { recursive: true, force: true })
      Object.assign(this, await startBridge())
    },
    async request(path, method, init = {}) {
      const { statusCode, headers, body } = await httpRequest(new URL(path, connection.url), {
        ...init, method, headers: { Authorization: mount ? digestHeader(connection, method, path) : connection.authorization, ...init.headers },
      })
      const stream = method === 'HEAD' || [204, 304].includes(statusCode) ? null : Readable.toWeb(body)
      return new Response(stream, { status: statusCode, headers })
    },
    async stop() {
      await stopBridge()
      server.closeAllConnections()
      await new Promise((resolve) => server.close(resolve))
      rootKey.fill(0)
      await rm(stateDirectory, { recursive: true, force: true })
    },
  }
}
