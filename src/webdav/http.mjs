import { once } from 'node:events'
import { execFile } from 'node:child_process'
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'
import { createServer } from 'node:http'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { SaxesParser } from 'saxes'

import { DavError, spoolBody } from './content.mjs'
import { createVault, validName } from './vault.mjs'

const run = promisify(execFile)

async function protectCredentialDirectory(directory) {
  // Node's mode bits do not set a private ACL on Windows.
  if (process.platform !== 'win32') return
  const options = { windowsHide: true, timeout: 10_000 }
  const { stdout } = await run('whoami.exe', ['/user', '/fo', 'csv', '/nh'], options)
  const sid = /"(S-1-\d+(?:-\d+)+)"/.exec(stdout)?.[1]
  if (!sid) throw new Error('Could not identify the Windows user for the WebDAV credential file.')
  await run('icacls.exe', [directory, '/inheritance:r', '/grant:r', `*${sid}:(OI)(CI)F`], options)
}

const MAX_PUT = 10 * 1024 ** 3
const MAX_REQUESTS = 32
const WRITE_METHODS = ['PUT', 'MKCOL', 'DELETE', 'MOVE', 'COPY']
const READ_METHODS = ['OPTIONS', 'PROPFIND', 'GET', 'HEAD']

const TYPES = new Map([
  ['mp4', 'video/mp4'], ['m4v', 'video/mp4'], ['mov', 'video/quicktime'],
  ['webm', 'video/webm'], ['mkv', 'video/matroska'], ['mp3', 'audio/mpeg'],
  ['jpg', 'image/jpeg'], ['jpeg', 'image/jpeg'], ['png', 'image/png'],
  ['pdf', 'application/pdf'], ['txt', 'text/plain'],
])
const xml = (s) => String(s).replace(/[&<>"']/g, (c) => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;',
})[c])
const mime = (entry) => TYPES.get(entry.name.split('.').at(-1).toLowerCase()) ?? 'application/octet-stream'
const etag = (entry) => entry.folder ? null : `"${entry.id}"`

function pathParts(target) {
  if (typeof target !== 'string' || !target.startsWith('/') || target.startsWith('//') ||
    /[?#]/.test(target)) throw new DavError(400)
  try {
    const parts = target === '/' ? [] : target.slice(1).replace(/\/$/, '').split('/')
    if (parts.length > 128) throw new DavError(414)
    const names = parts.map(decodeURIComponent)
    if (!names.every(validName)) throw new DavError(400)
    return names
  } catch (error) {
    throw error instanceof URIError ? new DavError(400) : error
  }
}

function destination(value, authority) {
  if (value?.startsWith('/')) return pathParts(value)
  const match = /^http:\/\/([^/]+)(\/.*)$/.exec(value ?? '')
  if (!match || match[1] !== authority) throw new DavError(400)
  return pathParts(match[2])
}

const dates = {
  creationdate: (entry) => Number.isFinite(entry.mtime) ? new Date(entry.mtime).toISOString() : undefined,
  getlastmodified: (entry) => Number.isFinite(entry.mtime) ? new Date(entry.mtime).toUTCString() : undefined,
}
const properties = new Map(Object.entries({
  displayname: (entry) => xml(entry.name),
  resourcetype: (entry) => entry.folder ? '<D:collection/>' : '',
  getcontentlength: (entry) => entry.folder || entry.size === null ? undefined : entry.size,
  getcontenttype: (entry) => entry.folder ? 'httpd/unix-directory' : mime(entry),
  getetag: (entry) => etag(entry) ?? undefined,
  supportedlock: () => '',
  lockdiscovery: () => '',
  ...dates,
}))

async function propRequest(req) {
  let total = 0
  const chunks = []
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    total += chunk.length
    if (total > 64 * 1024) throw new DavError(413)
    chunks.push(chunk)
  }
  if (!total) return { mode: 'allprop', requested: [] }
  const parser = new SaxesParser({ xmlns: true })
  let depth = 0
  let mode
  const requested = []
  parser.on('doctype', () => { throw new DavError(400) })
  parser.on('opentag', ({ uri, local }) => {
    depth++
    if (depth === 1 && (uri !== 'DAV:' || local !== 'propfind')) throw new DavError(400)
    if (depth === 2) {
      if (mode || uri !== 'DAV:' || !['allprop', 'propname', 'prop'].includes(local)) throw new DavError(400)
      mode = local
    }
    if (depth === 3 && mode === 'prop') requested.push({ uri, local })
    else if (depth >= 3) throw new DavError(400)
  })
  parser.on('closetag', () => { depth-- })
  parser.on('text', (value) => { if (value.trim()) throw new DavError(400) })
  try {
    parser.write(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks))).close()
    if (!mode) throw new DavError(400)
    return { mode, requested }
  } catch {
    throw new DavError(400)
  }
}

function href(parts, folder = false) {
  return '/' + parts.map(encodeURIComponent).join('/') + (folder && parts.length ? '/' : '')
}

function propResponse(entry, parts, { mode, requested }) {
  const name = href(parts, entry.folder)
  const found = []
  const missing = []
  const wanted = mode === 'prop' ? requested : [...properties.keys()].map((local) => ({ uri: 'DAV:', local }))
  for (const { uri, local } of wanted) {
    const value = uri === 'DAV:' ? properties.get(local)?.(entry) : undefined
    const empty = uri === 'DAV:' ? `<D:${local}/>` : `<${local} xmlns="${xml(uri)}"/>`
    if (value !== undefined) found.push(mode === 'propname' ? empty : `<D:${local}>${value}</D:${local}>`)
    else if (mode === 'prop') missing.push(empty)
  }
  const block = (items, status) => items.length
    ? `<D:propstat><D:prop>${items.join('')}</D:prop><D:status>HTTP/1.1 ${status}</D:status></D:propstat>`
    : ''
  return `<D:response><D:href>${name}</D:href>${block(found, '200 OK')}${block(missing, '404 Not Found')}</D:response>`
}

const equalParts = (a, b) => a.length === b.length && a.every((name, i) => name === b[i])
const below = (a, b) => a.length > b.length && b.every((name, i) => a[i] === name)

function checkConditions(req, entry) {
  const tags = (name) => req.headers[name]?.split(',').map((tag) => tag.trim())
  const match = (tag) => tag === '*' ? Boolean(entry) : etag(entry ?? { folder: true }) === tag
  const current = entry && Number.isFinite(entry.mtime) ? Math.floor(entry.mtime / 1000) * 1000 : NaN
  const modified = Date.parse(req.headers['if-modified-since'])
  const unmodified = Date.parse(req.headers['if-unmodified-since'])
  const ifMatch = tags('if-match')
  if ((ifMatch && !ifMatch.some(match)) || (!ifMatch && current > unmodified)) throw new DavError(412)
  const ifNone = tags('if-none-match')
  const read = req.method === 'GET' || req.method === 'HEAD'
  if (ifNone?.some((tag) => match(tag.replace(/^W\//, ''))) || (!ifNone && read && current <= modified)) {
    throw new DavError(read ? 304 : 412)
  }
}

function selectRange(req, entry) {
  const range = req.headers.range
  if (!range) return null
  const condition = req.headers['if-range']
  if (condition && condition !== etag(entry) && Date.parse(condition) !== Math.floor(entry.mtime / 1000) * 1000) return null
  // RFC 9110 permits serving the full representation for unsupported ranges.
  if (!range.startsWith('bytes=') || range.includes(',')) return null
  const match = /^bytes=(\d*)-(\d*)$/.exec(range)
  if (!match || (!match[1] && !match[2]) || entry.size === 0) throw new DavError(416)
  const start = match[1] ? Number(match[1]) : Math.max(0, entry.size - Number(match[2]))
  const end = match[1] && match[2] ? Math.min(entry.size - 1, Number(match[2])) : entry.size - 1
  if (start >= entry.size || end < start) throw new DavError(416)
  return { start, end }
}

function makeHandler({ vault, authority, credentialHash, readOnly, onActivity }) {
  const methods = [...READ_METHODS, ...(readOnly ? [] : WRITE_METHODS)]
  let active = 0
  let writing = Promise.resolve()

  async function find(parts) {
    let entry = vault.root
    for (const part of parts) {
      if (!entry.folder) return undefined
      entry = (await vault.children(entry)).get(part)
      if (entry === null) throw new DavError(409)
      if (!entry) return undefined
    }
    return entry
  }

  async function target(parts) {
    if (!parts.length) throw new DavError(403)
    const parent = await find(parts.slice(0, -1))
    if (!parent?.folder) throw new DavError(409)
    const name = parts.at(-1)
    const entry = (await vault.children(parent)).get(name)
    if (entry === null) throw new DavError(409)
    return { parent, name, entry }
  }

  async function copy(entry, parent, name, depth, signal) {
    if (!entry.folder) {
      const file = await vault.open(entry, signal)
      try {
        return await vault.put(parent, name, file.read(0, entry.size - 1), entry.size, signal)
      } finally {
        file.close()
      }
    }
    const folder = await vault.mkdir(parent, name)
    try {
      if (depth !== '0') {
        for (const child of (await vault.children(entry)).values()) {
          signal.throwIfAborted()
          if (!child) throw new DavError(409)
          await copy(child, folder, child.name, depth, signal)
        }
      }
      return folder
    } catch (error) {
      await vault.trash(folder).catch(() => {})
      throw error
    }
  }

  async function replace(old, staged, parent, name) {
    try {
      await vault.trash(old)
    } catch (error) {
      await vault.trash(staged).catch(() => {})
      throw error
    }
    // A failed final move leaves both versions recoverable. The old row is
    // in the Bin and the staged row retains its temporary vault name.
    await vault.move(staged, parent, name)
  }

  async function handleWrite(req, res, parts, signal) {
    signal.throwIfAborted()
    const { parent, name, entry } = await target(parts)
    checkConditions(req, entry)
    if (req.headers.if || req.headers['lock-token']) throw new DavError(412)
    switch (req.method) {
      case 'MKCOL':
        if (entry) throw new DavError(405)
        if (req.headers['transfer-encoding'] || Number(req.headers['content-length'])) throw new DavError(415)
        await vault.mkdir(parent, name)
        res.statusCode = 201
        break
      case 'DELETE':
        if (!entry) throw new DavError(404)
        await vault.trash(entry)
        res.statusCode = 204
        break
      case 'PUT': {
        if (entry?.folder) throw new DavError(405)
        if (req.headers['content-range']) throw new DavError(400)
        let size = req.headers['content-length'] === undefined ? null : Number(req.headers['content-length'])
        if (size !== null && (!Number.isSafeInteger(size) || size < 0 || size > MAX_PUT)) throw new DavError(413)
        const body = req.iterator({ destroyOnReturn: false })
        const spool = size === null ? await spoolBody(body, signal, MAX_PUT) : null
        size ??= spool.size
        try {
          const staged = await vault.put(parent, entry ? `.shieldfive-dav-${randomBytes(16).toString('hex')}` : name, spool ? spool.read() : body, size, signal)
          if (entry) await replace(entry, staged, parent, name)
          res.statusCode = entry ? 204 : 201
        } finally {
          await spool?.close()
        }
        break
      }
      case 'COPY':
      case 'MOVE': {
        const moving = req.method === 'MOVE'
        if (!entry) throw new DavError(404)
        const to = destination(req.headers.destination, authority)
        if (equalParts(to, parts)) throw new DavError(403)
        if (below(to, parts) || below(parts, to)) throw new DavError(409)
        const depth = req.headers.depth ?? 'infinity'
        if (depth !== 'infinity' && (moving || depth !== '0')) throw new DavError(400)
        const overwrite = req.headers.overwrite ?? 'T'
        if (overwrite !== 'T' && overwrite !== 'F') throw new DavError(400)
        const dest = await target(to)
        if (dest.entry && overwrite === 'F') throw new DavError(412)
        if (moving) {
          if (dest.entry) await vault.trash(dest.entry)
          await vault.move(entry, dest.parent, dest.name)
        } else {
          const name = dest.entry ? `.shieldfive-dav-${randomBytes(16).toString('hex')}` : dest.name
          const staged = await copy(entry, dest.parent, name, depth, signal)
          if (dest.entry) await replace(dest.entry, staged, dest.parent, dest.name)
        }
        res.statusCode = dest.entry ? 204 : 201
        break
      }
    }
    res.end()
  }

  async function handle(req, res, signal) {
    const h = req.headers
    if (h.host !== authority || req.socket.remoteAddress !== '127.0.0.1') throw new DavError(421)
    if (h.origin !== undefined || (h.referer !== undefined && !h.referer.startsWith(`http://${authority}/`)) ||
      Object.keys(h).some((name) => name.startsWith('sec-fetch-') || name.startsWith('x-forwarded-') || name === 'forwarded')) {
      throw new DavError(403)
    }
    const authorization = h.authorization?.replace(/^basic +/i, 'Basic ') ?? ''
    if (!timingSafeEqual(credentialHash, createHash('sha256').update(authorization).digest())) {
      res.setHeader('WWW-Authenticate', 'Basic realm="ShieldFive WebDAV"')
      throw new DavError(401)
    }

    onActivity?.()
    res.setHeader('DAV', '1')
    res.setHeader('Allow', methods.join(', '))
    if (!methods.includes(req.method)) throw new DavError(405)
    if (h.expect?.toLowerCase() === '100-continue') res.writeContinue()
    if (req.method === 'OPTIONS') return res.writeHead(200).end()
    const parts = pathParts(req.url)

    if (WRITE_METHODS.includes(req.method)) {
      // Serialize bridge mutations, including their path checks.
      const current = writing.then(() => handleWrite(req, res, parts, signal))
      writing = current.catch(() => {})
      return current
    }

    const entry = await find(parts)
    if (!entry) throw new DavError(404)
    if (req.method === 'PROPFIND') {
      const depth = h.depth ?? 'infinity'
      if (depth !== '0' && depth !== '1') {
        res.statusCode = depth === 'infinity' ? 403 : 400
        if (depth === 'infinity') res.setHeader('Content-Type', 'application/xml; charset=utf-8')
        return res.end(depth === 'infinity' ? '<D:error xmlns:D="DAV:"><D:propfind-finite-depth/></D:error>' : undefined)
      }
      const props = await propRequest(req)
      const entries = depth === '1' && entry.folder ? [...await vault.children(entry)] : []
      res.writeHead(207, { 'Content-Type': 'application/xml; charset=utf-8' })
      res.write('<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">')
      res.write(propResponse(entry, parts, props))
      for (const [name, child] of entries) {
        signal.throwIfAborted()
        const childPath = [...parts, name]
        const row = child
          ? propResponse(child, childPath, props)
          : `<D:response><D:href>${href(childPath)}</D:href><D:status>HTTP/1.1 409 Conflict</D:status></D:response>`
        if (!res.write(row)) await once(res, 'drain', { signal })
      }
      return res.end('</D:multistatus>')
    }

    if (entry.folder) throw new DavError(405)
    if (!Number.isSafeInteger(entry.size) || entry.size < 0) throw new DavError(501)
    res.setHeader('ETag', etag(entry))
    if (Number.isFinite(entry.mtime)) res.setHeader('Last-Modified', new Date(entry.mtime).toUTCString())
    res.setHeader('Accept-Ranges', 'bytes')
    checkConditions(req, entry)
    let selected
    try {
      selected = req.method === 'GET' ? selectRange(req, entry) : null
    } catch (error) {
      res.setHeader('Content-Range', `bytes */${entry.size}`)
      throw error
    }
    const { start, end } = selected ?? { start: 0, end: entry.size - 1 }
    const headers = { 'Content-Length': end - start + 1, 'Content-Type': mime(entry) }
    if (selected) headers['Content-Range'] = `bytes ${start}-${end}/${entry.size}`
    const status = selected ? 206 : 200
    if (req.method === 'HEAD') return res.writeHead(status, headers).end()
    const body = await vault.open(entry, signal)
    try {
      let sent = false
      for await (const bytes of body.read(start, end)) {
        if (!sent) res.writeHead(status, headers)
        sent = true
        if (!res.write(bytes)) await once(res, 'drain', { signal })
      }
      if (!sent) res.writeHead(status, headers)
      res.end()
    } finally {
      body.close()
    }
  }

  return async (req, res) => {
    res.setHeader('Cache-Control', 'no-store')
    res.setHeader('X-Content-Type-Options', 'nosniff')
    res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox")
    const controller = new AbortController()
    res.once('close', () => controller.abort())
    if (active >= MAX_REQUESTS) return res.writeHead(503, { Connection: 'close' }).end()
    active++
    try {
      await handle(req, res, controller.signal)
    } catch (error) {
      if (res.headersSent || res.destroyed) return res.destroy()
      const status = error.davStatus ?? (error.status === 429 ? 503 : 502)
      if (status === 503) res.setHeader('Retry-After', '10')
      res.writeHead(status, { Connection: 'close' }).end()
    } finally {
      active--
    }
  }
}

export async function serveWebDav({ apiBaseUrl, accessToken, rootKey, port = 0, readOnly = false, signal, onReady, onActivity, makeVault = createVault }) {
  signal.throwIfAborted()
  const directory = await mkdtemp(join(tmpdir(), 'shieldfive-dav-'))
  const credentials = join(directory, 'credentials.json')
  const username = randomBytes(12).toString('hex')
  const password = randomBytes(32).toString('base64url')
  const credentialHash = createHash('sha256').update('Basic ' + Buffer.from(`${username}:${password}`).toString('base64')).digest()
  const lifetime = new AbortController()
  const vault = makeVault({ apiBaseUrl, accessToken, rootKey, signal: lifetime.signal })
  let handle
  const dispatch = (req, res) => {
    if (!handle) return res.writeHead(503, { Connection: 'close' }).end()
    void handle(req, res)
  }
  const server = createServer({ headersTimeout: 15_000, requestTimeout: 0 }, dispatch)
  server.on('checkContinue', dispatch)
  server.on('checkExpectation', (_req, res) => res.writeHead(417, { Connection: 'close' }).end())
  server.setTimeout(300_000, (socket) => socket.destroy())

  const stop = () => {
    lifetime.abort()
    server.close()
    server.closeAllConnections()
  }
  try {
    await protectCredentialDirectory(directory)
    signal.throwIfAborted()
    server.listen(port, '127.0.0.1')
    await once(server, 'listening', { signal })
    signal.throwIfAborted()
    const authority = `127.0.0.1:${server.address().port}`
    const url = `http://${authority}/`
    handle = makeHandler({ vault, authority, credentialHash, readOnly, onActivity })
    await writeFile(credentials, JSON.stringify({ username, password }) + '\n', { mode: 0o600, flag: 'wx' })
    signal.throwIfAborted()
    signal.addEventListener('abort', stop, { once: true })
    const closed = once(server, 'close')
    onReady({ url, credentials })
    await closed
  } finally {
    signal.removeEventListener('abort', stop)
    stop()
    credentialHash.fill(0)
    await rm(directory, { recursive: true, force: true })
  }
}
