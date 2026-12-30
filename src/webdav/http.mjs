import { once } from 'node:events'
import { randomBytes, timingSafeEqual } from 'node:crypto'
import { createServer } from 'node:http'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { resumableUploads } from './resume.mjs'
import { createLocks, ifConditions, lockScope, supportedLocks } from './locks.mjs'
import { emptyProperty, propertyKey, propertyStore, propertyUpdates, readXml, xml } from './properties.mjs'

import { spaceReader } from '../storageQuota.mjs'
import { DavError, spoolBody } from './content.mjs'
import { isLoopbackAddress, protectCredentialDirectory, webDavOptions } from './options.mjs'
import { createVault, validName } from './vault.mjs'
import { digestAuth } from './digest.mjs'
import { withSessionFiles } from './sessionFiles.mjs'

const MAX_PUT = 10 * 1024 ** 3
const MAX_REQUESTS = 32
const temporaryName = () => `.shieldfive-dav-${randomBytes(16).toString('hex')}`
const WRITE_METHODS = ['PUT', 'MKCOL', 'DELETE', 'MOVE', 'COPY', 'PROPPATCH', 'LOCK', 'UNLOCK', 'PATCH']
const READ_METHODS = ['OPTIONS', 'PROPFIND', 'GET', 'HEAD']

const TYPES = new Map([
  ['mp4', 'video/mp4'], ['m4v', 'video/mp4'], ['mov', 'video/quicktime'],
  ['webm', 'video/webm'], ['mkv', 'video/matroska'], ['mp3', 'audio/mpeg'],
  ['jpg', 'image/jpeg'], ['jpeg', 'image/jpeg'], ['png', 'image/png'],
  ['pdf', 'application/pdf'], ['txt', 'text/plain'],
])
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

function destination(value, authority, lan) {
  if (value?.startsWith('/')) return pathParts(value)
  const match = /^(https?):\/\/([^/]+)(\/.*)$/.exec(value ?? '')
  if (!match || match[2] !== authority || (!lan && match[1] !== 'http')) throw new DavError(400)
  return pathParts(match[3])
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
// RFC 4331. Only sent when asked for by name, so they are not in the list above.
const quota = new Map(Object.entries({
  'quota-available-bytes': (space) => space.available,
  'quota-used-bytes': (space) => space.used,
}))
const asksForSpace = ({ mode, requested }) => mode === 'prop' && requested.some(({ uri, local }) => uri === 'DAV:' && quota.has(local))

async function propRequest(req) {
  let depth = 0
  let mode
  const requested = []
  const present = await readXml(req, (parser) => {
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
  })
  if (present && !mode) throw new DavError(400)
  return { mode: mode ?? 'allprop', requested }
}

function href(parts, folder = false) {
  return '/' + parts.map(encodeURIComponent).join('/') + (folder && parts.length ? '/' : '')
}

function propResponse(entry, parts, { mode, requested }, dead, locks, space) {
  const name = href(parts, entry.folder)
  const found = []
  const missing = []
  const wanted = mode === 'prop' ? requested : [
    ...[...properties.keys()].map((local) => ({ uri: 'DAV:', local })),
    ...dead.values(),
  ]
  for (const { uri, local } of wanted) {
    let value = uri === 'DAV:' ? properties.get(local)?.(entry) : undefined
    if (space && uri === 'DAV:' && entry.folder && mode === 'prop') value ??= quota.get(local)?.(space)
    if (locks && uri === 'DAV:' && local === 'supportedlock') value = supportedLocks
    if (locks && uri === 'DAV:' && local === 'lockdiscovery') value = locks.covering(parts).map(locks.markup).join('')
    const saved = dead.get(propertyKey({ uri, local }))
    const empty = emptyProperty({ uri, local })
    if (value !== undefined || saved) {
      found.push(mode === 'propname' ? empty : saved?.markup ?? `<D:${local}>${value}</D:${local}>`)
    }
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

function makeHandler({ vault, space, authority, loopback, expectedAuthorization, digest, readOnly, onActivity, onFailure, deadProperties, uploads, onNotSaved }) {
  const logFailure = failureReporter(onFailure)
  const methods = [...READ_METHODS, ...(readOnly ? [] : WRITE_METHODS)]
  const locks = createLocks(href)
  const stagingName = (name) => vault.stagingName?.(name, temporaryName()) ?? temporaryName()
  let active = 0
  let replacing = Promise.resolve()
  const writes = new Set()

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

  async function copyProperties(source, destination) {
    const props = await deadProperties.get(source)
    if (props.size) await deadProperties.set(destination, props)
  }

  async function copy(entry, parent, name, depth, signal) {
    if (!entry.folder) {
      const file = await vault.open(entry, signal)
      try {
        const copied = await vault.put(parent, name, file.read(0, entry.size - 1), entry.size, signal)
        await copyProperties(entry, copied)
        return copied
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
      await copyProperties(entry, folder)
      return folder
    } catch (error) {
      await vault.trash(folder).catch(() => {})
      throw error
    }
  }

  async function replace(old, staged, parent, name, signal, preserveProperties = true) {
    if (preserveProperties) await copyProperties(old, staged)
    signal.throwIfAborted()
    if (old.folder === staged.folder) {
      await vault.swap(old, staged, parent, name, stagingName(name))
      return
    }
    // Files and collections use separate bulk RPCs.
    await vault.trash(old)
    try {
      await vault.move(staged, parent, name)
    } catch (error) {
      if (error.davStatus === 409) await vault.move(old, parent, name).catch(() => {})
      throw error
    }
  }

  async function checkDavIf(req, parts) {
    const lists = ifConditions(req.headers.if, parts, (url) => destination(url, req.headers.host, !loopback))
    const groups = new Map()
    const submitted = []
    for (const { path, terms } of lists) {
      const key = href(path)
      const entry = await find(path)
      const current = locks.covering(path)
      const valid = terms.every((term) => {
        const match = term.token ? current.some((lock) => lock.token === term.token)
          : !!entry && etag(entry) === term.etag
        return match !== term.negate
      })
      groups.set(key, valid || groups.get(key) === true)
      if (valid) for (const term of terms) {
        if (term.token && !term.negate) submitted.push({ path, token: term.token })
      }
    }
    if ([...groups.values()].includes(false)) throw new DavError(412)
    return submitted
  }

  function requireLocks(path, submitted, { recursive = false, membership = false } = {}) {
    const groups = new Map()
    for (const lock of locks.affected(path, recursive, membership)) {
      const key = href(lock.path)
      groups.set(key, groups.get(key) || submitted.some(({ token }) => token === lock.token))
    }
    if ([...groups.values()].includes(false)) throw new DavError(423)
  }

  async function handleWrite(req, res, parts, signal) {
    signal.throwIfAborted()
    if (req.method === 'UNLOCK') {
      const token = /^<([^<>\s]+)>$/.exec(req.headers['lock-token'] ?? '')?.[1]
      if (!token) throw new DavError(400)
      locks.remove(parts, token)
      return res.writeHead(204).end()
    }
    // A client that names the version it means must be held against today's
    // folder, not a list up to a minute old: another device may have replaced
    // the file. Plain writes keep the list, or a backup of thousands of files
    // would load the whole folder for each of them.
    // The same goes for the wildcard, which some send with each new file.
    const names = (header) => header && header.trim() !== '*'
    if (parts.length && !['GET', 'HEAD', 'PROPFIND'].includes(req.method) &&
      (names(req.headers['if-match']) || names(req.headers['if-none-match']) || req.headers.if?.includes('['))) {
      const { parent } = await target(parts)
      if (parent) await vault.children(parent, { fresh: true })
    }
    const { parent, name, entry } = parts.length ? await target(parts) : { entry: vault.root }
    checkConditions(req, entry)
    const submitted = await checkDavIf(req, parts)
    if (req.method === 'LOCK') {
      const details = await lockScope(req)
      let lock
      if (details) {
        const depth = req.headers.depth ?? 'infinity'
        if (!['0', 'infinity'].includes(depth)) throw new DavError(400)
        lock = locks.prepare(parts, depth, { ...details, folder: !!entry?.folder })
        if (!entry) {
          requireLocks(parts, submitted, { membership: true })
          await vault.put(parent, name, [], 0, signal)
        }
      } else {
        lock = locks.covering(parts).find((candidate) =>
          submitted.some(({ token }) => token === candidate.token))
        if (!lock) throw new DavError(412)
      }
      locks.save(lock, req.headers.timeout)
      return res.writeHead(entry ? 200 : 201, {
        'Lock-Token': `<${lock.token}>`, 'Content-Type': 'application/xml; charset=utf-8',
      }).end(`<D:prop xmlns:D="DAV:"><D:lockdiscovery>${locks.markup(lock)}</D:lockdiscovery></D:prop>`)
    }
    if (!parts.length && req.method !== 'PROPPATCH') throw new DavError(403)
    if (req.method !== 'COPY') requireLocks(parts, submitted, {
      recursive: req.method === 'MOVE' || req.method === 'DELETE',
      membership: !entry || req.method === 'MOVE' || req.method === 'DELETE',
    })
    switch (req.method) {
      case 'PROPPATCH': {
        if (!entry) throw new DavError(404)
        const changes = await propertyUpdates(req)
        const protectedProperty = ({ uri, local }) => uri === 'DAV:' && properties.has(local)
        const rejected = changes.some(protectedProperty)
        if (!rejected) {
          const values = await deadProperties.get(entry)
          for (const change of changes) {
            const key = propertyKey(change)
            if (change.remove) values.delete(key)
            else values.set(key, change)
          }
          await deadProperties.set(entry, values)
        }
        const statuses = changes.map((change) => {
          const status = protectedProperty(change) ? '403 Forbidden'
            : rejected ? '424 Failed Dependency' : '200 OK'
          const error = protectedProperty(change) ? '<D:error><D:cannot-modify-protected-property/></D:error>' : ''
          return `<D:propstat><D:prop>${emptyProperty(change)}</D:prop><D:status>HTTP/1.1 ${status}</D:status>${error}</D:propstat>`
        })
        return res.writeHead(207, { 'Content-Type': 'application/xml; charset=utf-8' }).end(
          `<D:multistatus xmlns:D="DAV:"><D:response><D:href>${href(parts, entry.folder)}</D:href>${statuses.join('')}</D:response></D:multistatus>`,
        )
      }
      case 'MKCOL':
        if (entry) throw new DavError(405)
        if (req.headers['transfer-encoding'] || Number(req.headers['content-length'])) throw new DavError(415)
        await vault.mkdir(parent, name)
        res.statusCode = 201
        break
      case 'DELETE':
        if (!entry) throw new DavError(404)
        await vault.trash(entry)
        locks.removeTree(parts)
        res.statusCode = 204
        break
      case 'PATCH': {
        if (entry?.folder) throw new DavError(405)
        const upload = await uploads.session(req.headers['upload-id'] ?? '', parts, MAX_PUT)
        res.setHeader('Upload-Offset', upload.offset)
        if (req.headers['upload-offset'] === undefined) {
          if (req.headers['transfer-encoding'] || Number(req.headers['content-length'])) throw new DavError(400)
          return res.writeHead(204).end()
        }
        if (req.headers['upload-offset'] !== String(upload.offset)) throw new DavError(409)
        if (req.headers['upload-complete'] === 'true') {
          if (req.headers['transfer-encoding'] || Number(req.headers['content-length'])) throw new DavError(400)
          if (req.headers['upload-length'] !== String(upload.offset)) throw new DavError(409)
          const staged = await vault.put(parent, entry ? stagingName(name) : name, upload.read(signal), upload.offset, signal)
          if (entry) await replace(entry, staged, parent, name, signal)
          await upload.remove()
          return res.writeHead(entry ? 204 : 201).end()
        }
        if (req.headers['upload-complete'] === 'cancel') {
          if (req.headers['transfer-encoding'] || Number(req.headers['content-length'])) throw new DavError(400)
          await upload.remove()
          return res.writeHead(204).end()
        }
        const offset = await upload.append(req.iterator({ destroyOnReturn: false }), Number(req.headers['content-length']), signal)
        res.setHeader('Upload-Offset', offset)
        return res.writeHead(204).end()
      }
      case 'PUT': {
        if (entry?.folder) throw new DavError(405)
        if (req.headers['content-range']) throw new DavError(400)
        // macOS may provide the plaintext size separately from HTTP framing
        // when it streams a Finder upload with chunked transfer encoding.
        const declared = req.headers['content-length'] ??
          (req.headers['transfer-encoding'] ? req.headers['x-expected-entity-length'] : undefined)
        if (declared !== undefined && !/^\d+$/.test(declared)) throw new DavError(400)
        let size = declared === undefined ? null : Number(declared)
        if (size !== null && (!Number.isSafeInteger(size) || size < 0 || size > MAX_PUT)) throw new DavError(413)
        const body = req.iterator({ destroyOnReturn: false })
        const spool = size === null ? await spoolBody(body, signal, MAX_PUT) : null
        size ??= spool.size
        try {
          const staged = await vault.put(parent, entry ? stagingName(name) : name, spool ? spool.read() : body, size, signal)
          if (entry) {
            const current = replacing.then(() => replace(entry, staged, parent, name, signal))
            replacing = current.catch(() => {})
            await current
          }
          res.setHeader('ETag', etag(staged))
          if (Number.isFinite(staged.mtime)) res.setHeader('Last-Modified', new Date(staged.mtime).toUTCString())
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
        const to = destination(req.headers.destination, req.headers.host, !loopback)
        if (equalParts(to, parts)) throw new DavError(403)
        if (below(to, parts) || below(parts, to)) throw new DavError(409)
        const depth = req.headers.depth ?? 'infinity'
        if (depth !== 'infinity' && (moving || depth !== '0')) throw new DavError(400)
        const overwrite = req.headers.overwrite ?? 'T'
        if (overwrite !== 'T' && overwrite !== 'F') throw new DavError(400)
        const dest = await target(to)
        if (dest.entry && overwrite === 'F') throw new DavError(412)
        requireLocks(to, submitted, { recursive: !!dest.entry, membership: true })
        if (moving) {
          if (dest.entry) await replace(dest.entry, entry, dest.parent, dest.name, signal, false)
          else await vault.move(entry, dest.parent, dest.name)
          locks.removeTree(parts)
        } else {
          const name = dest.entry ? stagingName(dest.name) : dest.name
          const staged = await copy(entry, dest.parent, name, depth, signal)
          if (dest.entry) await replace(dest.entry, staged, dest.parent, dest.name, signal, false)
        }
        res.statusCode = dest.entry ? 204 : 201
        break
      }
    }
    res.end()
  }

  function sameOriginReferer(req) {
    const { host, referer } = req.headers
    if (referer === undefined) return true
    if (req.headersDistinct.referer.length !== 1 || !/^http:\/\//i.test(referer)) return false
    try {
      const url = new URL(referer)
      return !url.username && !url.password && url.origin === new URL(`http://${host}`).origin
    } catch {
      return false
    }
  }

  async function handle(req, res, signal) {
    const h = req.headers
    if (loopback ? h.host !== authority || !isLoopbackAddress(req.socket.remoteAddress)
      : !/^(?:[a-z0-9._-]+|\[[a-f0-9:.]+\])(?::\d{1,5})?$/i.test(h.host ?? '')) {
      throw new DavError(421)
    }
    if (h.origin !== undefined || !sameOriginReferer(req) ||
      Object.keys(h).some((name) => name.startsWith('sec-fetch-') || name.startsWith('x-forwarded-') || name === 'forwarded')) {
      throw new DavError(403)
    }
    const authorization = Buffer.from(digest ? '' : h.authorization?.replace(/^basic +/i, 'Basic ') ?? '')
    const authenticated = digest ? digest.accepts(req) : authorization.length === expectedAuthorization.length &&
      timingSafeEqual(expectedAuthorization, authorization)
    authorization.fill(0)
    if (!authenticated) {
      // Windows sends each file once without a password and only then answers
      // the challenge. Refused halfway through a large file it gives up, and
      // the program that saved the file never hears about it.
      if (digest && !h.expect) for await (const _ of req.iterator({ destroyOnReturn: false }));
      res.setHeader('WWW-Authenticate', digest?.challenge ?? 'Basic realm="ShieldFive WebDAV"')
      throw new DavError(401)
    }

    onActivity?.()
    res.setHeader('DAV', readOnly ? '1' : '1, 2')
    res.setHeader('Allow', methods.join(', '))
    if (!methods.includes(req.method)) throw new DavError(405)
    if (h.expect?.toLowerCase() === '100-continue') res.writeContinue()
    if (req.method === 'OPTIONS') {
      res.setHeader('MS-Author-Via', 'DAV')
      return res.writeHead(200).end()
    }
    const parts = pathParts(req.url)

    if (WRITE_METHODS.includes(req.method)) {
      if (req.method === 'MKCOL' && parts.length) {
        // rclone opens an existing parent before many PUTs.
        await Promise.all([...writes].filter(({ paths }) =>
          paths.some((path) => equalParts(parts, path) || below(parts, path)),
        ).map(({ settled }) => settled))
        signal.throwIfAborted()
        const existing = await find(parts)
        if (existing) {
          checkConditions(req, existing)
          requireLocks(parts, await checkDavIf(req, parts))
          throw new DavError(405)
        }
      }
      const paths = [parts]
      if (req.method === 'MOVE' || req.method === 'COPY') paths.push(destination(h.destination, h.host, !loopback))
      // Finder can lock and write an AppleDouble sibling before closing the
      // main file's streamed PUT. Order only intersecting paths and subtrees.
      const waits = [...writes].filter(({ paths: pending }) =>
        paths.some((a) => pending.some((b) => equalParts(a, b) || below(a, b) || below(b, a))),
      ).map(({ settled }) => settled)
      const current = Promise.all(waits).then(() => handleWrite(req, res, parts, signal))
      const write = { paths, settled: current.catch(() => {}) }
      writes.add(write)
      try {
        return await current
      } finally {
        writes.delete(write)
      }
    }

    await checkDavIf(req, parts)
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
      const beginMultiStatus = () => {
        if (res.headersSent) return
        res.writeHead(207, { 'Content-Type': 'application/xml; charset=utf-8' })
        res.write('<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">')
      }
      let entries = []
      if (depth === '1' && entry.folder) {
        // Cold listings must decrypt and de-duplicate the complete directory
        // before reporting children. Whitespace keeps the response active
        // while preserving the ordered, duplicate-safe multistatus.
        const heartbeat = setInterval(() => {
          if (signal.aborted || res.writableNeedDrain) return
          beginMultiStatus()
          res.write('\n')
        }, 20_000)
        try {
          entries = await vault.children(entry)
          signal.throwIfAborted()
        } finally {
          clearInterval(heartbeat)
        }
      }
      const getProperties = await deadProperties.snapshot()
      // macOS 27 never finishes connecting a drive that answers this (WebDAVFS 3.0.0).
      const free = space && entry.folder && asksForSpace(props) && !/^WebDAVFS\//.test(h['user-agent'] ?? '') ? await space() : null
      beginMultiStatus()
      res.write(propResponse(entry, parts, props, await getProperties(entry), readOnly ? null : locks, free))
      for (const [name, child] of entries) {
        signal.throwIfAborted()
        const childPath = [...parts, name]
        const row = child
          ? propResponse(child, childPath, props, await getProperties(child), readOnly ? null : locks, free)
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

  // A program that saved to the drive may already believe the file is safe.
  function reportNotSaved(url, status) {
    const why = status === 507 ? 'your storage is full' : status === 413 ? 'the file is too large' : 'the upload failed, save it again'
    onNotSaved?.(`Not saved: ${pathParts(url).join('/')} (${why})`)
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
      const status = error.davStatus ?? (error.serverCode === 'storage_limit_exceeded' ? 507
        : error.status === 413 ? 413 : passing(error) ? 503 : 502)
      if (status >= 500) logFailure(req.method, error, status)
      if (digest && req.method === 'PUT' && (status === 413 || status >= 500)) reportNotSaved(req.url, status)
      if (status === 503) res.setHeader('Retry-After', '10')
      if (error.reason) res.setHeader('Content-Type', 'text/plain; charset=utf-8')
      res.writeHead(status, { Connection: 'close' }).end(error.reason)
    } finally {
      active--
    }
  }
}

// A dropped connection or a busy service: the client should try again later,
// not give up on the whole backup.
function passing(error) {
  return Boolean(error.uploadNetworkError || error.storageBusy) ||
    error.status === 408 || error.status === 429 || error.status >= 500
}

// Says why, in the container log too. Never a file name, an address or a key.
export function failureReporter(report = (text) => process.stderr.write(`${text}\n`), now = Date.now) {
  const seen = new Map()
  return (method, error, status) => {
    const what = { PUT: 'saving a file', GET: 'reading a file', DELETE: 'deleting', MOVE: 'renaming', PROPFIND: 'listing a folder' }[method] ?? 'a request'
    const allowed = new Set(['ECONNRESET', 'ECONNREFUSED', 'ETIMEDOUT', 'EPIPE', 'ENOTFOUND', 'EAI_AGAIN', 'UND_ERR_SOCKET', 'UND_ERR_CONNECT_TIMEOUT'])
    const code = [error.networkCode, error.cause?.code, error.code].find((value) => allowed.has(value))
      ?? (Number.isInteger(error.status) && error.status >= 100 && error.status <= 599 ? String(error.status) : 'unknown')
    const key = `${what}:${code}`
    const previous = seen.get(key)
    const time = now()
    if (previous && time - previous.time < 60_000) { previous.more++; return }
    seen.set(key, { time, more: 0 })
    report(`WebDAV: ${what} failed (answer ${status}, reason ${code}).${previous?.more ? ` (+${previous.more} more)` : ''}`)
  }
}

export async function serveWebDav({ apiBaseUrl, accessToken, rootKey, port = 0, readOnly = false, signal, onReady, onActivity, onNotSaved, onFailure, makeVault = createVault, propertyDirectory, uploadDirectory, bind, username, password, mount = false }) {
  signal.throwIfAborted()
  const settings = webDavOptions({ bind, username, password })
  const { loopback } = settings
  if (mount && (!loopback || username !== undefined)) throw new Error('A drive only connects to a bridge on this computer, with its own credentials.')
  const generated = username === undefined
  username ??= randomBytes(12).toString('hex')
  password ??= randomBytes(32).toString('base64url')
  let directory
  let credentials
  const expectedAuthorization = Buffer.from('Basic ' + Buffer.from(`${username}:${password}`).toString('base64'))
  const lifetime = new AbortController()
  const files = makeVault({ apiBaseUrl, accessToken, rootKey, signal: lifetime.signal })
  const vault = mount ? withSessionFiles(files) : files
  // A program key can't read the account's storage.
  const space = accessToken ? spaceReader({ apiBaseUrl, accessToken }) : null
  const digest = mount ? digestAuth({ username, password }) : null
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
    if (loopback && generated) {
      directory = await mkdtemp(join(tmpdir(), 'shieldfive-dav-'))
      await protectCredentialDirectory(directory)
      credentials = join(directory, 'credentials.json')
      await writeFile(credentials, JSON.stringify({ username, password }) + '\n', { mode: 0o600, flag: 'wx' })
    }
    signal.throwIfAborted()
    server.listen({ port, host: settings.bind, ipv6Only: true })
    await once(server, 'listening', { signal })
    signal.throwIfAborted()
    const { address, family, port: listeningPort } = server.address()
    const authority = `${family === 'IPv6' ? `[${address}]` : address}:${listeningPort}`
    const url = `http://${authority}/`
    handle = makeHandler({ vault, space, authority, loopback, expectedAuthorization, digest, readOnly, onActivity, onNotSaved, onFailure, deadProperties: propertyStore(rootKey, propertyDirectory), uploads: resumableUploads(rootKey, uploadDirectory) })
    signal.throwIfAborted()
    signal.addEventListener('abort', stop, { once: true })
    const closed = once(server, 'close')
    onReady({ url, credentials, ...(!loopback && generated && { generated: { username, password } }) })
    await closed
  } finally {
    signal.removeEventListener('abort', stop)
    stop()
    expectedAuthorization.fill(0)
    if (directory) await rm(directory, { recursive: true, force: true })
  }
}
