// `sf serve s3`: an S3 endpoint on this computer for one program key.
//
// Programs talk plain S3 to it. It encrypts and decrypts here, and ShieldFive
// only ever sees ciphertext. One bucket holds what the key opens: the folder
// itself for a key to one folder, otherwise the key's folders side by side.
//
// What S3 has and a vault does not is kept in small encrypted files next to the
// CLI's other state: MD5, content type and x-amz-meta-* (rclone keeps the
// modification time there). Without them everything still opens; a sync tool
// may compare or copy a file once more.

import { once } from 'node:events'
import { createHash, hkdfSync } from 'node:crypto'
import { createServer } from 'node:http'
import { join } from 'node:path'
import { SaxesParser } from 'saxes'

import { shieldfiveHome } from '../agent/paths.mjs'
import { isLoopbackAddress, webDavOptions } from '../webdav/options.mjs'
import { propertyStore, xml } from '../webdav/properties.mjs'
import { validName } from '../webdav/vault.mjs'
import { MAX_FILE_BYTES } from '../program/vault.mjs'
import { S3Error, describe } from './errors.mjs'
import { createUploads } from './parts.mjs'
import { bodySize, encode, readBody, verifyRequest } from './sigv4.mjs'

export const BUCKET = 'shieldfive'
const NS = 'xmlns="http://s3.amazonaws.com/doc/2006-03-01/"'
const HEADER = '<?xml version="1.0" encoding="UTF-8"?>\n'
const MAX_KEYS = 1000
const MAX_XML = 2 * 1024 * 1024
const MAX_REQUESTS = 64
const MAX_META = 8 * 1024
// Query parameters that name an operation this server does not have.
const UNSUPPORTED = ['acl', 'accelerate', 'analytics', 'attributes', 'cors', 'encryption', 'inventory', 'legal-hold', 'lifecycle', 'logging',
  'metrics', 'notification', 'object-lock', 'ownershipControls', 'policy', 'policyStatus', 'publicAccessBlock', 'replication',
  'requestPayment', 'restore', 'retention', 'select', 'tagging', 'torrent', 'versionId', 'versions', 'website']
const STORED = { 'content-type': 'type', 'cache-control': 'cache', 'content-disposition': 'disposition', 'content-encoding': 'encoding', 'content-language': 'language', expires: 'expires' }

/** The S3 key pair of a program key: the same every time, so a config keeps working. */
export function s3Credentials(credential) {
  const derive = (use, bytes) => Buffer.from(hkdfSync('sha256', credential.secret, credential.grantId, `shieldfive/v1/program-key/s3-${use}`, bytes))
  return {
    accessKeyId: 'SF' + derive('id', 9).toString('hex').toUpperCase(),
    secretAccessKey: derive('secret', 30).toString('base64url'),
  }
}

const iso = (ms) => new Date(Number.isFinite(ms) ? ms : 0).toISOString()
const tag = (name, value) => `<${name}>${xml(value)}</${name}>`
const byBytes = (a, b) => a === b ? 0 : Buffer.compare(Buffer.from(a), Buffer.from(b))

function keyParts(key) {
  const folder = key.endsWith('/')
  const parts = (folder ? key.slice(0, -1) : key).split('/')
  if (parts.length > 64 || !parts.every(validName)) {
    throw new S3Error(400, 'InvalidArgument', 'ShieldFive cannot store this name. Parts of a key cannot be empty, "." or "..", or hold a backslash or control characters.')
  }
  return { parts, folder }
}

async function readXml(req, auth, fields) {
  const chunks = []
  let size = 0
  for await (const chunk of readBody(req, auth)) {
    size += chunk.length
    if (size > MAX_XML) throw new S3Error(413, 'EntityTooLarge')
    chunks.push(chunk)
  }
  const items = []
  const path = []
  const parser = new SaxesParser()
  parser.on('doctype', () => { throw new Error('doctype') })
  parser.on('opentag', ({ name }) => {
    path.push(name)
    if (path.length === 2) items.push({ element: name })
  })
  const text = (value) => {
    const name = path.at(-1)
    if (path.length === 2) items.at(-1).text = (items.at(-1).text ?? '') + value
    else if (path.length === 3 && fields.includes(name)) items.at(-1)[name] = (items.at(-1)[name] ?? '') + value
  }
  parser.on('text', text)
  parser.on('cdata', text)
  parser.on('closetag', () => path.pop())
  try {
    parser.write(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks))).close()
  } catch {
    throw new S3Error(400, 'MalformedXML', 'The XML is not valid.')
  }
  return items
}

export function createS3Handler({ vault, credentials, stateDirectory, onActivity }) {
  const uploads = createUploads()
  const stores = new WeakMap()
  const locks = new Map()
  let active = 0

  // Each file's details are sealed under its folder's key, so a later key to the
  // same folder can still read them.
  const storeOf = (entry) => {
    const { key } = entry.parent
    if (!key) return null
    if (!stores.has(key)) stores.set(key, propertyStore(key, stateDirectory))
    return stores.get(key)
  }
  const detailsOf = async (entry) => Object.fromEntries(await storeOf(entry)?.get(entry).catch(() => []) ?? [])
  const saveDetails = (entry, details) => storeOf(entry)?.set(entry, new Map(Object.entries(details))).catch(() => {})
  const forgetDetails = (entry) => storeOf(entry)?.remove(entry).catch(() => {})
  // Shaped like a multipart ETag, which clients do not take for an MD5.
  const etagOf = (entry, details) => `"${details.etag ?? entry.id.replaceAll('-', '') + '-1'}"`

  /** One change at a time for each key. */
  async function exclusive(key, work) {
    const before = locks.get(key) ?? Promise.resolve()
    const current = before.then(work)
    const settled = current.catch(() => {})
    locks.set(key, settled)
    try {
      return await current
    } finally {
      if (locks.get(key) === settled) locks.delete(key)
    }
  }

  function foldersAt(root, parts) {
    let level = [root]
    for (const part of parts) level = level.flatMap((folder) => folder.folders.get(part) ?? [])
    return level
  }
  /** The file under a key, and any it replaced whose move to the Bin failed. */
  const filesAt = (root, parts) => foldersAt(root, parts.slice(0, -1))
    .flatMap((folder) => folder.files.get(parts.at(-1)) ?? []).sort((a, b) => b.mtime - a.mtime || (a.id < b.id ? 1 : -1))
  const binAll = (files) => Promise.all(files.map(async (file) => {
    await vault.trash(file)
    await forgetDetails(file)
  }))
  async function ensureFolder(parts) {
    let folder = vault.root
    for (let depth = 1; depth <= parts.length; depth++) {
      const path = parts.slice(0, depth)
      folder = foldersAt(vault.root, path)[0] ?? await exclusive(`folder ${JSON.stringify(path)}`, async () =>
        foldersAt(vault.root, path)[0] ?? vault.mkdir(folder, path.at(-1)))
    }
    return folder
  }

  // Every key below a folder, sorted as S3 sorts. Kept for the next page, until
  // something changes.
  let listed
  function keysBelow(root, base) {
    const prefix = base.map((part) => part + '/').join('')
    if (listed?.root === root && listed.prefix === prefix && listed.version === vault.version) return listed.keys
    const keys = []
    const walk = (folder, path) => {
      for (const [name, [entry]] of folder.files) keys.push({ key: path + name, entry })
      for (const [name, [child]] of folder.folders) {
        // Only an empty folder shows as an object of its own.
        if (!child.files.size && !child.folders.size) keys.push({ key: path + name + '/', entry: child })
        else walk(child, path + name + '/')
      }
    }
    for (const folder of foldersAt(root, base)) walk(folder, prefix)
    keys.sort((a, b) => byBytes(a.key, b.key) || b.entry.mtime - a.entry.mtime)
    const unique = keys.filter(({ key }, i) => key !== keys[i - 1]?.key)
    listed = { root, prefix, keys: unique, version: vault.version }
    return unique
  }
  function oneLevel(root, base) {
    const prefix = base.map((part) => part + '/').join('')
    const found = new Map()
    for (const folder of foldersAt(root, base)) {
      for (const [name, [entry]] of folder.files) {
        const old = found.get(prefix + name)
        if (!old || old.entry.mtime < entry.mtime) found.set(prefix + name, { key: prefix + name, entry })
      }
      for (const name of folder.folders.keys()) found.set(prefix + name + '/', { key: prefix + name + '/', group: true })
    }
    return [...found.values()].sort((a, b) => byBytes(a.key, b.key))
  }

  async function list(res, query) {
    const v2 = query.get('list-type') === '2'
    const prefix = query.get('prefix') ?? ''
    const delimiter = query.get('delimiter') ?? ''
    const url = query.get('encoding-type') === 'url'
    const max = query.get('max-keys') ?? String(MAX_KEYS)
    if (!/^\d+$/.test(max)) throw new S3Error(400, 'InvalidArgument', 'Bad max-keys.')
    const limit = Math.min(Number(max), MAX_KEYS)
    const token = query.get('continuation-token')
    const after = v2 ? (token ? Buffer.from(token, 'base64url').toString() : query.get('start-after') ?? '') : query.get('marker') ?? ''
    const { root } = await vault.refresh()
    // Only the folder that the prefix names has to be looked at.
    const base = prefix.split('/').slice(0, -1)
    const all = delimiter === '/' ? oneLevel(root, base) : keysBelow(root, base)
    const contents = []
    const groups = []
    let last = ''
    let more = false
    let group
    for (const item of all) {
      if (!item.key.startsWith(prefix)) continue
      let name = item.key
      const at = item.group || !delimiter ? -1 : name.indexOf(delimiter, prefix.length)
      if (at >= 0) name = name.slice(0, at + delimiter.length)
      const grouped = item.group || at >= 0
      if (after && byBytes(name, after) <= 0) continue
      if (grouped && name === group) continue
      if (contents.length + groups.length >= limit) {
        more = limit > 0
        break
      }
      if (grouped) groups.push(group = name)
      else contents.push(item)
      last = name
    }
    const text = (value) => xml(url ? encode(value).replaceAll('%2F', '/') : value)
    const rows = await Promise.all(contents.map(async ({ key, entry }) => {
      const details = entry.folder ? {} : await detailsOf(entry)
      return `<Contents><Key>${text(key)}</Key>${tag('LastModified', iso(entry.mtime))}${tag('ETag', entry.folder ? `"${EMPTY_MD5}"` : etagOf(entry, details))}` +
        `${tag('Size', entry.size ?? 0)}${tag('StorageClass', 'STANDARD')}</Contents>`
    }))
    send(res, 200, `<ListBucketResult ${NS}>${tag('Name', BUCKET)}<Prefix>${text(prefix)}</Prefix>${tag('MaxKeys', limit)}` +
      `${delimiter && `<Delimiter>${text(delimiter)}</Delimiter>`}${url ? tag('EncodingType', 'url') : ''}${tag('IsTruncated', more)}` +
      (v2 ? tag('KeyCount', rows.length + groups.length) + (token ? tag('ContinuationToken', token) : '') +
          (more ? tag('NextContinuationToken', Buffer.from(last).toString('base64url')) : '')
        : `<Marker>${text(after)}</Marker>${more ? `<NextMarker>${text(last)}</NextMarker>` : ''}`) +
      rows.join('') + groups.map((name) => `<CommonPrefixes><Prefix>${text(name)}</Prefix></CommonPrefixes>`).join('') + '</ListBucketResult>')
  }

  function send(res, status, body, headers = {}) {
    if (body === undefined) return res.writeHead(status, headers).end()
    const bytes = Buffer.from(HEADER + body)
    res.writeHead(status, { 'Content-Type': 'application/xml', 'Content-Length': bytes.length, ...headers }).end(bytes)
  }

  async function find(key) {
    const { parts, folder } = keyParts(key)
    const { root } = await vault.refresh()
    const [entry] = (folder ? foldersAt : filesAt)(root, parts)
    if (!entry) throw new S3Error(404, 'NoSuchKey', 'There is no such file.')
    return entry
  }

  function conditions(headers, etag, mtime, prefix = '') {
    const tags = (name) => headers[prefix + name]?.split(',').map((value) => value.trim().replace(/^W\//, ''))
    const matches = (list) => list.some((value) => value === '*' || value.replaceAll('"', '') === etag.replaceAll('"', ''))
    const seconds = Math.floor(mtime / 1000) * 1000
    const match = tags('if-match')
    if (match ? !matches(match) : seconds > Date.parse(headers[prefix + 'if-unmodified-since'])) throw new S3Error(412, 'PreconditionFailed')
    const none = tags('if-none-match')
    return none ? matches(none) : seconds <= Date.parse(headers[prefix + 'if-modified-since'])
  }

  async function read(req, res, key, query, signal) {
    const entry = await find(key)
    const details = entry.folder ? { etag: EMPTY_MD5 } : await detailsOf(entry)
    const etag = etagOf(entry, details)
    const headers = { ETag: etag, 'Last-Modified': new Date(entry.mtime).toUTCString(), 'Accept-Ranges': 'bytes' }
    if (conditions(req.headers, etag, entry.mtime)) return res.writeHead(304, headers).end()
    if (!Number.isSafeInteger(entry.size)) throw new S3Error(501, 'NotImplemented', 'This file has an old format without a recorded size.')
    headers['Content-Type'] = details.type ?? 'application/octet-stream'
    for (const [name, field] of Object.entries(STORED)) if (field !== 'type' && details[field]) headers[name] = details[field]
    for (const [name, value] of Object.entries(details.meta ?? {})) headers[`x-amz-meta-${name}`] = value
    for (const name of Object.keys(STORED)) if (query.has(`response-${name}`)) headers[name] = query.get(`response-${name}`)
    let start = 0
    let end = entry.size - 1
    let status = 200
    const range = /^bytes=(\d*)-(\d*)$/.exec(req.headers.range ?? '')
    const current = !req.headers['if-range'] || req.headers['if-range'] === etag
    if (range && (range[1] || range[2]) && current) {
      if (range[1]) {
        start = Number(range[1])
        if (range[2]) end = Math.min(end, Number(range[2]))
      } else start = Math.max(0, entry.size - Number(range[2]))
      if (start >= entry.size || end < start) {
        res.setHeader('Content-Range', `bytes */${entry.size}`)
        throw new S3Error(416, 'InvalidRange', 'The range is outside the file.')
      }
      status = 206
      headers['Content-Range'] = `bytes ${start}-${end}/${entry.size}`
    }
    headers['Content-Length'] = end - start + 1
    if (req.method === 'HEAD' || !entry.size) return res.writeHead(status, headers).end()
    const body = await vault.open(entry, signal)
    try {
      for await (const bytes of body.read(start, end)) {
        if (!res.headersSent) res.writeHead(status, headers)
        if (!res.write(bytes)) await once(res, 'drain', { signal })
      }
      res.end()
    } finally {
      body.close()
    }
  }

  function detailsFrom(headers) {
    const details = { meta: {} }
    let size = 0
    for (const [name, value] of Object.entries(headers)) {
      if (name in STORED) details[STORED[name]] = value
      if (name.startsWith('x-amz-meta-')) details.meta[name.slice(11)] = value
      if (name in STORED || name.startsWith('x-amz-meta-')) size += name.length + value.length
    }
    if (size > MAX_META) throw new S3Error(400, 'MetadataTooLarge', 'The metadata is too large.')
    // aws-chunked is about the request, not the file.
    details.encoding = details.encoding?.split(',').map((v) => v.trim()).filter((v) => v !== 'aws-chunked').join(',') || undefined
    return details
  }

  /** Store a file under a key: the new one first, then the old one to the Bin. */
  async function write(key, source, size, details, signal, headers = {}) {
    const { parts } = keyParts(key)
    return exclusive(key, async () => {
      const { root } = await vault.refresh()
      const all = filesAt(root, parts)
      const [old] = all
      if (headers['if-none-match'] === '*' && old) throw new S3Error(412, 'PreconditionFailed', 'There is a file with this name.')
      if (headers['if-match']) {
        if (!old) throw new S3Error(404, 'NoSuchKey', 'There is no such file.')
        conditions({ 'if-match': headers['if-match'] }, etagOf(old, await detailsOf(old)), old.mtime)
      }
      const folder = await ensureFolder(parts.slice(0, -1))
      const entry = await vault.put(folder, parts.at(-1), source, size, signal)
      if (typeof details === 'function') details = details()
      await saveDetails(entry, details)
      await binAll(all)
      return { entry, etag: etagOf(entry, details) }
    })
  }

  function checkSize(size) {
    if (size === null) throw new S3Error(411, 'MissingContentLength', 'Send the size of the file.')
    if (size > MAX_FILE_BYTES) throw new S3Error(413, 'EntityTooLarge', 'ShieldFive takes files up to 5 GB from a program key.')
  }

  async function put(req, res, auth, key, signal) {
    const size = bodySize(req, auth)
    checkSize(size)
    const details = detailsFrom(req.headers)
    if (key.endsWith('/')) {
      if (size) throw new S3Error(400, 'InvalidArgument', 'A key that ends in "/" is a folder and has no content.')
      await vault.refresh()
      await ensureFolder(keyParts(key).parts)
      return send(res, 200, undefined, { ETag: `"${EMPTY_MD5}"` })
    }
    const md5 = createHash('md5')
    async function* source() {
      for await (const chunk of readBody(req, auth)) {
        md5.update(chunk)
        yield chunk
      }
    }
    if (req.headers.expect?.toLowerCase() === '100-continue') res.writeContinue()
    const { etag } = await write(key, source(), size, () => ({ ...details, etag: md5.digest('hex') }), signal, req.headers)
    send(res, 200, undefined, { ETag: etag })
  }

  async function copy(req, res, key, signal) {
    const [path, rest] = req.headers['x-amz-copy-source'].split('?')
    if (rest) throw new S3Error(501, 'NotImplemented', 'There are no object versions.')
    let source
    try {
      source = decodeURIComponent(path).replace(/^\//, '')
    } catch {
      throw new S3Error(400, 'InvalidArgument', 'Bad copy source.')
    }
    if (!source.startsWith(BUCKET + '/')) throw new S3Error(404, 'NoSuchBucket', 'There is no such bucket.')
    const from = source.slice(BUCKET.length + 1)
    const entry = await find(from)
    if (entry.folder) throw new S3Error(400, 'InvalidArgument', 'A folder cannot be copied.')
    const old = await detailsOf(entry)
    if (conditions(req.headers, etagOf(entry, old), entry.mtime, 'x-amz-copy-source-')) throw new S3Error(412, 'PreconditionFailed')
    const replace = req.headers['x-amz-metadata-directive']?.toUpperCase() === 'REPLACE'
    const details = { ...(replace ? detailsFrom(req.headers) : old), etag: old.etag }
    const result = (etag) => `<CopyObjectResult ${NS}>${tag('LastModified', iso(Date.now()))}${tag('ETag', etag)}</CopyObjectResult>`
    if (from === key) {
      if (!vault.writable) throw new S3Error(403, 'AccessDenied', 'This program key can only read.')
      if (!replace) throw new S3Error(400, 'InvalidRequest', 'The copy would change nothing.')
      // Only the metadata changes. rclone sets a modification time this way.
      await exclusive(key, () => saveDetails(entry, details))
      return send(res, 200, result(etagOf(entry, details)))
    }
    checkSize(entry.size)
    await slowly(res, async () => {
      const body = await vault.open(entry, signal)
      try {
        const { etag } = await write(key, entry.size ? body.read(0, entry.size - 1) : [], entry.size, details, signal)
        return result(etag)
      } finally {
        body.close()
      }
    })
  }

  async function removeKey(key) {
    const { parts, folder } = keyParts(key)
    await exclusive(key, async () => {
      const { root } = await vault.refresh()
      // Deleting "a/" removes a folder only when it is empty, as in S3.
      // S3 answers the same when there was nothing. A read-only key must not.
      if (!vault.writable) throw new S3Error(403, 'AccessDenied', 'This program key can only read.')
      if (!folder) return binAll(filesAt(root, parts))
      const empty = foldersAt(root, parts).find((found) => !found.files.size && !found.folders.size && !found.top)
      if (empty) await vault.trash(empty)
    })
  }

  async function removeMany(req, res, auth) {
    const items = await readXml(req, auth, ['Key', 'VersionId'])
    const objects = items.filter(({ element }) => element === 'Object')
    const quiet = items.some(({ element, text }) => element === 'Quiet' && text?.trim() === 'true')
    if (!objects.length || objects.length > MAX_KEYS || objects.some(({ Key }) => !Key)) throw new S3Error(400, 'MalformedXML', 'Name 1 to 1000 keys.')
    const rows = await Promise.all(objects.map(async ({ Key }) => {
      try {
        await removeKey(Key)
        return quiet ? '' : `<Deleted>${tag('Key', Key)}</Deleted>`
      } catch (error) {
        const { code, message } = describe(error)
        return `<Error>${tag('Key', Key)}${tag('Code', code)}${tag('Message', message)}</Error>`
      }
    }))
    send(res, 200, `<DeleteResult ${NS}>${rows.join('')}</DeleteResult>`)
  }

  // Work that can take minutes while the client hears nothing. S3 answers 200
  // early here too, sends spaces, and puts an error in the body.
  async function slowly(res, work) {
    const wait = setInterval(() => {
      if (!res.headersSent) {
        res.writeHead(200, { 'Content-Type': 'application/xml' })
        res.write(HEADER)
      } else if (!res.writableNeedDrain) res.write(' ')
    }, 10_000)
    let answer
    try {
      answer = await work()
    } catch (error) {
      if (!res.headersSent) throw error
      answer = errorXml(describe(error))
    } finally {
      clearInterval(wait)
    }
    if (res.headersSent) res.end(answer)
    else send(res, 200, answer)
  }

  async function complete(req, res, auth, key, upload, signal) {
    const wanted = (await readXml(req, auth, ['PartNumber', 'ETag'])).filter(({ element }) => element === 'Part')
    const parts = wanted.map(({ PartNumber, ETag }, i) => {
      const number = Number(PartNumber)
      const part = upload.parts.get(number)
      if (!part || part.etag !== ETag?.trim().replaceAll('"', '')) throw new S3Error(400, 'InvalidPart', `Part ${number} was not uploaded, or changed since.`)
      if (i && number <= Number(wanted[i - 1].PartNumber)) throw new S3Error(400, 'InvalidPartOrder', 'Name the parts in order.')
      return part
    })
    if (!parts.length) throw new S3Error(400, 'MalformedXML', 'Name the parts.')
    const size = parts.reduce((sum, part) => sum + part.size, 0)
    checkSize(size)
    if (upload.busy) throw new S3Error(409, 'OperationAborted', 'This upload is already being completed.')
    upload.busy = true
    // The file is encrypted and stored now.
    await slowly(res, async () => {
      const etag = createHash('md5').update(Buffer.concat(parts.map((part) => Buffer.from(part.etag, 'hex')))).digest('hex') + '-' + parts.length
      await write(key, () => uploads.read(parts), size, { ...upload.details, etag }, signal, req.headers)
      await uploads.drop(upload)
      return `<CompleteMultipartUploadResult ${NS}>${tag('Bucket', BUCKET)}${tag('Key', key)}${tag('ETag', `"${etag}"`)}</CompleteMultipartUploadResult>`
    }).finally(() => { upload.busy = false })
  }

  const errorXml = ({ code, message }) => `<Error>${tag('Code', code)}${tag('Message', message)}</Error>`

  async function handle(req, res, signal) {
    const at = req.url.indexOf('?')
    let path
    let query
    try {
      path = decodeURIComponent(at < 0 ? req.url : req.url.slice(0, at))
      query = new Map(at < 0 ? [] : req.url.slice(at + 1).split('&').filter(Boolean).map((pair) => {
        const [name, ...value] = pair.split('=')
        return [decodeURIComponent(name), decodeURIComponent(value.join('='))]
      }))
    } catch {
      throw new S3Error(400, 'InvalidURI', 'The address is not valid.')
    }
    const auth = verifyRequest(req, { path, query, ...credentials })
    onActivity?.()
    await vault.live()
    const { method } = req
    if (path === '/') {
      if (method !== 'GET') throw new S3Error(405, 'MethodNotAllowed')
      return send(res, 200, `<ListAllMyBucketsResult ${NS}><Owner><ID>shieldfive</ID></Owner><Buckets><Bucket>${tag('Name', BUCKET)}${tag('CreationDate', iso(0))}</Bucket></Buckets></ListAllMyBucketsResult>`)
    }
    const [, bucket, key] = /^\/([^/]+)(?:\/(.*))?$/s.exec(path) ?? []
    if (bucket !== BUCKET) {
      if (method === 'PUT') throw new S3Error(403, 'AccessDenied', `There is one bucket, "${BUCKET}".`)
      throw new S3Error(404, 'NoSuchBucket', `There is one bucket, "${BUCKET}".`)
    }
    if (UNSUPPORTED.some((name) => query.has(name))) throw new S3Error(501, 'NotImplemented', 'ShieldFive has no such setting.')
    if (!key) {
      if (method === 'HEAD') return send(res, 200, undefined, { 'x-amz-bucket-region': 'us-east-1' })
      if (method === 'PUT') return send(res, 200, undefined, { Location: '/' + BUCKET })
      if (method === 'POST' && query.has('delete')) return removeMany(req, res, auth)
      if (method === 'DELETE') throw new S3Error(409, 'BucketNotEmpty', 'The bucket stands for the vault and cannot be removed.')
      if (method !== 'GET') throw new S3Error(501, 'NotImplemented')
      if (query.has('location')) return send(res, 200, `<LocationConstraint ${NS}/>`)
      if (query.has('versioning')) return send(res, 200, `<VersioningConfiguration ${NS}/>`)
      if (query.has('uploads')) {
        return send(res, 200, `<ListMultipartUploadsResult ${NS}>${tag('Bucket', BUCKET)}${tag('IsTruncated', false)}${uploads.list()
          .filter(({ objectKey }) => objectKey.startsWith(query.get('prefix') ?? ''))
          .map((u) => `<Upload>${tag('Key', u.objectKey)}${tag('UploadId', u.id)}${tag('Initiated', iso(u.started))}</Upload>`).join('')}</ListMultipartUploadsResult>`)
      }
      return list(res, query)
    }
    const upload = query.has('uploadId') ? uploads.get(query.get('uploadId'), key) : null
    if (method === 'GET' || method === 'HEAD') {
      if (!upload) return read(req, res, key, query, signal)
      return send(res, 200, `<ListPartsResult ${NS}>${tag('Bucket', BUCKET)}${tag('Key', key)}${tag('UploadId', upload.id)}${tag('IsTruncated', false)}${
        [...upload.parts].sort(([a], [b]) => a - b)
          .map(([number, part]) => `<Part>${tag('PartNumber', number)}${tag('LastModified', iso(part.at))}${tag('ETag', `"${part.etag}"`)}${tag('Size', part.size)}</Part>`).join('')
      }</ListPartsResult>`)
    }
    if (!vault.writable) throw new S3Error(403, 'AccessDenied', 'This program key can only read.')
    if (method === 'DELETE') {
      await (upload ? uploads.drop(upload) : removeKey(key))
      return send(res, 204)
    }
    if (method === 'POST' && query.has('uploads')) {
      if (keyParts(key).folder) throw new S3Error(400, 'InvalidArgument', 'A key that ends in "/" is a folder.')
      const { id } = await uploads.create(key, detailsFrom(req.headers))
      return send(res, 200, `<InitiateMultipartUploadResult ${NS}>${tag('Bucket', BUCKET)}${tag('Key', key)}${tag('UploadId', id)}</InitiateMultipartUploadResult>`)
    }
    if (method === 'POST' && upload) return complete(req, res, auth, key, upload, signal)
    if (method === 'PUT' && upload) {
      const number = Number(query.get('partNumber'))
      if (!Number.isInteger(number) || number < 1 || number > 10_000) throw new S3Error(400, 'InvalidArgument', 'Part numbers go from 1 to 10000.')
      if (req.headers['x-amz-copy-source']) throw new S3Error(501, 'NotImplemented', 'Parts cannot be copied from another file.')
      checkSize(bodySize(req, auth))
      if (req.headers.expect?.toLowerCase() === '100-continue') res.writeContinue()
      const part = await uploads.addPart(upload, number, readBody(req, auth))
      return send(res, 200, undefined, { ETag: `"${part.etag}"` })
    }
    if (method === 'PUT') return req.headers['x-amz-copy-source'] ? copy(req, res, key, signal) : put(req, res, auth, key, signal)
    throw new S3Error(405, 'MethodNotAllowed')
  }

  return {
    close: uploads.close,
    async listener(req, res) {
      const controller = new AbortController()
      res.once('close', () => controller.abort())
      res.setHeader('Cache-Control', 'no-store')
      res.setHeader('X-Content-Type-Options', 'nosniff')
      if (active >= MAX_REQUESTS) return res.writeHead(503, { Connection: 'close', 'Retry-After': '1' }).end()
      active++
      try {
        await handle(req, res, controller.signal)
      } catch (error) {
        if (res.headersSent || res.destroyed) return res.destroy()
        const answer = describe(error)
        if (answer.status === 503) res.setHeader('Retry-After', '5')
        // An unread body would be taken for the next request.
        if (!req.complete) res.setHeader('Connection', 'close')
        if (req.method === 'HEAD' || answer.status === 304) res.writeHead(answer.status).end()
        else send(res, answer.status, errorXml(answer))
      } finally {
        active--
      }
    },
  }
}

const EMPTY_MD5 = createHash('md5').digest('hex')

export async function serveS3({ vault, credentials, port = 0, bind, signal, onReady, onActivity, stateDirectory = join(shieldfiveHome(), 's3-details') }) {
  const { bind: host } = webDavOptions({ bind })
  const handler = createS3Handler({ vault, credentials, stateDirectory, onActivity })
  const local = isLoopbackAddress(host)
  const dispatch = (req, res) => {
    if (local && !isLoopbackAddress(req.socket.remoteAddress)) return req.destroy()
    void handler.listener(req, res)
  }
  const server = createServer({ headersTimeout: 15_000, requestTimeout: 0 }, dispatch)
  server.on('checkContinue', dispatch)
  server.setTimeout(300_000, (socket) => socket.destroy())
  const stop = () => {
    server.close()
    server.closeAllConnections()
  }
  try {
    server.listen({ port, host, ipv6Only: true })
    await once(server, 'listening', { signal })
    signal.addEventListener('abort', stop, { once: true })
    const closed = once(server, 'close')
    const { address, family, port: listening } = server.address()
    onReady({ endpoint: `http://${family === 'IPv6' ? `[${address}]` : address}:${listening}`, bucket: BUCKET, ...credentials })
    await closed
  } finally {
    signal.removeEventListener('abort', stop)
    stop()
    await handler.close()
  }
}
