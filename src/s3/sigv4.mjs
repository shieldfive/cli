// AWS Signature Version 4, the server's half: is this request signed with our
// secret, and is its body the one that was signed? Header signatures only;
// presigned links are refused (they would let a URL carry vault access).

import { createHash, createHmac, timingSafeEqual } from 'node:crypto'
import * as zlib from 'node:zlib'

import { S3Error } from './errors.mjs'

const EMPTY = createHash('sha256').digest('hex')
const MAX_SKEW_MS = 15 * 60_000
const UNSIGNED = 'UNSIGNED-PAYLOAD'
const CHUNKED = new Set([
  'STREAMING-AWS4-HMAC-SHA256-PAYLOAD', 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER', 'STREAMING-UNSIGNED-PAYLOAD-TRAILER',
])

const hmac = (key, text, encoding) => createHmac('sha256', key).update(text).digest(encoding)
export const encode = (text) => encodeURIComponent(text).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase())
const same = (a, b) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b))

/** Check the signature. Returns what the body must turn out to be. */
export function verifyRequest(req, { path, query, accessKeyId, secretAccessKey, now = Date.now() }) {
  if (query.has('X-Amz-Signature') || query.has('Signature')) throw new S3Error(403, 'AccessDenied', 'Presigned links are not supported.')
  const header = req.headers.authorization ?? ''
  if (!header) throw new S3Error(403, 'AccessDenied', 'Sign the request with your access key.')
  const match = /^AWS4-HMAC-SHA256 +Credential=([^,\s]+), *SignedHeaders=([^,\s]+), *Signature=([0-9a-f]{64})$/.exec(header)
  if (!match) throw new S3Error(400, 'AuthorizationHeaderMalformed', 'Use Signature Version 4.')
  const [, credential, signedHeaders, signature] = match
  const scope = credential.split('/')
  const [date, region, service, end] = scope.splice(-4)
  if (!same(scope.join('/'), accessKeyId)) throw new S3Error(403, 'InvalidAccessKeyId', 'This access key ID is not the one of this program key.')
  const stamp = req.headers['x-amz-date'] ?? ''
  const time = /^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z$/.exec(stamp)
  if (!time || service !== 's3' || end !== 'aws4_request' || !stamp.startsWith(date)) {
    throw new S3Error(400, 'AuthorizationHeaderMalformed', 'Use Signature Version 4.')
  }
  if (Math.abs(Date.UTC(time[1], time[2] - 1, time[3], time[4], time[5], time[6]) - now) > MAX_SKEW_MS) {
    throw new S3Error(403, 'RequestTimeTooSkewed', 'The clock of this computer and of the program differ by more than 15 minutes.')
  }
  const signed = signedHeaders.split(';')
  const payload = req.headers['x-amz-content-sha256'] ?? EMPTY
  // Everything that decides what happens has to be under the signature.
  const required = Object.keys(req.headers).filter((name) => name === 'host' || name.startsWith('x-amz-'))
  if (!required.every((name) => signed.includes(name))) throw new S3Error(403, 'AccessDenied', 'There were headers present in the request which were not signed.')
  const canonical = [
    req.method, path.split('/').map(encode).join('/'),
    [...query].map(([name, value]) => [encode(name), encode(value)])
      .sort(([a, x], [b, y]) => a < b ? -1 : a > b ? 1 : x < y ? -1 : x > y ? 1 : 0)
      .map((pair) => pair.join('=')).join('&'),
    ...signed.map((name) => `${name}:${(req.headersDistinct[name] ?? []).join(',').trim().replace(/ +/g, ' ')}`),
    '', signedHeaders, payload,
  ].join('\n')
  const scopeText = `${date}/${region}/s3/aws4_request`
  const key = ['s3', 'aws4_request'].reduce((k, part) => hmac(k, part), hmac(hmac('AWS4' + secretAccessKey, date), region))
  const expected = hmac(key, `AWS4-HMAC-SHA256\n${stamp}\n${scopeText}\n${createHash('sha256').update(canonical).digest('hex')}`, 'hex')
  if (!same(expected, signature)) throw new S3Error(403, 'SignatureDoesNotMatch', 'The secret access key is not the one of this program key.')
  return { payload, key, stamp, scope: scopeText, signature }
}

const checksums = {
  // zlib.crc32 is missing before Node 20.15.
  ...(zlib.crc32 && { 'x-amz-checksum-crc32': () => {
    let value = 0
    return { update: (bytes) => { value = zlib.crc32(bytes, value) }, digest: () => Buffer.from(value.toString(16).padStart(8, '0'), 'hex').toString('base64') }
  } }),
  'x-amz-checksum-sha1': () => { const h = createHash('sha1'); return { update: (b) => h.update(b), digest: () => h.digest('base64') } },
  'x-amz-checksum-sha256': () => { const h = createHash('sha256'); return { update: (b) => h.update(b), digest: () => h.digest('base64') } },
}

/** The size of the object in the request, or null when the client left it out. */
export function bodySize(req, { payload }) {
  const value = CHUNKED.has(payload) ? req.headers['x-amz-decoded-content-length'] : req.headers['content-length']
  if (value === undefined) return null
  if (!/^\d{1,15}$/.test(value)) throw new S3Error(400, 'InvalidArgument', 'Bad content length.')
  return Number(value)
}

/**
 * The bytes of the object. Throws at the end when they are not what was signed
 * or what a checksum says, so nothing that reads this to the end stores them.
 * CRC32C and CRC64NVME values are not checked.
 */
export async function* readBody(req, auth) {
  const input = req.iterator({ destroyOnReturn: false })
  const expected = Object.fromEntries(Object.entries(req.headers).filter(([name]) => name in checksums))
  if (req.headers['content-md5']) expected.md5 = req.headers['content-md5']
  const trailer = req.headers['x-amz-trailer']?.trim().toLowerCase()
  const active = new Map()
  for (const name of [...Object.keys(expected), trailer]) if (name in checksums) active.set(name, checksums[name]())
  if (expected.md5) {
    const h = createHash('md5')
    active.set('md5', { update: (b) => h.update(b), digest: () => h.digest('base64') })
  }
  const whole = /^[0-9a-f]{64}$/.test(auth.payload) ? createHash('sha256') : null
  if (!whole && auth.payload !== UNSIGNED && !CHUNKED.has(auth.payload)) throw new S3Error(400, 'InvalidArgument', 'Unsupported x-amz-content-sha256.')
  for await (const bytes of CHUNKED.has(auth.payload) ? chunks(input, auth, expected) : input) {
    whole?.update(bytes)
    for (const sum of active.values()) sum.update(bytes)
    yield bytes
  }
  if (whole && whole.digest('hex') !== auth.payload) throw new S3Error(400, 'XAmzContentSHA256Mismatch', 'The body is not the one that was signed.')
  for (const [name, sum] of active) {
    if (expected[name] !== undefined && sum.digest() !== expected[name]) throw new S3Error(400, 'BadDigest', 'The body does not match its checksum.')
  }
}

// aws-chunked: `<hex size>[;chunk-signature=<sig>]\r\n<bytes>\r\n`, a chunk of
// size 0 last, then optional `name:value` trailers.
async function* chunks(input, auth, expected) {
  const iterator = input[Symbol.asyncIterator]()
  let buffer = Buffer.alloc(0)
  const malformed = () => new S3Error(400, 'IncompleteBody', 'The chunked body is malformed.')
  const more = async () => {
    const { value, done } = await iterator.next()
    if (done) return false
    buffer = buffer.length ? Buffer.concat([buffer, value]) : value
    return true
  }
  const line = async () => {
    for (;;) {
      const end = buffer.indexOf('\r\n')
      if (end >= 0) {
        const text = buffer.toString('latin1', 0, end)
        buffer = buffer.subarray(end + 2)
        return text
      }
      if (buffer.length > 8192 || !await more()) return null
    }
  }
  const isSigned = auth.payload.startsWith('STREAMING-AWS4')
  let previous = auth.signature
  for (;;) {
    const match = /^([0-9a-f]{1,8})(?:;chunk-signature=([0-9a-f]{64}))?$/i.exec(await line() ?? '')
    if (!match || (isSigned && !match[2])) throw malformed()
    let left = Number.parseInt(match[1], 16)
    const last = left === 0
    const hash = createHash('sha256')
    while (left) {
      if (!buffer.length && !await more()) throw malformed()
      const bytes = buffer.subarray(0, left)
      buffer = buffer.subarray(bytes.length)
      left -= bytes.length
      hash.update(bytes)
      yield bytes
    }
    if (isSigned) {
      const wanted = hmac(auth.key, ['AWS4-HMAC-SHA256-PAYLOAD', auth.stamp, auth.scope, previous, EMPTY, hash.digest('hex')].join('\n'), 'hex')
      if (!same(wanted, match[2])) throw new S3Error(403, 'SignatureDoesNotMatch', 'A part of the body is not the one that was signed.')
      previous = wanted
    }
    if (last) break
    if (await line() !== '') throw malformed()
  }
  for (let text; (text = await line());) {
    const at = text.indexOf(':')
    const name = text.slice(0, at).trim().toLowerCase()
    if (at > 0 && name in checksums) expected[name] = text.slice(at + 1).trim()
  }
}
