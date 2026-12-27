import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'
import { mkdtemp, open, rm, unlink } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { parseHeader, verifyHeaderMac } from '@shieldfive/crypto'
import { decapsulateFromHeader } from '@shieldfive/crypto/pq-hybrid-v1'

import { uuidToBytes } from '../uploadCrypto.mjs'

// The public crypto entry points currently expose whole-file and sequential
// decryption. Use the same package's chunk implementations for random access.
const cryptoEntry = import.meta.resolve('@shieldfive/crypto')
const aes = await import(new URL('suites/aes-gcm-v1/index.js', cryptoEntry))
const pq = await import(new URL('suites/pq-hybrid-v1/index.js', cryptoEntry))

export class DavError extends Error {
  constructor(status, reason) {
    super(reason ?? `WebDAV request failed (${status})`)
    this.davStatus = status
    this.reason = reason
  }
}

export async function* rechunk(source, chunkSize) {
  let chunk = Buffer.allocUnsafe(chunkSize)
  let used = 0
  for await (const input of source) {
    for (let offset = 0; offset < input.length;) {
      const count = Math.min(input.length - offset, chunkSize - used)
      chunk.set(input.subarray(offset, offset + count), used)
      offset += count
      used += count
      if (used === chunkSize) {
        yield chunk
        chunk = Buffer.allocUnsafe(chunkSize)
        used = 0
      }
    }
  }
  if (used) yield chunk.subarray(0, used)
}

const SPOOL_CHUNK = 1024 * 1024

function spoolNonce(index) {
  const nonce = Buffer.alloc(12)
  nonce.writeBigUInt64BE(BigInt(index), 4)
  return nonce
}

export async function spoolBody(source, signal, maxSize) {
  const directory = await mkdtemp(join(tmpdir(), 'shieldfive-dav-body-'))
  const key = randomBytes(32)
  let handle
  const close = async () => {
    key.fill(0)
    try {
      await handle?.close()
    } finally {
      await rm(directory, { recursive: true, force: true })
    }
  }
  let size = 0
  try {
    const path = join(directory, 'body')
    handle = await open(path, 'wx+', 0o600)
    if (process.platform !== 'win32') await unlink(path)
    let index = 0
    for await (const chunk of rechunk(source, SPOOL_CHUNK)) {
      signal.throwIfAborted()
      size += chunk.length
      if (size > maxSize) throw new DavError(413)
      const cipher = createCipheriv('aes-256-gcm', key, spoolNonce(index++))
      const sealed = Buffer.concat([cipher.update(chunk), cipher.final(), cipher.getAuthTag()])
      for (let offset = 0; offset < sealed.length;) {
        const { bytesWritten } = await handle.write(sealed, offset, sealed.length - offset)
        if (!bytesWritten) throw new Error('Encrypted spool write stalled')
        offset += bytesWritten
      }
    }
  } catch (error) {
    await close()
    throw error
  }
  async function* read() {
    let position = 0
    for (let offset = 0, index = 0; offset < size; offset += SPOOL_CHUNK, index++) {
      signal.throwIfAborted()
      const length = Math.min(SPOOL_CHUNK, size - offset)
      const sealed = Buffer.allocUnsafe(length + 16)
      for (let done = 0; done < sealed.length;) {
        const { bytesRead } = await handle.read(sealed, done, sealed.length - done, position)
        if (!bytesRead) throw new Error('Encrypted spool truncated')
        position += bytesRead
        done += bytesRead
      }
      const cipher = createDecipheriv('aes-256-gcm', key, spoolNonce(index))
      cipher.setAuthTag(sealed.subarray(length))
      const plain = cipher.update(sealed.subarray(0, length))
      cipher.final()
      yield plain
    }
  }
  return { size, read, close }
}

const FRAME_OVERHEAD = 20 // four-byte frame length plus 16-byte AEAD tag
const MAX_CIPHER_CHUNK = 16 * 1024 * 1024
const HEADER_PROBE = 1741

export async function openBody({ readRange, cacheVerifiedRange = () => {}, cipherSize, size, id, key, getSecret, combined = false }) {
  const header = await readRange(0, Math.min(cipherSize, HEADER_PROBE) - 1)
  const parsed = parseHeader(header)
  const { suite, fileId, chunkSize, totalChunks, plaintextSize, headerLength, suitePayload } = parsed
  const codec = suite === 3 ? pq : suite === 1 ? aes : null
  if (!codec) throw new DavError(501)
  if (chunkSize > MAX_CIPHER_CHUNK || size !== plaintextSize ||
    cipherSize !== headerLength + size + FRAME_OVERHEAD * totalChunks) throw new DavError(502)
  if (id?.[14] === '7' && !Buffer.from(fileId).equals(uuidToBytes(id))) throw new DavError(502)

  // `combined`: the caller already holds the key both halves produce.
  const macKey = suite === 3 && !combined
    ? (await decapsulateFromHeader({ suitePayload, recipientSecretKey: await getSecret(), envelopeKey: key, fileId })).combinedKey
    : key
  let context
  try {
    await verifyHeaderMac(parsed, macKey)
    cacheVerifiedRange(0, header)
    context = await codec.createChunkContext(macKey, fileId, totalChunks)
  } finally {
    if (macKey !== key) macKey.fill(0)
  }

  return {
    close() { context.combinedKey?.fill(0) },
    async *read(start, end) {
      const last = Math.floor(end / chunkSize)
      for (let index = Math.floor(start / chunkSize); index <= last; index++) {
        const offset = index * chunkSize
        const plainLength = Math.min(chunkSize, size - offset)
        const cipherOffset = headerLength + index * (chunkSize + FRAME_OVERHEAD)
        const frame = await readRange(cipherOffset, cipherOffset + plainLength + FRAME_OVERHEAD - 1)
        if (frame.readUInt32BE(0) !== plainLength + 16) throw new DavError(502)
        const chunk = await codec.decryptChunk(context, index, frame.subarray(4))
        cacheVerifiedRange(cipherOffset, frame)
        yield chunk.subarray(Math.max(0, start - offset), Math.min(plainLength, end - offset + 1))
      }
    },
  }
}
