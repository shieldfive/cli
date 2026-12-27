// Parts of a multipart upload wait on disk until the client completes it,
// because ShieldFive stores a file under one encryption. They are encrypted with
// a key that only this process knows, and removed when it stops.

import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto'
import { mkdtemp, open, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { rechunk } from '../webdav/content.mjs'
import { S3Error } from './errors.mjs'

const BLOCK = 1024 * 1024
const TAG = 16
const MAX_UPLOADS = 100
const IDLE_MS = 24 * 60 * 60_000

const nonce = (index) => {
  const bytes = Buffer.alloc(12)
  bytes.writeUInt32BE(index, 8)
  return bytes
}

export function createUploads() {
  const uploads = new Map()
  let directory

  async function drop(upload) {
    uploads.delete(upload.id)
    await Promise.all([...upload.parts.values()].map((part) => rm(part.path, { force: true })))
    for (const part of upload.parts.values()) part.key.fill(0)
  }

  function get(id, objectKey) {
    const upload = uploads.get(id)
    if (upload?.objectKey !== objectKey) throw new S3Error(404, 'NoSuchUpload', 'This upload was completed, cancelled, or started before sf serve s3 was restarted.')
    upload.used = Date.now()
    return upload
  }

  return {
    get, drop,
    list: () => [...uploads.values()],
    async create(objectKey, details) {
      for (const old of uploads.values()) if (old.used < Date.now() - IDLE_MS && !old.busy) await drop(old)
      if (uploads.size >= MAX_UPLOADS) throw new S3Error(503, 'SlowDown', 'Too many unfinished uploads.')
      const upload = { id: randomBytes(24).toString('hex'), objectKey, details, parts: new Map(), used: Date.now(), started: Date.now() }
      uploads.set(upload.id, upload)
      return upload
    },
    async addPart(upload, number, body) {
      directory ??= mkdtemp(join(tmpdir(), 'shieldfive-s3-parts-'))
      const part = { path: join(await directory, randomBytes(16).toString('hex')), key: randomBytes(32), size: 0, at: Date.now() }
      const md5 = createHash('md5')
      const file = await open(part.path, 'wx', 0o600)
      try {
        let index = 0
        for await (const block of rechunk(body, BLOCK)) {
          md5.update(block)
          part.size += block.length
          const cipher = createCipheriv('aes-256-gcm', part.key, nonce(index++))
          await file.writeFile(Buffer.concat([cipher.update(block), cipher.final(), cipher.getAuthTag()]))
        }
        await file.close()
      } catch (error) {
        await file.close().catch(() => {})
        await rm(part.path, { force: true })
        throw error
      }
      part.etag = md5.digest('hex')
      const old = upload.parts.get(number)
      upload.parts.set(number, part)
      if (old) await rm(old.path, { force: true })
      // Cancelled while this part was on its way.
      if (uploads.get(upload.id) !== upload) {
        await drop(upload)
        throw new S3Error(404, 'NoSuchUpload', 'This upload was cancelled.')
      }
      return part
    },
    async *read(parts) {
      for (const part of parts) {
        const file = await open(part.path, 'r')
        try {
          for (let done = 0, index = 0; done < part.size; index++) {
            const length = Math.min(BLOCK, part.size - done)
            const sealed = Buffer.allocUnsafe(length + TAG)
            const { bytesRead } = await file.read(sealed, 0, sealed.length, index * (BLOCK + TAG))
            if (bytesRead !== sealed.length) throw new Error('An uploaded part is damaged.')
            const cipher = createDecipheriv('aes-256-gcm', part.key, nonce(index))
            cipher.setAuthTag(sealed.subarray(length))
            yield Buffer.concat([cipher.update(sealed.subarray(0, length)), cipher.final()])
            done += length
          }
        } finally {
          await file.close()
        }
      }
    },
    async close() {
      uploads.clear()
      if (directory) await rm(await directory, { recursive: true, force: true })
    },
  }
}
