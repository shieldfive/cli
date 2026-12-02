import { createCipheriv, createDecipheriv, createHmac, randomBytes } from 'node:crypto'
import { link, mkdir, open, readFile, readdir, rm, stat } from 'node:fs/promises'
import { join } from 'node:path'
import { shieldfiveHome } from '../agent/paths.mjs'
import { DavError } from './content.mjs'

const SEGMENT_LIMIT = 8 * 1024 ** 2
const MAX_SEGMENTS = 4096
const OVERHEAD = 28

export function resumableUploads(rootKey, directory = join(shieldfiveHome(), 'webdav-uploads')) {
  const derive = (label) => createHmac('sha256', rootKey).update(label).digest()
  async function session(id, parts, maxSize) {
    if (!/^[a-f0-9]{64}$/.test(id)) throw new DavError(400)
    const binding = JSON.stringify([id, parts])
    const path = join(directory, derive('dav upload directory ' + binding).toString('hex'))
    const names = await readdir(path).catch((error) => {
      if (error.code !== 'ENOENT') throw error
      return []
    })
    const segments = names.filter((file) => /^\d{11}$/.test(file)).sort()
    const lengths = await Promise.all(segments.map(async (name) => (await stat(join(path, name))).size - OVERHEAD))
    let offset = 0
    for (const [index, segment] of segments.entries()) {
      const length = lengths[index]
      if (Number(segment) !== offset || length <= 0 || length > SEGMENT_LIMIT || offset + length > maxSize) {
        throw new DavError(409)
      }
      offset += length
    }

    function cipherFor(cipherFactory, nonce, segment) {
      const key = derive('dav upload segment ' + binding)
      try {
        const cipher = cipherFactory('aes-256-gcm', key, nonce)
        cipher.setAAD(Buffer.from(segment))
        return cipher
      } finally {
        key.fill(0)
      }
    }

    async function append(body, size, signal) {
      if (!Number.isSafeInteger(size) || size <= 0 || size > SEGMENT_LIMIT || offset + size > maxSize) throw new DavError(413)
      if (segments.length >= MAX_SEGMENTS) throw new DavError(507)
      const segment = String(offset).padStart(11, '0')
      const temp = join(path, 'pending-' + randomBytes(12).toString('hex'))
      await mkdir(path, { mode: 0o700, recursive: true })
      const file = await open(temp, 'wx', 0o600)
      try {
        try {
          const nonce = randomBytes(12)
          const cipher = cipherFor(createCipheriv, nonce, segment)
          await file.writeFile(nonce)
          let used = 0
          for await (const chunk of body) {
            signal.throwIfAborted()
            used += chunk.length
            if (used > size) throw new DavError(400)
            await file.writeFile(cipher.update(chunk))
          }
          if (used !== size) throw new DavError(400)
          await file.writeFile(Buffer.concat([cipher.final(), cipher.getAuthTag()]))
          await file.sync()
        } finally {
          await file.close()
        }
        signal.throwIfAborted()
        await link(temp, join(path, segment)).catch((error) => {
          if (error.code === 'EEXIST') throw new DavError(409)
          throw error
        })
        segments.push(segment)
        offset += size
        return offset
      } finally {
        await rm(temp, { force: true })
      }
    }

    async function* read(signal) {
      for (const [index, segment] of segments.entries()) {
        signal.throwIfAborted()
        const data = await readFile(join(path, segment))
        if (data.length !== lengths[index] + OVERHEAD) throw new DavError(409)
        const decipher = cipherFor(createDecipheriv, data.subarray(0, 12), segment)
        decipher.setAuthTag(data.subarray(-16))
        yield Buffer.concat([decipher.update(data.subarray(12, -16)), decipher.final()])
      }
    }
    return { offset, append, read, remove: () => rm(path, { recursive: true, force: true }) }
  }
  return { session }
}
