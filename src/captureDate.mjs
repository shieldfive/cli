import exifr from 'exifr'
import { createCipheriv, hkdfSync, randomBytes } from 'node:crypto'

const QUICKTIME_EPOCH_SECONDS = 2_082_844_800
const MOVIE_EXTENSION = /\.(?:mov|mp4|m4v|3gp|3g2|qt)$/i
const PHOTO_EXTENSION = /\.(?:jpe?g|png|webp|heic|heif|tiff?|avif|gif|bmp)$/i
export const METADATA_WINDOW = 1024 * 1024

function plausibleDate(ms) {
  return Number.isFinite(ms) && ms > 0 && ms < Date.now() + 86_400_000 ? Math.round(ms) : null
}

async function movieDate(totalBytes, read) {
  let offset = 0
  let end = totalBytes
  let inMovie = false
  for (let count = 0; count < 128 && offset + 8 <= end; count++) {
    const header = await read(offset, Math.min(16, end - offset))
    let size = header.getUint32(0)
    const type = header.getUint32(4)
    let headerSize = 8
    if (size === 1) {
      if (header.byteLength < 16) return null
      size = header.getUint32(8) * 0x1_0000_0000 + header.getUint32(12)
      headerSize = 16
    } else if (size === 0) {
      size = end - offset
    }
    if (size < headerSize || size > end - offset) return null
    if (!inMovie && type === 0x6d6f6f76) {
      // moov
      end = offset + size
      offset += headerSize
      inMovie = true
      continue
    }
    if (inMovie && type === 0x6d766864) {
      // mvhd
      const data = await read(
        offset + headerSize,
        Math.min(12, size - headerSize),
      )
      if (data.byteLength < 8) return null
      const version = data.getUint8(0)
      const seconds =
        version === 0
          ? data.getUint32(4)
          : version === 1 && data.byteLength >= 12
            ? data.getUint32(4) * 0x1_0000_0000 + data.getUint32(8)
            : 0
      return plausibleTakenAtMs((seconds - QUICKTIME_EPOCH_SECONDS) * 1000)
    }
    offset += size
  }
  return null
}

export function isCaptureMedia(name, mime = '') {
  return /^(image|video)\//i.test(mime) || PHOTO_EXTENSION.test(name) || MOVIE_EXTENSION.test(name)
}

export async function captureDate({ name, mime = '', size, modified, read }) {
  if (!isCaptureMedia(name, mime)) return null
  let date = null
  try {
    if (MOVIE_EXTENSION.test(name) || /^video\//i.test(mime)) {
      date = await movieDate(size, async (offset, length) => {
        const bytes = await read(offset, length)
        return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
      })
    } else {
      const bytes = await read(0, Math.min(size, METADATA_WINDOW))
      const tags = await exifr.parse(bytes, {
        pick: ['DateTimeOriginal', 'CreateDate', 'OffsetTimeOriginal'],
        reviveValues: false,
      })
      const raw = tags?.DateTimeOriginal ?? tags?.CreateDate
      const match = /^(\d{4}):(\d{2}):(\d{2}) (\d{2}:\d{2}:\d{2})$/.exec(raw ?? '')
      if (match) {
        const offset = /^[+-]\d{2}:\d{2}$/.test(tags?.OffsetTimeOriginal ?? '') ? tags.OffsetTimeOriginal : 'Z'
        date = plausibleDate(Date.parse(`${match[1]}-${match[2]}-${match[3]}T${match[4]}${offset}`))
      }
    }
  } catch {
    // Metadata is optional, including for unsupported media containers.
  }
  return date ?? plausibleDate(modified)
}

export function encryptCaptureDate(takenAt, csk, rowId) {
  if (takenAt == null) return undefined
  const key = Buffer.from(hkdfSync('sha256', csk, Buffer.alloc(0), 'shieldfive/v1/file-meta', 32))
  try {
    const iv = randomBytes(12)
    const cipher = createCipheriv('aes-256-gcm', key, iv)
    cipher.setAAD(Buffer.from(rowId.toLowerCase()))
    const ct = Buffer.concat([
      cipher.update(JSON.stringify({ v: 1, takenAt: new Date(takenAt).toISOString() })),
      cipher.final(),
      cipher.getAuthTag(),
    ])
    return `m1:${iv.toString('base64')}:${ct.toString('base64')}`
  } finally {
    key.fill(0)
  }
}
