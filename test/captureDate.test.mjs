import assert from 'node:assert/strict'
import { test } from 'node:test'
import { captureDate, encryptCaptureDate } from '../src/captureDate.mjs'
import { createDecipheriv, hkdfSync } from 'node:crypto'

test('capture date uses the web HKDF label and row ID as AAD', () => {
  const csk = Buffer.alloc(32, 7)
  const id = '01900000-0000-7000-8000-000000000001'
  const takenAt = '2019-03-03T01:02:03.000Z'
  const [version, iv, payload] = encryptCaptureDate(Date.parse(takenAt), csk, id).split(':')
  assert.equal(version, 'm1')
  const ct = Buffer.from(payload, 'base64')
  const key = Buffer.from(hkdfSync('sha256', csk, Buffer.alloc(0), 'shieldfive/v1/file-meta', 32))
  const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64'))
  decipher.setAAD(Buffer.from(id))
  decipher.setAuthTag(ct.subarray(-16))
  const json = Buffer.concat([decipher.update(ct.subarray(0, -16)), decipher.final()])
  assert.deepEqual(JSON.parse(json), { v: 1, takenAt })
})

test('JPEG EXIF capture date takes priority over file mtime', async () => {
  const bytes = Buffer.from('/9j/4QBIRXhpZgAASUkqAAgAAAABAGmHBAABAAAAGgAAAAAAAAABAAOQAgAUAAAALAAAAAAAAAAyMDE5OjAzOjAzIDAxOjAyOjAzAP/Z', 'base64')
  const takenAt = await captureDate({
    name: 'photo.jpg', size: bytes.length, modified: Date.parse('2026-01-01T00:00:00Z'),
    read: (offset, length) => bytes.subarray(offset, offset + length),
  })
  assert.equal(takenAt, Date.parse('2019-03-03T01:02:03Z'))
})

test('QuickTime movie creation date takes priority over file mtime', async () => {
  const captured = Date.parse('2019-03-03T01:02:03Z')
  const bytes = Buffer.alloc(40)
  bytes.writeUInt32BE(12, 0)
  bytes.write('mdat', 4)
  bytes.writeUInt32BE(28, 12)
  bytes.write('moov', 16)
  bytes.writeUInt32BE(20, 20)
  bytes.write('mvhd', 24)
  bytes.writeUInt32BE(captured / 1000 + 2_082_844_800, 32)
  const takenAt = await captureDate({
    name: 'clip.mov', size: bytes.length, modified: Date.parse('2026-01-01T00:00:00Z'),
    read: (offset, length) => bytes.subarray(offset, offset + length),
  })
  assert.equal(takenAt, captured)
})
