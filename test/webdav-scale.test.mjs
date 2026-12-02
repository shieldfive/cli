import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { request } from 'undici'
import { serveWebDav } from '../src/webdav/http.mjs'

test('Depth 1 streams 100,000 directory entries through the HTTP listener', async (t) => {
  const size = 100_000
  const root = { folder: true, id: null, name: '' }
  const children = new Map(Array.from({ length: size }, (_, i) => {
    const name = `test-${i}.bin`
    return [name, { name, id: String(i), folder: false, size: i, mtime: 0 }]
  }))
  const directory = await mkdtemp(join(tmpdir(), 'shieldfive-dav-scale-'))
  const controller = new AbortController()
  const key = randomBytes(32)
  let onReady
  const ready = new Promise((resolve) => { onReady = resolve })
  const task = serveWebDav({
    rootKey: key, signal: controller.signal, onReady, makeVault: () => ({ root, children: () => children }),
    propertyDirectory: directory,
  })
  t.after(async () => {
    controller.abort()
    await task
    key.fill(0)
    await rm(directory, { recursive: true, force: true })
  })
  const { url, credentials } = await Promise.race([ready, task])
  const { username, password } = JSON.parse(await readFile(credentials))
  const { statusCode, body } = await request(url, {
    method: 'PROPFIND',
    headers: { Authorization: 'Basic ' + Buffer.from(`${username}:${password}`).toString('base64'), Depth: '1' },
    body: '<D:propfind xmlns:D="DAV:"><D:prop><D:getcontentlength/></D:prop></D:propfind>',
  })
  assert.equal(statusCode, 207)
  let count = 0
  let pending = ''
  for await (const chunk of body) {
    pending += chunk.toString()
    let end
    while ((end = pending.indexOf('</D:response>')) !== -1) {
      const row = pending.slice(0, end)
      if (count === 0) assert.match(row, /<D:href>\/<\/D:href>/)
      else {
        const name = row.match(/<D:href>\/([^<]+)<\/D:href>/)?.[1]
        assert.equal(name, `test-${count - 1}.bin`)
        assert.equal(row.match(/<D:getcontentlength>(\d+)<\/D:getcontentlength>/)?.[1], String(count - 1))
      }
      count++
      pending = pending.slice(end + '</D:response>'.length)
    }
  }
  assert.equal(count, size + 1)
  assert.equal(pending, '</D:multistatus>')
})

test('rclone copy, sync and download check at acceptance scale', {
  skip: !process.env.SF_TEST_DAV_SCALE_CONFIG, timeout: 36 * 3_600_000,
}, async (t) => {
  const { execFile } = await import('node:child_process')
  const { open, unlink, writeFile } = await import('node:fs/promises')
  const { promisify } = await import('node:util')
  const run = promisify(execFile)
  const directory = await mkdtemp(join(tmpdir(), 'shieldfive-rclone-scale-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const remote = `dav:scale-qa-${randomBytes(12).toString('hex')}`
  const rclone = (...args) => run('rclone', [
    '--config', process.env.SF_TEST_DAV_SCALE_CONFIG, '--transfers', '4', '--checkers', '4',
    ...args,
  ], { maxBuffer: 8 * 1024 ** 2 })
  for (let start = 0; start < 50_000; start += 100) {
    await Promise.all(Array.from({ length: 100 }, (_, i) =>
      writeFile(join(directory, `small-${start + i}`), randomBytes((start + i) % 4096 + 1))))
  }
  for (const size of [0, 5 * 1024 ** 2 + 19, 100 * 1024 ** 2, 10_000_000_000]) {
    const file = await open(join(directory, `mixed-${size}`), 'wx')
    try {
      await file.truncate(size)
      if (size) {
        const marker = randomBytes(64)
        await file.write(marker, 0, marker.length, size - marker.length)
      }
    } finally {
      await file.close()
    }
  }
  t.diagnostic(`Scale target: ${remote}`)
  async function timed(command, ...args) {
    const start = performance.now()
    await rclone(command, ...args)
    t.diagnostic(`rclone ${command}: ${((performance.now() - start) / 1000).toFixed(1)} s`)
  }
  await timed('copy', directory, remote)
  await writeFile(join(directory, 'small-11'), randomBytes(23))
  await unlink(join(directory, 'small-12'))
  await timed('sync', '--size-only', directory, remote)
  await timed('check', '--download', directory, remote)
})
