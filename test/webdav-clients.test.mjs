import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { promisify } from 'node:util'

import { fixture } from './helpers/webdav.mjs'

const run = promisify(execFile)

test('rclone webdav vendor=other uploads, syncs, checks and copies back by value', {
  skip: !process.env.SF_TEST_RCLONE, timeout: 180_000,
}, async (t) => {
  const f = await fixture()
  t.after(() => f.stop())
  const directory = await mkdtemp(join(tmpdir(), 'shieldfive-rclone-test-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const src = join(directory, 'source')
  const dst = join(directory, 'retrieved')
  const config = join(directory, 'rclone.conf')
  await mkdir(join(src, 'sub'), { recursive: true })
  await mkdir(dst)
  const { stdout: obscured } = await run('rclone', ['obscure', f.password])
  await writeFile(config, [
    '[dav]', 'type = webdav', 'vendor = other', `url = ${f.url}`,
    `user = ${f.username}`, `pass = ${obscured.trim()}`, '',
  ].join('\n'), { mode: 0o600 })
  const rclone = (...args) => run('rclone', ['--config', config, ...args], { timeout: 60_000 })
  const names = ['zero', 'résumé 日本語', 'sub/large.mp4']
  for (let i = 0; i < 16; i++) names.push(`sub/small-${i}`)
  for (const [i, name] of names.entries()) {
    await writeFile(join(src, name), randomBytes(i === 2 ? 6 * 1024 * 1024 : i * 19))
  }
  await rclone('copy', src, 'dav:roundtrip')
  await writeFile(join(src, 'sub/small-5'), 'replacement with a different size')
  await rm(join(src, 'sub/small-4'))
  await rclone('sync', src, 'dav:roundtrip')
  await rclone('check', '--download', src, 'dav:roundtrip')
  await rclone('copy', 'dav:roundtrip', dst)
  for (const name of names.filter((name) => name !== 'sub/small-4')) {
    const checksum = async (path) => createHash('sha256').update(await readFile(path)).digest('hex')
    assert.equal(await checksum(join(src, name)), await checksum(join(dst, name)), name)
  }
  assert.ok(!(await readdir(join(dst, 'sub'))).includes('small-4'))
  if (process.env.SF_TEST_RCLONE_NFS) {
    const mount = join(directory, 'mount')
    await mkdir(mount)
    try {
      await rclone('nfsmount', 'dav:roundtrip', mount, '--read-only', '--vfs-cache-mode', 'off',
        '--addr', '127.0.0.1:0', '--daemon', '--daemon-wait', '3s')
      const { stdout: data } = await run('cat', [join(mount, 'sub/large.mp4')], {
        encoding: 'buffer', timeout: 90_000, maxBuffer: 8 * 1024 * 1024,
      })
      assert.deepEqual(data, await readFile(join(src, 'sub/large.mp4')))
      t.diagnostic('rclone nfsmount read returned the exact 6 MiB source')
    } finally {
      await run('umount', ['-f', mount], { timeout: 10_000 }).catch(() => {})
    }
  }
})

test('litmus WebDAV suites', {
  skip: !process.env.SF_TEST_LITMUS, timeout: 120_000,
}, async (t) => {
  const f = await fixture()
  t.after(() => f.stop())
  const directory = await mkdtemp(join(tmpdir(), 'shieldfive-litmus-test-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const { stdout, stderr } = await run(process.env.SF_TEST_LITMUS, [f.url, f.username, f.password], {
    cwd: directory, timeout: 90_000, env: { ...process.env, TESTS: process.env.SF_LITMUS_SUITES ?? 'basic copymove http' },
  }).catch((error) => {
    throw new Error([error.stdout, error.stderr].filter(Boolean).join('\n').replaceAll(f.password, '[redacted]'))
  })
  t.diagnostic(stdout + stderr)
})
