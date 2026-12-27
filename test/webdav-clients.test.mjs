import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { subscribe } from 'node:diagnostics_channel'
import { appendFile, mkdir, mkdtemp, readFile, readdir, rename, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { promisify } from 'node:util'

import { connectDrive } from '../src/mount.mjs'
import { fixture } from './helpers/webdav.mjs'

const run = promisify(execFile)

test('rclone WebDAV and crypt remotes round-trip files over LAN with a same-origin Referer', {
  skip: !process.env.SF_TEST_RCLONE, timeout: 600_000,
}, async (t) => {
  const f = await fixture({ lan: true })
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
  const rclone = (...args) => run('rclone', ['--config', config, '--header', `Referer: ${f.url}`, ...args], { timeout: 180_000 })
  const largeMiB = process.env.SF_TEST_RCLONE_NFS ? 50 : 6
  const names = ['zero', 'résumé 日本語', 'sub/large.mp4']
  for (let i = 0; i < 16; i++) names.push(`sub/small-${i}`)
  for (const [i, name] of names.entries()) {
    await writeFile(join(src, name), randomBytes(i === 2 ? largeMiB * 1024 * 1024 : i * 19))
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
  // The crypt client owns its key. The WebDAV mount should see only its
  // encrypted filenames and containers while rclone reads back the originals.
  const { stdout: cryptPassword } = await run('rclone', ['obscure', randomBytes(32).toString('hex')])
  await appendFile(config, [
    '[crypt]', 'type = crypt', 'remote = dav:encrypted-vault',
    `password = ${cryptPassword.trim()}`, '',
  ].join('\n'))
  await rclone('copy', src, 'crypt:')
  const { stdout: rawListing } = await rclone('lsf', 'dav:encrypted-vault', '--recursive')
  assert.ok(rawListing.trim())
  assert.doesNotMatch(rawListing, /résumé|large\.mp4|small-5/)
  await rclone('moveto', 'crypt:sub/small-5', 'crypt:sub/renamed')
  await rclone('deletefile', 'crypt:zero')
  await rm(join(src, 'zero'))
  await rename(join(src, 'sub/small-5'), join(src, 'sub/renamed'))
  await rclone('check', '--download', src, 'crypt:')
  if (process.env.SF_TEST_RCLONE_NFS) {
    const mount = join(directory, 'mount')
    await mkdir(mount)
    try {
      await rclone('nfsmount', 'dav:roundtrip', mount, '--read-only', '--vfs-cache-mode', 'full', '--cache-dir', join(directory, 'cache'),
        '--addr', '127.0.0.1:0', '--daemon', '--daemon-wait', '3s')
      const { stdout: data } = await run('cat', [join(mount, 'sub/large.mp4')], {
        encoding: 'buffer', timeout: 90_000, maxBuffer: 52 * 1024 * 1024,
      })
      assert.deepEqual(data, await readFile(join(src, 'sub/large.mp4')))
      t.diagnostic('rclone nfsmount read returned the exact 50 MiB source')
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

// Runs with the settings Windows ships with: no Basic password without HTTPS.
test('sf mount opens a drive on Windows, and files go both ways', {
  skip: process.platform !== 'win32' || !process.env.SF_TEST_WINDOWS_MOUNT,
  timeout: 240_000,
}, async (t) => {
  const f = await fixture({ mount: true })
  t.after(() => f.stop())
  const started = Date.now()
  const trace = []
  subscribe('http.server.request.start', ({ request: q }) => {
    if (q.headers['user-agent']?.startsWith('Microsoft-WebDAV')) {
      trace.push(`${Date.now() - started} > ${q.method} ${q.url} ${q.headers['content-length'] ?? q.headers['transfer-encoding'] ?? ''} ${q.headers.authorization?.slice(0, 6) ?? 'no-auth'} ${q.headers.expect ?? ''}`)
      q.on('aborted', () => trace.push(`${Date.now() - started} aborted ${q.method} ${q.url}`))
    }
  })
  subscribe('http.server.response.finish', ({ request: q, response }) => {
    if (q.headers['user-agent']?.startsWith('Microsoft-WebDAV')) trace.push(`${Date.now() - started} < ${q.method} ${q.url} ${response.statusCode}`)
  })
  t.after(() => t.diagnostic(trace.join('\n')))
  const drive = await connectDrive(f)
  let connected = true
  t.after(async () => { if (connected) await drive.disconnect(true) })
  t.diagnostic(`${drive.place} ${drive.note}`)
  assert.match(drive.place, /^[D-Z]:$/)
  const at = (name) => `${drive.place}\\${name}`
  const large = randomBytes(12 * 1024 * 1024)
  trace.push(`${Date.now() - started} connected`)
  await mkdir(at('Résumé 日本語'))
  await writeFile(at('Résumé 日本語\\large.bin'), large)
  trace.push(`${Date.now() - started} large file closed`)
  await writeFile(at('note.txt'), 'first')
  await writeFile(at('note.txt'), 'second, longer')
  await rename(at('note.txt'), at('renamed.txt'))
  await writeFile(at('gone.txt'), 'x')
  await rm(at('gone.txt'))
  assert.deepEqual((await readdir(at(''))).sort(), ['Résumé 日本語', 'renamed.txt'])
  // Past Windows' own cache: what the vault really holds.
  assert.equal(await (await f.request('/renamed.txt', 'GET')).text(), 'second, longer')
  const sessions = f.calls.filter((call) => call.endpoint === '/api/files/create-upload-session').map(({ payload }) => payload.sizeBytes)
  t.diagnostic(`uploads: ${sessions}`)
  const response = await f.request('/' + encodeURIComponent('Résumé 日本語') + '/large.bin', 'GET')
  assert.equal(response.status, 200)
  const stored = Buffer.from(await response.arrayBuffer())
  assert.equal(stored.length, large.length)
  assert.equal(stored.findIndex((byte, i) => byte !== large[i]), -1)
  assert.ok((await readFile(at('Résumé 日本語\\large.bin'))).equals(large))
  await drive.disconnect()
  connected = false
  await assert.rejects(readdir(at('')))
})

test('Windows WebClient maps, writes, reads, and removes a native DAV drive', {
  skip: process.platform !== 'win32' || !process.env.SF_TEST_WEBDAV_WEBCLIENT,
  timeout: 120_000,
}, async (t) => {
  const f = await fixture()
  t.after(() => f.stop())
  const { port } = new URL(f.url)
  assert.match(port, /^\d+$/)
  const target = `\\\\127.0.0.1@${port}\\DavWWWRoot`
  const name = 'native-proof.txt'
  const contents = 'Windows WebClient proof'
  const script = `
    $ErrorActionPreference = 'Stop'
    $drive = 'W:'
    if (Test-Path "$drive\\") { throw "$drive is already allocated" }
    $target = '${target}'
    & net.exe use $drive $target $env:SF_DAV_PASSWORD "/user:$env:SF_DAV_USER" /persistent:no
    if ($LASTEXITCODE) { throw "net use failed with exit $LASTEXITCODE" }
    try {
      [IO.File]::WriteAllText("$drive\\${name}", '${contents}')
      if ([IO.File]::ReadAllText("$drive\\${name}") -ne '${contents}') { throw 'Readback mismatch' }
      (Get-Item "$drive\\${name}").Length
    } finally {
      & net.exe use $drive /delete /y
    }
  `
  await run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], {
    timeout: 85_000,
    env: { ...process.env, SF_DAV_USER: f.username, SF_DAV_PASSWORD: f.password },
  }).catch((error) => {
    throw new Error([error.stdout, error.stderr].filter(Boolean).join('\n').replaceAll(f.password, '[redacted]'))
  })
  const response = await f.request('/' + name, 'GET')
  assert.equal(response.status, 200)
  assert.equal(await response.text(), contents)
})
