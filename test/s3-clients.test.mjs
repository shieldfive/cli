// Real programs against sf serve s3. Needs rclone: SF_TEST_RCLONE=1 npm test
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { appendFile, mkdir, mkdtemp, readFile, rm, stat, utimes, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { promisify } from 'node:util'

import { programFixture } from './helpers/program.mjs'
import { s3Client } from './helpers/s3client.mjs'

const run = promisify(execFile)
const options = { skip: !process.env.SF_TEST_RCLONE, timeout: 600_000 }
const sha = async (path) => createHash('sha256').update(await readFile(path)).digest('hex')

async function setup(t, fixtureOptions) {
  const f = await programFixture(fixtureOptions)
  t.after(() => f.stop())
  const directory = await mkdtemp(join(tmpdir(), 'shieldfive-s3-rclone-'))
  t.after(() => rm(directory, { recursive: true, force: true }))
  const config = join(directory, 'rclone.conf')
  const connect = async (vaultOptions) => {
    const s = await f.s3(vaultOptions)
    await writeFile(config, [
      '[sf]', 'type = s3', 'provider = Other', `endpoint = ${s.endpoint}`,
      `access_key_id = ${s.accessKeyId}`, `secret_access_key = ${s.secretAccessKey}`, '',
    ].join('\n'), { mode: 0o600 })
    return s
  }
  await connect()
  const rclone = async (...args) => {
    const { stdout, stderr } = await run('rclone', ['--config', config, '--retries', '1', '--low-level-retries', '2', ...args], { timeout: 300_000 })
    return stdout + stderr
  }
  return { f, directory, config, connect, rclone, src: join(directory, 'src'), dst: join(directory, 'dst') }
}

test('rclone: copy, sync, check, rename, mtimes, delete, crypt', options, async (t) => {
  const { f, rclone, connect, config, src, dst } = await setup(t)
  await mkdir(join(src, 'sub/deeper'), { recursive: true })
  let names = ['zero', 'résumé 日本語 🎉.txt', 'a+b & c=d%20?#.txt', "quote's \"x\".txt", ' spaces ', 'sub/deeper/large.mp4']
  // Windows itself cannot make a file with these.
  if (process.platform === 'win32') names = names.filter((name) => !/[?"]| $/.test(name))
  for (let i = 0; i < 20; i++) names.push(`sub/small-${i}`)
  for (const [i, name] of names.entries()) await writeFile(join(src, name), randomBytes(name.includes('large') ? 12 * 1024 * 1024 : i * 19))
  await rclone('copy', src, 'sf:shieldfive/set')
  assert.match(await rclone('sync', src, 'sf:shieldfive/set', '-v'), /nothing to transfer/)
  // Restarting the server or making a new key must not send everything again.
  await connect()
  assert.match(await rclone('sync', src, 'sf:shieldfive/set', '-v'), /nothing to transfer/)
  // MD5s from ShieldFive, then the bytes themselves.
  await rclone('check', src, 'sf:shieldfive/set')
  await rclone('check', '--download', src, 'sf:shieldfive/set')

  await writeFile(join(src, 'sub/small-5'), 'changed')
  await rm(join(src, 'sub/small-4'))
  await utimes(join(src, 'sub/small-6'), new Date(), new Date(1_600_000_000_000))
  const before = f.files.size
  await rclone('sync', src, 'sf:shieldfive/set')
  // One file changed, one only got another time: one upload.
  assert.equal(f.files.size, before + 1)
  assert.match(await rclone('sync', src, 'sf:shieldfive/set', '-v'), /nothing to transfer/)
  await rclone('moveto', 'sf:shieldfive/set/sub/small-7', 'sf:shieldfive/set/moved/seven')
  await rclone('copy', 'sf:shieldfive/set', dst)
  await rm(join(src, 'sub/small-4'), { force: true })
  for (const name of names.filter((n) => !/small-[47]$/.test(n))) assert.equal(await sha(join(src, name)), await sha(join(dst, name)), name)
  assert.equal(await sha(join(src, 'sub/small-7')), await sha(join(dst, 'moved/seven')))
  assert.equal(Math.round((await stat(join(dst, 'sub/small-6'))).mtimeMs), 1_600_000_000_000)

  const { stdout } = await run('rclone', ['obscure', randomBytes(24).toString('hex')])
  await appendFile(config, ['[crypt]', 'type = crypt', 'remote = sf:shieldfive/encrypted', `password = ${stdout.trim()}`, ''].join('\n'))
  await rclone('copy', src, 'crypt:')
  await rclone('check', '--download', src, 'crypt:')
  assert.doesNotMatch(await rclone('lsf', '-R', 'sf:shieldfive/encrypted'), /résumé|large|small/)
  await rclone('purge', 'sf:shieldfive/set')
  assert.equal((await rclone('lsf', '-R', '--files-only', 'sf:shieldfive/set')).trim(), '')
})

test('rclone: a 300 MB file in parts, and back in parallel ranges', options, async (t) => {
  const { f, rclone, src, dst } = await setup(t)
  await mkdir(src)
  const block = randomBytes(1024 * 1024)
  for (let i = 0; i < 300; i++) {
    block.writeUInt32BE(i)
    await appendFile(join(src, 'large.bin'), block)
  }
  await rclone('copy', src, 'sf:shieldfive')
  assert.equal(f.files.size, 1)
  await rclone('copy', '--multi-thread-cutoff', '50M', '--multi-thread-streams', '4', 'sf:shieldfive', dst)
  assert.equal(await sha(join(src, 'large.bin')), await sha(join(dst, 'large.bin')))
})

test('rclone: a read-only key, a wrong secret and a revoked key', options, async (t) => {
  const { f, rclone, connect, config, src } = await setup(t)
  await mkdir(src)
  await writeFile(join(src, 'a'), 'data')
  await rclone('copy', src, 'sf:shieldfive')
  await connect({ readOnly: true })
  assert.equal(await rclone('cat', 'sf:shieldfive/a'), 'data')
  await writeFile(join(src, 'b'), 'more')
  await assert.rejects(rclone('copy', src, 'sf:shieldfive'), /only read/)
  await assert.rejects(rclone('deletefile', 'sf:shieldfive/a'), /only read/)
  f.state.revoked = true
  // The server asks ShieldFive about its key at most every 10 seconds.
  await new Promise((resolve) => setTimeout(resolve, 10_100))
  await assert.rejects(rclone('cat', 'sf:shieldfive/a'), /revoked or has expired/)
  await writeFile(config, (await readFile(config, 'utf8')).replace(/(secret_access_key = ).*/, '$1wrong'))
  await assert.rejects(rclone('lsf', 'sf:shieldfive'), /SignatureDoesNotMatch/)
})

test('curl signs with its own SigV4', options, async (t) => {
  const f = await programFixture()
  t.after(() => f.stop())
  const s = await f.s3()
  const curl = async (...args) => (await run('curl', ['-sS', '--aws-sigv4', 'aws:amz:us-east-1:s3', '-u', `${s.accessKeyId}:${s.secretAccessKey}`, ...args])).stdout
  await curl('-X', 'PUT', '--data-binary', 'from curl', `${s.endpoint}/shieldfive/dir/x.txt`)
  assert.equal(await curl(`${s.endpoint}/shieldfive/dir/x.txt`), 'from curl')
  assert.match(await curl(`${s.endpoint}/shieldfive?list-type=2&prefix=dir%2F`), /<Key>dir\/x\.txt<\/Key>/)
})

test('a slow copy keeps the connection alive, and reports a late failure', { timeout: 60_000 }, async (t) => {
  const run = async (answers) => {
    const f = await programFixture()
    t.after(() => f.stop())
    const s3 = s3Client(await f.s3())
    await s3('PUT', '/shieldfive/a', { body: 'data' })
    Object.assign(f.state, { finalizeWait: 10_500, finalizeAnswers: answers })
    return s3('PUT', '/shieldfive/b', { headers: { 'x-amz-copy-source': '/shieldfive/a' } })
  }
  const [good, failed] = await Promise.all([run([]), run([400])])
  assert.match(good.text, /^<\?xml[^>]*>\s+<CopyObjectResult/)
  assert.match(failed.text, /^<\?xml[^>]*>\s+<Error>/)
})
