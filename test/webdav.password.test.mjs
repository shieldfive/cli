import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const cli = fileURLToPath(new URL('../src/cli.mjs', import.meta.url))
const SECRET = 'only-for-this-test'

// No agent and no account here, so a well-formed command gets as far as asking
// for credentials (SF_EMAIL) and a refused one stops before that.
async function webdav(t, args, env = {}) {
  const home = await mkdtemp(join(tmpdir(), 'sf-dav-password-'))
  t.after(() => rm(home, { recursive: true, force: true }))
  const clean = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('SF_')))
  const child = spawn(process.execPath, [cli, 'serve', 'webdav', '--username=u', ...args], {
    env: { ...clean, HOME: home, USERPROFILE: home, ...env }, stdio: ['ignore', 'pipe', 'pipe'],
  })
  let stderr = ''
  child.stderr.on('data', (chunk) => { stderr += chunk })
  await new Promise((resolve) => child.once('close', resolve))
  return stderr
}
const accepted = /SF_EMAIL/

test('--password=<value> keeps working for scripts and warns, without repeating it', async (t) => {
  const stderr = await webdav(t, [`--password=${SECRET}`])
  assert.match(stderr, accepted)
  assert.match(stderr, /Warning: --password=<password> can be seen/)
  assert.doesNotMatch(stderr, new RegExp(SECRET))
})

test('the environment and a file are accepted without a warning', async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'sf-dav-file-'))
  t.after(() => rm(folder, { recursive: true, force: true }))
  const file = join(folder, 'password')
  await writeFile(file, `${SECRET}\n`, { mode: 0o600 })
  for (const [args, env] of [[[], { SF_WEBDAV_PASSWORD: SECRET }], [[`--password-file=${file}`], {}]]) {
    const stderr = await webdav(t, args, env)
    assert.match(stderr, accepted)
    assert.doesNotMatch(stderr, /Warning/)
  }
  // A line break inside is not a password this server accepts.
  await writeFile(file, 'two\nlines\n')
  assert.match(await webdav(t, [`--password-file=${file}`]), /Supply both WebDAV credentials/)
})

test('--password alone asks, and needs a terminal; mixed or empty options are refused', async (t) => {
  assert.match(await webdav(t, ['--password']), /needs a terminal/)
  assert.match(await webdav(t, ['--password=x', '--password-file=y']), /not both/)
  assert.match(await webdav(t, ['--password-file']), /needs a path/)
})

test('the process list stops showing the password once sf runs', { skip: process.platform === 'win32' }, async (t) => {
  const home = await mkdtemp(join(tmpdir(), 'sf-dav-ps-'))
  t.after(() => rm(home, { recursive: true, force: true }))
  // The same assignment cmdWebDav makes, in a process that then waits.
  const child = spawn(process.execPath, ['-e', "process.title = 'sf serve webdav'; console.log('ready'); setTimeout(() => {}, 20000)", '--', `--password=${SECRET}`])
  t.after(() => child.kill())
  await new Promise((resolve) => child.stdout.once('data', resolve))
  assert.doesNotMatch(execFileSync('ps', ['-ww', '-o', 'args=', '-p', String(child.pid)], { encoding: 'utf8' }), new RegExp(SECRET))
})
