import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { access, chmod, readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { test } from 'node:test'

import { readProgramKey } from '../src/program/command.mjs'
import { programFixture } from './helpers/program.mjs'
import { s3Client } from './helpers/s3client.mjs'

test('takes the key from a file, the environment or a prompt, never from an argument', async (t) => {
  const f = await programFixture()
  t.after(() => f.stop())
  const path = join(f.stateDirectory, 'key')
  await writeFile(path, f.connection + '\n', { mode: 0o600 })
  const same = (credential) => assert.equal(credential.grantId, f.credential.grantId)
  same(await readProgramKey({ 'key-file': path }, { env: {} }))
  same(await readProgramKey({}, { env: { SF_PROGRAM_KEY: f.connection } }))
  same(await readProgramKey({}, { env: {}, prompt: async () => ` ${f.connection} ` }))
  await assert.rejects(readProgramKey({}, { env: { SF_PROGRAM_KEY: 'sf-grant-v1:nope' } }), /not a program key/)
  await assert.rejects(readProgramKey({ 'key-file': true }), /needs a path/)
  if (process.platform !== 'win32') {
    await chmod(path, 0o644)
    const warnings = []
    await readProgramKey({ 'key-file': path }, { warn: (text) => warnings.push(text) })
    assert.match(warnings[0], /chmod 600/)
  }
})

test('sf serve s3 prints what a program needs, and cleans up', { skip: process.platform === 'win32' }, async (t) => {
  const f = await programFixture()
  t.after(() => f.stop())
  const key = join(f.stateDirectory, 'key')
  await writeFile(key, f.connection, { mode: 0o600 })
  const child = spawn(process.execPath, ['src/cli.mjs', 'serve', 's3', `--key-file=${key}`, '--port=0'], {
    env: { ...process.env, SF_API_BASE_URL: f.apiBaseUrl, SHIELDFIVE_HOME: f.stateDirectory, HOME: f.stateDirectory },
  })
  t.after(() => child.kill('SIGKILL'))
  let out = ''
  await new Promise((resolve, reject) => {
    child.stdout.on('data', (data) => { out += data; if (/works until/.test(out)) resolve() })
    child.stderr.on('data', (data) => { out += data })
    child.on('exit', () => reject(new Error(out)))
  })
  const file = /Secret access key: in (.*)/.exec(out)[1]
  const saved = await readFile(file, 'utf8')
  const secretAccessKey = /aws_secret_access_key = (.*)/.exec(saved)[1]
  assert.ok(!out.includes(secretAccessKey))
  const s3 = s3Client({ endpoint: /S3 endpoint: (.*)/.exec(out)[1], accessKeyId: /Access key ID: (.*)/.exec(out)[1], secretAccessKey })
  assert.equal((await s3('PUT', '/shieldfive/x', { body: 'data' })).status, 200)
  assert.equal((await s3('GET', '/shieldfive/x')).text, 'data')
  child.removeAllListeners('exit')
  const exited = new Promise((resolve) => child.on('exit', resolve))
  child.kill('SIGTERM')
  assert.equal(await exited, 0)
  await assert.rejects(access(file))
})

test('sf serve s3 says plainly that a key is revoked', async (t) => {
  const f = await programFixture()
  t.after(() => f.stop())
  f.state.revoked = true
  const child = spawn(process.execPath, ['src/cli.mjs', 'serve', 's3', '--port=0'], { env: { ...process.env, SF_API_BASE_URL: f.apiBaseUrl, SF_PROGRAM_KEY: f.connection } })
  let err = ''
  child.stderr.on('data', (data) => { err += data })
  assert.equal(await new Promise((resolve) => child.on('exit', resolve)), 1)
  assert.match(err, /revoked or has expired\. Make a new one/)
})
