// VERIFIED (offline, real processes): `sf __agent` runs as its own process and
// separate `sf status`, `sf verify` and `sf logout` processes reach it over the
// real socket, against a local stub of the auth and verify endpoints. The unit
// tests prove the pieces; this proves they meet across process boundaries the
// way a user runs them.

import assert from 'node:assert/strict'
import { execFile, spawn } from 'node:child_process'
import { webcrypto } from 'node:crypto'
import { access, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'

const CLI = fileURLToPath(new URL('../src/cli.mjs', import.meta.url))
const run = promisify(execFile)
const ACCOUNT = '3f0b2c9e-1d4a-4b6f-9c2e-7a8d5e6f1a2b'

function firstLine(stream, ms) {
  return new Promise((resolve, reject) => {
    let buf = ''
    const timer = setTimeout(() => reject(new Error(`no line within ${ms} ms`)), ms)
    stream.setEncoding('utf8')
    stream.on('data', (chunk) => {
      buf += chunk
      const nl = buf.indexOf('\n')
      if (nl !== -1) {
        clearTimeout(timer)
        resolve(buf.slice(0, nl))
      }
    })
  })
}

function exited(child, ms) {
  return new Promise((resolve, reject) => {
    if (child.exitCode !== null) return resolve(child.exitCode)
    const timer = setTimeout(() => reject(new Error(`process still running after ${ms} ms`)), ms)
    child.on('exit', (code) => {
      clearTimeout(timer)
      resolve(code)
    })
  })
}

test('the agent runs as a separate process; status, verify and logout reach it', async () => {
  const home = await mkdtemp('/tmp/sfi-home-')
  const tmp = await mkdtemp('/tmp/sfi-tmp-')
  const calls = { logout: [], verify: 0 }

  const stub = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      if (req.url.startsWith('/auth/v1/logout')) {
        calls.logout.push(req.headers.authorization)
        return res.writeHead(204).end()
      }
      if (req.url.split('?')[0] === '/api/folders/tree') {
        return res.writeHead(200, { 'content-type': 'application/json' }).end('{"tree":[]}')
      }
      if (req.url === '/api/folders/create') {
        // The old agent sent no output while waiting on this API.
        return setTimeout(() => res.writeHead(403, { 'content-type': 'application/json' }).end('{"error":"fixture refused folder"}'), 150)
      }
      if (req.url === '/api/mobile/media/verify') {
        calls.verify++
        return res.writeHead(200, { 'content-type': 'application/json' }).end('{"verified":[],"missing":[]}')
      }
      res.writeHead(404).end()
    })
  })
  await new Promise((r) => stub.listen(0, '127.0.0.1', r))
  const base = `http://127.0.0.1:${stub.address().port}`

  // HOME and TMPDIR point at scratch directories; XDG_RUNTIME_DIR is left out so
  // Linux falls back to $HOME/.shieldfive/run. Nothing else is inherited.
  const env = { PATH: process.env.PATH, HOME: home, TMPDIR: tmp }

  const agent = spawn(process.execPath, [CLI, '__agent'], { env, stdio: ['pipe', 'pipe', 'pipe'] })
  let agentErr = ''
  agent.stderr.setEncoding('utf8')
  agent.stderr.on('data', (c) => {
    agentErr += c
  })

  try {
    agent.stdin.end(
      JSON.stringify({
        session: {
          accessToken: 'at-1',
          refreshToken: 'rt-1',
          expiresAt: Math.floor(Date.now() / 1000) + 3600,
          userId: ACCOUNT,
        },
        rootKey: Buffer.from(webcrypto.getRandomValues(new Uint8Array(32))).toString('base64'),
        config: { apiBaseUrl: base, supabaseUrl: base, anonKey: 'anon' },
      }),
    )
    const ready = JSON.parse(await firstLine(agent.stdout, 10_000).catch((e) => {
      throw new Error(`${e.message}; agent stderr: ${agentErr}`)
    }))
    assert.equal(ready.ready, true)

    const status = await run(process.execPath, [CLI, 'status'], { env })
    assert.match(status.stdout, new RegExp(`Logged in \\(account ${ACCOUNT}\\)`))

    const doc = join(home, 'doc.txt')
    await writeFile(doc, 'never uploaded')
    const verify = await run(process.execPath, [CLI, 'verify', doc], { env }).catch((e) => e)
    assert.equal(verify.code, 2, 'verify exits non-zero unless every file is confirmed')
    assert.match(verify.stdout, /no upload record/)
    assert.equal(calls.verify, 0, 'nothing in the ledger, so the server is not asked')

    const source = join(home, 'source')
    await mkdir(source)
    const push = spawn(process.execPath, [CLI, 'push', '--media', source], {
      env: { ...env, SF_EMAIL: 'different@example.test', SF_PASSWORD: 'ignored-secret' },
    })
    const finished = exited(push, 10_000)
    let output = ''
    push.stderr.setEncoding('utf8')
    const preparing = new Promise((resolve) => {
      push.stderr.on('data', (chunk) => {
        output += chunk
        if (output.includes('Checking vault capacity for 1 new folder')) resolve()
      })
    })
    await Promise.race([preparing, finished.then(() => assert.fail('push exited before directory progress'))])
    assert.equal(push.exitCode, null)
    assert.equal(await finished, 1)
    assert.match(output, /Using the signed-in agent.*Remove SF_EMAIL and SF_PASSWORD/)
    assert.doesNotMatch(output, /ignored-secret|different@example/)
    assert.match(output, /push summary: stopped.*HTTP 403/)
    assert.match(output, /Run the same command again to resume/)

    const logout = await run(process.execPath, [CLI, 'logout'], { env })
    assert.match(logout.stdout, /revoked on the server/)
    assert.deepEqual(calls.logout, ['Bearer at-1'])

    assert.equal(await exited(agent, 5_000), 0)
    const after = await run(process.execPath, [CLI, 'status'], { env })
    assert.match(after.stdout, /Not logged in/)
  } finally {
    agent.kill()
    stub.close()
    await Promise.all([home, tmp].map((dir) => rm(dir, { recursive: true, force: true })))
  }
})

test('remembered WebDAV rotates its refresh token after restart and logout revokes it without a running agent', async (t) => {
  const { request } = await import('undici')
  const { rememberedSessionStore } = await import('../src/rememberedSession.mjs')
  const home = await mkdtemp('/tmp/sfi-remember-')
  t.after(() => rm(home, { recursive: true, force: true }))
  const passphrase = 'portable-docker-test-passphrase'
  const store = rememberedSessionStore({ home, passphrase })
  const seen = []
  const stub = createServer(async (req, res) => {
    if (req.url.startsWith('/auth/v1/token?')) {
      let body = ''
      for await (const chunk of req) body += chunk
      seen.push(JSON.parse(body).refresh_token)
      return res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({
        access_token: `access-${seen.length}`,
        refresh_token: `refresh-${seen.length}`,
        expires_in: 3600,
      }))
    }
    if (req.url.startsWith('/auth/v1/logout?')) {
      seen.push(req.headers.authorization)
      return res.writeHead(204).end()
    }
    res.writeHead(404).end()
  })
  t.after(() => stub.close())
  await new Promise((resolve) => stub.listen(0, '127.0.0.1', resolve))
  const base = `http://127.0.0.1:${stub.address().port}`
  const env = {
    PATH: process.env.PATH, HOME: home, SF_SESSION_PASSPHRASE: passphrase,
    SF_API_BASE_URL: base, SF_SUPABASE_URL: base, SF_SUPABASE_ANON_KEY: 'anon',
  }

  const initial = spawn(process.execPath, [CLI, '__agent'], { env })
  t.after(() => initial.kill())
  initial.stdin.end(JSON.stringify({
    session: { accessToken: 'initial-access', refreshToken: 'original', userId: ACCOUNT },
    rootKey: Buffer.alloc(32, 1).toString('base64'),
    config: { apiBaseUrl: base, supabaseUrl: base, anonKey: 'anon' },
    remember: { passphrase },
  }))
  const initialReady = JSON.parse(await firstLine(initial.stdout, 10_000))
  assert.equal(initialReady.ready, true)
  initial.kill('SIGTERM')
  await exited(initial, 10_000)
  assert.equal((await store.read()).refreshToken, 'original')
  assert.deepEqual(seen, [])

  const bridge = spawn(process.execPath, [CLI, 'serve', 'webdav', '--bind=0.0.0.0'], { env })
  t.after(() => bridge.kill())
  const warning = firstLine(bridge.stderr, 10_000)
  const output = new Promise((resolve, reject) => {
    let buf = ''
    const timer = setTimeout(() => reject(new Error('WebDAV did not announce generated credentials')), 10_000)
    bridge.stdout.setEncoding('utf8').on('data', (chunk) => {
      buf += chunk
      const match = /^WebDAV: http:\/\/0\.0\.0\.0:(\d+)\/\nWebDAV username: (\S+)\nWebDAV password: (\S+)\n$/.exec(buf)
      if (match) {
        clearTimeout(timer)
        resolve(match.slice(1))
      }
    })
  })
  assert.match(await warning, /plain HTTP.*TLS/)
  const [port, username, password] = await output
  const status = await run(process.execPath, [CLI, 'status'], { env })
  const pid = Number(/Agent pid (\d+)/.exec(status.stdout)[1])
  t.after(() => {
    try { process.kill(pid, 'SIGTERM') } catch (error) { if (error.code !== 'ESRCH') throw error }
  })
  const url = `http://127.0.0.1:${port}/`
  const authorization = 'Basic ' + Buffer.from(`${username}:${password}`).toString('base64')
  const unauthorized = await request(url, { method: 'OPTIONS' })
  assert.equal(unauthorized.statusCode, 401)
  assert.match(unauthorized.headers['www-authenticate'], /^Basic /)
  assert.equal((await request(url, { method: 'OPTIONS', headers: { authorization } })).statusCode, 200)
  assert.equal((await request(url, { method: 'OPTIONS', headers: { authorization, origin: 'https://nas.example' } })).statusCode, 403)
  assert.equal((await store.read()).refreshToken, 'refresh-1')

  process.kill(pid, 'SIGTERM')
  await exited(bridge, 10_000)
  // Wait for shutdown to release ownership before offline logout starts an agent.
  const deadline = Date.now() + 5_000
  while (true) {
    try {
      await access(join(home, '.shieldfive', 'run', 'agent.lock'))
    } catch (error) {
      if (error.code === 'ENOENT') break
      throw error
    }
    assert.ok(Date.now() < deadline, 'resumed agent did not exit')
    await new Promise((resolve) => setTimeout(resolve, 25))
  }
  const logout = await run(process.execPath, [CLI, 'logout'], { env })
  assert.match(logout.stdout, /revoked on the server/)
  assert.equal(await store.read(), null)
  assert.deepEqual(seen, ['original', 'refresh-1', 'Bearer access-2'])
})

test('WebDAV environment bootstrap remembers the MFA session and restarts without login credentials', async (t) => {
  const { request } = await import('undici')
  const { rememberedSessionStore } = await import('../src/rememberedSession.mjs')
  const home = await mkdtemp('/tmp/sfi-bootstrap-')
  const passphrase = 'portable-docker-bootstrap-passphrase'
  const store = rememberedSessionStore({ home, passphrase })
  const password = 'fixture-login-password'
  const vaultPassword = 'fixture-vault-password'
  const rootKey = Buffer.alloc(32, 99)
  const salt = Buffer.alloc(16, 11)
  const iv = Buffer.alloc(12, 12)
  const material = await webcrypto.subtle.importKey('raw', Buffer.from(vaultPassword), 'PBKDF2', false, ['deriveKey'])
  const wrappingKey = await webcrypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 1000, hash: 'SHA-256' }, material,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt'],
  )
  const wrapped = await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv }, wrappingKey, rootKey)
  const user = { id: ACCOUNT, factors: [{ id: 'totp', factor_type: 'totp', status: 'verified' }] }
  const token = (aal) => [
    { alg: 'HS256', typ: 'JWT' }, { sub: ACCOUNT, aal, exp: Math.floor(Date.now() / 1000) + 3600 },
  ].map((part) => Buffer.from(JSON.stringify(part)).toString('base64url')).concat('fixture').join('.')
  const aal1 = token('aal1')
  const aal2 = token('aal2')
  const seen = []
  const stub = createServer(async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += chunk
    const body = raw && JSON.parse(raw)
    const json = (value) => res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify(value))
    if (req.url === '/api/auth/salt') return json({ authVersion: 1, authSalt: salt.toString('base64') })
    if (req.url === '/api/mobile/auth/login') {
      seen.push(body)
      return json({ accessToken: aal1, refreshToken: 'pre-mfa' })
    }
    if (req.url === '/auth/v1/user') return json(user)
    if (req.url === '/auth/v1/factors/totp/challenge') return json({ id: 'challenge' })
    if (req.url === '/auth/v1/factors/totp/verify') {
      seen.push(body)
      return json({ access_token: aal2, refresh_token: 'post-mfa', expires_in: 3600, user })
    }
    if (req.url === '/api/vault-key') {
      seen.push(req.headers.authorization)
      return json({
        ukKdf: 'pbkdf2-sha256', ukIterations: 1000, ukSalt: salt.toString('base64'), ukIv: iv.toString('base64'),
        rkWrappedByUk: Buffer.from(wrapped).toString('base64'),
      })
    }
    if (req.url.startsWith('/auth/v1/token?')) {
      seen.push(body.refresh_token)
      return json({ access_token: aal2, refresh_token: 'rotated', expires_in: 3600 })
    }
    res.writeHead(404).end()
  })
  t.after(async () => {
    stub.close()
    await rm(home, { recursive: true, force: true })
  })
  await new Promise((resolve) => stub.listen(0, '127.0.0.1', resolve))
  const base = `http://127.0.0.1:${stub.address().port}`
  const env = {
    PATH: process.env.PATH, HOME: home, SF_SESSION_PASSPHRASE: passphrase,
    SF_API_BASE_URL: base, SF_SUPABASE_URL: base, SF_SUPABASE_ANON_KEY: 'anon',
    SF_WEBDAV_AUTO_LOGIN: '1', SF_WEBDAV_USERNAME: 'dav', SF_WEBDAV_PASSWORD: 'fixture-dav-password',
    // Node 20 gates the WebSocket required by the installed Supabase SDK.
    ...(typeof WebSocket === 'undefined' && { NODE_OPTIONS: '--experimental-websocket' }),
  }

  for (const [extra, expectedRefresh] of [
    [{ SF_EMAIL: 'nas@example.test', SF_PASSWORD: password, SF_VAULT_PASSWORD: vaultPassword, SF_TOTP_CODE: '123456' }, 'post-mfa'],
    [{}, 'rotated'],
  ]) {
    const bridge = spawn(process.execPath, [CLI, 'serve', 'webdav', '--bind=0.0.0.0'], { env: { ...env, ...extra } })
    let agentPid
    try {
      let stderr = ''
      bridge.stderr.on('data', (chunk) => { stderr += chunk })
      const url = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`WebDAV did not start: ${stderr}`)), 15_000)
        let stdout = ''
        bridge.stdout.on('data', (chunk) => {
          stdout += chunk
          const match = /WebDAV: http:\/\/0\.0\.0\.0:(\d+)\//.exec(stdout)
          if (match) {
            clearTimeout(timer)
            resolve(`http://127.0.0.1:${match[1]}/`)
          }
        })
        bridge.once('exit', () => {
          clearTimeout(timer)
          reject(new Error(`WebDAV exited: ${stderr}`))
        })
      })
      const status = await run(process.execPath, [CLI, 'status'], { env })
      agentPid = Number(/Agent pid (\d+)/.exec(status.stdout)[1])
      const authorization = 'Basic ' + Buffer.from('dav:fixture-dav-password').toString('base64')
      assert.equal((await request(url, { method: 'OPTIONS', headers: { authorization, referer: url } })).statusCode, 200)
      const record = await store.read()
      assert.equal(record.refreshToken, expectedRefresh)
      assert.equal(record.rootKey, rootKey.toString('base64'))
    } finally {
      if (agentPid) process.kill(agentPid, 'SIGTERM')
      if (bridge.exitCode === null) {
        const done = exited(bridge, 10_000)
        bridge.kill('SIGTERM')
        await done
      }
      if (agentPid) {
        const runDir = join(home, '.shieldfive', 'run')
        const deadline = Date.now() + 5_000
        while (await access(join(runDir, 'agent.lock')).then(() => true, () => false)) {
          assert.ok(Date.now() < deadline, 'agent did not release its lock')
          await new Promise((resolve) => setTimeout(resolve, 25))
        }
      }
    }
  }
  assert.deepEqual(seen, [
    { email: 'nas@example.test', password }, { challenge_id: 'challenge', code: '123456' }, `Bearer ${aal2}`, 'post-mfa',
  ])
})
