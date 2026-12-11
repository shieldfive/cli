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
