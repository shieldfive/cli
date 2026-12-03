import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { test } from 'node:test'
import { promisify } from 'node:util'
import { request } from 'undici'

import { serveWebDav } from '../src/webdav/http.mjs'

const run = promisify(execFile)

function localUrl(value) {
  const url = new URL(value)
  assert.equal(url.protocol, 'http:')
  assert.equal(url.hostname, '127.0.0.1')
  return url.origin
}

test('WebDAV directory metadata and trash against local ShieldFive and Supabase', {
  skip: !process.env.SF_TEST_LOCAL_WEB || !process.env.SF_TEST_SUPABASE_DIR, timeout: 90_000,
}, async (t) => {
  const apiBaseUrl = localUrl(process.env.SF_TEST_LOCAL_WEB)
  const { stdout } = await run('supabase', ['status', '-o', 'json'], { cwd: process.env.SF_TEST_SUPABASE_DIR })
  const stack = JSON.parse(stdout)
  const db = localUrl(stack.API_URL)
  const email = `dav-${randomBytes(12).toString('hex')}@example.test`
  const password = randomBytes(32).toString('base64url')
  const admin = { apikey: stack.SERVICE_ROLE_KEY, Authorization: `Bearer ${stack.SERVICE_ROLE_KEY}` }
  async function auth(path, headers, method, data) {
    return fetch(db + '/auth/v1/' + path, {
      method, redirect: 'error', headers: { ...headers, 'Content-Type': 'application/json' },
      body: data && JSON.stringify(data),
    })
  }
  const created = await auth('admin/users', admin, 'POST', { email, password, email_confirm: true })
  assert.equal(created.status, 200, 'local fixture user creation')
  const { id } = await created.json()
  t.after(() => auth(`admin/users/${id}`, admin, 'DELETE'))
  const signedIn = await auth('token?grant_type=password', { apikey: stack.ANON_KEY }, 'POST', { email, password })
  assert.equal(signedIn.status, 200, 'local fixture sign-in')
  const { access_token: accessToken } = await signedIn.json()

  const controller = new AbortController()
  let onReady
  const ready = new Promise((resolve) => { onReady = resolve })
  const rootKey = randomBytes(32)
  const task = serveWebDav({ apiBaseUrl, accessToken, rootKey, signal: controller.signal, onReady })
  t.after(async () => {
    controller.abort()
    await task
    rootKey.fill(0)
  })
  const { url, credentials } = await Promise.race([ready, task])
  const { username, password: davPassword } = JSON.parse(await readFile(credentials))
  const authorization = 'Basic ' + Buffer.from(username + ':' + davPassword).toString('base64')
  async function dav(path, method, expected, headers = {}) {
    const { statusCode, body } = await request(new URL(path, url), {
      method, headers: { Authorization: authorization, ...headers },
    })
    const text = await body.text()
    assert.equal(statusCode, expected, `${method} ${path}`)
    return text
  }

  async function readFolders() {
    const endpoint = new URL('/rest/v1/folders', db)
    endpoint.searchParams.set('select', 'id,name,parent_id,is_bin')
    endpoint.searchParams.set('user_id', 'eq.' + id)
    const result = await fetch(endpoint, { headers: admin, redirect: 'error' })
    assert.equal(result.status, 200, 'read account folders from Supabase')
    return result.json()
  }

  const name = 'Test café 日本語'
  const path = '/' + encodeURIComponent(name)
  assert.doesNotMatch(await dav('/', 'PROPFIND', 207, { Depth: '1' }), /café/)
  const before = new Set((await readFolders()).map((row) => row.id))
  await dav(path, 'MKCOL', 201)
  assert.match(await dav('/', 'PROPFIND', 207, { Depth: '1' }), /café 日本語/)
  const createdFolders = (await readFolders()).filter((row) => !before.has(row.id) && !row.is_bin)
  assert.equal(createdFolders.length, 1, 'one new persisted folder')
  const [createdFolder] = createdFolders
  assert.equal(createdFolder.parent_id, null)
  await dav(path, 'MOVE', 201, { Destination: url + 'renamed' })
  const renamed = (await readFolders()).find((row) => row.id === createdFolder.id)
  assert.ok(renamed, 'rename preserved the folder ID')
  assert.equal(renamed.parent_id, null)
  assert.notEqual(renamed.name, createdFolder.name, 'rename changed persisted metadata')
  assert.match(await dav('/renamed', 'PROPFIND', 207, { Depth: '0' }), /renamed/)
  await dav('/renamed', 'DELETE', 204)
  await dav('/renamed', 'PROPFIND', 404, { Depth: '0' })

  const rows = await readFolders()
  const trash = rows.find((row) => row.is_bin)
  assert.ok(trash)
  assert.equal(rows.find((row) => row.id === createdFolder.id)?.parent_id, trash.id)
  assert.ok(rows.every((row) => JSON.parse(row.name).v === 6))
  assert.doesNotMatch(JSON.stringify(rows), /café|renamed/)
})
