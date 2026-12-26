// The WebDAV server on a program key, with the file layout a Cryptomator vault
// has (format 8). No Cryptomator code runs here: this shows that ShieldFive can
// hold such a vault, not that the app was tried.
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { join } from 'node:path'
import { test } from 'node:test'
import { request } from 'undici'

import { serveWebDav } from '../src/webdav/http.mjs'
import { programFixture } from './helpers/program.mjs'

async function start(t, { readOnly = false } = {}) {
  const f = await programFixture({ folders: ['Vault'] })
  const controller = new AbortController()
  let vault
  let task
  const connect = async () => {
    vault = await f.vault({ readOnly })
    const { url } = await new Promise((resolve, reject) => {
      task = serveWebDav({
        rootKey: Buffer.from(f.credential.secret), makeVault: () => vault, readOnly, username: 'u', password: 'p', bind: '127.0.0.1', signal: controller.signal,
        propertyDirectory: join(f.stateDirectory, 'props'), uploadDirectory: join(f.stateDirectory, 'uploads'), onReady: resolve,
      })
      task.catch(reject)
    })
    // Not fetch: it sends the headers of a browser, which the server refuses.
    return (method, path, { body, headers } = {}) => request(url + path.split('/').map(encodeURIComponent).join('/'), {
      method, body, headers: { authorization: 'Basic ' + Buffer.from('u:p').toString('base64'), ...(headers && { ...headers, ...(headers.destination && { destination: url + headers.destination }) }) },
    }).then(async (res) => ({ status: res.statusCode, bytes: Buffer.from(await res.body.arrayBuffer()) }))
  }
  t.after(async () => {
    controller.abort()
    await task
    await f.stop()
  })
  return { f, dav: await connect() }
}

test('holds a vault in the layout of Cryptomator format 8, five folders deep', async (t) => {
  const { f, dav } = await start(t)
  const id = () => randomBytes(20).toString('base64url')
  const root = `d/AB/${randomBytes(15).toString('hex').toUpperCase()}`
  const files = new Map([
    ['vault.cryptomator', randomBytes(400)], ['masterkey.cryptomator', randomBytes(350)],
    [`${root}/dirid.c9r`, randomBytes(68)], [`${root}/${id()}==.c9r`, randomBytes(6 * 1024 * 1024)],
    [`${root}/${id()}.c9r/dir.c9r`, Buffer.from('6b8d1f0e-1111-4222-8333-444455556666')],
    [`${root}/${id()}.c9s/name.c9s`, Buffer.from('n'.repeat(260))], [`${root}/${id()}.c9s/contents.c9r`, Buffer.alloc(0)],
  ])
  const made = new Set()
  for (const [path, body] of files) {
    const parts = path.split('/').slice(0, -1)
    for (let depth = 1; depth <= parts.length; depth++) {
      const folder = parts.slice(0, depth).join('/')
      if (!made.has(folder)) assert.equal((await dav('MKCOL', folder)).status, 201)
      made.add(folder)
    }
    assert.equal((await dav('PUT', path, { body })).status, 201, path)
  }
  // Cryptomator saves these by writing a new file over the old one.
  files.set('masterkey.cryptomator', randomBytes(360))
  assert.equal((await dav('PUT', 'masterkey.cryptomator', { body: files.get('masterkey.cryptomator') })).status, 204)
  const [from] = [...files.keys()].filter((path) => path.endsWith('==.c9r'))
  const to = `${root}/${id()}.c9r`
  assert.equal((await dav('MOVE', from, { headers: { destination: to } })).status, 201)
  files.set(to, files.get(from))
  files.delete(from)
  for (const [path, body] of files) assert.deepEqual((await dav('GET', path)).bytes, body, path)
  assert.equal((await dav('GET', from)).status, 404)
  const tree = (await f.tree(f.topIds[0])).filter((path) => !path.endsWith('/'))
  assert.deepEqual(tree, [...files.keys()].sort())
})

test('a WebDAV server on a read-only key refuses changes', async (t) => {
  const { dav } = await start(t, { readOnly: true })
  assert.equal((await dav('PROPFIND', '', { headers: { depth: '1' } })).status, 207)
  assert.equal((await dav('PUT', 'x', { body: 'x' })).status, 405)
})
