import assert from 'node:assert/strict'
import { test } from 'node:test'
import { randomBytes } from 'node:crypto'
import { request as httpRequest } from 'undici'
import { serveWebDav, failureReporter } from '../src/webdav/http.mjs'

test('failure reasons are private and rate limited by kind and reason', () => {
  const lines = []
  let time = 0
  const report = failureReporter((line) => lines.push(line), () => time)
  const error = { code: 'secretPassword', message: 'private.txt https://user:key@private.host' }
  report('GET', error, 502)
  report('GET', error, 502)
  report('GET', error, 502)
  assert.equal(lines.length, 1)
  time = 60_000
  report('GET', error, 502)
  assert.match(lines[1], /\(\+2 more\)/)
  assert.ok(lines.every((line) => !/secretPassword|private|user|key|host/.test(line)))
  report('PUT', { code: 'ECONNRESET' }, 503)
  assert.equal(lines.length, 3)
})

test('request failures reach foreground callback; transient resets retry, permanent failures do not', async () => {
  const controller = new AbortController()
  const lines = []
  let fail = { uploadNetworkError: true, networkCode: 'ECONNRESET' }
  let ready
  const started = new Promise((resolve) => { ready = resolve })
  const serving = serveWebDav({ rootKey: randomBytes(32), signal: controller.signal,
    username: 'test', password: 'secret', onReady: ready, onFailure: (line) => lines.push(line),
    makeVault: () => ({ root: { folder: true }, children: async () => { throw Object.assign(new Error('private.txt secret private.host'), fail) } }),
  })
  try {
    const { url } = await started
    const send = async (address, options) => {
      const { statusCode, headers, body } = await httpRequest(address, options)
      await body.dump()
      return { status: statusCode, headers: new Headers(headers) }
    }
    // Not fetch: the bridge refuses requests that look like a browser's.
    const request = () => send(url + 'private.txt', { headers: { Authorization: 'Basic ' + Buffer.from('test:secret').toString('base64') } })
    let response = await request()
    assert.equal(response.status, 503)
    assert.equal(response.headers.get('retry-after'), '10')
    fail = {}
    response = await request()
    assert.equal(response.status, 502)
    assert.equal(response.headers.get('retry-after'), null)
    assert.equal(lines.length, 2)
    assert.ok(lines.every((line) => !/private|secret|host/.test(line)))
    response = await send(url)
    assert.equal(response.status, 401)
    assert.equal(lines.length, 2)
  } finally { controller.abort(); await serving }
})
