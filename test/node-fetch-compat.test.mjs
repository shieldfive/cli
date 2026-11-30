import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { Agent, fetch as undiciFetch } from 'undici'

// Storage uploads pass an Agent from our bundled undici as `dispatcher`.
// Node 26's built-in fetch bundles a newer undici that rejects a foreign Agent
// (UND_ERR_INVALID_ARG), so storage requests must use undici's own fetch.
test('bundled undici fetch accepts the bundled Agent on this Node version', async () => {
  const server = createServer((req, res) => { req.resume(); req.on('end', () => res.end('ok')) })
  await new Promise((r) => server.listen(0, '127.0.0.1', r))
  const agent = new Agent()
  try {
    const { port } = server.address()
    const res = await undiciFetch(`http://127.0.0.1:${port}/part`, {
      method: 'PUT', body: new Uint8Array([1, 2, 3]), dispatcher: agent,
    })
    assert.equal(res.status, 200)
    assert.equal(await res.text(), 'ok')
  } finally {
    await agent.close()
    server.close()
  }
})
