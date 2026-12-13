import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import test from 'node:test'

import { fetchStorageQuota, formatStorageQuota } from '../src/storageQuota.mjs'

test('quota uses the current account total from the billing API', async (t) => {
  let total = 10
  const server = createServer((request, response) => {
    if (request.url !== '/api/subscription' || request.headers.authorization !== 'Bearer test-token') {
      response.writeHead(401).end()
      return
    }
    response.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({
      totalUsedBytes: 1024 ** 3,
      storageLimitBytes: total * 1000 * 1024 ** 3,
      storageMetered: true,
    }))
  })
  t.after(() => server.close())
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const config = {
    apiBaseUrl: `http://127.0.0.1:${server.address().port}`,
    accessToken: async () => 'test-token',
  }

  assert.equal(formatStorageQuota(await fetchStorageQuota(config)), '1 GB used of 10 TB')
  total = 7
  assert.equal(formatStorageQuota(await fetchStorageQuota(config)), '1 GB used of 7 TB')
  total = 5
  assert.equal(formatStorageQuota(await fetchStorageQuota(config)), '1 GB used of 5 TB')
})
