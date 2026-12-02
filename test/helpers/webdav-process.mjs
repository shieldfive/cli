import { serveWebDav } from '../../src/webdav/http.mjs'
import { createVault } from '../../src/webdav/vault.mjs'

process.once('message', async ({ apiBaseUrl, key, propertyDirectory, uploadDirectory }) => {
  const rootKey = Buffer.from(key, 'base64')
  const controller = new AbortController()
  process.on('SIGTERM', () => controller.abort())
  process.once('disconnect', () => controller.abort())
  try {
    await serveWebDav({
      apiBaseUrl, rootKey, accessToken: 'test-bearer', propertyDirectory, uploadDirectory,
      signal: controller.signal, onReady: (info) => process.send(info),
      makeVault(options) {
        return createVault({
          ...options,
          async fetchImpl(url, init) {
            if (url.pathname === '/api/files/download/direct') return Response.json({
              url: `https://test-edge.invalid/${url.searchParams.get('token')}`, expiresAt: Date.now() + 300_000,
            }, { headers: { 'X-SF-Delivery': 'storage' } })
            if (init.headers.Authorization) throw new Error('Vault token sent to edge')
            return fetch(new URL('/fixture/edge' + url.pathname, apiBaseUrl), init)
          },
        })
      },
    })
  } finally {
    rootKey.fill(0)
    if (process.connected) process.disconnect()
  }
})
