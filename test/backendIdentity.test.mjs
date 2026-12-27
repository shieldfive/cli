import { test } from 'node:test'
import assert from 'node:assert/strict'
import { backendStorageConfig, checkRememberedBackend } from '../src/rememberedSession.mjs'
import { refreshAccessToken } from '../src/auth.mjs'
import { runDoctor } from '../src/doctor.mjs'
const config = { apiBaseUrl: 'https://shieldfive.com', supabaseUrl: 'https://api.shieldfive.com' }
test('old and new remembered identities restore using the new transport', async () => {
  const old = backendStorageConfig(config)
  assert.equal(old.supabaseUrl, 'https://dskbmjpanehckhqzkclp.supabase.co')
  for (const record of [old, config]) {
    checkRememberedBackend(record, config)
    await refreshAccessToken({ ...config, anonKey: 'key', refreshToken: 'token', fetchImpl: async url => {
      assert.equal(new URL(url).host, 'api.shieldfive.com')
      return { ok: true, json: async () => ({ access_token: 'access', refresh_token: 'next', expires_in: 3600 }) }
    } })
  }
})
test('overrides keep their own identity and cannot restore production records', () => {
  const override = { ...config, supabaseUrl: 'https://example.test' }
  assert.deepEqual(backendStorageConfig(override), override)
  assert.throws(() => checkRememberedBackend(backendStorageConfig(config), override))
  checkRememberedBackend(override, override)
})
test('doctor reports the authentication host', async () => {
  const saved = globalThis.fetch
  globalThis.fetch = async () => ({ ok: true, status: 200, headers: new Headers({ date: new Date().toUTCString() }) })
  try { assert.match((await runDoctor(config)).join('\n'), /Authentication host: api.shieldfive.com/) }
  finally { globalThis.fetch = saved }
})
