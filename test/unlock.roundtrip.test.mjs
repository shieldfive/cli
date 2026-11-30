// VERIFIED: the password -> root-key unwrap, round-tripped against the same
// Argon2id KDF the apps use. (A real vault_keys row unwraps the same way; this
// proves the offline crypto without a backend.)

import assert from 'node:assert/strict'
import { pbkdf2Sync, webcrypto } from 'node:crypto'
import { test } from 'node:test'

import { deriveMasterSecret } from '@shieldfive/crypto/kdf/argon2id'

import { unlockRootKey } from '../src/unlock.mjs'

const subtle = webcrypto.subtle
const b64 = (u8) => Buffer.from(u8).toString('base64')

// Wrap a root key under an Argon2id user key (the inverse of unlock), producing
// the same fields the server's vault_keys row carries.
async function wrapRootKeyUnderPassword({ password, preset, rootKey }) {
  const salt = webcrypto.getRandomValues(new Uint8Array(16))
  const iv = webcrypto.getRandomValues(new Uint8Array(12))
  const { masterSecret } = await deriveMasterSecret({
    passphrase: password,
    salt,
    preset,
  })
  const uk = await subtle.importKey('raw', masterSecret, { name: 'AES-GCM' }, false, [
    'encrypt',
  ])
  const wrapped = new Uint8Array(
    await subtle.encrypt({ name: 'AES-GCM', iv }, uk, rootKey),
  )
  return {
    ukSalt: b64(salt),
    ukIv: b64(iv),
    ukKdf: 'argon2id',
    ukArgon2Preset: preset,
    rkWrappedByUk: b64(wrapped),
  }
}

test('unlockRootKey recovers a root key wrapped under an Argon2id user key', async () => {
  const password = 'correct horse battery staple'
  const rootKey = webcrypto.getRandomValues(new Uint8Array(32))
  const vaultKey = await wrapRootKeyUnderPassword({
    password,
    preset: 'moderate',
    rootKey,
  })

  const unlocked = await unlockRootKey({ password, vaultKey })
  assert.deepEqual(unlocked, rootKey)
})

test('a wrong password fails to unlock', async () => {
  const rootKey = webcrypto.getRandomValues(new Uint8Array(32))
  const vaultKey = await wrapRootKeyUnderPassword({
    password: 'the-right-password',
    preset: 'moderate',
    rootKey,
  })

  await assert.rejects(() =>
    unlockRootKey({ password: 'the-wrong-password', vaultKey }),
  )
})

// The web keyring trims the vault password before wrapping, so a vault created
// on the web with "  pw  " typed is wrapped under "pw". The CLI must open it
// with the password as typed.
test('a vault wrapped under the trimmed password (the web keyring) unlocks with surrounding whitespace typed', async () => {
  const rootKey = webcrypto.getRandomValues(new Uint8Array(32))
  const vaultKey = await wrapRootKeyUnderPassword({ password: 'spaced pw', preset: 'moderate', rootKey })
  assert.deepEqual(await unlockRootKey({ password: '  spaced pw \t', vaultKey }), rootKey)
})

test('a vault wrapped under the untrimmed password still unlocks (fallback)', async () => {
  const rootKey = webcrypto.getRandomValues(new Uint8Array(32))
  const vaultKey = await wrapRootKeyUnderPassword({ password: ' spaced pw ', preset: 'moderate', rootKey })
  assert.deepEqual(await unlockRootKey({ password: ' spaced pw ', vaultKey }), rootKey)
})

test('CLI vault unlock pauses uploads when the stored post-quantum key mismatches', async (t) => {
  const rootKey = webcrypto.getRandomValues(new Uint8Array(32))
  const password = 'test vault password'
  const salt = Buffer.alloc(16, 1)
  const iv = Buffer.alloc(12, 2)
  const userKey = await subtle.importKey('raw', pbkdf2Sync(password, salt, 1, 32, 'sha256'), 'AES-GCM', false, ['encrypt'])
  const wrapped = await subtle.encrypt({ name: 'AES-GCM', iv }, userKey, rootKey)
  const vaultKey = {
    rkWrappedByUk: b64(wrapped),
    ukKdf: 'pbkdf2-sha256',
    ukIterations: 1,
    ukSalt: b64(salt),
    ukIv: b64(iv),
  }
  const { fetchAndUnlockVault } = await import('../src/vault.mjs')
  const fetchMock = t.mock.method(globalThis, 'fetch', async () => Response.json({
    ...vaultKey,
    mlKemPublicKey: Buffer.alloc(1568, 1).toString('base64'),
  }))
  await assert.rejects(
    fetchAndUnlockVault({ apiBaseUrl: 'https://example.com', accessToken: 'test', password }),
    /Upload paused.*post-quantum key does not match/,
  )
  assert.equal(fetchMock.mock.callCount(), 1)
})
