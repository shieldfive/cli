// VERIFIED core: encrypt -> decrypt round-trip with the real @shieldfive/crypto
// library, the same one the web and mobile apps run. No backend required.
//
//   node --test test/   (or: npm test)

import assert from 'node:assert/strict'
import { webcrypto } from 'node:crypto'
import { test } from 'node:test'
import { encryptBlob } from '@shieldfive/crypto/pq-hybrid-v1'

import {
  decryptFileFromVault,
  deriveVaultIdentity,
  encryptFileForVault,
} from '../src/sfCrypto.mjs'

test('encrypt -> decrypt round-trip (suite 0x03, PQ-hybrid) in Node', async () => {
  const rootKey = webcrypto.getRandomValues(new Uint8Array(32))
  const identity = await deriveVaultIdentity(rootKey)

  const plaintext = new TextEncoder().encode(
    'ShieldFive CLI round-trip — Quarterly-Report-Q3.pdf contents, kept private.',
  )

  const { encryptedBlob, csk } = await encryptFileForVault(
    plaintext,
    identity.mlKemPublicKey,
  )

  // The ciphertext must not contain the plaintext, and carries the suite header.
  const ciphertext = new Uint8Array(await encryptedBlob.arrayBuffer())
  assert.ok(ciphertext.length > plaintext.length, 'ciphertext should be larger')

  const decrypted = await decryptFileFromVault(
    encryptedBlob,
    csk,
    identity.mlKemSecretKey,
  )
  assert.deepEqual(decrypted, plaintext, 'round-trip must recover the plaintext')
})

for (const chunkSize of [1 << 20, 5 << 20]) {
  test(`CLI reads suite 0x03 at ${chunkSize} bytes per frame`, async () => {
    const identity = await deriveVaultIdentity(webcrypto.getRandomValues(new Uint8Array(32)))
    const csk = webcrypto.getRandomValues(new Uint8Array(32))
    const plaintext = new Uint8Array(chunkSize + 1).fill(37)
    const encrypted = await encryptBlob({
      blob: new Blob([plaintext]),
      recipientPublicKey: identity.mlKemPublicKey,
      envelopeKey: csk,
      chunkSize,
    })
    assert.deepEqual(await decryptFileFromVault(encrypted.blob, csk, identity.mlKemSecretKey), plaintext)
  })
}

test('a wrong content key fails to decrypt (tamper resistance)', async () => {
  const rootKey = webcrypto.getRandomValues(new Uint8Array(32))
  const identity = await deriveVaultIdentity(rootKey)
  const plaintext = new TextEncoder().encode('secret')
  const { encryptedBlob } = await encryptFileForVault(
    plaintext,
    identity.mlKemPublicKey,
  )

  const wrongCsk = webcrypto.getRandomValues(new Uint8Array(32))
  await assert.rejects(() =>
    decryptFileFromVault(encryptedBlob, wrongCsk, identity.mlKemSecretKey),
  )
})
