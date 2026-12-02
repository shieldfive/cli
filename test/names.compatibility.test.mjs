import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test } from 'node:test'

import { encryptNameV6, encryptNameV7 } from '@shieldfive/crypto/vault'

import { decryptStoredName } from '../src/names.mjs'
import { newRowBoundId } from '../src/upload.mjs'
import { base64ToBytes, encryptMetadataV4, generateRandomKeyB64 } from '../src/uploadCrypto.mjs'

test('older servers can still supply names without sidecars', async () => {
  const rootKey = generateRandomKeyB64()
  const parentKey = generateRandomKeyB64()
  const folderKey = base64ToBytes(parentKey)
  const legacy = JSON.stringify(await encryptMetadataV4('legacy.txt', rootKey))
  assert.equal(await decryptStoredName(legacy, parentKey, rootKey, randomUUID()), 'legacy.txt')

  const rowId = newRowBoundId()
  const name = 'row-bound.txt'
  const stored = JSON.stringify(await encryptNameV6({ name, folderKey, rowId }))
  assert.equal(await decryptStoredName(stored, parentKey, rootKey, rowId), name)
  assert.equal(await decryptStoredName(stored, parentKey, rootKey, rowId, null), name)

  const wrongRow = await encryptNameV7({ name: 'wrong.txt', folderKey, rowId: newRowBoundId() })
  assert.equal(await decryptStoredName(stored, parentKey, rootKey, rowId, JSON.stringify(wrongRow)), name)
})
