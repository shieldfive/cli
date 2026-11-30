// ShieldFive CLI — fetch + unlock the vault key.
//
// One authenticated GET returns the vault_keys row (camelCase fields:
// rkWrappedByUk, ukSalt, ukIv, ukKdf, ukIterations? / ukArgon2Preset?), then the
// VERIFIED unlock crypto (unlock.mjs) unwraps the root key client-side. The GET
// is the only live part; the unwrap is offline and round-trip tested.

import { vaultMlKemPublicKey } from './uploadCrypto.mjs'
import { unlockRootKey } from './unlock.mjs'
import { networkRequest, readJson } from './network.mjs'
import { isRetryableStatus, responseError, retryDelayMs } from './upload.mjs'

const DEFAULT_VAULT_KEY_PATH = '/api/vault-key'

export async function fetchVaultKeyRecord({
  apiBaseUrl,
  accessToken,
  vaultKeyPath = DEFAULT_VAULT_KEY_PATH,
}) {
  const operation = 'Fetch vault key'
  let record
  for (let attempt = 1; ; attempt += 1) {
    try {
      const res = await networkRequest(new URL(vaultKeyPath, apiBaseUrl), {
        headers: { Authorization: `Bearer ${accessToken}` },
      }, operation)
      if (res.status === 404) {
        void res.body?.cancel().catch(() => {})
        throw new Error('No vault found for this account. Create your vault in the web app first.')
      }
      record = await readJson(res, operation)
      if (!res.ok) throw responseError(operation, res, record)
      break
    } catch (err) {
      if (attempt >= 3 || !(err.uploadNetworkError || isRetryableStatus(err.status))) throw err
      await new Promise((resolve) => setTimeout(resolve, retryDelayMs(attempt, err.retryAfterMs)))
    }
  }
  for (const field of ['rkWrappedByUk', 'ukSalt', 'ukIv', 'ukKdf']) {
    if (!record?.[field]) {
      throw new Error(`Vault key response is missing "${field}".`)
    }
  }
  return record
}

/**
 * Fetch the vault key with the access token, then unwrap the root key with the
 * vault password.
 * @returns {Promise<Uint8Array>} the 32-byte vault root key
 */
export async function fetchAndUnlockVault({ apiBaseUrl, accessToken, password }) {
  const record = await fetchVaultKeyRecord({ apiBaseUrl, accessToken })
  const rootKey = await unlockRootKey({ password, vaultKey: record })
  try {
    let derived
    try {
      derived = Buffer.from(await vaultMlKemPublicKey(rootKey)).toString('base64')
    } catch (cause) {
      throw new Error('Upload paused. Could not derive the post-quantum key. Unlock your vault again and retry.', { cause })
    }
    const mismatch = () => new Error('Upload paused. The stored post-quantum key does not match your vault key. Contact support to restore uploads.')
    if (record.mlKemPublicKey === derived) return rootKey
    if (typeof record.mlKemPublicKey === 'string') throw mismatch()
    if (record.mlKemPublicKey !== null) {
      throw new Error('Upload paused. Could not verify the stored post-quantum key.')
    }

    const operation = 'Register post-quantum vault key'
    const response = await networkRequest(new URL(DEFAULT_VAULT_KEY_PATH, apiBaseUrl), {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${accessToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ mlKemPublicKey: derived }),
    }, operation)
    const result = await readJson(response, operation)
    if (response.status === 409 && result.error === 'ml_kem_public_key_mismatch') throw mismatch()
    if (!response.ok || !['matched', 'stored'].includes(result.status)) {
      throw new Error('Upload paused. Could not register the post-quantum key. Retry or open your vault in the web app.')
    }
    return rootKey
  } catch (error) {
    rootKey.fill(0)
    throw error
  }
}
