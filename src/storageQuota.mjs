import { networkRequest, readJson, resolveToken } from './network.mjs'

export async function fetchStorageQuota({ apiBaseUrl, accessToken, timeoutMs }) {
  const token = await resolveToken(accessToken)
  const response = await networkRequest(new URL('/api/subscription', apiBaseUrl), {
    headers: { Authorization: `Bearer ${token}` },
  }, 'Read storage usage', timeoutMs)
  if (!response.ok) throw new Error(`Could not read storage usage (HTTP ${response.status}).`)
  const body = await readJson(response, 'Read storage usage')
  const { totalUsedBytes, storageLimitBytes, storageMetered } = body
  if (![totalUsedBytes, storageLimitBytes].every((value) => Number.isSafeInteger(value) && value >= 0)) {
    throw new Error('The server returned an invalid storage quota.')
  }
  return { totalUsedBytes, storageLimitBytes, storageMetered: storageMetered !== false }
}

function formatBytes(bytes) {
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
  const unit = bytes === 0 ? 0 : Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1)
  const value = new Intl.NumberFormat('en', { maximumFractionDigits: 2 }).format(bytes / 1024 ** unit)
  return `${value} ${units[unit]}`
}

export function formatStorageQuota({ totalUsedBytes, storageLimitBytes, storageMetered }) {
  const used = formatBytes(totalUsedBytes)
  const planTbBytes = 1000 * 1024 ** 3
  const limit = storageLimitBytes >= planTbBytes && storageLimitBytes % planTbBytes === 0
    ? `${storageLimitBytes / planTbBytes} TB`
    : formatBytes(storageLimitBytes)
  return storageMetered ? `${used} used of ${limit}` : `${used} used (${limit} fair use)`
}

const KEEP_MS = 60_000
const WAIT_MS = 8_000

/**
 * Used and free bytes for a drive. Systems ask for them often, so an answer is
 * kept for a minute. Returns null when the server doesn't say: a listing must
 * never fail because of it.
 */
export function spaceReader({ apiBaseUrl, accessToken, now = Date.now, read = fetchStorageQuota }) {
  let last = null
  let readAt = -Infinity
  let running = null
  async function refresh() {
    try {
      const { totalUsedBytes: used, storageLimitBytes, storageMetered } = await read({ apiBaseUrl, accessToken, timeoutMs: WAIT_MS })
      // On a fair-use plan the number is not a limit, so nothing is "free".
      last = { used, available: storageMetered ? Math.max(0, storageLimitBytes - used) : undefined }
    } catch { /* keep what was known */ }
    readAt = now()
    running = null
    return last
  }
  return () => now() - readAt < KEEP_MS ? Promise.resolve(last) : running ??= refresh()
}
