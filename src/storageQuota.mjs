import { networkRequest, readJson, resolveToken } from './network.mjs'

export async function fetchStorageQuota({ apiBaseUrl, accessToken }) {
  const token = await resolveToken(accessToken)
  const response = await networkRequest(new URL('/api/subscription', apiBaseUrl), {
    headers: { Authorization: `Bearer ${token}` },
  }, 'Read storage usage')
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
