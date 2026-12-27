// The ShieldFive API as a program key sees it (/api/agent/v1).
//
// A program key is made in Settings > Program access. It carries a bearer token
// (the server stores only its SHA-256) and a secret the server never gets. The
// server checks the key, its folder and its permission on every request, so a
// revoked key fails on the next one.

import { setTimeout as delay } from 'node:timers/promises'
import { grantBearerToken } from '@shieldfive/crypto/vault'

import { DavError } from '../webdav/content.mjs'

const TIMEOUT_MS = 60_000
const ATTEMPTS = 4

export const KEY_REFUSED = 'This program key was revoked or has expired. Make a new one in ShieldFive: Settings > Program access.'

/** A refusal with the HTTP status a WebDAV or S3 client should see. */
function refusal(status, body) {
  const code = typeof body?.code === 'string' ? body.code : ''
  if (status === 401) return Object.assign(new DavError(403, KEY_REFUSED), { code: 'key_refused' })
  const [davStatus, reason] =
    code === 'write_budget_exhausted' ? [507, 'This program key has used its upload allowance. Make a new key.']
      : code === 'storage_limit' ? [507, 'Your ShieldFive storage is full.']
        : code === 'transfer_limit' || code === 'egress_cap' || body?.reason === 'egress_cap'
          ? [403, 'Your ShieldFive download limit is used up for now. Downloads start again when it resets.']
          : code === 'missing_scope' ? [403, 'This program key can only read.']
            : code === 'file_too_large' ? [413, 'That file is too large for one upload.']
              : status === 404 || status === 409 || status === 403 ? [status]
                : status === 429 || status === 503 ? [503]
                  : [502]
  return Object.assign(new DavError(davStatus, reason), { code, apiStatus: status, stored: body?.stored === true })
}

export function createProgramApi({ credential, apiBaseUrl, signal, fetchImpl = fetch }) {
  const origin = new URL(apiBaseUrl)
  if (origin.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(origin.hostname)) {
    throw new Error('SF_API_BASE_URL must be https (or localhost for development).')
  }
  const authorization = `Bearer ${grantBearerToken(credential)}`

  // `repeat` marks requests that can be sent again after a lost answer. A 429 is
  // always safe to repeat: the server refused before doing anything.
  async function send(method, path, { body, repeat = method === 'GET', stream = false } = {}) {
    for (let attempt = 1; ; attempt++) {
      signal.throwIfAborted()
      let res
      let failure
      const late = new AbortController()
      const timer = setTimeout(() => late.abort(new Error('No answer in time')), TIMEOUT_MS)
      try {
        res = await fetchImpl(new URL(`/api/agent/v1${path}`, origin), {
          method, redirect: 'error', signal: AbortSignal.any([signal, late.signal]),
          headers: { authorization, ...(body && { 'content-type': 'application/json' }) },
          body: body && JSON.stringify(body),
        })
        // The limit is for an answer that never starts. A file may take longer.
        if (res.ok) return stream ? res : await res.json()
        failure = refusal(res.status, await res.json().catch(() => null))
      } catch (cause) {
        signal.throwIfAborted()
        failure = Object.assign(new DavError(503, 'Could not reach ShieldFive.'), { cause, lost: true })
      } finally {
        clearTimeout(timer)
      }
      const again = res?.status === 429 ? failure.davStatus === 503 : repeat && failure.davStatus >= 502 && failure.davStatus !== 507
      if (!again || attempt >= ATTEMPTS) throw failure
      const wait = Number(res?.headers.get('retry-after')) * 1000 || (res?.status === 429 ? 10_000 : 500) * attempt
      await delay(Math.min(wait, 60_000), undefined, { signal })
    }
  }
  const call = send

  async function listAll(path, key) {
    const rows = []
    let after
    do {
      const page = await call('GET', `${path}?limit=1000${after ? `&after=${after}` : ''}`)
      rows.push(...page[key])
      if (page.next && page.next === after) throw new DavError(502)
      after = page.next
    } while (after)
    return rows
  }

  return {
    grant: () => call('GET', '/grant'),
    folders: () => listAll('/folders', 'folders'),
    files: () => listAll('/files', 'files'),
    createFolder: (body) => call('POST', '/folders', { body }),
    patchFile: (id, body) => call('PATCH', `/files/${id}`, { body }),
    patchFolder: (id, body) => call('PATCH', `/folders/${id}`, { body }),
    trash: (items) => call('POST', '/trash', { body: { items } }),
    startUpload: (body) => call('POST', '/files', { body }),
    cancelUpload: (id) => call('DELETE', `/files/${id}`),
    /**
     * Returns only when the server says that this file is stored. Anything else
     * throws, and the caller must keep the file it was going to replace.
     */
    async finalizeUpload(id, body) {
      for (let attempt = 1; ; attempt++) {
        try {
          return await call('POST', `/files/${id}/finalize`, { body })
        } catch (error) {
          // Finished by an earlier try whose answer was lost.
          if (error.apiStatus === 409 && error.stored) return {}
          // No answer, a server error, or an earlier try still at work.
          const unsure = error.lost || error.apiStatus >= 500 || error.apiStatus === 409
          if (!unsure || attempt >= ATTEMPTS) throw error
          await delay(1000 * attempt, undefined, { signal })
        }
      }
    },
    /** Where the ciphertext is: a short-lived `url`, or the bytes in `body`. */
    async download(id, renew) {
      const res = await send('POST', `/files/${id}/download?url=json${renew ? `&renew=${encodeURIComponent(renew)}` : ''}`, { repeat: true, stream: true })
      return res.headers.get('content-type')?.startsWith('application/json') ? res.json() : { body: res.body }
    },
  }
}
