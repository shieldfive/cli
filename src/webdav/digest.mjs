// HTTP Digest sign-in (RFC 7616) for a mounted drive. macOS refuses to send a
// Basic password without HTTPS, also to this computer, and shows a dialog
// instead. MD5 is what its WebDAV client speaks. It only proves the one-time
// password of a bridge that listens on this computer.
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'

const REALM = 'ShieldFive'
const md5 = (text) => createHash('md5').update(text).digest('hex')

function fields(header) {
  const found = {}
  for (const [, key, quoted, plain] of header.slice(7).matchAll(/([a-z]+)=(?:"((?:[^"\\]|\\.)*)"|([^\s,]+))/gi)) {
    if (key.toLowerCase() in found) return {}
    found[key.toLowerCase()] = quoted === undefined ? plain : quoted.replace(/\\(.)/g, '$1')
  }
  return found
}

export function digestAuth({ username, password }) {
  const nonce = randomBytes(24).toString('hex')
  const secret = md5(`${username}:${REALM}:${password}`)
  return {
    challenge: `Digest realm="${REALM}", qop="auth", algorithm=MD5, nonce="${nonce}"`,
    accepts({ method, url, headers }) {
      const header = headers.authorization ?? ''
      if (!/^digest /i.test(header)) return false
      const sent = fields(header)
      if (sent.username !== username || sent.realm !== REALM || sent.nonce !== nonce || sent.qop !== 'auth' ||
        sent.uri !== url || !/^[0-9a-f]{8}$/i.test(sent.nc ?? '') || !sent.cnonce) return false
      const expected = Buffer.from(md5([secret, nonce, sent.nc, sent.cnonce, 'auth', md5(`${method}:${sent.uri}`)].join(':')))
      const response = Buffer.from((sent.response ?? '').toLowerCase())
      return response.length === expected.length && timingSafeEqual(response, expected)
    },
  }
}
