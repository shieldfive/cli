import { isIP } from 'node:net'

export function isLoopbackAddress(address) {
  return address === '::1' || address?.startsWith('127.')
}

export function webDavOptions({ bind = '127.0.0.1', username, password } = {}) {
  if (!isIP(bind)) throw new Error('--bind must be an IPv4 or IPv6 address.')
  const loopback = isLoopbackAddress(bind)
  if (username !== undefined || password !== undefined) {
    if (typeof username !== 'string' || typeof password !== 'string' ||
      !/^[\x21-\x39\x3b-\x7e]{1,128}$/.test(username) ||
      !/^[\x20-\x7e]{1,512}$/.test(password)) {
      throw new Error('Supply both WebDAV credentials. Use printable ASCII and omit colons and spaces from the username.')
    }
  }
  return { bind, loopback, username, password }
}

export function webDavReady({ url, credentials, generated }) {
  return [
    `WebDAV: ${url}`,
    credentials && `Credentials file: ${credentials}`,
    generated && `WebDAV username: ${generated.username}\nWebDAV password: ${generated.password}`,
  ].filter(Boolean).join('\n')
}
