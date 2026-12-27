import { execFile } from 'node:child_process'
import { isIP } from 'node:net'
import { promisify } from 'node:util'

const run = promisify(execFile)

export async function protectCredentialDirectory(directory) {
  // Node's mode bits do not set a private ACL on Windows.
  if (process.platform !== 'win32') return
  const options = { windowsHide: true, timeout: 10_000 }
  const { stdout } = await run('whoami.exe', ['/user', '/fo', 'csv', '/nh'], options)
  const sid = /"(S-1-\d+(?:-\d+)+)"/.exec(stdout)?.[1]
  if (!sid) throw new Error('Could not identify the Windows user for the credential file.')
  await run('icacls.exe', [directory, '/inheritance:r', '/grant:r', `*${sid}:(OI)(CI)F`], options)
}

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
