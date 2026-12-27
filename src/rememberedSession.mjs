import { spawn } from 'node:child_process'
import { createCipheriv, createDecipheriv, randomBytes, scrypt } from 'node:crypto'
import { constants } from 'node:fs'
import { open, rename, rm } from 'node:fs/promises'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { assertPrivateDir, ensurePrivateDir, shieldfiveHome, UnsafeDirectoryError } from './agent/paths.mjs'

const deriveKey = promisify(scrypt)
const service = 'com.shieldfive.cli.remembered-session'
const aad = Buffer.from(service + ':1')
const maxBytes = 32_768

function keychain(home, action, value) {
  // Pass the payload through stdin. The security tool's -w argument would
  // otherwise expose the refresh token and vault key in the process list.
  const account = Buffer.from(home).toString('base64url')
  const args = action === 'find'
    ? ['find-generic-password', '-s', service, '-a', account, '-w']
    : ['-i']
  return new Promise((resolve, reject) => {
    const child = spawn('/usr/bin/security', args, { stdio: ['pipe', 'pipe', 'pipe'], timeout: 10_000 })
    let stdout = ''
    let stderr = ''
    child.stdout.setEncoding('utf8').on('data', (chunk) => { stdout += chunk })
    child.stderr.setEncoding('utf8').on('data', (chunk) => { stderr += chunk })
    child.stdin.on('error', () => {})
    child.on('error', () => reject(new Error('Could not access the macOS Keychain.')))
    child.on('close', (code) => {
      if (code === 0 && !/SecKeychain|SecItem/.test(stderr)) return resolve(stdout.trim())
      if ((action === 'find' || action === 'delete') && stderr.includes('could not be found')) return resolve(null)
      reject(new Error('Could not access the macOS Keychain. Unlock it and try again.'))
    })
    if (action === 'add') {
      child.stdin.end(`add-generic-password -U -s ${service} -a ${account} -w ${value}\n`)
    } else if (action === 'delete') {
      child.stdin.end(`delete-generic-password -s ${service} -a ${account}\n`)
    } else {
      child.stdin.end()
    }
  })
}

async function crypt(mode, passphrase, bytes) {
  // Header layout: salt (16), nonce (12), then ciphertext and GCM tag (16).
  if (mode === 'decrypt' && bytes.length < 45) throw new Error('Invalid remembered session file.')
  const salt = mode === 'encrypt' ? randomBytes(16) : bytes.subarray(0, 16)
  const nonce = mode === 'encrypt' ? randomBytes(12) : bytes.subarray(16, 28)
  const key = await deriveKey(passphrase, salt, 32, { N: 65_536, r: 8, p: 1, maxmem: 128 * 1024 ** 2 })
  try {
    if (mode === 'encrypt') {
      const cipher = createCipheriv('aes-256-gcm', key, nonce).setAAD(aad)
      return Buffer.concat([salt, nonce, cipher.update(bytes), cipher.final(), cipher.getAuthTag()])
    }
    const decipher = createDecipheriv('aes-256-gcm', key, nonce).setAAD(aad)
    decipher.setAuthTag(bytes.subarray(-16))
    return Buffer.concat([decipher.update(bytes.subarray(28, -16)), decipher.final()])
  } catch {
    throw new Error('Could not decrypt the remembered session. Check SF_SESSION_PASSPHRASE.')
  } finally {
    key.fill(0)
  }
}

export function rememberedSessionStore({ home, passphrase, platform = process.platform } = {}) {
  const directory = join(shieldfiveHome(home), 'remembered')
  const file = join(directory, 'session')
  const keychainHome = shieldfiveHome(home)

  function permissionsError(cause) {
    return new Error(
      `Cannot use the remembered session at ${file} as UID ${process.getuid()}. ` +
      'On TrueNAS, use a dedicated dataset with ACL Type set to POSIX. ' +
      'Set the remembered directory and session file owner to the WebDAV service user ' +
      '(for example apps, UID 568), then set their modes to 0700 and 0600 respectively. ' +
      'Use a regular file, and run sf login --remember as the same user with the same HOME as the service. ' +
      'See docs/webdav-nas.md.',
      { cause },
    )
  }

  async function fileHandle() {
    try {
      await assertPrivateDir(directory)
      const handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
      const info = await handle.stat()
      if (!info.isFile() || (info.mode & 0o777) !== 0o600 || info.uid !== process.getuid()) {
        await handle.close()
        throw permissionsError()
      }
      if (info.size > maxBytes) {
        await handle.close()
        throw new Error('The remembered session file is too large.')
      }
      return handle
    } catch (error) {
      if (error.code === 'ENOENT') return null
      if (error instanceof UnsafeDirectoryError || ['EACCES', 'EPERM', 'ELOOP'].includes(error.code)) {
        throw permissionsError(error)
      }
      throw error
    }
  }

  function requirePassphrase() {
    if (typeof passphrase !== 'string' || passphrase.length < 16) {
      throw new Error('Set SF_SESSION_PASSPHRASE to a strong passphrase of at least 16 characters for file storage.')
    }
  }

  return {
    async read() {
      if (platform === 'win32') return null
      const handle = await fileHandle()
      if (handle) {
        try {
          requirePassphrase()
          const plaintext = await crypt('decrypt', passphrase, await handle.readFile())
          try { return JSON.parse(plaintext.toString()) } finally { plaintext.fill(0) }
        } finally {
          await handle.close()
        }
      }
      if (platform !== 'darwin') return null
      const value = await keychain(keychainHome, 'find')
      return value ? JSON.parse(Buffer.from(value, 'base64url').toString()) : null
    },
    async save(record) {
      if (passphrase === undefined && platform === 'darwin') {
        await keychain(keychainHome, 'add', Buffer.from(JSON.stringify(record)).toString('base64url'))
        return
      }
      requirePassphrase()
      try {
        await ensurePrivateDir(directory)
      } catch (error) {
        if (error instanceof UnsafeDirectoryError || ['EACCES', 'EPERM'].includes(error.code)) {
          throw permissionsError(error)
        }
        throw error
      }
      const plaintext = Buffer.from(JSON.stringify(record))
      const temporary = join(directory, randomBytes(16).toString('hex'))
      try {
        const encrypted = await crypt('encrypt', passphrase, plaintext)
        const handle = await open(temporary, 'wx', 0o600)
        try {
          await handle.writeFile(encrypted)
          await handle.sync()
        } finally {
          await handle.close()
        }
        await rename(temporary, file)
      } finally {
        plaintext.fill(0)
        await rm(temporary, { force: true })
      }
    },
    async remove() {
      const handle = await fileHandle()
      if (handle) {
        await handle.close()
        await rm(file)
      } else if (platform === 'darwin') {
        await keychain(keychainHome, 'delete')
      }
    },
  }
}

// Transport aliases share a project; persisted identities must survive upgrades
// and remain readable by an already running older agent.
const ORIGINAL = {
  supabaseUrl: 'https://dskbmjpanehckhqzkclp.supabase.co',
}
export function backendStorageConfig(config) {
  const own = config.apiBaseUrl === 'https://shieldfive.com' && config.supabaseUrl === 'https://api.shieldfive.com'
  return own ? { ...config, ...ORIGINAL } : { ...config }
}

export function checkRememberedBackend(record, config) {
  record = backendStorageConfig(record)
  config = backendStorageConfig(config)
  if (record.apiBaseUrl !== config.apiBaseUrl || record.supabaseUrl !== config.supabaseUrl) {
    throw new Error('Use the original backend configuration to access the remembered session.')
  }
}
