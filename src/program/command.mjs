// `sf serve s3` and `sf serve webdav --key-file`: serve what one program key
// opens. Needs no sign-in and never sees the vault password.

import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { parseConnectionString } from '@shieldfive/crypto/vault'

import { promptHidden } from '../prompt.mjs'
import { isLoopbackAddress, protectCredentialDirectory, webDavOptions, webDavReady } from '../webdav/options.mjs'

export const S3_PORT = 8790
const FLAGS = ['key-file', 'port', 'bind', 'read-only']

/** From --key-file, SF_PROGRAM_KEY or a prompt. Never from the command line, where others can read it. */
export async function readProgramKey(flags, { env = process.env, warn = () => {}, prompt = promptHidden } = {}) {
  let text
  if (flags['key-file'] !== undefined) {
    if (typeof flags['key-file'] !== 'string' || !flags['key-file']) throw new Error('--key-file needs a path: --key-file=<path>')
    text = await readFile(flags['key-file'], 'utf8')
    if (process.platform !== 'win32' && (await stat(flags['key-file'])).mode & 0o077) {
      warn('Warning: other users of this computer can read the key file. Run chmod 600 on it.')
    }
  } else text = env.SF_PROGRAM_KEY ?? await prompt('Program key: ')
  try {
    return parseConnectionString(text.trim())
  } catch {
    throw new Error('That is not a program key. Copy it again from ShieldFive: Settings > Program access.')
  }
}

export async function serveProgram(kind, flags, { apiBaseUrl, signal, print, warn }) {
  const allowed = kind === 's3' ? FLAGS : [...FLAGS, 'username', 'password', 'password-file']
  const unknown = Object.keys(flags).find((name) => !allowed.includes(name))
  if (unknown) throw new Error(`Unsupported option --${unknown} for sf serve ${kind} with a program key`)
  const port = flags.port ?? (kind === 's3' ? String(S3_PORT) : '0')
  if (typeof port !== 'string' || !/^\d+$/.test(port) || Number(port) > 65535) throw new Error('--port must be a number between 0 and 65535')
  if (flags['read-only'] !== undefined && flags['read-only'] !== true) throw new Error('Use --read-only without a value')
  const { bind } = webDavOptions({ bind: flags.bind })
  const credential = await readProgramKey(flags, { warn })
  if (!isLoopbackAddress(bind)) {
    warn(`Warning: ${kind === 's3' ? 'S3 here' : 'WebDAV'} uses plain HTTP. Files cross the network in clear text unless you put TLS in front.`)
  }
  const { createProgramVault } = await import('./vault.mjs')
  let vault
  try {
    vault = await createProgramVault({ credential, apiBaseUrl, signal, readOnly: flags['read-only'] === true })
  } catch (error) {
    throw error.reason ? new Error(error.reason) : error
  }
  if (vault.unreadable) warn(`${vault.unreadable} item${vault.unreadable === 1 ? ' has a name' : 's have names'} this key cannot open. ${vault.unreadable === 1 ? 'It is' : 'They are'} left out.`)
  const until = `This key ${vault.writable ? 'reads and writes' : 'only reads'} and works until ${new Date(vault.expiresAt).toLocaleDateString()}.`
  if (kind === 'webdav') {
    const { serveWebDav } = await import('../webdav/http.mjs')
    return serveWebDav({
      // The bridge uses this key only to seal its own small files.
      rootKey: credential.secret, makeVault: () => vault, readOnly: !vault.writable, signal, port: Number(port), bind,
      username: flags.username, password: flags.password,
      onReady: (ready) => print(`${webDavReady(ready)}\n${until}`),
    })
  }
  const { s3Credentials, serveS3 } = await import('../s3/http.mjs')
  const credentials = s3Credentials(credential)
  const directory = await mkdtemp(join(tmpdir(), 'shieldfive-s3-'))
  try {
    await protectCredentialDirectory(directory)
    const file = join(directory, 'credentials')
    await writeFile(file, `[default]\naws_access_key_id = ${credentials.accessKeyId}\naws_secret_access_key = ${credentials.secretAccessKey}\n`, { mode: 0o600, flag: 'wx' })
    await serveS3({
      vault, credentials, port: Number(port), bind, signal,
      onReady: ({ endpoint, bucket, accessKeyId }) => print([
        `S3 endpoint: ${endpoint}`, `Bucket: ${bucket}`, 'Region: us-east-1 (path-style addresses)',
        `Access key ID: ${accessKeyId}`, `Secret access key: in ${file}`, until,
      ].join('\n')),
    })
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
}
