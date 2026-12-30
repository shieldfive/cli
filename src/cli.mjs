#!/usr/bin/env node
// ShieldFive CLI (`sf`).
//
//   sf encrypt <folder>          encrypt each file locally (verified core demo)
//   sf login [--remember] [--idle=<hours>]    sign in once; an agent holds the session in memory
//   sf status                    is an agent running, and for which account
//   sf logout [--everywhere]     revoke the session and stop the agent
//   sf push <folder>             encrypt and upload every file, once
//   sf sync <folder> [--watch]   upload new and changed files
//   sf verify <file>...          is each file safely stored in your vault
//
// Push and sync use the signed-in agent when available. See docs/agent-design.md.

import { MAX_VERIFY_PATHS } from './agent/protocol.mjs'
import { webcrypto } from 'node:crypto'
import { lstat, readFile, readdir } from 'node:fs/promises'
import { join, resolve } from 'node:path'

import { assertMountSupported, driveSession } from './mount.mjs'
import { webDavOptions, webDavReady } from './webdav/options.mjs'
import { checkRememberedBackend, rememberedSessionStore } from './rememberedSession.mjs'
import { storageOutput } from './storageOutput.mjs'
import { showName, terminalJson, terminalText } from './terminalText.mjs'
import { assertAgentPlatform } from './agent/paths.mjs'
import { promptHidden, promptLine } from './prompt.mjs'
import { deriveVaultIdentity, encryptFileForVault } from './sfCrypto.mjs'

function usage() {
  process.stdout.write(
    [
      'sf <command>',
      '',
      '  login [--remember] [--idle=<hours>]      sign in once and start an agent (default: locks after 8 h without use)',
      '  status                      show whether an agent is running',
      '  quota                       show account storage usage and allowance',
      '  doctor                      test API, clock, and storage connectivity',
      '  --verbose / --debug         show storage hostnames for push, sync and doctor',
      '  logout [--everywhere]       revoke the session and stop the agent',
      '                              --everywhere also signs out your browser and phone',
      '  push <folder>               encrypt and upload every file in <folder>',
      '                              [--include-dotfiles]  also upload names starting with "."',
      '                              [--media]  upload into Media (the photo gallery) instead of',
      '                                a new Drive folder; subfolders become Media subfolders',
      '                              [--no-thumbnails]  skip making encrypted previews',
      '                              (symlinks are never followed; photo and video previews are',
      '                              made and encrypted here; video previews need ffmpeg)',
      '  names [--migrate] [--count-only]  list vault names as JSON Lines or print counts',
      '                              [--folder=<uuid>]  list files directly in one folder',
      '  thumbnails <folder>          add encrypted previews to photos/videos already pushed from',
      '                              <folder>, made from the local originals (no re-upload, no download)',
      '                              [--dry-run] count only  [--media] [--vault-folder=<a/b>]',
      '  tidy [<folder>] [--media]    move empty NAS/system folders (@eaDir, #recycle, ...) an',
      '                              earlier push made to the Bin [--dry-run] [--yes] [--delete]',
      '  sync <folder> [--watch]     upload new and changed files',
      '                              [--interval=<seconds>]  poll interval for --watch (default 5)',
      '  mount [--read-only]          open your vault as a drive in Finder or your file manager',
      '                              (Ctrl+C disconnects it)',
      '  serve webdav [--bind=<addr>] [--port=<port>] [--read-only]',
      '                              [--username=<name>] with SF_WEBDAV_PASSWORD, --password-file=<path>',
      '                              or --password (asks for it)',
      '  serve s3 --key-file=<path>  let S3 programs (rclone, backup tools) use the folders of',
      '                              one program key [--port=<port>] [--bind=<addr>] [--read-only]',
      '                              Make the key in ShieldFive: Settings > Program access.',
      '                              serve webdav takes --key-file too',
      '  verify <file>...            report whether each file is safely in your vault',
      '  encrypt <folder>            encrypt each file locally, upload nothing',
      '  inspect <folder>            count a migration source recursively; upload nothing',
      '  --help',
      '',
      'login, push and sync accept --allow-legacy-login: sign in even though the',
      'server asks for the raw password (auth version 1) for an account this',
      'computer has signed in to with a login secret. Refused by default.',
      '',
      'After sf login, push / sync / verify go through the agent and need nothing',
      'in the environment. Without an agent, push and sync use SF_EMAIL and',
      'SF_PASSWORD [SF_VAULT_PASSWORD if your vault',
      'password differs]. On Windows, set SF_EMAIL and SF_PASSWORD before',
      'running push or sync.',
      '',
    ].join('\n') + '\n',
  )
}

// Regular files directly in `folder`. lstat, not stat: a symlink is skipped
// rather than followed, so `sf push ~/project` cannot upload ~/.ssh/id_ed25519
// through a link that points out of the folder. Dotfiles (.env, .git, .DS_Store,
// sync's own manifest) are skipped unless includeDotfiles is set, matching sync.
async function* filesIn(folder, { includeDotfiles = false, skipped } = {}) {
  const names = await readdir(folder)
  for (let i = 0; i < names.length; i += 16) {
    const entries = await Promise.all(names.slice(i, i + 16).map(async name => {
      if (!includeDotfiles && name.startsWith('.')) {
        if (skipped) skipped.dotfiles++
        return null
      }
      const path = join(folder, name)
      return { name, path, info: await lstat(path) }
    }))
    for (const entry of entries) {
      if (!entry) continue
      const { name, path, info } = entry
      if (info.isFile()) yield { name, path, size: info.size }
      else if (!info.isDirectory()) skipped?.[info.isSymbolicLink() ? 'symlinks' : 'other'].push(name)
    }
  }
}

// Demonstrates the verified encryption end to end with an EPHEMERAL identity.
async function cmdEncrypt(folder) {
  const identity = await deriveVaultIdentity(
    webcrypto.getRandomValues(new Uint8Array(32)),
  )
  for await (const { name, path } of filesIn(folder)) {
    const bytes = new Uint8Array(await readFile(path))
    const { encryptedBlob, fileId } = await encryptFileForVault(
      bytes,
      identity.mlKemPublicKey,
    )
    process.stdout.write(
      `encrypted ${showName(name)}  ->  fileId ${Buffer.from(fileId).toString('hex')}  ` +
        `(${encryptedBlob.size} bytes ciphertext)\n`,
    )
  }
}

// ShieldFive's PUBLIC client configuration — the same values the website ships
// to every browser and the mobile app embeds. The anon key is a Supabase JWT
// with role=anon, gated by row-level security; it is designed to be public.
// All three default here and are overridable via env for development or a
// staging backend, so a normal user only needs SF_EMAIL + SF_PASSWORD.
const DEFAULTS = {
  apiBaseUrl: 'https://shieldfive.com',
  supabaseUrl: 'https://api.shieldfive.com',
  anonKey:
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRza2JtanBhbmVoY2tocXprY2xwIiwicm9sZSI6ImFub24iLCJpYXQiOjE3NzAxMTc3MzEsImV4cCI6MjA4NTY5MzczMX0.AK7K8tyrAWFWgfaa6vvTveqmKiMrL2nY1m7qS9TII9U',
}

function backendConfig() {
  const e = process.env
  return {
    apiBaseUrl: e.SF_API_BASE_URL || DEFAULTS.apiBaseUrl,
    supabaseUrl: e.SF_SUPABASE_URL || DEFAULTS.supabaseUrl,
    anonKey: e.SF_SUPABASE_ANON_KEY || DEFAULTS.anonKey,
  }
}

function envCredentialsSet() {
  return Boolean(process.env.SF_EMAIL && process.env.SF_PASSWORD)
}

function readLiveConfig(flags = {}) {
  const e = process.env
  const email = e.SF_EMAIL
  const password = e.SF_PASSWORD
  const missing = []
  if (!email) missing.push('SF_EMAIL')
  if (!password) missing.push('SF_PASSWORD')
  if (missing.length) {
    if (process.platform === 'win32') {
      throw new Error(`Set ${missing.join(' and ')} in your terminal, then run the command again.`)
    }
    throw new Error(
      `this command needs your ShieldFive account: run sf login, or set ` +
        `${missing.join(' and ')}.`,
    )
  }
  return {
    ...backendConfig(),
    email,
    password,
    vaultPassword: e.SF_VAULT_PASSWORD || password,
    allowLegacyLogin: flags['allow-legacy-login'] === true,
  }
}

// Source a TOTP code for the 2FA step-up: SF_TOTP_CODE if set (handy for
// scripting), otherwise prompt interactively. Only invoked when the account
// actually requires a step-up.
async function readTotpCode() {
  if (process.env.SF_TOTP_CODE) return process.env.SF_TOTP_CODE
  if (!process.stdin.isTTY) {
    throw new Error(
      'Two-factor code required but no terminal is attached. Set SF_TOTP_CODE ' +
        'to your current 6-digit authenticator code.',
    )
  }
  return promptLine('Two-factor code (6 digits): ')
}

// Sign in with two-factor step-up when enabled. Load network dependencies
// lazily so offline commands can run without @supabase/supabase-js.
async function signInAccount(cfg, { quiet = false } = {}) {
  const { signIn } = await import('./auth.mjs')
  const { fileAuthPin } = await import('./authPin.mjs')

  if (!quiet) process.stderr.write('signing in…\n')
  return signIn({
    apiBaseUrl: cfg.apiBaseUrl,
    supabaseUrl: cfg.supabaseUrl,
    anonKey: cfg.anonKey,
    email: cfg.email,
    password: cfg.password,
    getTotpCode: readTotpCode,
    authPin: fileAuthPin(),
    allowLegacyLogin: cfg.allowLegacyLogin === true,
  })
}

async function authAndUnlock(cfg, { quiet = false } = {}) {
  const { fetchAndUnlockVault } = await import('./vault.mjs')
  const { accessToken, refreshToken, expiresAt } = await signInAccount(cfg, { quiet })

  if (!quiet) process.stderr.write('unlocking vault…\n')
  const rootKey = await fetchAndUnlockVault({
    apiBaseUrl: cfg.apiBaseUrl,
    accessToken,
    password: cfg.vaultPassword,
  })
  // `sf sync --watch` outlives the access token (about an hour); it refreshes
  // through this, the same exchange the agent uses.
  const refreshSession = async (token) => {
    const { refreshAccessToken } = await import('./auth.mjs')
    return refreshAccessToken({ supabaseUrl: cfg.supabaseUrl, anonKey: cfg.anonKey, refreshToken: token })
  }
  return { accessToken, refreshToken, expiresAt, refreshSession, rootKey }
}

async function runningAgent() {
  const { agentStatus } = await import('./agent/client.mjs')
  const status = await agentStatus()
  return status?.unlocked ? status : null
}

async function runningAgentWithWarning() {
  const agent = await runningAgent()
  if (agent && envCredentialsSet()) {
    process.stderr.write(
      `Using the signed-in agent (account ${agent.account}). Remove SF_EMAIL and SF_PASSWORD from your environment and shell startup files.\n`,
    )
  }
  return agent
}

async function chooseAuth({ push = false } = {}) {
  const agent = await runningAgentWithWarning()
  if (agent && (!agent.nativeDirectFallback || (push && !agent.pushInventory))) {
    throw new Error('Your agent is from an earlier CLI version. Run sf logout, then sf login to start the upgraded agent.')
  }
  return { agent }
}

// Start the agent as a detached child and hand it the session over stdin.
async function launchAgent({ session, rootKey, config, idleMs, remember }) {
  const { spawn } = await import('node:child_process')
  const { fileURLToPath } = await import('node:url')

  // Only what the agent needs to find its home directory and reach the
  // network. Not SF_PASSWORD, not SF_TOTP_CODE, and nothing else the shell
  // happened to export.
  const env = {}
  for (const name of [
    'PATH', 'HOME', 'USER', 'LOGNAME', 'LANG',
    'SF_API_BASE_URL', 'SF_SUPABASE_URL', 'SF_SUPABASE_ANON_KEY', 'SF_STORAGE_IPV4',
    'HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY', 'NODE_EXTRA_CA_CERTS', 'NODE_USE_SYSTEM_CA',
  ]) {
    if (process.env[name]) env[name] = process.env[name]
  }

  const child = spawn(process.execPath, [fileURLToPath(import.meta.url), '__agent'], {
    detached: true,
    stdio: ['pipe', 'pipe', 'pipe'],
    env,
  })

  const ready = await new Promise((resolveReady, reject) => {
    let out = ''
    let err = ''
    const timer = setTimeout(() => {
      child.kill()
      reject(new Error(`The agent did not start within 15 s.${err ? ` ${err.trim()}` : ''}`))
    }, 15_000)

    child.stdout.setEncoding('utf8')
    child.stderr.setEncoding('utf8')
    child.stdout.on('data', (chunk) => {
      out += chunk
      const newline = out.indexOf('\n')
      if (newline === -1) return
      clearTimeout(timer)
      try {
        resolveReady(JSON.parse(out.slice(0, newline)))
      } catch {
        reject(new Error('The agent sent an unreadable start signal.'))
      }
    })
    child.stderr.on('data', (chunk) => {
      err += chunk
    })
    child.on('exit', (code) => {
      clearTimeout(timer)
      reject(new Error(`The agent exited before it was ready (code ${code}).${err ? ` ${err.trim()}` : ''}`))
    })

    child.stdin.end(
      JSON.stringify({
        session,
        rootKey: Buffer.from(rootKey).toString('base64'),
        config,
        idleMs,
        remember,
      }),
    )
  })

  child.stdout.destroy()
  child.stderr.destroy()
  child.unref()
  return ready
}

function readIdle(flags) {
  if (flags.idle === true) {
    throw new Error('--idle needs a value: sf login --idle=<hours>')
  }
  const hours = flags.idle === undefined ? 8 : Number(flags.idle)
  if (!Number.isFinite(hours) || hours * 60 < 1 || hours > 168) {
    throw new Error('--idle must be a number of hours from 1 minute (0.0167) to 168')
  }
  return { hours, ms: Math.round(hours * 3_600_000) }
}

function sessionStore() {
  return rememberedSessionStore({ passphrase: process.env.SF_SESSION_PASSPHRASE })
}

async function resumeRememberedAgent() {
  const record = await sessionStore().read()
  if (!record) return null
  const config = backendConfig()
  checkRememberedBackend(record, config)
  const rootKey = Buffer.from(record.rootKey, 'base64')
  try {
    await launchAgent({
      session: { userId: record.userId, refreshToken: record.refreshToken },
      rootKey, config, idleMs: record.idleMs,
      remember: { resume: true, passphrase: process.env.SF_SESSION_PASSPHRASE },
    })
  } finally {
    rootKey.fill(0)
  }
  return runningAgent()
}

async function cmdLogin(flags, { fromEnvironment = false } = {}) {
  assertAgentPlatform()
  const idle = readIdle(flags)
  if (flags.remember !== undefined && flags.remember !== true) throw new Error('Use --remember without a value.')
  const remember = flags.remember === true
  const passphrase = process.env.SF_SESSION_PASSPHRASE
  if (remember && (process.platform !== 'darwin' || passphrase !== undefined) && !(passphrase?.length >= 16)) {
    throw new Error('Set SF_SESSION_PASSPHRASE to a strong passphrase of at least 16 characters for file storage.')
  }

  const existing = await runningAgent()
  if (existing) {
    process.stdout.write(
      `Already logged in (account ${existing.account}, agent pid ${existing.pid}). ` +
        'Run sf logout first to use another account.\n',
    )
    return
  }
  if (await sessionStore().read()) throw new Error('Run sf logout before starting a new session.')
  if (!fromEnvironment && !process.stdin.isTTY) {
    throw new Error(
      'sf login needs an interactive terminal. It prompts for your password ' +
        'instead of reading it from the environment.',
    )
  }

  const cfg = backendConfig()
  if (fromEnvironment && (!process.env.SF_EMAIL || !process.env.SF_PASSWORD)) {
    throw new Error('Set SF_EMAIL and SF_PASSWORD for first startup, or run sf login --remember interactively.')
  }
  const email = process.env.SF_EMAIL || (await promptLine('Email: ')).trim()
  const password = fromEnvironment ? process.env.SF_PASSWORD : await promptHidden('Password: ')
  const vaultPassword = (fromEnvironment ? process.env.SF_VAULT_PASSWORD :
    await promptHidden('Vault password (press Enter if it is the same): ')) || password
  const getTotpCode = fromEnvironment ? () => {
    if (!process.env.SF_TOTP_CODE) {
      throw new Error('Set SF_TOTP_CODE to a fresh authenticator code for first startup.')
    }
    return process.env.SF_TOTP_CODE
  } : readTotpCode

  const { signIn } = await import('./auth.mjs')
  const { fileAuthPin } = await import('./authPin.mjs')
  const { fetchAndUnlockVault } = await import('./vault.mjs')

  process.stderr.write('signing in…\n')
  const session = await signIn({
    ...cfg, email, password, getTotpCode,
    authPin: fileAuthPin(),
    allowLegacyLogin: flags['allow-legacy-login'] === true,
  })

  process.stderr.write('unlocking vault…\n')
  const rootKey = await fetchAndUnlockVault({
    apiBaseUrl: cfg.apiBaseUrl,
    accessToken: session.accessToken,
    password: vaultPassword,
  })

  let started
  try {
    started = await launchAgent({
      session: { ...session, email: email.toLowerCase() }, rootKey, config: cfg,
      idleMs: idle.ms, remember: remember ? { passphrase } : undefined,
    })
  } finally {
    rootKey.fill(0)
  }

  process.stdout.write(
    `Logged in as ${email}. The agent (pid ${started.pid}) locks after ${idle.hours} h without activity. ` +
      (remember ? 'The session is remembered for WebDAV restarts. ' : 'The session is held in memory only. ') +
      'Run sf logout to end it.\n',
  )
}

async function cmdQuota(flags) {
  const { fetchStorageQuota, formatStorageQuota } = await import('./storageQuota.mjs')
  const { agent } = await chooseAuth()
  let quota
  if (agent) {
    if (!agent.storageQuota) throw new Error('Run sf logout and sf login to start the upgraded agent.')
    const { request } = await import('./agent/client.mjs')
    quota = await request('quota', {}, { timeoutMs: 65_000 })
  } else {
    const config = readLiveConfig(flags)
    const { accessToken } = await signInAccount(config)
    quota = await fetchStorageQuota({ apiBaseUrl: config.apiBaseUrl, accessToken })
  }
  process.stdout.write(formatStorageQuota(quota) + '\n')
}

async function cmdStatus() {
  const status = await runningAgent()
  if (!status) {
    process.stdout.write('Not logged in: no agent is running.\n')
    return
  }
  const totalMinutes = Math.round(status.idleLocksInSec / 60)
  const hours = Math.floor(totalMinutes / 60)
  const minutes = totalMinutes % 60
  process.stdout.write(
    `Logged in (account ${status.account}). Agent pid ${status.pid}; locks after ` +
      `${hours} h ${minutes} min without an upload, sync or verify.\n`,
  )
}

async function cmdLogout(flags) {
  const { AgentUnavailableError, request } = await import('./agent/client.mjs')
  const everywhere = flags.everywhere === true
  let result
  try {
    result = await request('logout', { everywhere }, { timeoutMs: 30_000 })
  } catch (err) {
    if (err instanceof AgentUnavailableError) {
      if (!await resumeRememberedAgent()) {
        process.stdout.write('Not logged in: no agent is running.\n')
        return
      }
      result = await request('logout', { everywhere }, { timeoutMs: 30_000 })
    } else {
      throw err
    }
  }

  if (result.sessionRevoked) {
    process.stdout.write(
      everywhere
        ? 'Logged out. Every ShieldFive session on this account was signed out, including your browser and phone.\n'
        : 'Logged out. The session was revoked on the server.\n',
    )
    return
  }

  // Both failures leave the key wiped here. They differ in what is known about
  // the session, and in what the user can do about it.
  process.exitCode = 1
  if (result.revokeStatus === 0) {
    process.stdout.write(
      'Logged out on this machine, but the server could not be reached, so the ' +
        'session is still valid there. Once you are online, run sf login and then ' +
        'sf logout --everywhere to end it.\n',
    )
  } else {
    process.stdout.write(
      `Logged out on this machine, but the server did not accept the sign-out ` +
        `(HTTP ${result.revokeStatus}). The session may already have ended. To be ` +
        'certain, run sf login and then sf logout --everywhere, which ends every ' +
        'session on this account, including your browser.\n',
    )
  }
}

// login -> unlock -> encrypt -> upload every file in the folder, once.
function printPushSummary(summary) {
  const failed = summary.failedCount ?? summary.failed.length
  const changed = summary.changedCount ?? summary.changed.length
  const skippedEmpty = summary.skippedEmptyCount ?? summary.skippedEmpty.length
  if (summary.failedCount !== undefined && failed) {
    stderr(`example upload failure: ${summary.failed[0]?.message}\n`)
  }
  if (summary.total === 0) stderr('Nothing to upload\n')
  const fmt = (n) => `${(n / 1e9).toFixed(2)} GB`
  stderr(
    `push summary: ${summary.uploaded}${summary.total == null ? '' : `/${summary.total}`} files uploaded (${fmt(summary.bytesUploaded)}), ` +
      `${summary.alreadyThere} already there, ${summary.foldersCreated} folders created` +
      (failed ? `, ${failed} failed` : '') +
      (changed ? `, ${changed} changed while uploading` : '') +
      (skippedEmpty ? `, ${skippedEmpty} empty skipped` : '') +
      '\n',
  )
  if (summary.stoppedBy) {
    stderr(`stopped: ${summary.stoppedBy.message}\nRun the same command again to resume.\n`)
    process.exitCode = 1
    return
  }
  if (summary.interrupted) {
    stderr(`interrupted with ${summary.notStarted} files not started; run the same command again to resume\n`)
    process.exitCode = 130
    return
  }
  if (failed || changed || skippedEmpty) {
    stderr('some files are not in the vault; run the same command again to retry them\n')
    process.exitCode = 2
  }
}


async function cmdDoctor(flags) {
  const { runDoctor } = await import('./doctor.mjs')
  const verbose = showStorageDetails
  let report
  let rootKey
  try {
    const agent = await runningAgentWithWarning()
    if (agent?.pushInventory) {
      const { request } = await import('./agent/client.mjs')
      report = await request('doctor', { verbose }, { timeoutMs: 9 * 60_000 })
    } else {
      const { createSessionTokens } = await import('./sync.mjs')
      report = await runDoctor({
        apiBaseUrl: backendConfig().apiBaseUrl,
        supabaseUrl: backendConfig().supabaseUrl,
        verbose,
        getSession: !agent && envCredentialsSet() ? async () => {
          const session = await authAndUnlock(readLiveConfig(flags), { quiet: true })
          rootKey = session.rootKey
          return {
            rootKey,
            accessToken: createSessionTokens({ ...session, refresh: session.refreshSession }),
          }
        } : undefined,
      })
      if (agent) report.push('FAIL Agent version (run sf logout, then sf login)')
    }
  } catch {
    report = ['FAIL Doctor (agent unavailable or diagnostic deadline reached)']
  } finally {
    rootKey?.fill(0)
  }
  stdout(report.join('\n') + '\n')
  if (report.some((line) => line.startsWith('FAIL '))) process.exitCode = 1
}

async function cmdPush(folder, flags) {
  try {
    await pushFolder(folder, flags)
  } catch (err) {
    const interrupted = err.code === 'interrupted'
    stderr(`push summary: ${interrupted ? 'interrupted' : 'stopped'} (${err.message})\n`)
    if (!interrupted) stderr('Run the same command again to resume.\n')
    process.exitCode = interrupted ? 130 : 1
  }
}

async function pushFolder(folder, flags) {
  const { agent } = await chooseAuth({ push: true })
  if (agent) {
    const { readdir: readDir } = await import('node:fs/promises')
    const entries = await readDir(resolve(folder), { withFileTypes: true })
    const tree = flags.media === true || entries.some((e) => e.isDirectory() && (flags['include-dotfiles'] === true || !e.name.startsWith('.')))
    if (tree) {
      const { request } = await import('./agent/client.mjs')
      stderr(
        `pushing ${flags.media === true ? 'into Media' : 'the folder tree'} through the agent\n`,
      )
      const controller = new AbortController()
      const interrupt = () => controller.abort()
      process.once('SIGINT', interrupt)
      let summary
      try {
        summary = await request(
          'push',
          {
            folder: resolve(folder),
            media: flags.media === true,
            includeDotfiles: flags['include-dotfiles'] === true,
            thumbnails: flags['no-thumbnails'] !== true && process.env.SF_NO_THUMBNAILS !== '1',
            progress: true,
          },
          {
            timeoutMs: 0,
            signal: controller.signal,
            onProgress: (message) => stderr(`${message}\n`),
          },
        )
      } finally {
        process.off('SIGINT', interrupt)
      }
      for (const n of summary.notes ?? []) stderr(`${n}\n`)
      printPushSummary(summary)
      return
    }
    const { request } = await import('./agent/client.mjs')
    stderr(`pushing to account ${agent.account} through the agent\n`)
    const { storageFailureLimit } = await import('./upload.mjs')
    const storageFailures = storageFailureLimit()
    const files = []
    const skipped = { symlinks: [], other: [], dotfiles: 0 }
    for await (const file of filesIn(resolve(folder), { ...pushListOptions(flags), skipped })) files.push(file)
    for (const name of skipped.symlinks.slice(0, 5)) stderr(`skipped ${showName(name)}: symbolic link (not followed)\n`)
    for (const name of skipped.other.slice(0, 5)) stderr(`skipped ${showName(name)}: not a regular file\n`)
    for (const kind of ['symlinks', 'other']) {
      if (skipped[kind].length > 5) stderr(`and ${skipped[kind].length - 5} more ${kind}\n`)
    }
    if (skipped.dotfiles || skipped.symlinks.length || skipped.other.length) stderr(`Left-out entries: ${skipped.dotfiles} hidden (use --include-dotfiles to send them), ${skipped.symlinks.length} symlinks, ${skipped.other.length} special files\n`)
    if (!files.length) stderr(skipped.dotfiles ? 'Nothing to upload: only hidden entries left out\n' : 'Nothing to upload\n')
    let differs = 0
    let uploaded = 0
    let stoppedBy
    let nativeDirect = false
    if (files.length) stderr(`Starting uploads: 0/${files.length} files uploaded.\n`)
    for (const { name, path } of files) {
      let result
      try {
        result = await request('upload', { path, progress: true, nativeDirect }, {
          timeoutMs: 0,
          onProgress: (message) => stderr(`${showName(name)}: ${message}\n`),
        })
      } catch (err) {
        if (['session_revoked', 'locked', 'agent_unavailable'].includes(err.code)) throw err
        stderr(`${err.code === 'empty_file_unsupported' ? 'skipped' : 'failed'} ${showName(name)}: ${err.message}\n`)
        differs++
        stoppedBy = storageFailures.record(err)
        if (stoppedBy) break
        continue
      }
      storageFailures.record()
      nativeDirect ||= result.nativeDirect === true
      if (result.matchesFileNow) {
        uploaded++
        stdout(`[${uploaded}/${files.length}] pushed ${showName(name)}\n`)
      } else {
        differs++
        stdout(
          `pushed ${showName(name)}, but it changed while uploading: the vault holds the ` +
            'version that was read, not the file as it is now\n',
        )
      }
    }
    // Non-zero so a script does not treat a file whose current contents are not
    // in the vault as pushed.
    stderr(`push summary: ${uploaded}/${files.length} files uploaded, ${differs} changed or skipped\n`)
    if (stoppedBy) throw stoppedBy
    if (differs) process.exitCode = 2
    return
  }

  const cfg = readLiveConfig(flags)
  const { runPush } = await import('./migrate.mjs')
  const { createSessionTokens } = await import('./sync.mjs')
  const session = await authAndUnlock(cfg)
  const accessToken = createSessionTokens({
    accessToken: session.accessToken,
    refreshToken: session.refreshToken,
    expiresAt: session.expiresAt,
    refresh: session.refreshSession,
  })

  // First Ctrl-C: start nothing new, let uploads in progress finish and be
  // recorded. Second: quit now. Either way a rerun picks up where this left off.
  const controller = new AbortController()
  const onSigint = () => {
    if (controller.signal.aborted) {
      stderr('\nquitting now; run the same command again to resume\n')
      process.exit(130)
    }
    controller.abort()
    stderr(
      '\nstopping: finishing the uploads in progress (Ctrl-C again to quit now). ' +
        'Run the same command again to resume.\n',
    )
  }
  process.on('SIGINT', onSigint)
  let summary
  try {
    summary = await runPush({
      source: folder,
      apiBaseUrl: cfg.apiBaseUrl,
      accessToken,
      rootKey: session.rootKey,
      account: cfg.email.toLowerCase(),
      includeDotfiles: pushListOptions(flags).includeDotfiles,
      media: flags.media === true,
      thumbnails: flags['no-thumbnails'] !== true && process.env.SF_NO_THUMBNAILS !== '1',
      signal: controller.signal,
      log: (message) => stdout(`${message}\n`),
      status: (message) => stderr(`${message}\n`),
    })
  } finally {
    process.off('SIGINT', onSigint)
  }
  printPushSummary(summary)
}

// Add encrypted previews to photos/videos already in the vault, from the local
// originals. Uploads previews only; never the files, never downloads.
function printThumbnailSummary(s, flags) {
  stderr(
    `vault: ${s.vaultFiles} files, ${s.media} photos/videos, ${s.haveThumbnail} already with a preview\n` +
      `local originals: ${s.matched} matched, ${s.noLocal} not found here, ${s.sizeDiffers} different size` +
      (s.unreadableName ? `, ${s.unreadableName} names could not be read` : '') + '\n' +
      (flags['dry-run'] === true
        ? `dry run: ${s.toDo} previews would be added (${s.alreadyDone} done by an earlier run). Nothing was sent.\n`
        : `previews: ${s.added} added, ${s.exists} already there, ${s.noPreview} not possible (format or no encoder), ${s.failed} failed\n`),
  )
  if (s.interrupted) process.exitCode = 130
  else if (s.failed) process.exitCode = 2
}

async function cmdNames(flags) {
  const folderId = flags.folder
  if (folderId !== undefined && (typeof folderId !== 'string' || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(folderId))) {
    throw new Error('Use --folder=<uuid> to list names in one folder')
  }
  const cfg = readLiveConfig(flags)
  const { runNames } = await import('./names.mjs')
  const { createSessionTokens } = await import('./sync.mjs')
  const session = await authAndUnlock(cfg)
  const accessToken = createSessionTokens({
    accessToken: session.accessToken,
    refreshToken: session.refreshToken,
    expiresAt: session.expiresAt,
    refresh: session.refreshSession,
  })
  const countOnly = flags['count-only'] === true
  const summary = await runNames({
    apiBaseUrl: cfg.apiBaseUrl,
    accessToken,
    rootKey: session.rootKey,
    folderId: folderId?.toLowerCase(),
    migrate: flags.migrate === true,
    output: countOnly ? undefined : process.stdout,
  })
  const stream = countOnly ? process.stdout : process.stderr
  stream.write(JSON.stringify(summary) + '\n')
  if (summary.unreadable) process.exitCode = 2
}

async function cmdThumbnails(folder, flags) {
  const { agent } = await chooseAuth()
  if (agent) {
    const { request } = await import('./agent/client.mjs')
    process.stderr.write(`adding previews for account ${agent.account} through the agent; prints a summary at the end\n`)
    const s = await request(
      'thumbnails',
      { folder: resolve(folder), media: flags.media === true, vaultFolder: typeof flags['vault-folder'] === 'string' ? flags['vault-folder'] : null, dryRun: flags['dry-run'] === true, progress: true },
      { timeoutMs: 0, onProgress: (message) => stderr(`${message}\n`) },
    )
    printThumbnailSummary(s, flags)
    return
  }
  const cfg = readLiveConfig(flags)
  const { runBackfill } = await import('./thumbnailBackfill.mjs')
  const { createSessionTokens } = await import('./sync.mjs')
  const session = await authAndUnlock(cfg)
  const accessToken = createSessionTokens({
    accessToken: session.accessToken,
    refreshToken: session.refreshToken,
    expiresAt: session.expiresAt,
    refresh: session.refreshSession,
  })
  const controller = new AbortController()
  const onSigint = () => {
    if (controller.signal.aborted) process.exit(130)
    controller.abort()
    process.stderr.write('\nstopping after the previews in progress; run again to resume\n')
  }
  process.on('SIGINT', onSigint)
  let s
  try {
    s = await runBackfill({
      source: folder,
      apiBaseUrl: cfg.apiBaseUrl,
      accessToken,
      rootKey: session.rootKey,
      account: cfg.email.toLowerCase(),
      media: flags.media === true,
      vaultFolder: typeof flags['vault-folder'] === 'string' ? flags['vault-folder'] : null,
      dryRun: flags['dry-run'] === true,
      signal: controller.signal,
    })
  } finally {
    process.off('SIGINT', onSigint)
  }
  printThumbnailSummary(s, flags)
}

// Move empty NAS/system folders (@eaDir, #recycle, ...) an earlier push made
// into the Bin, or with --delete delete them for good. Counts first and asks;
// --yes skips the question, --dry-run only counts. Works through the agent
// (sf login) or with SF_EMAIL / SF_PASSWORD.
async function cmdTidy(folder, flags) {
  if (!folder && flags.media !== true && typeof flags['vault-folder'] !== 'string') {
    throw new Error('tidy needs --media, --vault-folder=<path>, or the local <folder> you pushed')
  }
  const purge = flags.delete === true
  const where = flags.media === true ? '--media' : typeof flags['vault-folder'] === 'string' ? `--vault-folder="${flags['vault-folder']}"` : `"${folder}"`
  const base = {
    folder: folder ? resolve(folder) : null,
    media: flags.media === true,
    vaultFolder: typeof flags['vault-folder'] === 'string' ? flags['vault-folder'] : null,
  }
  const { agent } = await chooseAuth()
  let run
  if (agent) {
    const { request } = await import('./agent/client.mjs')
    process.stderr.write(`checking account ${agent.account} through the agent\n`)
    run = (args) => request('tidy', { ...base, ...args }, { timeoutMs: 0 })
  } else {
    const cfg = readLiveConfig(flags)
    const { runTidy } = await import('./tidy.mjs')
    const { createSessionTokens } = await import('./sync.mjs')
    const session = await authAndUnlock(cfg)
    const accessToken = createSessionTokens({
      accessToken: session.accessToken,
      refreshToken: session.refreshToken,
      expiresAt: session.expiresAt,
      refresh: session.refreshSession,
    })
    run = (args) =>
      runTidy({
        source: base.folder ?? '.',
        apiBaseUrl: cfg.apiBaseUrl,
        accessToken,
        rootKey: session.rootKey,
        account: cfg.email.toLowerCase(),
        media: base.media,
        vaultFolder: base.vaultFolder,
        status: (m) => stderr(`${m}\n`),
        ...args,
      })
  }
  // Count first (also what is already in the Bin when --delete is given).
  const plan = await run({ apply: false, purge })
  const total = plan.empty + (plan.inBin ?? 0)
  process.stderr.write(
    `${plan.empty} empty NAS/system folders (${plan.emptyFolders} folders with their subfolders) found` +
      (plan.inBin ? `, plus ${plan.inBin} already in the Bin` : '') +
      `; ${plan.keptWithFiles} hold files and are never touched. Your vault has ${plan.vaultFolders} folders.\n`,
  )
  if (total === 0) {
    process.stderr.write('nothing to tidy\n')
    return
  }
  if (flags['dry-run'] === true) {
    process.stderr.write(
      'dry run: nothing was changed. Next:\n' +
        `  sf tidy ${where} --delete   delete these empty folders for good (frees folder slots; Bin folders still count toward the limit)\n` +
        `  sf tidy ${where}            only move them to the Bin\n`,
    )
    return
  }
  if (flags.yes !== true) {
    const q = purge
      ? `Delete these ${total} empty folders for good? Folders with files are skipped. [y/N] `
      : `Move these ${plan.empty} empty folders to the Bin? [y/N] `
    if (!/^y(es)?$/i.test((await promptLine(q)).trim())) {
      process.stderr.write('nothing changed\n')
      return
    }
  }
  const s = await run({ apply: true, purge })
  process.stderr.write(
    `moved ${s.movedToBin} folders (${s.foldersMoved} with their subfolders) to the Bin` +
      (purge ? `; deleted ${s.purged} for good` + (s.skippedNotEmpty ? `; ${s.skippedNotEmpty} skipped because they now hold files` : '') : '') + '\n' +
      (purge ? '' : `Folders in the Bin still count toward the folder limit; run sf tidy ${where} --delete to free them.\n`),
  )
}

function pushListOptions(flags) {
  return { includeDotfiles: flags['include-dotfiles'] === true }
}

async function syncViaAgent(folder, { watch, intervalMs }, agent) {
  const { AgentUnavailableError, request } = await import('./agent/client.mjs')
  const controller = new AbortController()
  const onSigint = () => {
    process.stderr.write('\nstopping…\n')
    controller.abort()
  }
  if (watch) process.on('SIGINT', onSigint)
  process.stderr.write(`syncing to account ${agent.account} through the agent\n`)

  let nativeDirect = false
  try {
    do {
      let summary
      try {
        summary = await request('sync', { folder, progress: true, nativeDirect }, {
          timeoutMs: 0,
          onProgress: (message) => stderr(`${message}\n`),
        })
      } catch (err) {
        if (err instanceof AgentUnavailableError || err.code === 'locked') {
          throw new Error('The agent was locked or logged out. Run sf login to continue.')
        }
        throw err
      }
      nativeDirect ||= summary.nativeDirect === true
      for (const e of summary.errors) stdout(`failed ${showName(e.path)}: ${e.message}\n`)
      process.stderr.write(
        `pass: ${summary.uploaded} synced, ${summary.skipped} unchanged` +
          (summary.changed ? `, ${summary.changed} changed while uploading (uploaded again on the next pass)` : '') +
          (summary.failed ? `, ${summary.failed} failed` : '') +
          '\n',
      )
      if (summary.stoppedBy) throw new Error(summary.stoppedBy)
      if (!watch && summary.failed) process.exitCode = 2
      if (!watch || controller.signal.aborted) break
      await new Promise((r) => {
        const timer = setTimeout(r, intervalMs)
        controller.signal.addEventListener(
          'abort',
          () => {
            clearTimeout(timer)
            r()
          },
          { once: true },
        )
      })
    } while (!controller.signal.aborted)
  } finally {
    if (watch) process.off('SIGINT', onSigint)
  }
}

// login -> unlock -> mirror new/changed files into the vault, once or on a loop.
async function cmdSync(folder, { watch, intervalMs }, flags) {
  const { agent } = await chooseAuth()
  if (agent) return syncViaAgent(resolve(folder), { watch, intervalMs }, agent)

  const cfg = readLiveConfig(flags)
  const { uploadFile } = await import('./upload.mjs')
  const { runSync } = await import('./sync.mjs')

  await runSync({
    cfg,
    folder,
    watch,
    intervalMs,
    authAndUnlock,
    uploadFn: uploadFile,
    log: (message) => stdout(`${message}\n`),
    status: (message) => stderr(`${message}\n`),
  })
}

// A password on the command line is visible to every user of the computer in
// the process list, and stays in shell history. --password=<value> still works,
// for scripts that use it, with a warning; the other ways do not show it.
async function webDavPassword(flags) {
  if (flags['password-file'] !== undefined) {
    if (flags.password !== undefined) throw new Error('Use --password-file or --password, not both')
    if (typeof flags['password-file'] !== 'string' || !flags['password-file']) throw new Error('--password-file needs a path: --password-file=<path>')
    return (await readFile(flags['password-file'], 'utf8')).replace(/\r?\n$/, '')
  }
  if (flags.password === undefined) return process.env.SF_WEBDAV_PASSWORD
  if (flags.password === true) return promptHidden('WebDAV password: ')
  // Replaces the arguments ps shows, where the system allows it.
  process.title = 'sf serve webdav'
  process.stderr.write(
    'Warning: --password=<password> can be seen by other users of this computer while sf starts, and stays in your shell ' +
      'history. Use SF_WEBDAV_PASSWORD, --password-file=<path>, or --password alone to type it.\n',
  )
  return flags.password
}

async function cmdServeProgram(kind, flags) {
  const { serveProgram } = await import('./program/command.mjs')
  const controller = new AbortController()
  const stop = () => controller.abort()
  const signals = ['SIGINT', 'SIGTERM', ...(process.platform === 'win32' ? [] : ['SIGHUP'])]
  for (const signal of signals) process.on(signal, stop)
  try {
    const password = kind === 'webdav' ? await webDavPassword(flags) : undefined
    const username = kind === 'webdav' ? flags.username ?? process.env.SF_WEBDAV_USERNAME : undefined
    await serveProgram(kind, { ...flags, ...(password !== undefined && { password }), ...(username !== undefined && { username }) }, {
      apiBaseUrl: backendConfig().apiBaseUrl, signal: controller.signal,
      print: (text) => stdout(`${text}\n`), warn: (text) => process.stderr.write(`${text}\n`),
    })
  } catch (error) {
    if (!controller.signal.aborted) throw error
  } finally {
    for (const signal of signals) process.off(signal, stop)
  }
}

async function cmdMount(flags) {
  assertMountSupported()
  if (Object.keys(flags).some((name) => !['read-only', 'allow-legacy-login'].includes(name))) {
    throw new Error('Usage: sf mount [--read-only]')
  }
  await cmdWebDav(flags, { mount: true })
}

async function cmdWebDav(flags, { mount = false } = {}) {
  const value = flags.port ?? '0'
  if (typeof value !== 'string' || !/^\d+$/.test(value) || Number(value) > 65535) {
    throw new Error('--port must be a number between 0 and 65535')
  }
  if (flags['read-only'] !== undefined && flags['read-only'] !== true) {
    throw new Error('Use --read-only without a value')
  }
  if (Object.keys(flags).some((name) => !['port', 'bind', 'username', 'password', 'password-file', 'read-only', 'allow-legacy-login'].includes(name))) {
    throw new Error('Unsupported WebDAV flag')
  }
  const { loopback, ...dav } = webDavOptions({
    bind: flags.bind,
    // A drive always gets one-time credentials of its own.
    username: mount ? undefined : flags.username ?? process.env.SF_WEBDAV_USERNAME,
    password: mount ? undefined : await webDavPassword(flags),
  })
  const options = { ...dav, port: Number(value), readOnly: flags['read-only'] === true, ...(mount && { mount }) }
  if (!loopback) {
    process.stderr.write('Warning: WebDAV uses plain HTTP. Basic credentials and files cross the network in clear text unless you put TLS in front.\n')
  }
  const controller = new AbortController()
  const signals = ['SIGINT', 'SIGTERM', ...(process.platform === 'win32' ? [] : ['SIGHUP'])]
  const drive = mount ? driveSession({
    endBridge: () => controller.abort(),
    print: (text) => stdout(`${text}\n`),
    warn: (text) => process.stderr.write(`${text}\n`),
  }) : null
  const stop = () => { if (drive) void drive.stop(); else controller.abort() }
  const report = (text) => { if (drive) drive.line(text); else stdout(`${text}\n`) }
  for (const signal of signals) process.on(signal, stop)
  try {
    let agent = await runningAgentWithWarning() ?? await resumeRememberedAgent()
    if (!agent && process.env.SF_WEBDAV_AUTO_LOGIN === '1') {
      await cmdLogin({ remember: true, 'allow-legacy-login': flags['allow-legacy-login'] }, { fromEnvironment: true })
      agent = await runningAgent()
      if (!agent) throw new Error('The remembered WebDAV agent did not start.')
    }
    if (agent) {
      if (!agent.webdav || ((!loopback || options.username !== undefined || flags.bind !== undefined) && !agent.webdavBind) || (mount && !agent.webdavMount)) throw new Error('Run sf logout and sf login to start the upgraded agent.')
      const { request } = await import('./agent/client.mjs')
      await request('webdav', options, {
        timeoutMs: 0, signal: controller.signal, onProgress: report,
      })
      return
    }

    const cfg = readLiveConfig(flags)
    const session = await authAndUnlock(cfg)
    try {
      const { createSessionTokens } = await import('./sync.mjs')
      const { serveWebDav } = await import('./webdav/http.mjs')
      await serveWebDav({
        apiBaseUrl: cfg.apiBaseUrl, rootKey: session.rootKey,
        accessToken: createSessionTokens({ ...session, refresh: session.refreshSession }),
        ...options, signal: controller.signal,
        onReady: (ready) => report(webDavReady(ready)),
        onNotSaved: report,
        onFailure: report,
      })
    } finally {
      session.rootKey.fill(0)
    }
  } catch (error) {
    if (!controller.signal.aborted) throw error
  } finally {
    await drive?.bridgeEnded()
    for (const signal of signals) process.off(signal, stop)
  }
  if (drive?.failed) process.exitCode = 1
}

const STATE_LABELS = {
  verified: 'backed up',
  missing: 'NOT confirmed',
  changed_since_upload: 'changed since upload',
  not_in_ledger: 'no upload record',
  unreadable: 'unreadable',
}

async function cmdVerify(paths) {
  if (!paths.length) throw new Error('verify needs at least one file')
  const { request } = await import('./agent/client.mjs')
  const results = []
  // Keep socket messages small and match the vault endpoint’s batch size.
  const batchSize = Math.min(MAX_VERIFY_PATHS, 100)
  for (let i = 0; i < paths.length; i += batchSize) {
    const batch = paths.slice(i, i + batchSize).map((p) => resolve(p))
    const prefix = paths.length > batchSize ? `Files ${i + 1}–${i + batch.length} of ${paths.length}: ` : ''
    results.push(...await request('verify', { paths: batch, progress: true }, {
      timeoutMs: 0,
      onProgress: (message) => stderr(`${prefix}${message}\n`),
    }))
  }

  for (const r of results) {
    const label = STATE_LABELS[r.state] ?? r.state
    const note = r.matchedPath ? `  (same bytes as ${showName(r.matchedPath)})` : r.reason ? `  (${r.reason})` : ''
    process.stdout.write(`${label.padEnd(22)} ${showName(r.path)}${terminalText(note)}\n`)
  }
  // Exit 0 only when every file is confirmed, so a script can gate on it.
  if (!results.every((r) => r.state === 'verified')) process.exitCode = 2
}

// Minimal parse: first non-flag arg after the command is the positional; --flag
// and --flag=value are collected. Enough for `sf sync <folder> --watch
// --interval=10`.
function parseArgs(argv) {
  const positionals = []
  const flags = {}
  for (const token of argv) {
    if (token.startsWith('--')) {
      const equals = token.indexOf('=')
      if (equals === -1) flags[token.slice(2)] = true
      else flags[token.slice(2, equals)] = token.slice(equals + 1)
    } else {
      positionals.push(token)
    }
  }
  return { positionals, flags }
}

const argv = process.argv.slice(2)
const cmd = argv[0]
const showStorageDetails = argv.slice(1).some((arg) => arg === '--verbose' || arg === '--debug')
const stdout = (message) => process.stdout.write(storageOutput(message, showStorageDetails))
const stderr = (message) => process.stderr.write(storageOutput(message, showStorageDetails))

async function main() {
  const { positionals, flags } = parseArgs(argv.slice(1))
  const folder = positionals[0]

  if (cmd === '__agent') {
    // A detached agent outlives the terminal that started it; writing to a
    // closed pipe must not take it down.
    process.stdout.on('error', () => {})
    process.stderr.on('error', () => {})
    const { runAgent } = await import('./agent/main.mjs')
    await runAgent()
  } else if (!cmd || cmd === '--help' || cmd === '-h') {
    usage()
  } else if (cmd === 'login') {
    await cmdLogin(flags)
  } else if (cmd === 'status') {
    await cmdStatus()
  } else if (cmd === 'quota') {
    await cmdQuota(flags)
  } else if (cmd === 'doctor') {
    await cmdDoctor(flags)
  } else if (cmd === 'logout') {
    await cmdLogout(flags)
  } else if (cmd === 'encrypt') {
    if (!folder) throw new Error('encrypt needs a <folder>')
    await cmdEncrypt(folder)
  } else if (cmd === 'inspect') {
    if (!folder) throw new Error('inspect needs a <folder>')
    const { inspectMigrationSource } = await import('./migrationInventory.mjs')
    const result = await inspectMigrationSource(folder)
    process.stdout.write(terminalJson(result) + '\n')
    if (result.skipped) process.exitCode = 2
  } else if (cmd === 'push') {
    if (!folder) throw new Error('push needs a <folder>')
    await cmdPush(folder, flags)
  } else if (cmd === 'names') {
    await cmdNames(flags)
  } else if (cmd === 'thumbnails') {
    if (!folder) throw new Error('thumbnails needs the local <folder> the files were pushed from')
    await cmdThumbnails(folder, flags)
  } else if (cmd === 'tidy') {
    await cmdTidy(folder, flags)
  } else if (cmd === 'sync') {
    if (!folder) throw new Error('sync needs a <folder>')
    // `--interval 10` (space-separated) would otherwise parse as a bare flag and
    // quietly become a one-second interval.
    if (flags.interval === true) throw new Error('--interval needs a value: --interval=<seconds>')
    const intervalSec = flags.interval ? Number(flags.interval) : 5
    if (!Number.isFinite(intervalSec) || intervalSec <= 0) {
      throw new Error('--interval must be a positive number of seconds')
    }
    await cmdSync(folder, {
      watch: Boolean(flags.watch),
      intervalMs: Math.round(intervalSec * 1000),
    }, flags)
  } else if (cmd === 'serve') {
    if (!['webdav', 's3'].includes(folder) || positionals.length !== 1) throw new Error('Usage: sf serve webdav|s3 [--key-file=<path>] [--bind=<addr>] [--port=<port>] [--read-only]')
    // S3 always runs on a program key; WebDAV runs on one when it is given.
    if (folder === 's3' || flags['key-file'] !== undefined) await cmdServeProgram(folder, flags)
    else await cmdWebDav(flags)
  } else if (cmd === 'mount') {
    if (positionals.length) throw new Error('Usage: sf mount [--read-only]')
    await cmdMount(flags)
  } else if (cmd === 'verify') {
    await cmdVerify(positionals)
  } else {
    usage()
    process.exitCode = 1
  }
}

main().catch((err) => {
  stderr(`error: ${err.message}\n`)
  process.exit(1)
})
