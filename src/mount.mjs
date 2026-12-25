// sf mount: open the vault as a drive in Finder or the Linux file manager.
//
// The WebDAV bridge does the work (webdav/http.mjs): it decrypts here and
// listens on this computer only. This module asks the system to connect to it
// with the session's one-time credentials and disconnects when sf stops.
// The credentials go to the system tool on its standard input, never as an
// argument, because other users of the computer can see arguments.
import { spawn } from 'node:child_process'
import { mkdir, readFile, rmdir } from 'node:fs/promises'
import { homedir } from 'node:os'
import { join } from 'node:path'

const NO_WINDOWS =
  'sf mount works on macOS and Linux. Windows refuses to send a password to a drive without HTTPS. ' +
  'Use sf serve webdav with rclone mount instead: https://github.com/shieldfive/cli#webdav-and-rclone-access'

export function assertMountSupported(platform = process.platform) {
  if (platform === 'win32') throw new Error(NO_WINDOWS)
  if (platform !== 'darwin' && platform !== 'linux') throw new Error('sf mount works on macOS and Linux.')
}

const tclString = (text) => `"${text.replace(/[\\"$[\]{}]/g, '\\$&')}"`

// mount_webdav asks for the name and password on a terminal, so expect types
// them. The script itself goes to expect on standard input.
const typeInto = (url, place, username, password) => `set timeout 30
log_user 0
spawn -noecho /sbin/mount_webdav -i -v ShieldFive ${tclString(url)} ${tclString(place)}
proc failed {} { puts stderr "macOS did not connect to the drive."; exit 1 }
expect "sername:" {} timeout failed eof failed
send -- ${tclString(username)}; send "\\r"
expect "assword:" {} timeout failed eof failed
send -- ${tclString(password)}; send "\\r"
expect eof {} timeout failed
catch wait result
if {[lindex $result 3] != 0} failed
`

/** What to run to connect and to disconnect, and what to type into it. */
export function mountPlan({ url, username, password }, platform = process.platform, place) {
  assertMountSupported(platform)
  const address = new URL(url)
  if (address.protocol !== 'http:' || !/^(127\.|\[::1\])/.test(address.host)) {
    throw new Error('sf mount only connects to a bridge on this computer.')
  }
  if (platform === 'darwin') {
    return {
      connect: ['/usr/bin/expect', ['-']],
      input: typeInto(url, place, username, password),
      place,
      disconnect: ['/sbin/umount', [place]],
      force: ['/sbin/umount', ['-f', place]],
    }
  }
  const dav = `dav://${encodeURIComponent(username)}@${address.host}/`
  return {
    connect: ['gio', ['mount', dav]],
    input: `${password}\n`,
    place: dav,
    disconnect: ['gio', ['mount', '-u', dav]],
    force: ['gio', ['mount', '-u', '-f', dav]],
  }
}

/** An empty folder of the user to open the drive in. A folder with files in it, or in use by another drive, is left alone. */
export async function makePlace(home = homedir()) {
  for (let n = 1; n <= 20; n++) {
    const place = join(home, n === 1 ? 'ShieldFive' : `ShieldFive ${n}`)
    await rmdir(place).catch(() => {})
    try {
      await mkdir(place, { mode: 0o700 })
      return place
    } catch (error) {
      if (error.code !== 'EEXIST') throw error
    }
  }
  throw new Error('Remove the old ShieldFive folders from your home folder and try again.')
}

export function run([command, args], input = '', { spawnImpl = spawn } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawnImpl(command, args, {
      stdio: ['pipe', 'pipe', 'pipe'],
      // Ctrl+C reaches every program in the terminal. Only sf may act on it.
      detached: true,
    })
    let out = ''
    let err = ''
    child.stdout.on('data', (chunk) => { out += chunk })
    child.stderr.on('data', (chunk) => { err += chunk })
    child.stdin.on('error', () => {})
    child.on('error', (error) => reject(error.code === 'ENOENT'
      ? new Error(command === 'gio'
        ? 'gio is missing. Install GVfs (on Debian and Ubuntu: gvfs-backends), or use sf serve webdav with rclone mount.'
        : `${command} is missing on this computer.`)
      : error))
    child.on('close', (code) => code === 0 ? resolve(out) : reject(new Error(err.trim() || `${command} failed (${code})`)))
    child.stdin.end(input)
  })
}

function bridgeLines(lines) {
  const url = /^WebDAV: (\S+)$/m.exec(lines)?.[1]
  const file = /^Credentials file: (.+)$/m.exec(lines)?.[1]
  return url && file ? { url, file } : null
}

/** The bridge's own lines, as sf serve webdav prints them, to its address and credentials. */
export async function readBridgeLines(lines, read = readFile) {
  const found = bridgeLines(lines)
  if (!found) return null
  const { url, file } = found
  const { username, password } = JSON.parse(await read(file, 'utf8'))
  if (typeof username !== 'string' || typeof password !== 'string') throw new Error('The bridge gave no credentials.')
  return { url, username, password }
}

/** Connects, and returns how to disconnect. A busy drive is forced only when asked twice. */
export async function connectDrive(bridge, { platform = process.platform, runImpl = run, home } = {}) {
  const folder = platform === 'darwin' ? await makePlace(home) : null
  const removeFolder = () => folder ? rmdir(folder).catch(() => {}) : undefined
  const plan = mountPlan(bridge, platform, folder)
  try {
    await runImpl(plan.connect, plan.input)
  } catch (error) {
    await removeFolder()
    throw error
  }
  return {
    place: plan.place,
    async disconnect(force = false) {
      await runImpl(force ? plan.force : plan.disconnect)
      await removeFolder()
    },
  }
}

const HOW_TO_STOP = 'Keep this window open. Press Ctrl+C to disconnect.'

/**
 * Ties a drive to a bridge. Feed it the bridge's lines; call stop() for every
 * Ctrl+C. The bridge ends only after the drive is gone, because a drive whose
 * server vanished makes Finder hang.
 */
export function driveSession({ endBridge, print, warn, connect = connectDrive, read = readFile }) {
  let lines = ''
  let drive = null
  let connecting = null
  let stopping = false
  let asked = 0
  return {
    line(text) {
      lines += `${text}\n`
      // The two lines may come separately.
      if (connecting || !bridgeLines(lines)) return
      connecting = readBridgeLines(lines, read).then(async (bridge) => {
        drive = await connect(bridge)
        if (!stopping) print(`Your vault is open at ${drive.place}\n${HOW_TO_STOP}`)
      }).catch((error) => {
        warn(`Could not open the drive: ${error.message}`)
        this.failed = true
        endBridge()
      })
    },
    async stop() {
      stopping = true
      asked += 1
      await connecting
      if (drive) {
        try {
          await drive.disconnect(asked > 1)
          drive = null
        } catch (error) {
          if (asked === 1) {
            warn(`The drive is still in use: ${error.message}\nClose its files and windows, then press Ctrl+C again. That disconnects it either way.`)
            return
          }
          warn(`Could not disconnect the drive: ${error.message}`)
        }
      }
      endBridge()
    },
    /** The bridge ended by itself, for example because the vault was locked. */
    async bridgeEnded() {
      await connecting
      const left = drive
      drive = null
      await left?.disconnect(true).catch((error) => warn(`Could not disconnect the drive: ${error.message}`))
    },
    failed: false,
  }
}
