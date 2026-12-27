import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { mkdir, mkdtemp, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import { test } from 'node:test'

import { assertMountSupported, connectDrive, driveSession, mountPlan, readBridgeLines, run } from '../src/mount.mjs'

const bridge = { url: 'http://127.0.0.1:8765/', username: 'sf-user', password: 'p"a\\ss' }

test('credentials reach the system tool on standard input, never as an argument', () => {
  for (const platform of ['darwin', 'linux']) {
    const plan = mountPlan(bridge, platform, '/Users/me/ShieldFive')
    assert.ok(!JSON.stringify([plan.connect, plan.disconnect, plan.force]).includes('a\\\\ss'), platform)
    assert.ok(plan.input.includes('ss'), platform)
  }
  const { input } = mountPlan({ ...bridge, password: 'p$[x]"' }, 'darwin', '/Users/a b/ShieldFive')
  assert.ok(input.includes(String.raw`send -- "p\$\[x\]\""; send "\r"`), input)
  assert.ok(input.includes('"/Users/a b/ShieldFive"'))
})

test('only a bridge on this computer, and only where the system can connect to it', () => {
  assert.throws(() => mountPlan({ ...bridge, url: 'http://192.168.1.5:80/' }, 'linux'), /on this computer/)
  assert.throws(() => assertMountSupported('aix'), /macOS, Windows and Linux/)
})

test('on Windows the drive is the letter Windows chose, and the password stays out of the arguments', async () => {
  const calls = []
  const runImpl = async (command, input) => { calls.push({ command, input }); return 'Y:\r\n50000000\r\n' }
  const drive = await connectDrive(bridge, { platform: 'win32', runImpl })
  assert.equal(drive.place, 'Y:')
  assert.match(drive.note, /up to 50 MB/)
  assert.deepEqual(JSON.parse(calls[0].input), { target: '\\\\127.0.0.1@8765\\DavWWWRoot', username: 'sf-user', password: bridge.password })
  assert.ok(!calls[0].command.flat().join(' ').includes(bridge.username))
  await drive.disconnect()
  await drive.disconnect(true)
  assert.match(calls[1].command[1].at(-1), /RemoveNetworkDrive\('Y:', \$false, \$false\)/)
  assert.match(calls[2].command[1].at(-1), /RemoveNetworkDrive\('Y:', \$true, \$false\)/)
  // Explorer shows the name ShieldFive, and the name leaves the registry with the drive.
  assert.match(calls[0].command[1].at(-1), /NameSpace\("\$\(\$letter\):\\"\)\.Self\.Name = 'ShieldFive'/)
  assert.match(calls[1].command[1].at(-1), /MountPoints2\\' \+ \$root\.Replace\('\\', '#'\)/)
  await assert.rejects(connectDrive(bridge, { platform: 'win32', runImpl: async () => '' }), /which drive/)
})

test('waits for both lines of the bridge, and reads its credentials file', async () => {
  const read = async (path) => (assert.equal(path, '/tmp/a b/credentials.json'), JSON.stringify({ username: 'u', password: 'p' }))
  assert.equal(await readBridgeLines('WebDAV: http://127.0.0.1:1/', read), null)
  assert.deepEqual(await readBridgeLines('WebDAV: http://127.0.0.1:1/\nCredentials file: /tmp/a b/credentials.json\n', read),
    { url: 'http://127.0.0.1:1/', username: 'u', password: 'p' })
})

test('connects to where the system says the drive is, and disconnects that', async () => {
  const home = await mkdtemp(join(tmpdir(), 'sf-home-'))
  try {
    await mkdir(join(home, 'ShieldFive'))
    await writeFile(join(home, 'ShieldFive', 'mine.txt'), 'keep')
    const calls = []
    const runImpl = async (command) => { calls.push(command) }
    const drive = await connectDrive(bridge, { platform: 'darwin', runImpl, home })
    // A folder with the user's files in it is never used as the drive.
    assert.equal(drive.place, join(home, 'ShieldFive 2'))
    await drive.disconnect(true)
    assert.deepEqual(calls[1], ['/sbin/umount', ['-f', drive.place]])
    assert.deepEqual(await readdir(home), ['ShieldFive'])
    await assert.rejects(connectDrive(bridge, { platform: 'darwin', home, runImpl: async () => { throw new Error('no') } }))
    assert.deepEqual(await readdir(home), ['ShieldFive'])
  } finally {
    await rm(home, { recursive: true, force: true })
  }
})

function session(connect) {
  const seen = { ended: 0, printed: [], warned: [] }
  const drive = driveSession({
    endBridge: () => { seen.ended += 1 }, print: (t) => seen.printed.push(t), warn: (t) => seen.warned.push(t), connect,
    read: async () => JSON.stringify({ username: 'u', password: 'p' }),
  })
  return { drive, seen, ready: () => { drive.line('WebDAV: http://127.0.0.1:1/'); drive.line('Credentials file: /c.json') } }
}
const tick = () => new Promise((resolve) => setTimeout(resolve, 5))

test('the bridge outlives the drive, and a busy drive is forced only on the second Ctrl+C', async () => {
  const asked = []
  const { drive, seen, ready } = session(async () => ({
    place: '/Volumes/x', disconnect: async (force) => { asked.push(force); if (!force) throw new Error('in use') },
  }))
  ready()
  await tick()
  assert.match(seen.printed[0], /open at \/Volumes\/x/)
  await drive.stop()
  assert.deepEqual([asked, seen.ended], [[false], 0])
  assert.match(seen.warned[0], /still in use/)
  await drive.stop()
  assert.deepEqual([asked, seen.ended], [[false, true], 1])
})

test('a file that did not reach the vault is named in the terminal', async () => {
  const { drive, seen, ready } = session(async () => ({ place: 'Z:', disconnect: async () => {} }))
  ready()
  await tick()
  drive.line('Not saved: a\u001b[2Kb.txt (your storage is full)')
  assert.deepEqual(seen.warned, ['Not saved: a\\u{1b}[2Kb.txt (your storage is full)'])
})

test('ends the bridge and reports failure when the drive cannot be opened', async () => {
  const { drive, seen, ready } = session(async () => { throw new Error('no gvfs') })
  ready()
  await tick()
  assert.deepEqual([seen.ended, drive.failed], [1, true])
  assert.match(seen.warned[0], /Could not open the drive: no gvfs/)
})

test('Ctrl+C while the drive is still opening disconnects it afterwards', async () => {
  let open
  const disconnected = []
  const { drive, seen, ready } = session(() => new Promise((resolve) => { open = () => resolve({ place: '/x', disconnect: async () => disconnected.push(1) }) }))
  ready()
  await tick()
  const stopped = drive.stop()
  open()
  await stopped
  assert.deepEqual([disconnected.length, seen.ended, seen.printed.length], [1, 1, 0])
})

test('a bridge that ends by itself takes the drive with it', async () => {
  const asked = []
  const { drive, ready } = session(async () => ({ place: '/x', disconnect: async (force) => asked.push(force) }))
  ready()
  await tick()
  await drive.bridgeEnded()
  await drive.bridgeEnded()
  assert.deepEqual(asked, [true])
})

test('says which package is missing on Linux', async () => {
  const spawnImpl = () => {
    const child = Object.assign(new EventEmitter(), { stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough() })
    setImmediate(() => child.emit('error', Object.assign(new Error('x'), { code: 'ENOENT' })))
    return child
  }
  await assert.rejects(run(['gio', []], '', { spawnImpl }), /gvfs-backends/)
})
