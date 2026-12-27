// Standalone: node test/webdav-backup-client.mjs [duplicati/duplicati:latest]
// Requires an already available Docker image; never pulls. Not part of npm test.
import { spawn } from 'node:child_process'
import { randomBytes, createHash } from 'node:crypto'
import { mkdtemp, mkdir, writeFile, readdir, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, relative } from 'node:path'
import { fixture } from './helpers/webdav.mjs'
import { runDuplicati } from './helpers/duplicati.mjs'

const image = process.argv[2] ?? 'duplicati/duplicati:latest'
const root = await mkdtemp(join(tmpdir(), 'sf-duplicati-'))
const name = `sf-backup-${randomBytes(8).toString('hex')}`
const source = join(root, 'source')
let bridge
let active
const deadline = Date.now() + 285000
function command(args, tolerate = false) {
  return new Promise((resolve, reject) => {
    const child = spawn('docker', args, { stdio: ['ignore', 'pipe', 'pipe'] })
    let output = ''
    child.stdout.on('data', b => { output = (output + b).slice(-20000) })
    child.stderr.on('data', b => { output = (output + b).slice(-20000) })
    const timer = setTimeout(() => child.kill('SIGKILL'), Math.max(1, deadline - Date.now()))
    child.on('error', reject)
    child.on('close', code => {
      clearTimeout(timer)
      if (code === 0 || tolerate) resolve({ code, output })
      else reject(new Error(`docker exited ${code}: ${output}`))
    })
  })
}
async function step(label, fn) {
  const start = performance.now()
  try { await fn(); console.log(`${label}: OK ${((performance.now() - start) / 1000).toFixed(2)}s`) }
  catch (e) { console.log(`${label}: FAILED ${((performance.now() - start) / 1000).toFixed(2)}s`); throw e }
}
async function manifest(dir, base = dir, result = {}) {
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name)
    if (entry.isDirectory()) await manifest(path, base, result)
    else result[relative(base, path)] = createHash('sha256').update(await readFile(path)).digest('hex')
  }
  return Object.fromEntries(Object.entries(result).sort(([a], [b]) => a.localeCompare(b)))
}
let target
function client(verb, extra = [], tolerate = false) {
  return command(['run', '--rm', '--pull=never', '--name', name,
    '--add-host=host.docker.internal:host-gateway', '-v', `${root}:/work`,
    '--entrypoint', '/opt/duplicati/duplicati-cli', image, verb, target,
    ...(verb === 'backup' ? ['/work/source'] : []),
    '--dbpath=/work/catalog.sqlite', '--no-encryption=true', '--disable-module=console-password-input',
    '--dblock-size=5MB', '--compression-module=zip', ...extra], tolerate)
}
async function restore(version, expected, label) {
  await step(label, async () => {
    const dest = `restore-${label.replaceAll(' ', '-')}`
    await mkdir(join(root, dest))
    await client('restore', ['*', `--version=${version}`, `--restore-path=/work/${dest}`])
    if (JSON.stringify(await manifest(join(root, dest))) !== JSON.stringify(expected)) throw new Error('Restored SHA-256 manifest differs')
  })
}
try {
  await step('source and bridge', async () => {
    await mkdir(join(source, 'tief/über/Grüße'), { recursive: true })
    for (let i = 0; i < 300; i++) await writeFile(join(source, `klein-${i}.txt`), randomBytes(32768))
    for (const [i, mb] of [5, 10, 15, 15].entries()) await writeFile(join(source, `large-${i}`), randomBytes(mb * 1024 * 1024))
    await writeFile(join(source, 'tief/über/Grüße/äöü.txt'), 'Grüße!')
    await writeFile(join(source, 'empty'), '')
    // Documented NAS bind mode with credentials; OS selects an unused port.
    // LAN binding is necessary for Docker's host-gateway route (also accepts loopback).
    bridge = await fixture({ lan: true })
    target = `webdav://host.docker.internal:${new URL(bridge.url).port}/backup?auth-username=${encodeURIComponent(bridge.username)}&auth-password=${bridge.password}`
  })
  await runDuplicati({ step, client, source, manifest, restore, command, name, hooks: {
    beforeRetention: () => bridge.calls.length,
    afterRetention: before => { if (!bridge.calls.slice(before).some(c => c.endpoint === '/api/files/move')) throw new Error('Retention did not delete remote volumes') },
    beforeInterrupt: () => bridge.calls.length,
    waitUpload: async start => {
      const limit = Math.min(deadline, Date.now() + 30000)
      while (!bridge.calls.slice(start).some(c => c.endpoint === '/api/files/create-upload-session')) {
        if (Date.now() > limit) throw new Error('No upload observed before interruption')
        await new Promise(resolve => setTimeout(resolve, 50))
      }
    },
  } })
} catch (error) {
  console.error(error.message)
  process.exitCode = 1
} finally {
  await step('cleanup', async () => {
    await command(['rm', '-f', name], true)
    await active
    await bridge?.stop()
    await rm(root, { recursive: true, force: true })
  }).catch(error => { console.error(error.message); process.exitCode = 1 })
}
