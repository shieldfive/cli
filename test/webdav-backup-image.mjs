// The test site stores files over plain http; the bridge only reads over https.
// Run it with SF_TEST_LOCAL_SRC=<copy of the image's src> whose https check in
// webdav/vault.mjs also accepts localhost.
// Standalone: node test/webdav-backup-image.mjs [duplicati/duplicati:latest]
// Requires an already available Docker image; never pulls. Not part of npm test.
import { spawn } from 'node:child_process'
import { randomBytes, createHash } from 'node:crypto'
import { mkdtemp, mkdir, writeFile, readdir, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, relative } from 'node:path'
import { parseEnv } from 'node:util'
import { createCipheriv } from 'node:crypto'
import { deriveMasterSecret } from '../../desktop-rel1231/src/argon2.mjs'
import { deriveLoginSecret } from '../../desktop-rel1231/src/loginSecret.mjs'
import { runDuplicati } from './helpers/duplicati.mjs'

const image = process.argv[2] ?? 'duplicati/duplicati:latest'
await mkdir('/Users/cho/sites/shieldfive/tmp', { recursive: true })
const root = await mkdtemp('/Users/cho/sites/shieldfive/tmp/sf-image-')
const name = `sf-backup-${randomBytes(8).toString('hex')}`
const source = join(root, 'source')
let bridge
let active
const deadline = Date.now() + 450000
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
      else reject(new Error(`docker exited ${code}: ${output.split("\n").filter(l => /error|fail|warn|exception|50[0-9]|42[0-9]|40[0-9]/i.test(l) && !/^\s+at /.test(l)).map(l => l.slice(0,300)).slice(0,14).join("\n")}`))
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
    '--network', `container:${forwarder}`, '-v', `${root}:/work`,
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
const cli = 'ghcr.io/shieldfive/cli:0.11.0'
const forwarder = `${name}-forward`
const server = `${name}-bridge`
const volume = `${name}-remembered`
const secret = () => randomBytes(24).toString('hex')
const password = secret(), davPassword = secret(), passphrase = secret()
const email = `desk1223-mac-${randomBytes(16).toString('hex')}@fixture.invalid`
let id, env, baseline = 0
const config = parseEnv(await readFile(new URL('../../web-localstack/.env.local', import.meta.url), 'utf8'))
const service = config.SUPABASE_SERVICE_ROLE_KEY
async function db(path, method = 'GET', body) {
  const r = await fetch(`http://127.0.0.1:54321${path}`, { method,
    headers: { apikey: service, Authorization: `Bearer ${service}`, 'Content-Type': 'application/json', Prefer: 'return=representation,resolution=merge-duplicates' },
    body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(Math.max(1, Math.min(15000, deadline - Date.now()))) })
  if (!r.ok) throw Error(`Local fixture request failed: ${r.status}`)
  return r.status === 204 ? null : r.json()
}
async function files() { return db(`/rest/v1/files?user_id=eq.${id}&select=id,size,folder_id,upload_status`) }
async function start(first) {
  await command(['run', '-d', '--pull=never', '--init', '--name', server, '--network', `container:${forwarder}`,
    '--env-file', env, ...(first ? ['--env-file', join(root, 'login.env')] : []),
    '-v', `${volume}:/home/node/.shieldfive/remembered`,
    // SF_TEST_LOCAL_SRC=<copy of src, cli.mjs executable>: test a fix before a release.
    ...(process.env.SF_TEST_LOCAL_SRC ? ['-v', `${process.env.SF_TEST_LOCAL_SRC}:/opt/shieldfive/src:ro`] : []), cli, 'webdav'])
  const until = Math.min(deadline, Date.now() + 45000)
  while (Date.now() < until) {
    const r = await command(['exec', server, 'node', '-e', `require('http').request('http://127.0.0.1:8765/',{method:'PROPFIND',headers:{Depth:'0',Authorization:'Basic '+Buffer.from('backup:'+process.env.SF_WEBDAV_PASSWORD).toString('base64')}},r=>process.exit(r.statusCode===207?0:1)).on('error',()=>process.exit(1)).end()`], true)
    if (r.code === 0) return
    await new Promise(r => setTimeout(r, 300))
  }
  const seen = await command(['logs', '--tail', '15', server], true)
  throw Error('Bridge readiness timeout: ' + seen.output)
}
async function quota() {
  const r = await command(['exec', server, 'node', '-e', `require('http').request('http://127.0.0.1:8765/',{method:'PROPFIND',headers:{Depth:'0','Content-Type':'application/xml',Authorization:'Basic '+Buffer.from('backup:'+process.env.SF_WEBDAV_PASSWORD).toString('base64')}},r=>{let t='HTTP '+r.statusCode+' ';r.on('data',d=>t+=d).on('end',()=>{const m=t.match(/quota-used-bytes[^>]*>([0-9]+)/);if(!m){console.log('NO QUOTA IN: '+t.slice(0,900));process.exit(1)}console.log(m[1])})}).end('<propfind xmlns="DAV:"><prop><quota-used-bytes/></prop></propfind>')`])
  return Number(r.output.trim())
}
try {
  await step('provision local account and vault', async () => {
    const authSalt = randomBytes(16).toString('base64')
    id = (await db('/auth/v1/admin/users', 'POST', { email, password: await deriveLoginSecret({password, authSalt}), email_confirm: true })).id
    await db('/rest/v1/auth_credentials', 'POST', { user_id: id, auth_version: 2, auth_salt: authSalt })
    const salt = randomBytes(16), { masterSecret } = await deriveMasterSecret({passphrase: password, salt})
    const rootKey = randomBytes(32)
    const wrap = key => { const iv = randomBytes(12), c = createCipheriv('aes-256-gcm', key, iv); return { value: Buffer.concat([c.update(rootKey), c.final(), c.getAuthTag()]).toString('base64'), iv: iv.toString('base64') } }
    const uk = wrap(masterSecret), rec = wrap(randomBytes(32)); masterSecret.fill(0)
    await db('/rest/v1/vault_keys', 'POST', {user_id:id,rk_wrapped_by_uk:uk.value,uk_salt:salt.toString('base64'),uk_iv:uk.iv,uk_kdf:'argon2id',uk_argon2_preset:'moderate',rk_wrapped_by_rec:rec.value,rec_iv:rec.iv,recovery_key_acknowledged_at:new Date().toISOString()})
    await db('/rest/v1/subscriptions', 'POST', {user_id:id,price_id:'free-20gb'})
  })
  await step('source and isolated image bridge', async () => {
    await mkdir(source)
    for (let i=0;i<60;i++) await writeFile(join(source, `klein-${i}.txt`), randomBytes(1024*1024))
    env = join(root, 'bridge.env')
    await writeFile(env, `SF_SESSION_PASSPHRASE=${passphrase}\nSF_WEBDAV_USERNAME=backup\nSF_WEBDAV_PASSWORD=${davPassword}\nSF_API_BASE_URL=http://localhost:3100\nSF_SUPABASE_URL=http://localhost:54321\nSF_SUPABASE_ANON_KEY=${config.NEXT_PUBLIC_SUPABASE_ANON_KEY}\n`, {mode:0o600})
    await writeFile(join(root,'login.env'), `SF_EMAIL=${email}\nSF_PASSWORD=${password}\n`, {mode:0o600})
    // Preserve signed storage hosts. Public test buckets resolve normally; forward
    // loopback stand-ins to the same host port without publishing any Mac port.
    const endpoint = config.B2_S3_ENDPOINT ? new URL(config.B2_S3_ENDPOINT) : null
    const ports = new Set([3100,54321])
    if (endpoint && ['localhost','127.0.0.1'].includes(endpoint.hostname)) ports.add(Number(endpoint.port || (endpoint.protocol==='https:'?443:80)))
    const proxy = `const net=require('net');for(const port of ${JSON.stringify([...ports])})net.createServer(a=>{const b=net.connect(port,'host.docker.internal');a.pipe(b).pipe(a);a.on('error',()=>b.destroy());b.on('error',()=>a.destroy())}).listen(port,'127.0.0.1');setInterval(()=>{},10000)`
    await command(['run','-d','--pull=never','--name',forwarder,'--add-host=host.docker.internal:host-gateway','--entrypoint','node',cli,'-e',proxy])
    await start(true)
    await rm(join(root,'login.env'))
    target = `webdav://localhost:8765/backup?auth-username=backup&auth-password=${davPassword}`
    baseline = await quota()
  })
  await runDuplicati({ step, client, source, manifest, restore, command, name, hooks: {
    beforeRetention: async () => (await files()).length,
    afterRetention: async () => { const folders = await db(`/rest/v1/folders?user_id=eq.${id}&is_bin=eq.true&select=id`); const bin = new Set(folders.map(f=>f.id)); if (!(await files()).some(f=>bin.has(f.folder_id))) throw Error('Retention did not move files to Bin') },
    beforeInterrupt: async () => new Set((await files()).map(f=>f.id)),
    waitUpload: async before => { const limit=Math.min(deadline,Date.now()+30000); while(Date.now()<limit) { if((await files()).some(f=>!before.has(f.id))) return; await new Promise(r=>setTimeout(r,100)) } throw Error('No upload observed') },
  } })
  await step('restart without login credentials', async () => { await command(['rm','-f',server]); await start(false) })
  await writeFile(join(source,'restart'), 'remembered session')
  await step('backup after restart', () => client('backup'))
  await restore(0, await manifest(source), 'restore after restart')
  await step('Bin and used space', async () => {
    const folders = await db(`/rest/v1/folders?user_id=eq.${id}&is_bin=eq.true&select=id`)
    const bins = new Set(folders.map(f=>f.id)), rows = await files(), count=rows.filter(f=>bins.has(f.folder_id)).length
    const used=await quota(), total=rows.filter(f=>f.upload_status==='ready').reduce((n,f)=>n+Number(f.size),0)
    if (!count || used <= baseline || used < total) throw Error('Bin/quota accounting failed')
    console.log(`Bin files=${count}; used before=${baseline} after=${used}; includes Bin`)
  })
} catch (error) {
  let text = String(error.message)
  for (const hidden of [password, davPassword, passphrase, service, email]) text = text.replaceAll(hidden, '***')
  console.error('Image backup test failed:', text.slice(-1500))
  process.exitCode = 1
} finally {
  if (process.exitCode) console.error('bridge log:', (await command(['logs','--tail','25',server], true)).output.slice(-2500))
  await step('cleanup', async () => {
    await command(['rm', '-f', name], true)
    await active
    await command(['rm','-f',server,forwarder], true)
    await command(['volume','rm',volume], true)
    if (id) await db(`/auth/v1/admin/users/${id}`, 'DELETE')
    await rm(root, { recursive: true, force: true })
  }).catch(error => { console.error('Image backup test failed (details suppressed to protect credentials)'); process.exitCode = 1 })
}
