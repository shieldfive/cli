import assert from 'node:assert/strict'
import { chmod, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { rememberedSessionStore } from '../src/rememberedSession.mjs'

test('file session is encrypted and private, and rejects wrong passphrases and tampering', { skip: process.platform === 'win32' }, async (t) => {
  const home = await mkdtemp(join(tmpdir(), 'sf-session-'))
  t.after(() => rm(home, { recursive: true, force: true }))
  const passphrase = 'a-long-fixture-passphrase'
  const store = rememberedSessionStore({ home, passphrase, platform: 'linux' })
  const file = join(home, '.shieldfive', 'remembered', 'session')
  const record = { refreshToken: 'rotatable-fixture-token', rootKey: 'fixture-root-key' }
  assert.equal(await store.read(), null)
  await store.save(record)
  assert.equal((await stat(file)).mode & 0o777, 0o600)
  const encrypted = await readFile(file)
  assert.equal(encrypted.includes(record.refreshToken), false)
  assert.equal(encrypted.includes(record.rootKey), false)
  assert.deepEqual(await store.read(), record)
  await assert.rejects(rememberedSessionStore({ home, platform: 'linux' }).read(), /SF_SESSION_PASSPHRASE/)
  await assert.rejects(rememberedSessionStore({ home, passphrase: 'different-fixture-passphrase', platform: 'linux' }).read(), /decrypt/)
  await chmod(file, 0o644)
  await assert.rejects(store.read(), /POSIX.*UID 568.*0700 and 0600.*sf login --remember.*same HOME/)
  await chmod(file, 0o600)
  encrypted[30] ^= 1
  await writeFile(file, encrypted)
  await assert.rejects(store.read(), /decrypt/)
  await store.remove()
  assert.equal(await store.read(), null)
})
