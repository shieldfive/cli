import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'

import { storageOutput } from '../src/storageOutput.mjs'
import { syncOnce } from '../src/sync.mjs'
import { showName, terminalJson, terminalText } from '../src/terminalText.mjs'

const run = promisify(execFile)
const cli = fileURLToPath(new URL('../src/cli.mjs', import.meta.url))
// eslint-disable-next-line no-control-regex
const ACTIVE = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/

test('ordinary names print exactly as they are', () => {
  for (const name of ['a.txt', 'Año 2025/été (1).pdf', '日本語.md', 'שלום.txt', '👩‍👩‍👧 ❤️.jpg', "it's \"ok\" \\ $HOME", '  two  spaces ']) {
    assert.equal(showName(name), name)
    assert.equal(terminalText(name), name)
  }
})

test('escape sequences, line breaks and direction changes in a name are written out', () => {
  assert.equal(showName('a\u001b[2Jb'), 'a\\u{1b}[2Jb')
  assert.equal(showName('a\nbacked up  b\r\t'), 'a\\u{a}backed up  b\\u{d}\\u{9}')
  assert.equal(showName('invoice\u202efdp.exe'), 'invoice\\u{202e}fdp.exe')
  assert.equal(showName('\u009b31m\u007f\u0000'), '\\u{9b}31m\\u{7f}\\u{0}')
  assert.equal(terminalText('line one\n\tline two\u001b]0;title\u0007'), 'line one\n\tline two\\u{1b}]0;title\\u{7}')
  assert.equal(storageOutput('failed \u001b[1A'), 'failed \\u{1b}[1A')
})

test('JSON output carries the same data without anything a terminal acts on', () => {
  const value = { name: 'a\u001b\u009b\u202e"\n é' }
  const text = terminalJson(value)
  assert.deepEqual(JSON.parse(text), value)
  assert.doesNotMatch(text, ACTIVE)
  assert.equal(terminalJson({ name: 'é"' }), JSON.stringify({ name: 'é"' }))
})

test('sf encrypt and sync print a hostile file name safely, on one line', { skip: process.platform === 'win32' }, async (t) => {
  const folder = await mkdtemp(join(tmpdir(), 'sf-names-'))
  t.after(() => rm(folder, { recursive: true, force: true }))
  await writeFile(join(folder, 'x\u001b[2J\nencrypted fake.txt'), 'hello')
  const { stdout } = await run(process.execPath, [cli, 'encrypt', folder])
  assert.doesNotMatch(stdout, ACTIVE)
  assert.equal(stdout.trimEnd().split('\n').length, 1)
  assert.ok(stdout.startsWith('encrypted x\\u{1b}[2J\\u{a}encrypted fake.txt'), stdout)

  const lines = []
  await syncOnce({
    folder, manifest: { files: {} }, manifestPath: join(folder, '.m.json'), accessToken: 'T', rootKey: new Uint8Array(32),
    apiBaseUrl: 'https://api.test', uploadFn: async () => ({ fileId: 'f' }), log: (m) => lines.push(m),
  })
  assert.deepEqual(lines, ['synced x\\u{1b}[2J\\u{a}encrypted fake.txt'])
})
