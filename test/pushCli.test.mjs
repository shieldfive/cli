import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { test } from 'node:test'
import vm from 'node:vm'

const source = await readFile(new URL('../src/cli.mjs', import.meta.url), 'utf8')
async function push(entries, flags = {}) {
  let output = ''
  const calls = []
  const context = vm.createContext({
    chooseAuth: async () => ({ agent: { account: 'test' } }),
    resolve: x => x, join: (...parts) => parts.join('/'),
    readdir: async () => entries.map(e => e.name),
    lstat: async path => entries.find(e => path.endsWith(`/${e.name}`)),
    pushListOptions: () => ({ includeDotfiles: flags['include-dotfiles'] === true }),
    stderr: s => { output += s }, stdout: s => { output += s },
    showName: s => s, process: { env: {}, once() {}, off() {} }, AbortController,
    readDir: async () => entries,
    request: async command => {
      calls.push(command)
      return { notes: [], total: 1, uploaded: 1, failed: [], changed: [], skippedEmpty: [], bytesUploaded: 1, alreadyThere: 0, foldersCreated: 1 }
    },
    storageFailureLimit: () => ({ record() {} }),
  })
  const functions = source.slice(source.indexOf('async function* filesIn('), source.indexOf('// Demonstrates')) + source.slice(source.indexOf('function printPushSummary('), source.indexOf('async function cmdDoctor')) + source.slice(source.indexOf('async function pushFolder('), source.indexOf('  const cfg = readLiveConfig(flags)', source.indexOf('async function pushFolder('))) + '}\n'
  vm.runInContext(functions.replace(/^.*await import\(.*\).*\n/gm, ''), context)
  await context.pushFolder('/source', flags)
  return { output, calls, code: context.process.exitCode ?? 0 }
}
const entry = (name, kind) => ({ name, isDirectory: () => kind === 'directory', isFile: () => kind === 'file', isSymbolicLink: () => kind === 'link' })
test('push includes hidden-only directory trees when requested', async () => {
  assert.deepEqual((await push([entry('.photos', 'directory')], { 'include-dotfiles': true })).calls, ['push'])
})
test('flat push names and counts links and special files with tree exit status', async () => {
  const result = await push([entry('link', 'link'), entry('socket', 'socket')])
  assert.match(result.output, /skipping 1 symlinks/)
  assert.match(result.output, /skipping 1 special files/)
  assert.match(result.output, /skipped link: symbolic link \(not followed\)/)
  assert.match(result.output, /skipped socket: not a regular file/)
  assert.equal(result.code, 0)
})
test('empty push clearly says there is nothing to upload', async () => {
  assert.match((await push([])).output, /nothing to upload/i)
})
