import assert from 'node:assert/strict'
import { test } from 'node:test'

import { spaceReader } from '../src/storageQuota.mjs'
import { fixture } from './helpers/webdav.mjs'

const GB = 1024 ** 3
const ask = (names) => `<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:prop>${names.map((n) => `<D:${n}/>`).join('')}</D:prop></D:propfind>`
const propfind = async (f, path, body, depth = '0') => {
  const response = await f.request(path, 'PROPFIND', { headers: { Depth: depth, ...(body && { 'Content-Length': String(body.length) }) }, body })
  assert.equal(response.status, 207)
  return response.text()
}
const both = ask(['quota-available-bytes', 'quota-used-bytes'])

test('a drive says how much of the plan is used and free, only when asked', async () => {
  const f = await fixture({ space: () => ({ totalUsedBytes: 3 * GB, storageLimitBytes: 10 * GB, storageMetered: true }) })
  try {
    await f.request('/a.txt', 'PUT', { body: 'x', headers: { 'Content-Length': '1' } })
    const text = await propfind(f, '/', both)
    assert.match(text, new RegExp(`<D:quota-available-bytes>${7 * GB}</D:quota-available-bytes>`))
    assert.match(text, new RegExp(`<D:quota-used-bytes>${3 * GB}</D:quota-used-bytes>`))
    await propfind(f, '/', both)
    assert.equal(f.calls.filter((c) => c.endpoint === '/api/subscription').length, 1) // kept for a minute
    assert.doesNotMatch(await propfind(f, '/'), /quota/) // RFC 4331: not in allprop
    assert.match(await propfind(f, '/a.txt', both), /quota-available-bytes\/>.*404 Not Found/)
  } finally { await f.stop() }
})

test('macOS gets no number: its drive would never finish connecting', async () => {
  const f = await fixture({ space: () => ({ totalUsedBytes: 1, storageLimitBytes: 9, storageMetered: true }) })
  try {
    const response = await f.request('/', 'PROPFIND', { headers: { Depth: '0', 'User-Agent': 'WebDAVFS/3.0.0 (03008000) Darwin/27.0.0 (arm64)', 'Content-Length': String(both.length) }, body: both })
    assert.match(await response.text(), /quota-available-bytes\/>.*404 Not Found/)
  } finally { await f.stop() }
})

test('a listing works when the space is unknown', async () => {
  const f = await fixture({ space: () => ({ status: 500 }) })
  try {
    await f.request('/a.txt', 'PUT', { body: 'x', headers: { 'Content-Length': '1' } })
    const text = await propfind(f, '/', ask(['displayname', 'quota-available-bytes']), '1')
    assert.match(text, /a\.txt/)
    assert.match(text, /quota-available-bytes\/>.*404 Not Found/)
  } finally { await f.stop() }
})

test('space: never below zero, no free number on a fair-use plan, last answer survives an outage', async () => {
  let time = 0
  let answer = { totalUsedBytes: 12, storageLimitBytes: 10, storageMetered: true }
  const space = spaceReader({ now: () => time, read: async () => { if (!answer) throw new Error('down'); return answer } })
  assert.deepEqual(await space(), { used: 12, available: 0 })
  answer = null
  time += 61_000
  assert.deepEqual(await space(), { used: 12, available: 0 })
  answer = { totalUsedBytes: 12, storageLimitBytes: 10, storageMetered: false }
  time += 61_000
  assert.deepEqual(await space(), { used: 12, available: undefined })
})
