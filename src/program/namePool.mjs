// A fixed pool of name workers with an in-memory cache keyed by the
// envelope itself: a renamed item has a new envelope and is decrypted again;
// an unchanged one never is. The cache dies with the process.

import { availableParallelism } from 'node:os'
import { Worker } from 'node:worker_threads'

import { DavError } from '../webdav/content.mjs'

export function createNamePool({ size = Math.max(1, Math.min(8, availableParallelism() - 1)) } = {}) {
  const workers = []
  const idle = []
  const queue = []
  const pending = new Map()
  const cache = new Map()
  let seq = 0
  let closing = false

  function startWorker() {
    const w = new Worker(new URL('./nameWorker.mjs', import.meta.url))
    w.unref()
    w.on('message', ({ id, ok, name }) => {
      const p = pending.get(id)
      pending.delete(id)
      p?.resolve(ok ? name : null)
      idle.push(w)
      pump()
    })
    // A crashed worker must not strand its job, and its silence says nothing
    // about the name: fail the whole call, drop the worker, start a replacement.
    w.on('error', () => {})
    w.on('exit', () => {
      for (const [id, job] of pending) {
        if (job.worker === w) {
          pending.delete(id)
          job.reject(new DavError(503, 'Names could not be read. Try again.'))
        }
      }
      const i = workers.indexOf(w)
      if (i >= 0) workers.splice(i, 1)
      const j = idle.indexOf(w)
      if (j >= 0) idle.splice(j, 1)
      if (!closing) {
        startWorker()
        pump()
      }
    })
    workers.push(w)
    idle.push(w)
  }

  function pump() {
    while (idle.length && queue.length) {
      const w = idle.pop()
      const job = queue.shift()
      job.worker = w
      pending.set(job.msg.id, job)
      w.postMessage(job.msg)
    }
  }

  /**
   * Decrypt one name. `key` is the parent folder key, or with direct: true the
   * already-derived name key from a grant `name` wrap. Resolves to null when
   * the envelope does not open — callers show it as unavailable, never guess.
   */
  function decrypt({ raw, key, rowId, direct = false }) {
    const cacheKey = `${rowId}|${raw}`
    if (cache.has(cacheKey)) return Promise.resolve(cache.get(cacheKey))
    return run({ raw, key, rowId, direct }).then((name) => {
      if (name !== null) cache.set(cacheKey, name)
      return name
    })
  }

  /** Seal a name under its folder's key, for one row (v6, as JSON). */
  async function seal({ name, key, rowId }) {
    const sealed = await run({ seal: name, key, rowId })
    if (sealed === null) throw new Error('The name could not be encrypted.')
    return sealed
  }

  function run(msg) {
    if (closing) return Promise.resolve(null)
    if (!workers.length) for (let i = 0; i < size; i++) startWorker()
    return new Promise((resolve, reject) => {
      const id = ++seq
      queue.push({ msg: { id, ...msg }, resolve, reject })
      pump()
    })
  }

  async function close() {
    closing = true
    for (const job of queue.splice(0)) job.resolve(null)
    await Promise.all(workers.map((w) => w.terminate()))
    workers.length = 0
    idle.length = 0
  }

  return { decrypt, seal, close, get cached() { return cache.size } }
}
