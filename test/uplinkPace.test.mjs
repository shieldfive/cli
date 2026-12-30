import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createUplinkPace } from '../src/uplinkPace.mjs'
import { withUploadRetry } from '../src/upload.mjs'

const MiB = 1024 * 1024
function simulation(t, rate) {
  let now = 0
  let peak = 0
  const timers = []
  const sends = new Set()
  const schedule = (fn, ms) => timers.push({ at: now + ms, fn })
  t.mock.method(performance, 'now', () => now)
  t.mock.method(Date, 'now', () => now)
  t.mock.method(globalThis, 'setTimeout', schedule)
  t.mock.method(Math, 'random', () => 0)
  t.mock.method(AbortSignal, 'timeout', (ms) => {
    const controller = new AbortController()
    schedule(() => controller.abort(), ms)
    return controller.signal
  })
  const send = (bytes, signal) => new Promise((resolve, reject) => {
    const item = { left: bytes, resolve }
    sends.add(item)
    peak = Math.max(peak, sends.size)
    signal.addEventListener('abort', () => {
      sends.delete(item)
      reject(Object.assign(new Error('ETIMEDOUT'), { uploadNetworkError: true, storageFailure: true, networkCode: 'ETIMEDOUT' }))
    }, { once: true })
  })
  async function run(job) {
    let done = false
    let failure
    job.then(() => { done = true }, (error) => { done = true; failure = error })
    for (let steps = 0; !done && steps < 100000; steps += 1) {
      for (let i = 0; i < 30; i += 1) await Promise.resolve()
      if (done) break
      timers.sort((a, b) => a.at - b.at)
      const speed = rate(now) * 1e6 / 8 / 1000 / sends.size
      const finish = sends.size && speed ? Math.min(...[...sends].map((s) => s.left / speed)) : Infinity
      const delta = Math.min(finish, (timers[0]?.at ?? Infinity) - now, 1000)
      assert.ok(Number.isFinite(delta), 'simulation stalled')
      for (const item of sends) item.left -= delta * speed
      now += delta
      for (const item of sends) if (item.left < 0.001) { sends.delete(item); item.resolve() }
      while (timers[0]?.at <= now) timers.shift().fn()
    }
    assert.ok(done, 'bounded simulation')
    if (failure) throw failure
  }
  return { send, run, elapsed: () => now, peak: () => peak }
}

for (const [files, parts, rate] of [[3, 3, 0.2], [3, 3, 0.4], [3, 3, 1], [3, 3, 3], [3, 3, 50], [8, 6, 0.5]]) {
  test(`${files} files x ${parts} shared parts at ${rate} Mbit/s`, async (t) => {
    const clock = simulation(t, () => rate)
    const pace = createUplinkPace()
    let arrived = 0
    await clock.run(Promise.all(Array.from({ length: files * parts }, () => withUploadRetry(() => pace.turn((timed) => timed(5 * MiB, (signal) => clock.send(5 * MiB, signal))).then(() => { arrived += 1 })))))
    assert.equal(arrived, files * parts)
    if (rate === 50) {
      assert.equal(clock.peak(), 9)
      assert.ok(clock.elapsed() <= 9 * 5 * MiB * 8 / 50000 + 1)
      assert.equal(pace.state().limit, 48)
    }
  })
}

test('large part and pre-send failures release every slot', async (t) => {
  const clock = simulation(t, () => 3)
  const pace = createUplinkPace()
  await assert.rejects(pace.turn(() => { throw new Error('allocation') }), /allocation/)
  await clock.run(pace.turn((timed) => timed(60 * MiB, (signal) => clock.send(60 * MiB, signal))))
  assert.equal(pace.state().active, 0)
})

for (const code of [403, 503, 'ECONNRESET']) test(`refusal ${code} leaves pace unchanged`, async (t) => {
  simulation(t, () => 1)
  const pace = createUplinkPace()
  await assert.rejects(pace.turn((timed) => timed(MiB, async () => { throw new Error(String(code)) })))
  assert.equal(pace.state().limit, 48)
})

test('silent server exhausts bounded retries', async (t) => {
  const clock = simulation(t, () => 0)
  const pace = createUplinkPace()
  let tries = 0
  await assert.rejects(clock.run(withUploadRetry(() => pace.turn((timed) => {
    tries += 1
    return timed(5 * MiB, (signal) => clock.send(5 * MiB, signal))
  }))), /ETIMEDOUT/)
  assert.ok(tries <= 20)
  assert.ok(clock.elapsed() <= 100 * 60000)
  t.diagnostic(`${tries} tries, ${clock.elapsed() / 60000} simulated minutes`)
})


test('line slows down and recovers its concurrency', async (t) => {
  let rate = 50
  const clock = simulation(t, () => rate)
  const pace = createUplinkPace()
  const batch = (n) => Promise.all(Array.from({ length: n }, () => withUploadRetry(() => pace.turn((timed) => timed(5 * MiB, (signal) => clock.send(5 * MiB, signal))))))
  await clock.run(batch(9))
  rate = 0.3
  await clock.run(batch(9))
  const low = pace.state().limit
  assert.ok(low < 48)
  rate = 50
  await clock.run(batch(48))
  assert.ok(pace.state().limit > low)
})
