// Every part on its way shares one uplink. Three files with three parts each on
// a slow line made all nine miss a fixed deadline, again and again, until the
// files failed. Fewer at a time all arrive.
export const SEND_PACE = Object.freeze({
  quickMs: 20_000,
  slowMs: 45_000,
  timeoutMs: 120_000,
  // The slowest line a part still gets through on, alone: 32 KiB/s, and half
  // of that once a deadline was missed. A 5 MiB part gets 160 s, then 320 s.
  bytesPerSecond: 32 * 1024,
})
// More than the largest settings allow at once (8 files, 6 parts each).
const MOST = 48

export function createUplinkPace(pace = SEND_PACE) {
  // `longer`: a deadline was missed; until something is quick again.
  let limit = MOST, active = 0, longer = false
  const waiting = [], sending = new Set()
  const admit = () => {
    while (waiting.length && active < limit) {
      active += 1
      waiting.shift()()
    }
  }

  // Waits for a free place, then runs `job(timed)`. Upload addresses are asked
  // for inside, so they don't get old while waiting. `timed(bytes, request)`
  // is the sending itself: only that tells how fast the line is.
  async function turn(job) {
    if (active < limit && !waiting.length) active += 1
    else await new Promise((resolve) => waiting.push(resolve))
    try {
      return await job(timed)
    } finally {
      active -= 1
      admit()
    }
  }

  async function timed(bytes, request) {
    // `most`: how many were sending at the same time at some point, not only
    // when this one started: of nine started together the first saw none.
    const send = { most: 0 }, wasLonger = longer, startedAt = performance.now()
    sending.add(send)
    for (const other of sending) other.most = Math.max(other.most, sending.size)
    const deadline = AbortSignal.timeout(Math.max(pace.timeoutMs, Math.ceil((bytes / pace.bytesPerSecond) * 1000)) * (longer ? 2 : 1))
    let failed = false
    try {
      return await request(deadline)
    } catch (error) {
      failed = true
      // Not alone, or without the longer time: the next try has a better
      // chance, so it isn't one of the file's tries.
      if (deadline.aborted && (send.most > 1 || !wasLonger)) error.lineWasCrowded = true
      throw error
    } finally {
      sending.delete(send)
      const tookMs = performance.now() - startedAt
      if (deadline.aborted) longer = true
      else if (!failed && tookMs <= pace.quickMs) longer = false
      // Parts that were slow together lower the limit once, not once each. A
      // refusal or a broken connection says nothing about the line.
      // A missed deadline costs minutes, so it takes the bigger step.
      if (deadline.aborted) limit = Math.min(limit, Math.max(1, Math.floor(send.most / 3)))
      else if (!failed && tookMs > pace.slowMs) limit = Math.min(limit, Math.max(1, Math.floor(send.most / 2)))
      else if (!failed && tookMs <= pace.quickMs) limit = Math.min(MOST, limit + 1)
    }
  }
  return { turn, state: () => ({ limit, active, waiting: waiting.length, longer }) }
}
