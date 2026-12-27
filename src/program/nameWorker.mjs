// Worker for names. Argon2id costs ~70 ms per name at the web app's
// "interactive" level, so names are opened and sealed on a small pool of threads. Keys
// arrive over the in-process message channel; nothing touches disk.

import { parentPort } from 'node:worker_threads'

import { decryptName, decryptNameWithKey, encryptNameV6, parseNameEnvelope } from '@shieldfive/crypto/vault'

// A row with a UUIDv7 id was created with a name bound to it (v6, later v7).
const nameFitsRow = (envelope, rowId) => rowId[14] !== '7' || envelope.v === 6 || envelope.v === 7

parentPort.on('message', async ({ id, raw, key, rowId, direct, seal }) => {
  try {
    if (seal !== undefined) {
      parentPort.postMessage({ id, ok: true, name: JSON.stringify(await encryptNameV6({ rowId, name: seal, folderKey: key })) })
      return
    }
    const envelope = parseNameEnvelope(raw)
    // A row-bound (UUIDv7) row only takes a name bound to it (v6 or v7);
    // anything else there was copied from another row.
    if (!envelope || !nameFitsRow(envelope, rowId)) {
      parentPort.postMessage({ id, ok: false })
      return
    }
    const name = direct
      ? await decryptNameWithKey({ envelope, nameKey: key, rowId })
      : await decryptName({ envelope, folderKey: key, rowId })
    parentPort.postMessage({ id, ok: true, name })
  } catch {
    parentPort.postMessage({ id, ok: false })
  }
})
