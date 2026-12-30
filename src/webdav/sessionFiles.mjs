// macOS writes a hidden companion ("._name") next to every file on a drive that
// can't keep its Finder details, and .DS_Store in every folder. They would show
// up as clutter in the vault on every other device, so a mounted drive keeps
// them in memory until it is disconnected. Real files always reach the vault.
import { randomUUID } from 'node:crypto'
import { DavError } from './content.mjs'

const MAX_BYTES = 64 * 1024 * 1024

export const isSystemFile = (name) => name === '.DS_Store' || name.startsWith('._')

// What macOS keeps beside a file. It makes the file empty first and fills it
// afterwards, so empty counts too. Anything else is somebody's own file.
function isAppleDouble(bytes) {
  if (!bytes.length) return true
  if (bytes.length < 26 || bytes.readUInt32BE(0) !== 0x00051607 ||
    ![0x00010000, 0x00020000].includes(bytes.readUInt32BE(4))) return false
  const count = bytes.readUInt16BE(24)
  const end = 26 + count * 12
  if (!count || end > bytes.length) return false
  for (let i = 26; i < end; i += 12) {
    const offset = bytes.readUInt32BE(i + 4)
    const length = bytes.readUInt32BE(i + 8)
    if (offset < end || offset + length > bytes.length) return false
  }
  return true
}

export function withSessionFiles(vault, maxBytes = MAX_BYTES) {
  const folders = new Map() // folder id -> Map(name -> entry)
  let used = 0

  function forget(entry) {
    const files = folders.get(entry.parent.id)
    if (files?.get(entry.name) !== entry) return
    files.delete(entry.name)
    used -= entry.size
    if (!files.size) folders.delete(entry.parent.id)
  }

  function keep(parent, name, bytes) {
    const old = folders.get(parent.id)?.get(name)
    if (used - (old?.size ?? 0) + bytes.length > maxBytes) throw new DavError(507)
    if (old) forget(old)
    const entry = { id: randomUUID(), folder: false, local: true, name, parent, size: bytes.length, mtime: Date.now(), bytes }
    if (!folders.has(parent.id)) folders.set(parent.id, new Map())
    folders.get(parent.id).set(name, entry)
    used += bytes.length
    return entry
  }

  async function children(parent, options) {
    const real = await vault.children(parent, options)
    const local = folders.get(parent.id)
    // A file that is really in the vault wins over a session file of that name.
    return local ? new Map([...local, ...real]) : real
  }

  async function put(parent, name, source, size, signal) {
    if (!isSystemFile(name)) return vault.put(parent, name, source, size, signal)
    if (size > maxBytes) throw new DavError(507)
    const chunks = []
    let count = 0
    for await (const chunk of source) {
      signal.throwIfAborted()
      count += chunk.length
      if (count > size) throw new DavError(400)
      chunks.push(Buffer.from(chunk))
    }
    if (count !== size) throw new DavError(400)
    const bytes = Buffer.concat(chunks)
    if (name !== '.DS_Store' && !isAppleDouble(bytes)) {
      return vault.put(parent, name, [bytes], size, signal)
    }
    return keep(parent, name, bytes)
  }

  /** Into the vault under a normal name, or to another session file's name. */
  async function moveLocal(entry, parent, name) {
    const moved = isSystemFile(name)
      ? keep(parent, name, entry.bytes)
      : await vault.put(parent, name, [entry.bytes], entry.size, AbortSignal.timeout(120_000))
    forget(entry)
    return moved
  }

  return {
    ...vault,
    children,
    put,
    /** Replacements are staged under a name of the same kind, so they stay out of the vault too. */
    stagingName: (name, temporary) => isSystemFile(name) ? `._${temporary}` : temporary,
    open: (entry, signal) => entry.local
      ? { async *read(start, end) { if (end >= start) yield entry.bytes.subarray(start, end + 1) }, close() {} }
      : vault.open(entry, signal),
    // A real file stays in the vault whatever it is renamed to.
    move: (entry, parent, name) => entry.local ? moveLocal(entry, parent, name) : vault.move(entry, parent, name),
    async trash(entry) {
      if (entry.local) return forget(entry)
      await vault.trash(entry)
      for (const file of [...folders.get(entry.id)?.values() ?? []]) forget(file)
    },
    async swap(old, staged, parent, name, backupName) {
      if (!old.local && !staged.local) return vault.swap(old, staged, parent, name, backupName)
      if (old.local) {
        if (staged.local) await moveLocal(staged, parent, name)
        else await vault.move(staged, parent, name)
        return forget(old)
      }
      const uploaded = await vault.put(parent, `${backupName}-new`, [staged.bytes], staged.size, AbortSignal.timeout(120_000))
      await vault.swap(old, uploaded, parent, name, backupName)
      forget(staged)
    },
  }
}
