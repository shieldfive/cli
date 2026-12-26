import { createCipheriv, createDecipheriv, createHmac, randomBytes } from 'node:crypto'
import { mkdir, readFile, readdir, rename, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { SaxesParser } from 'saxes'
import { shieldfiveHome } from '../agent/paths.mjs'
import { DavError } from './content.mjs'

export const xml = (s) => String(s).replace(/[&<>"']/g, (c) => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;',
})[c])

export async function readXml(req, configure) {
  const chunks = []
  let length = 0
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    length += chunk.length
    if (length > 64 * 1024) throw new DavError(413)
    chunks.push(chunk)
  }
  if (!length) return false
  const parser = new SaxesParser({ xmlns: true })
  parser.on('doctype', () => { throw new DavError(400) })
  configure(parser)
  try {
    parser.write(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks))).close()
    return true
  } catch {
    throw new DavError(400)
  }
}

export const propertyKey = ({ uri, local }) => JSON.stringify([uri, local])
export const emptyProperty = ({ uri, local }) => uri === 'DAV:'
  ? `<D:${local}/>` : `<${local} xmlns="${xml(uri)}"/>`

export async function propertyUpdates(req) {
  const changes = []
  const stack = []
  let value
  const present = await readXml(req, (parser) => {
    parser.on('opentag', (tag) => {
      stack.push(tag)
      const depth = stack.length
      if (depth > 64) throw new DavError(400)
      if (depth <= 3) {
        const expected = [['propertyupdate'], ['set', 'remove'], ['prop']][depth - 1]
        if (tag.uri !== 'DAV:' || !expected.includes(tag.local)) throw new DavError(400)
        return
      }
      if (depth === 4) {
        const namespaces = Object.assign(Object.create(null), ...stack.map((node) => node.ns))
        const declarations = Object.entries(namespaces).map(([prefix, uri]) =>
          ` xmlns${prefix ? ':' + prefix : ''}="${xml(uri)}"`).join('')
        value = { uri: tag.uri, local: tag.local, markup: '', remove: stack[1].local === 'remove' }
        value.markup += '<' + tag.name + declarations
      } else {
        value.markup += '<' + tag.name
      }
      for (const attr of Object.values(tag.attributes)) {
        if (depth === 4 && attr.uri === 'http://www.w3.org/2000/xmlns/') continue
        value.markup += ` ${attr.name}="${xml(attr.value)}"`
      }
      value.markup += '>'
    })
    parser.on('closetag', (tag) => {
      if (stack.length >= 4) value.markup += `</${tag.name}>`
      if (stack.length === 4) changes.push(value)
      stack.pop()
    })
    const content = (s) => {
      if (stack.length >= 4) value.markup += xml(s)
      else if (s.trim()) throw new DavError(400)
    }
    parser.on('text', content)
    parser.on('cdata', content)
  })
  if (!present || !changes.length) throw new DavError(400)
  return changes
}

export function propertyStore(rootKey, directory = join(shieldfiveHome(), 'webdav-properties')) {
  const derive = (label) => createHmac('sha256', rootKey).update(label).digest()
  const filename = (entry) => derive('dav property filename ' + entry.id).toString('hex')
  const location = (entry) => join(directory, filename(entry))
  async function get(entry) {
    const data = await readFile(location(entry)).catch((error) => {
      if (error.code !== 'ENOENT') throw error
    })
    if (!data) return new Map()
    const key = derive('dav property key ' + entry.id)
    try {
      const decipher = createDecipheriv('aes-256-gcm', key, data.subarray(0, 12))
      decipher.setAuthTag(data.subarray(12, 28))
      return new Map(JSON.parse(Buffer.concat([decipher.update(data.subarray(28)), decipher.final()])))
    } finally {
      key.fill(0)
    }
  }
  async function set(entry, properties) {
    const path = location(entry)
    const temp = path + '.' + randomBytes(12).toString('hex')
    const data = Buffer.from(JSON.stringify([...properties]))
    const key = derive('dav property key ' + entry.id)
    try {
      if (data.length > 256 * 1024) throw new DavError(507)
      const nonce = randomBytes(12)
      const cipher = createCipheriv('aes-256-gcm', key, nonce)
      const bytes = Buffer.concat([cipher.update(data), cipher.final()])
      await mkdir(directory, { recursive: true, mode: 0o700 })
      await writeFile(temp, Buffer.concat([nonce, cipher.getAuthTag(), bytes]), { mode: 0o600, flag: 'wx' })
      await rename(temp, path)
    } finally {
      data.fill(0)
      key.fill(0)
      await rm(temp, { force: true }).catch(() => {})
    }
  }
  async function snapshot() {
    const names = await readdir(directory).catch((error) => {
      if (error.code !== 'ENOENT') throw error
      return []
    })
    const known = new Set(names)
    const empty = new Map()
    return (entry) => known.size && known.has(filename(entry)) ? get(entry) : empty
  }
  const remove = (entry) => rm(location(entry), { force: true })
  return { get, set, remove, snapshot }
}
