import { randomUUID } from 'node:crypto'
import { DavError } from './content.mjs'
import { readXml, xml } from './properties.mjs'

const prefix = (path, root) => root.every((part, index) => path[index] === part)
const same = (a, b) => a.length === b.length && prefix(a, b)
const covers = (lock, path) => same(lock.path, path) || (lock.depth === 'infinity' && prefix(path, lock.path))

export const supportedLocks = ['exclusive', 'shared'].map((scope) =>
  `<D:lockentry><D:lockscope><D:${scope}/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry>`).join('')

export async function lockScope(req) {
  const stack = []
  let scope
  let write = false
  let owner = ''
  const hasBody = await readXml(req, (parser) => {
    parser.on('opentag', ({ uri, local }) => {
      stack.push(local)
      if (stack[1] === 'owner') return
      const depth = stack.length
      if (uri !== 'DAV:' || depth > 3) throw new DavError(400)
      if (depth === 1 && local !== 'lockinfo') throw new DavError(400)
      if (depth === 2 && !['lockscope', 'locktype'].includes(local)) throw new DavError(400)
      if (depth === 3 && stack[1] === 'lockscope' && !scope && ['exclusive', 'shared'].includes(local)) scope = local
      else if (depth === 3 && stack[1] === 'locktype' && !write && local === 'write') write = true
      else if (depth === 3) throw new DavError(400)
    })
    parser.on('closetag', () => stack.pop())
    parser.on('text', (value) => {
      if (stack[1] === 'owner') owner += value
      else if (value.trim()) throw new DavError(400)
    })
  })
  if (!hasBody) return null
  if (!scope || !write) throw new DavError(400)
  return { scope, owner: owner.trim() }
}

export function ifConditions(header, requestPath, parsePath) {
  if (header === undefined) return []
  const lists = []
  let tagged
  let path = requestPath
  let rest = header.trimStart()
  function consume(regex) {
    const matched = regex.exec(rest)
    if (matched) rest = rest.slice(matched[0].length).trimStart()
    return matched
  }
  while (rest) {
    const tag = consume(/^<([^<>\s]+)>/)
    if (tag) {
      if (tagged === false) throw new DavError(400)
      tagged = true
      path = parsePath(tag[1])
    } else {
      tagged ??= false
    }
    do {
      if (!consume(/^\(/)) throw new DavError(400)
      const terms = []
      while (!consume(/^\)/)) {
        const negate = !!consume(/^Not\s*/)
        const condition = consume(/^(?:<([^<>\s]+)>|\[([^\]]+)\])/)
        if (!condition) throw new DavError(400)
        terms.push({ negate, token: condition[1], etag: condition[2] })
      }
      if (!terms.length) throw new DavError(400)
      lists.push({ path, terms })
    } while (rest.startsWith('('))
    if (rest && (!tagged || !rest.startsWith('<'))) throw new DavError(400)
  }
  if (!lists.length) throw new DavError(400)
  return lists
}

export function createLocks(href) {
  const locks = new Map()
  function current() {
    const now = Date.now()
    for (const [token, lock] of locks) if (lock.expires <= now) locks.delete(token)
    return [...locks.values()]
  }
  const covering = (path) => current().filter((lock) => covers(lock, path))
  const affected = (path, recursive, membership) => current().filter((lock) => covers(lock, path) ||
    (recursive && prefix(lock.path, path)) ||
    (membership && same(lock.path, path.slice(0, -1))))
  function markup(lock) {
    const remaining = Math.max(0, Math.ceil((lock.expires - Date.now()) / 1000))
    return `<D:activelock><D:locktype><D:write/></D:locktype><D:lockscope><D:${lock.scope}/></D:lockscope>` +
      `<D:depth>${lock.depth}</D:depth><D:owner><D:href>${xml(lock.owner)}</D:href></D:owner>` +
      `<D:timeout>Second-${remaining}</D:timeout><D:locktoken><D:href>${lock.token}</D:href></D:locktoken>` +
      `<D:lockroot><D:href>${href(lock.path, lock.folder)}</D:href></D:lockroot></D:activelock>`
  }
  function prepare(path, depth, details) {
    if (affected(path, depth === 'infinity', false).some((lock) =>
      details.scope === 'exclusive' || lock.scope === 'exclusive')) throw new DavError(423)
    if (locks.size >= 4096) throw new DavError(507)
    return { ...details, path, depth, token: 'opaquelocktoken:' + randomUUID() }
  }
  function save(lock, timeout) {
    const seconds = Number(/(?:^|,\s*)Second-(\d+)/i.exec(timeout ?? '')?.[1] ?? 3600)
    lock.expires = Date.now() + Math.max(1, Math.min(3600, seconds)) * 1000
    locks.set(lock.token, lock)
  }
  function remove(path, token) {
    const match = current().find((lock) => lock.token === token && same(lock.path, path))
    if (!match) throw new DavError(409)
    locks.delete(token)
  }
  function removeTree(path) {
    for (const lock of current()) if (prefix(lock.path, path)) locks.delete(lock.token)
  }
  return { affected, covering, markup, prepare, save, remove, removeTree }
}
