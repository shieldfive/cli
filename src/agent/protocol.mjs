// ShieldFive CLI — the agent's wire protocol.
//
// Newline-delimited JSON over a Unix domain socket: one request line, one
// response line.
//
// The operation list is an allowlist and it is deliberately short. The WebDAV operation starts a credentialed
// listener for the lifetime of the control connection. The socket protocol
// never returns vault keys.

import { webDavOptions } from '../webdav/options.mjs'
import { isAbsolute } from 'node:path'

export const OPS = Object.freeze(['status', 'quota', 'doctor', 'upload', 'sync', 'push', 'tidy', 'thumbnails', 'verify', 'webdav', 'lock', 'logout'])
const OP_SET = new Set(OPS)

export const MAX_LINE_BYTES = 1_000_000
export const MAX_VERIFY_PATHS = 500
const MAX_PATH_LENGTH = 4096

export class ProtocolError extends Error {
  constructor(code, message) {
    super(message)
    this.name = 'ProtocolError'
    this.code = code
  }
}

export function encode(message) {
  return JSON.stringify(message) + '\n'
}

export function ok(id, result) {
  return { id, ok: true, result }
}

export function fail(id, code, message) {
  return { id, ok: false, error: { code, message } }
}

/**
 * Split an incoming UTF-8 text stream into lines.
 *
 * The socket must be set to 'utf8' encoding first so a multi-byte character
 * split across two chunks is reassembled before it gets here. A line longer
 * than MAX_LINE_BYTES is an error rather than an unbounded buffer.
 */
export function lineSplitter(onLine, { maxBytes = MAX_LINE_BYTES } = {}) {
  let buffer = ''
  return (chunk) => {
    buffer += chunk
    let newline
    while ((newline = buffer.indexOf('\n')) !== -1) {
      const line = buffer.slice(0, newline)
      buffer = buffer.slice(newline + 1)
      if (line.trim()) onLine(line)
    }
    if (Buffer.byteLength(buffer) > maxBytes) {
      buffer = ''
      throw new ProtocolError('line_too_long', `A request line exceeded ${maxBytes} bytes.`)
    }
  }
}

function absolutePath(value, name) {
  if (typeof value !== 'string' || !value || value.length > MAX_PATH_LENGTH) {
    throw new ProtocolError('bad_request', `${name} must be a path of at most ${MAX_PATH_LENGTH} characters.`)
  }
  if (!isAbsolute(value) || value.includes('\0')) {
    throw new ProtocolError('bad_request', `${name} must be an absolute path.`)
  }
  return value
}

/** Parse and validate one request line. Throws ProtocolError. */
export function parseRequest(line) {
  let message
  try {
    message = JSON.parse(line)
  } catch {
    throw new ProtocolError('bad_json', 'Request is not valid JSON.')
  }
  if (!message || typeof message !== 'object' || Array.isArray(message)) {
    throw new ProtocolError('bad_request', 'Request must be a JSON object.')
  }

  const { id, op } = message
  if (!(typeof id === 'string' || Number.isInteger(id)) || String(id).length > 64) {
    throw new ProtocolError('bad_request', 'Request id must be a string or integer.')
  }
  if (typeof op !== 'string' || !OP_SET.has(op)) {
    throw new ProtocolError(
      'unknown_op',
      `Unknown operation ${JSON.stringify(op)}. The agent performs only: ${OPS.join(', ')}.`,
    )
  }

  const args = message.args ?? {}
  if (typeof args !== 'object' || Array.isArray(args)) {
    throw new ProtocolError('bad_request', 'args must be an object.')
  }

  switch (op) {
    case 'upload':
      return { id, op, args: { path: absolutePath(args.path, 'path'), ...(args.progress === true ? { progress: true } : {}), ...(args.nativeDirect === true ? { nativeDirect: true } : {}) } }
    case 'sync':
      return { id, op, args: { folder: absolutePath(args.folder, 'folder'), ...(args.progress === true ? { progress: true } : {}), ...(args.nativeDirect === true ? { nativeDirect: true } : {}) } }
    case 'push':
      return {
        id,
        op,
        args: {
          folder: absolutePath(args.folder, 'folder'),
          media: args.media === true,
          includeDotfiles: args.includeDotfiles === true,
          thumbnails: args.thumbnails !== false,
          ...(args.progress === true ? { progress: true } : {}),
        },
      }
    case 'tidy':
    case 'thumbnails':
      return {
        id,
        op,
        args: {
          folder: args.folder == null ? null : absolutePath(args.folder, 'folder'),
          media: args.media === true,
          vaultFolder: typeof args.vaultFolder === 'string' ? args.vaultFolder : null,
          apply: args.apply === true,
          purge: args.purge === true,
          dryRun: args.dryRun === true,
          ...(args.progress === true ? { progress: true } : {}),
        },
      }
    case 'webdav':
      if (!Number.isInteger(args.port) || args.port < 0 || args.port > 65535) {
        throw new ProtocolError('bad_request', 'WebDAV port must be between 0 and 65535.')
      }
      try {
        const { bind, username, password, loopback } = webDavOptions(args)
        const mount = args.mount === true
        if (mount && (!loopback || username !== undefined)) throw new Error('A drive only connects to a bridge on this computer, with its own credentials.')
        return { id, op, args: { port: args.port, bind, username, password, readOnly: args.readOnly === true, progress: true, ...(mount && { mount }) } }
      } catch (error) {
        throw new ProtocolError('bad_request', error.message)
      }
    case 'verify': {
      if (!Array.isArray(args.paths) || args.paths.length === 0) {
        throw new ProtocolError('bad_request', 'paths must be a non-empty array.')
      }
      if (args.paths.length > MAX_VERIFY_PATHS) {
        throw new ProtocolError('bad_request', `At most ${MAX_VERIFY_PATHS} paths per verify.`)
      }
      return { id, op, args: { paths: args.paths.map((p, i) => absolutePath(p, `paths[${i}]`)), ...(args.progress === true && { progress: true }) } }
    }
    case 'logout':
      // `everywhere` signs out every session on the account, not just this one.
      // It is how a session the agent could not revoke (offline, or already
      // replaced) gets ended from a later login.
      return { id, op, args: { everywhere: args.everywhere === true } }
    default:
      return { id, op, args: {} }
  }
}
