import { terminalText } from './terminalText.mjs'

// Diagnostics include the hostname only, never signed URL paths or credentials.
export const storageHost = (host) => `storage [${host}]`

export function storageOutput(message, verbose = false) {
  return terminalText(message)
    .replace(/storage \[((?:[\w.-]+|\[[\da-f:.]+\])(?::\d+)?)\]/gi, verbose ? '$1' : 'storage')
    // Older agents can send provider endpoints in diagnostic messages.
    .replace(/(?:https?:\/\/[^\s/@]*@|https?:\/\/)?\b((?:[\w-]+\.)*(?:backblaze(?:b2)?\.com|amazonaws\.com))(?::\d+)?(?:[/?#][^\s<>)"']*)?/gi,
      verbose ? '$1' : 'storage')
}
