// File names come from the disk and from the vault, and a name can hold any
// character. Printed as is, an escape sequence in one could rewrite lines
// already on the screen, set the window title or reverse the text after it.
// These print such characters as \u{1b} and leave every other name unchanged.

// C0 except tab and line feed, DEL and C1, line and paragraph separators, and
// the characters that change text direction.
const UNSAFE = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g
const escape = (ch) => `\\u{${ch.codePointAt(0).toString(16)}}`

/** A whole message on its way to the terminal. Its own line breaks stay. */
export function terminalText(message) {
  return String(message).replace(UNSAFE, escape)
}

/** One name or path inside a message: it cannot start a line of its own. */
export function showName(name) {
  return terminalText(name).replace(/[\t\n]/g, escape)
}

/** JSON for the terminal: the same data, with nothing a terminal would act on. */
export function terminalJson(value) {
  return JSON.stringify(value).replace(UNSAFE, (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`)
}
