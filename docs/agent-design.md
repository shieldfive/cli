# `sf agent`: design record

Status: accepted, 2026-09-14. Revised the same day after a security review.

## Problem

`sf push` and `sf sync` read the account password from `SF_PASSWORD` and sign in
fresh on every run. That has three consequences.

1. Anything that wants to back files up on the user's behalf has to hold the
   password. The password derives the key that unwraps the vault root key, so
   holding it is holding the root key one Argon2id call away.
2. An account with two-factor authentication cannot sync unattended. The upload
   routes require an `aal2` token, and a process with no terminal cannot answer
   a TOTP prompt.
3. `@shieldfive/mcp` cannot offer `upload_to_vault` or a useful
   `compare_local_to_vault`. Its design record
   (`docs/mcp-v1-step0-discovery.md` in `shieldfive/web`, § 5) names a CLI-held
   credential as the only route to either that weakens nothing.

## Decision

A long-running `sf agent`, in the style of `ssh-agent`.

- `sf login` prompts for the password (hidden) and, if enrolled, a TOTP code,
  signs in, unwraps the root key, and hands the session and the key to a
  detached agent process. The default login keeps credentials in memory.
- The agent listens on a Unix domain socket in a directory only the user can enter.
- The socket controls uploads and verification and can start a credentialed
  WebDAV listener for the life of its control connection. The socket
  does not send vault keys. See [the WebDAV design](webdav-rclone-design.md).
- `sf logout` revokes the session server-side, overwrites the key buffers, and
  exits. `sf logout --everywhere` revokes every session on the account. The
  agent also locks itself after an idle period in which nothing was uploaded,
  synced, verified or accessed by WebDAV. A status poll does not keep
  the agent unlocked.
- When the agent is unlocked, it takes priority over environment credentials.
  If both `SF_EMAIL` and `SF_PASSWORD` are set, the CLI displays the agent account
  and asks you to remove the environment credentials.

### Optional remembered sessions

`sf login --remember` protects the refresh token and vault root key using the
macOS Keychain or a passphrase-encrypted file. The same agent lock covers
session startup, refresh-token rotation and logout. On idle lock or process
shutdown, the agent wipes its working keys and keeps the remembered session
for a future WebDAV start. A process with access to the saved credentials can
resume the stepped-up session. See the [security trade-off](../README.md#remember-a-session-for-unattended-webdav).

### Why a refresh token survives two-factor

The server's bearer MFA gate (`utils/mfa.ts` in `shieldfive/web`) reads the `aal`
claim from the JWT and requires `aal2` when the user has a verified TOTP factor.
It applies no recency window. The authentication service stores `aal` on the session row
(`auth.sessions.aal`), so a session stepped up once mints `aal2` access tokens on
every refresh. One interactive `sf login` therefore unlocks unattended sync on a
two-factor account until the session is revoked.

Measured on production, 2026-09-14: 0 of 120 sessions carry `not_after`, and the
oldest is 39.6 days old. Sessions are not time-boxed. A leaked refresh token
would be valid until someone signs it out. `sf logout` revokes the session and
removes any saved credentials.

## The ledger

`compare_local_to_vault` needs to know which local files were uploaded, from
where, and whether they have changed since. The existing `.shieldfive-sync.json`
cannot answer that (discovery § 7): it keys by basename, stores no content hash,
records no absolute path, device or account, and a copied folder carries a
manifest that asserts uploads that never happened.

The agent keeps its own ledger instead, at
`~/.shieldfive/ledger/<account-id>.jsonl`, append-only, one record per upload:

```json
{"v":1,"path":"/Users/me/Taxes/2025.pdf","size":48211,"mtimeMs":1757340012345,
 "mac":"<hex>","fileId":"9c1e…","uploadedAt":"2026-09-14T…","device":"<uuid>",
 "tag":"<hex>"}
```

`mac` is `HMAC-SHA256(ledgerKey, plaintext)`, where
`ledgerKey = HKDF-SHA256(rootKey, "shieldfive/cli/ledger/v1")`. A plain SHA-256
of every uploaded file, on disk, would let anyone who reads the ledger confirm
whether you hold a specific known document. Keyed under the root key, the
entries are unlinkable without it, and only the unlocked agent can compute the
MAC of a local file to compare.

`tag` is an HMAC under the same key over every other field. The ledger is a file
any process running as the user can append to; without the tag, a line pairing
the MAC of a file that was never uploaded with a real `fileId` would make that
file report as backed up. Records whose tag does not verify are ignored.

`device` is a random id created once in `~/.shieldfive/device.json`. Records made
under another device id are ignored, so a ledger copied between machines asserts
nothing about the files on this one.

`mac` is computed over exactly the bytes that were encrypted, as `uploadFile`
reads them, not by hashing the file before or after. Two reads that bracket the
upload both see the same bytes when a file is changed and restored in between,
while the vault holds the version in the middle. If the bytes read do not add up
to the size the file had when the upload started, nothing is recorded.

The ledger is never used to decide anything by filename or size. A local file
counts as backed up only when all of these hold:

1. its current MAC matches an authenticated ledger entry for this account and
   this device, and
2. `POST /api/mobile/media/verify` reports that entry's `fileId` as `verified`
   at the moment of asking. That route fails closed: an unknown id, a row in the
   Bin, a missing storage object or a size mismatch all come back `missing`.

The existing manifest is not imported. It has no hash to check, so importing it
would be exactly the inference this design exists to avoid. The ledger starts
empty.

## Protocol

Newline-delimited JSON over the socket. One request, one response.

| op | request | response |
|---|---|---|
| `status` | — | `{unlocked, account, idleLocksInSec}` |
| `upload` | `{path}` | `{fileId, size, matchesFileNow}` |
| `sync` | `{folder}` | `{uploaded, skipped, failed, changed, errors}` |
| `webdav` | `{port, bind, readOnly, username, password}` | progress event with the URL and any generated credentials, followed by completion on listener close |
| `verify` | `{paths}` (≤ 500) | per path: `verified` · `missing` · `changed_since_upload` · `not_in_ledger` · `unreadable` |
| `lock` | — | `{locked, sessionRevoked, revokeStatus}` |
| `logout` | `{everywhere}` | `{loggedOut, everywhere, sessionRevoked, revokeStatus}` |

`revokeStatus` is the HTTP status of the sign-out request, or `0` when the server
could not be reached in time. The two need different advice: an unreachable
server leaves the session valid, a refusal usually means it had already ended.

Paths must be absolute. The agent opens files with the user's own permissions,
so it can read nothing the caller could not.

No response carries a MAC. The ledger needs them; a process on the socket
does not, and a keyed digest handed out on request is one more thing to
reason about.

`upload` records the bytes it actually encrypted (see the ledger above).
`matchesFileNow` is false when the file on disk no longer has that MAC once the
upload finishes: the vault holds the version that was read, `sf push` exits 2,
and the next sync pass uploads the file again.

## Where things live

The socket is `~/.shieldfive/run/agent.sock` on every supported platform. An
earlier draft used `$XDG_RUNTIME_DIR` or `$TMPDIR`; a cron job or an `env -i`
shell has neither, so unattended sync would have looked for the agent somewhere
else.

The agent refuses to start if the directory is a symlink, is not owned by the
current user, or is accessible to anyone else (mode wider than `0700`). It takes
`~/.shieldfive/run/agent.lock` with an exclusive create before it listens, so two
`sf login` runs cannot both start, and an agent that is still revoking its session
after stopping cannot remove the socket of the agent that replaced it. A lock
whose process is gone is taken over. A stale socket is removed only after
confirming nothing answers on it.

## Threat model

| Adversary | Outcome |
|---|---|
| The ShieldFive server | Unchanged. It sees ciphertext and, as before, a bearer token. The ledger MACs never leave the machine. |
| Someone with the disk but not a running session (stolen laptop powered off, a backup, a disk image) | Gets the ledger: paths, sizes, times and unlinkable MACs. No key, no token, no password. Cannot add a record that the agent will accept. |
| Another local user | Cannot enter the socket directory. |
| Malware running as the user while the agent is unlocked | Can ask the agent to start a local WebDAV listener and use it to access or change the unlocked vault. |
| Malware running as the user that reads process memory | Out of scope. It can read the key from the agent, as it could from any process that ever unlocks the vault, including `sf sync` today. |

## Known limits

- **No peer credential check.** Node exposes no `SO_PEERCRED`/`getpeereid`, so
  the agent cannot see which process connected. Directory permissions are the
  only gate, which is also the model `ssh-agent` relies on on macOS.
- **Key erasure is best-effort.** Buffers are overwritten on lock and logout, but
  V8 may have copied key material during crypto calls, and a garbage-collected
  runtime gives no guarantee that every copy is gone. An upload already running
  when the agent locks works from its own copy of the key, wiped when that upload
  returns, so a logout cannot leave a file's key wrapped under zeros.
- **Stopping is bounded, not guaranteed to revoke.** Refreshing an expired token
  and revoking the session share a 5 second budget, after the keys are wiped. An
  offline logout reports that the session is still valid on the server.
- **Windows is not supported.** Named pipes have a different permission model and
  it has not been designed.
- **The ledger is per device.** A file uploaded from another machine is
  `not_in_ledger` here, even when it is safely in the vault.
- **`not_in_ledger` is not `missing`.** A tool presenting these results must not
  treat "we never saw this upload" as "this file is not backed up".

## Consequences for `@shieldfive/mcp`

`@shieldfive/mcp@0.1.0` ships as built: local tools only, no socket, no
subprocess. A later version can add `upload_to_vault` and
`compare_local_to_vault` by talking to a running agent over its socket. That
changes one boundary the 0.1.0 README asserts: it will import `node:net`, for a
single Unix domain connection to a filesystem path, never a host or port. The MCP
still holds no credential and imports no crypto; it asks the agent, and the agent
never answers with a key.
