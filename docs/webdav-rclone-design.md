# Encrypted WebDAV and rclone bridge

Founder approval recorded 2026-12-02.

`shieldfive serve webdav` runs in the foreground and listens on 127.0.0.1 by default. The default port is assigned by the OS. An unlocked CLI agent owns the listener and vault session when available. It closes the listener on logout or when the foreground command disconnects. The CLI's environment-based sign-in is also available. Basic authentication is required. Loopback uses the exact numeric authority and delivers generated credentials in a private local file. A non-loopback bind supports client-facing DNS names and published ports, and prints generated credentials once when none were supplied. Browser-origin requests, cross-authority destinations and forwarding headers are rejected. For the TLS proxy and remembered-session setup, see the [NAS guide](webdav-nas.md).

The bridge resolves names locally using the vault's existing encrypted folder tree and cursor-paged file listing. Decrypted indexes are held in memory with a TTL, bounded across cached directories and invalidated on writes. A Depth 1 response streams XML with backpressure. Exact Unicode names are preserved and ambiguous duplicate names fail closed. The Bin is excluded from the mount.

Owner download authorization yields a signed ciphertext URL through the native streaming grant. The API can deliver through the configured edge or directly from storage. The bridge requests ciphertext ranges, validates upstream range framing, authenticates the file header and opens only the required chunks. It checks row binding for row-bound files. The bridge exposes the plaintext size and byte ranges to the local client. Existing row timestamps and immutable file IDs provide file modification times and ETags.

PUT with a declared length streams into the existing row-bound encrypted upload pipeline. When a client omits the length, a private, ephemeral encrypted spool supplies the length required by the upload protocol. The spool key is held in memory, and the spool is removed when the request ends. A killed process may leave unusable ciphertext. The ShieldFive service receives the same encrypted names, wrapped keys and ciphertext as it does from other CLI uploads. It continues to see operational metadata including size, timestamps and folder relationships.

MKCOL creates a wrapped folder key and encrypted row-bound name. MOVE and trash operations rewrap the existing row key to the destination parent. COPY downloads and re-encrypts locally under a new row and key.

An overwrite uploads a complete replacement under a random encrypted name in the destination folder. One bulk move makes the new name visible and renames the old row to a second random name. A subsequent move sends the old row to the Bin. If the bridge stops before the swap, the old row stays at its original path. If it stops after the swap and before Bin cleanup, the new row is visible and the old row remains recoverable under its temporary name. The existing files RPC reports partial row counts and has no compare-and-swap preconditions. Concurrent vault modifications outside the bridge can still race the swap. COPY and MOVE across file and collection types use separate RPCs and have a best-effort rollback.

Read-write listeners advertise DAV classes 1 and 2. Shared and exclusive locks, depth and timeout, refresh, lock discovery and conditional writes are scoped to one listener. Dead properties are encrypted with vault-key-derived keys and stored locally by resource ID. Renames preserve properties and copies duplicate them. The property store persists across bridge restarts on the same machine.

## Restarting an interrupted upload

Generic clients use ordinary PUT. An offset-aware client can send the following PATCH requests to the file URL after authenticating with the current bridge credentials. Reuse the same path and a client-generated 32-byte random `Upload-Id` encoded as 64 lowercase hex characters.

| Operation | Request headers and body |
|---|---|
| Query committed offset | `Upload-Id` with an empty body and no `Upload-Offset`. The bridge returns the next byte offset in `Upload-Offset`. |
| Append bytes | `Upload-Id`, `Upload-Offset` and `Content-Length`. Send 1 byte to 8 MiB per request. A mismatch returns 409. Advance only to the offset confirmed by the bridge. |
| Commit | `Upload-Id`, `Upload-Offset`, `Upload-Length` and `Upload-Complete: true`, with an empty body. Both offsets must equal the total plaintext length. |
| Cancel | `Upload-Id`, `Upload-Offset` and `Upload-Complete: cancel`, with an empty body. |

Completed segments are authenticated and stored on the local disk. If the bridge stops mid-segment, resend that segment from the last committed offset. Finalization streams the saved segments through the existing encrypted vault upload. If finalization is interrupted before the vault commit, retrying it replays the storage upload from the local spool. After an ambiguous final response, verify the destination before retrying. Generic rclone WebDAV and native mounts do not negotiate this PATCH extension. Use one listener for an upload and keep the total within 10 GiB and 4,096 segments. Cancel abandoned sessions to reclaim local storage.


The rclone integration uses its built-in WebDAV backend with vendor `other`. Native rclone support is deferred. Verification covers the loopback protocol and storage boundary, then local Supabase or staging, litmus, rclone transfer checks, and native OS mount clients. Record limits and unverified checks in the result.

## Native mounts

Use Finder’s Go → Connect to Server with the numeric loopback URL and listener
credentials. For scripted macOS checks, pass a null mount URL to
`NetFSMountURLSync` so NetFS selects and returns the volume under `/Volumes`.
An explicit temporary mount URL returned `EINVAL` on macOS 27.0.1.

Windows WebClient needs the WebDAV Redirector installed and its service
running. The Blacksmith Windows Server 2025 job can check drive mapping when
the runner image already has the redirector, or when it can be installed
without a reboot. The isolated test job allows Basic authentication over
HTTP for its loopback probe.

## Current implementation limits

- Native mount clients may refuse HTTP Basic under local policy. DAV locks
  coordinate requests reaching one bridge. They expire on listener shutdown
  and do not coordinate writes from other vault clients.
- Seekable reads support framed suites 0x01 and 0x03 with a known plaintext size.
  Clients requesting several ranges in one header receive the full file.
  A native streaming grant or configured ciphertext download edge is required.
  The bridge authenticates the header and each chunk before returning bytes.
- Cold directory reads are limited by existing API quotas and by Argon2id for
  each encrypted name. Paging bounds individual backend responses. The memory
  cache reuses decoded names for unchanged rows on refresh. The implementation
  has no durable encrypted catalog to accelerate a cold 100,000-entry listing.
- Source filesystem mtimes are not preserved by generic DAV PUT. File mtime
  comes from the creation timestamp encoded in new row IDs, with a fallback to
  the server-side creation timestamp for older rows. Folder mtime comes from
  vault metadata. A file's immutable vault ID provides a stable ETag across
  MOVE and a new ETag after replacement.
- Anyone who can access the unlocked agent socket can start a bridge with
  vault access. The bridge does not expand that access to another interface.
  WebDAV credentials are kept in a private local file for the connection and
  are never included in the agent or CLI status output. Operating-system crash
  dumps, privileged local processes, and plaintext caches created by DAV
  clients sit outside the bridge boundary.
