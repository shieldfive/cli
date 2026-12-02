# Encrypted WebDAV Phase 1 result

Founder approval recorded 2026-12-02. The implementation is for draft review.

## Design and implementation

`shieldfive serve webdav` starts a foreground-controlled listener on
`127.0.0.1`, with a random port by default, fresh credentials per start, and an
optional read-only mode. It uses the existing unlocked CLI agent and token
refresh, or the CLI's existing environment-based sign-in and unlock. The
listener closes on agent logout, idle lock, or control-connection termination.

The bridge supports PROPFIND Depth 0 and 1, HEAD, authenticated single-range
GET, streamed PUT, MKCOL, MOVE, COPY, and DELETE to the Bin. The CLI's existing
upload pipeline encrypts file bytes and names. Reads authenticate the existing
header and chunks locally before returning plaintext to the DAV client. WebDAV
handles Unicode paths, stable file ETags, vault timestamps, and cursor-paged
backend listings cached in memory. The [design](docs/webdav-rclone-design.md)
details the request paths and their limits. The [README](README.md#webdav-and-rclone-access)
documents rclone's built-in WebDAV remote with vendor `other`.

## Test evidence

| Check | Result |
| --- | --- |
| CLI regression suite | 246 passed with the rclone, litmus basic/COPY/MOVE/HTTP and local Supabase tests enabled. |
| WebDAV integration fixture | Passed encrypted direct and multipart PUT, chunked HTTP PUT, Unicode, single and cross-chunk video ranges, ETags, HEAD and PROPFIND, copy, move, overwrite, and Bin semantics. The fixture verifies that the API receives no plaintext name and storage receives ciphertext. |
| Security and failure handling | Passed foreign Host, Origin, fetch-metadata and forwarding-header rejection, authentication, read-only enforcement, tampered ciphertext, agent logout cleanup, and a disconnected multipart PUT followed by a full replay. |
| Local Supabase and ShieldFive Next.js API | Passed bearer-authenticated Unicode directory creation, listing, rename and Bin move against a disposable local account. Database queries found encrypted v6 names and the expected Bin parent. File content and edge-range storage were exercised with the encrypted fixture. |
| rclone 1.75.1 | Passed `copy`, `sync`, `check --download`, and copy back with SHA-256 comparison on the encrypted fixture. The input included 19 files, from empty to 6 MiB, nested folders, Unicode, an overwrite and a deletion. A loopback `rclone nfsmount` smoke read returned the exact 6 MiB source. |
| litmus 0.17 | Basic 16/16, COPY/MOVE 13/13, and HTTP 4/4 passed against the encrypted fixture. The lock suite skipped lock operations because Class 2 is unavailable. The properties suite had three failures tied to PROPPATCH and absent dead-property persistence. |
| macOS native mount | `mount_webdav` and the AppleScript mount operation timed out. Finder access remains unverified. The Homebrew rclone build reports that FUSE mount is unavailable. |
| Windows Explorer | Unverified. The Windows QA guest agent was unavailable and the forwarded SSH sessions did not accept the available login. |

Reproduce the core tests with `npm test`. For client tests, set
`SF_TEST_RCLONE=1` and `SF_TEST_LITMUS` to the litmus executable. For a build-tree
litmus install, set `TESTROOT` to the directory containing the suite binaries.
Set `SF_TEST_RCLONE_NFS=1` to include the loopback NFS mount smoke test on a host that supports it. For the local metadata test, set `SF_TEST_LOCAL_WEB` to a loopback ShieldFive
development API and `SF_TEST_SUPABASE_DIR` to the matching local Supabase project.

## Security review

- The HTTP listener never binds a non-loopback interface. Requests must carry
  the exact loopback Host and pass ephemeral Basic authentication. Cross-origin
  browser signals, forwarding headers and foreign MOVE/COPY destinations are
  rejected before any vault operation.
- Plaintext upload bodies stay in memory while streaming. An upload with
  unknown length uses authenticated encrypted staging with a random in-memory
  key. Unix unlinks the spool immediately. Shutdown clears the key and removes
  the staging path. A Windows process killed during staging can leave
  ciphertext whose key is gone.
- The CLI and agent output only the credential file path. On POSIX, the file is
  mode 0600 in a private directory. The Windows branch sets the directory ACL
  before writing credentials. That ACL branch remains unverified on Windows.
- The server receives the existing ciphertext and encrypted names, wrapped keys
  and upload proofs. It continues to see vault metadata such as sizes, parent
  IDs, timestamps, and keyed filename hashes. Native clients can independently
  write plaintext files or caches. Access to the unlocked agent socket now
  confers the ability to start a local bridge.

## Open acceptance gaps

- Full restart resume requires replay-aware persistent encrypted upload state
  or a resumable protocol supported by both ends. Ordinary DAV PUT starts a
  new upload after interruption. Byte-offset restart resume is unimplemented.
- A 100,000-entry cold directory and the requested 50,000-small-file and
  10 GB workload were not qualified. The existing per-name Argon2id work and
  API rate limits make cold directory startup slow. The current cache warms
  within each listener lifetime.
- Staging object-storage integration, FUSE mount and both native OS mounts
  remain unverified. DAV locking and durable dead properties are unavailable.
- The file path supports seekable framed cipher suites 0x01 and 0x03. Reads
  depend on the existing ciphertext edge and known plaintext length. Source
  mtimes and native rclone backend support remain outside this implementation.
- Overwrites are recoverable but use multiple backend operations. A failed
  final rename can leave the prior version in the Bin and the new version
  under its temporary name. Cross-client atomic replacement requires a
  transactional vault operation.
