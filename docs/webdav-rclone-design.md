# Encrypted WebDAV and rclone bridge

Founder approval recorded 2026-12-02.

`shieldfive serve webdav` runs in the foreground and listens only on 127.0.0.1. The default port is assigned by the OS. An unlocked CLI agent owns the listener and vault session when available. It closes the listener on logout or when the foreground command disconnects. The CLI's existing environment-based session flow is also available. Each listener uses fresh Basic authentication credentials delivered through a private local file. Only the exact numeric loopback authority is accepted. Browser-origin requests, cross-authority destinations and forwarding headers are rejected.

The bridge resolves names locally using the vault's existing encrypted folder tree and cursor-paged file listing. Decrypted indexes are held in memory with a TTL, bounded across cached directories and invalidated on writes. A Depth 1 response streams XML with backpressure. Exact Unicode names are preserved and ambiguous duplicate names fail closed. The Bin is excluded from the mount.

Owner download authorization yields the existing signed edge URL. The bridge requests ciphertext ranges, validates upstream range framing, authenticates the file header and opens only the required chunks. It checks row binding for row-bound files. The bridge exposes the plaintext size and byte ranges to the local client. Existing row timestamps and immutable file IDs provide file modification times and ETags.

PUT with a declared length streams into the existing row-bound encrypted upload pipeline. When a client omits the length, a private, ephemeral encrypted spool supplies the length required by the upload protocol. The spool key is held in memory, and the spool is removed when the request ends. A killed process may leave unusable ciphertext. The ShieldFive service receives the same encrypted names, wrapped keys and ciphertext as it does from other CLI uploads. It continues to see operational metadata including size, timestamps and folder relationships.

MKCOL creates a wrapped folder key and encrypted row-bound name. MOVE and trash operations rewrap the existing row key to the destination parent. COPY downloads and re-encrypts locally under a new row and key. Overwrites using separate vault requests cannot provide a cross-client transaction. Target replacement requires special care to retain recoverable prior content. The existing upload protocol seals the final plaintext length in the header and ordinary DAV clients replay an interrupted PUT from byte zero. True restart resume needs both a durable encrypted transfer protocol and a replay or offset contract with the DAV client.

The rclone integration uses its built-in WebDAV backend with vendor `other`. Native rclone support is deferred. Verification covers the loopback protocol and storage boundary, then local Supabase or staging, litmus, rclone transfer checks, and native OS mount clients. Record limits and unverified checks in the result.
