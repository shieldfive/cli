# Run ShieldFive WebDAV on a NAS

Run these commands from the ShieldFive CLI checkout on a NAS with Docker and
Docker Compose. The image runs as the unprivileged user with UID 1000 and
starts WebDAV in read-only mode. Remove `--read-only` from the service command
if clients need to change the vault.

Create a private `.env` file with mode 0600 beside the Compose file. Set
`SF_SESSION_PASSPHRASE` to a strong random secret of at least 16 characters, and
set `SF_WEBDAV_USERNAME` and `SF_WEBDAV_PASSWORD` to separate WebDAV credentials.
Use a strong random password for WebDAV as well. Keep this file and access to
Docker private. Docker administrators can read container environment variables.

```yaml
services:
  webdav:
    build: .
    init: true
    command: ["serve", "webdav", "--bind=0.0.0.0", "--port=8765", "--read-only"]
    ports:
      - "192.168.1.20:8765:8765" # Replace 192.168.1.20 with the NAS LAN IP
    environment:
      SF_SESSION_PASSPHRASE: ${SF_SESSION_PASSPHRASE:?Set a session passphrase}
      SF_WEBDAV_USERNAME: ${SF_WEBDAV_USERNAME:?Set a WebDAV username}
      SF_WEBDAV_PASSWORD: ${SF_WEBDAV_PASSWORD:?Set a WebDAV password}
    volumes:
      - remembered:/home/node/.shieldfive/remembered
    tmpfs:
      - /home/node/.shieldfive/run:uid=1000,gid=1000,mode=0700
    restart: unless-stopped
volumes:
  remembered:
```

Sign in once from a terminal, with the service stopped. Enter your account
password, vault password if separate, and TOTP code when prompted.

```sh
docker compose build
docker compose run --rm webdav login --remember
docker compose up -d
docker compose logs webdav
```

Use the NAS LAN IP and host port in your WebDAV client, for example
`http://192.168.1.20:8765/`. Use the WebDAV username and password from your
configuration. **Plain HTTP exposes the credentials and decrypted file
contents on the network.** Use a trusted network and restrict the port with
your NAS firewall. For TLS, publish the upstream port on the NAS loopback
interface for a local reverse proxy, or omit the port mapping for a proxy
on the same private Docker network. Configure the proxy to preserve the
client-facing `Host`, allow WebDAV methods, and omit `Forwarded` and
`X-Forwarded-*` headers. Point clients at the proxy's HTTPS URL.

To revoke the remembered session and remove its local copy:

```sh
docker compose stop webdav
docker compose run --rm webdav logout
```

The named volume holds the remembered session across container replacement.
Run only one service instance per remembered volume. Keep the passphrase
separate from backups of that volume. If the session is revoked remotely or
the account requires a fresh sign-in, stop the service, run `logout` with the
original passphrase to clear the saved record, then repeat setup.
