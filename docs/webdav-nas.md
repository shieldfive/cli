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

## TrueNAS SCALE

Create a dedicated dataset for the remembered session, for example
`/mnt/tank/shieldfive-session`. Under **Add Dataset → Advanced Options**,
set **ACL Type** to **POSIX**. Give the service user sole access to this
dataset. Use a new POSIX dataset if the existing path is on an NFSv4 ACL
dataset. Keep the existing share's ACL settings. See the [TrueNAS dataset
settings](https://www.truenas.com/docs/scale/datasets/datasets/).

Set the dataset owner and group to `apps` (UID and GID 568 in this example)
and its mode to `0700`. Remove any inherited/default ACL entries that grant
access to other users. If a valid session was created by root **in the service's
session directory**, stop WebDAV and repair ownership and modes on the POSIX
dataset as an administrator. Substitute your dataset path.

```sh
sudo chown 568:568 /mnt/tank/shieldfive-session
sudo chmod 0700 /mnt/tank/shieldfive-session
# If a remembered session already exists:
sudo chown 568:568 /mnt/tank/shieldfive-session/session
sudo chmod 0600 /mnt/tank/shieldfive-session/session
```

If root logged in under its own home, sign in again using the WebDAV service
account and the same `HOME` configured for the service. For a native install, use Node.js 22 or later and install
the public package so the WebDAV service account can run `sf`:

```sh
npm install --global @shieldfive/cli@0.7.2
```

Prepare `/mnt/tank/sf-home` on a POSIX dataset, give UID 568 ownership,
and open a shell as that user. Start the service with that
same home. Set `SF_SESSION_PASSPHRASE` privately in the shell and configure
the same passphrase in the service.

```sh
sudo -u apps env HOME=/mnt/tank/sf-home sh
sf login --remember
exit
```

For Docker Compose, build the image from the public GitHub release source.
The hosted GHCR image requires authorized access. Clone the image release tag
and save the Compose file below as `compose.yaml` in the checkout:

```sh
git clone --branch image-v0.7.2 --depth 1 https://github.com/shieldfive/cli.git shieldfive-cli
cd shieldfive-cli
```

The `webdav` command starts `sf serve webdav --bind=0.0.0.0 --port=8765`.
Set `PUID` and `PGID` to the service's dataset owner and group. The example uses
read-only WebDAV.

```yaml
services:
  webdav:
    build: .
    init: true
    command: ["webdav", "--read-only"]
    ports:
      - "192.168.1.20:8765:8765" # Replace with the NAS LAN IP
    environment:
      PUID: "568"
      PGID: "568"
      SF_SESSION_PASSPHRASE: ${SF_SESSION_PASSPHRASE:?Set a session passphrase}
      SF_WEBDAV_USERNAME: ${SF_WEBDAV_USERNAME:?Set a WebDAV username}
      SF_WEBDAV_PASSWORD: ${SF_WEBDAV_PASSWORD:?Set a WebDAV password}
      SF_EMAIL: ${SF_EMAIL:-}
      SF_PASSWORD: ${SF_PASSWORD:-}
      SF_VAULT_PASSWORD: ${SF_VAULT_PASSWORD:-}
      SF_TOTP_CODE: ${SF_TOTP_CODE:-}
    volumes:
      - /mnt/tank/shieldfive-session:/home/node/.shieldfive/remembered
    restart: unless-stopped
```

Run `docker compose build` before the first sign-in or startup. For
non-interactive startup, set `SF_EMAIL`, `SF_PASSWORD`, a fresh six-digit
`SF_TOTP_CODE` if MFA is enabled, and `SF_VAULT_PASSWORD` if it differs from
the sign-in password. Use the private `.env` file described above or supply
the variables through your deployment environment. Run `docker compose up -d`
and check `docker compose logs webdav`. After the first successful startup,
remove the four sign-in variables and run
`docker compose up -d --force-recreate webdav`. Keep the session passphrase
and WebDAV credentials configured. The new container reuses the encrypted
session on the dataset.

To use an interactive first sign-in instead, leave the sign-in variables
unset and run `docker compose run --rm webdav login --remember` before
starting the service. Compose applies the same `PUID`, `PGID`, home and
session mount to both commands.
