# Run ShieldFive WebDAV on a NAS

This runs the ShieldFive WebDAV bridge in Docker on your NAS. The image is
public, for Intel/AMD and ARM: `ghcr.io/shieldfive/cli:0.11.0`. You don't need
the source code or a GitHub account. It runs as an unprivileged user.

- **Synology:** follow [Synology Container Manager](#synology-container-manager).
- **TrueNAS:** follow [TrueNAS SCALE](#truenas-scale).
- **Any other NAS with Docker Compose:** go on here.

Make an empty folder for the Compose file and run the commands in it. The
example starts WebDAV in read-only mode. Remove `--read-only` from the service
command if clients need to change the vault.

Create a private `.env` file with mode 0600 beside the Compose file. Set
`SF_SESSION_PASSPHRASE` to a strong random secret of at least 16 characters, and
set `SF_WEBDAV_USERNAME` and `SF_WEBDAV_PASSWORD` to separate WebDAV credentials.
Use a strong random password for WebDAV as well. Keep this file and access to
Docker private. Docker administrators can read container environment variables.

```yaml
services:
  webdav:
    image: ghcr.io/shieldfive/cli:0.11.0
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
docker compose pull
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

To update, change the version in the `image` line, then run
`docker compose pull` and `docker compose up -d`.

## Synology Container Manager

For DSM 7.2 or later with the **Container Manager** package. No terminal needed.

1. In File Station, make a folder for the project, for example
   `docker/shieldfive`. Only administrators should be able to open it, because
   the file you make next contains passwords.
2. In Container Manager, open **Project** and click **Create**. Enter a
   **Project Name** such as `shieldfive`, choose that folder as **Path**, and
   as **Source** choose to create a `docker-compose.yml` with the editor.
3. Paste this and fill in your values between the quotes. Write a `$` in a
   password as `$$`.

   ```yaml
   services:
     webdav:
       image: ghcr.io/shieldfive/cli:0.11.0
       init: true
       command: ["webdav"] # ["webdav", "--read-only"] if nothing may change your vault
       ports:
         - "8765:8765"
       environment:
         SF_SESSION_PASSPHRASE: "" # a new random secret, at least 16 characters
         SF_WEBDAV_USERNAME: "" # choose a name for WebDAV
         SF_WEBDAV_PASSWORD: "" # choose a new, long password for WebDAV
         SF_EMAIL: "" # your ShieldFive email, only for the first start
         SF_PASSWORD: "" # your ShieldFive password, only for the first start
       volumes:
         - remembered:/home/node/.shieldfive/remembered
       restart: unless-stopped
   volumes:
     remembered:
   ```

   If your vault has its own password, add `SF_VAULT_PASSWORD`. With two-step
   sign-in, add `SF_TOTP_CODE` with a fresh code right before you start.
4. Leave the web portal off, click through to **Done** and let the project
   start. The container's log then shows `WebDAV: http://0.0.0.0:8765/`.
5. Open the project's **YAML Configurations**, delete the lines `SF_EMAIL` and
   `SF_PASSWORD` (and `SF_VAULT_PASSWORD`, `SF_TOTP_CODE`), and deploy again.
   The container stays signed in: it keeps an encrypted session.

Your WebDAV address is `http://<IP address of the NAS>:8765/`, with the WebDAV
name and password you chose. Your files cross your home network unencrypted, so
don't forward this port in your router. If another program uses port 8765,
change the first number, for example `"8766:8765"`.

**Action > Clean** also removes the saved session. Afterwards, put your email
and password back for one start. To sign the NAS out from anywhere, use
**Settings > Security & devices** on shieldfive.com.

The steps follow Synology's own description of
[Project](https://kb.synology.com/en-global/DSM/help/ContainerManager/docker_project).
We tested the image and this Compose file, but not on a Synology device. For
backup programs, read [Backing up a whole NAS](#backing-up-a-whole-nas) first.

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
npm install --global @shieldfive/cli@0.11.0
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

For Docker Compose, save this file as `compose.yaml` in an empty folder.
The `webdav` command starts `sf serve webdav --bind=0.0.0.0 --port=8765`.
Set `PUID` and `PGID` to the service's dataset owner and group. The example uses
read-only WebDAV.

```yaml
services:
  webdav:
    image: ghcr.io/shieldfive/cli:0.11.0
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

Run `docker compose pull` first. For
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

## Backing up a whole NAS

**Tested:** version 0.11.0 with Duplicati in Docker, on our test site: three
backups, removing old versions, a check of every backup file, restoring two
versions, carrying on after a backup was cut off, and a restart without the
password in the file. We have not tested Synology Hyper Backup, because it only
runs on a Synology device. Start with one small folder and restore it before you
rely on it.

Know this before you start:

- **Old versions keep using space.** When your backup program removes an old
  version, its files go to the Bin and still count towards your storage. The
  Bin is not emptied automatically, so empty it on shieldfive.com from time to
  time, and leave some of your storage free.
- **Downloads are limited.** New Lifetime plans include 250 GB of downloads per
  30 days, and every account can download up to 50 GB a day. Turn off integrity
  checks that read the whole backup, or keep them small.
- **Write to us before a large restore:** hi@shieldfive.com. Without our help,
  restoring several TB would take many months. We can raise your limit, to at
  most 500 GB a day: 5 TB then takes about 10 days, if your line is fast enough.
- **The first backup takes time.** 5 TB needs about 12 days at 40 Mbit/s of
  upload, and about 5 days at 100 Mbit/s.
- **Size limits.** A single file can be up to 10 GB when you sign in with your
  account, and 5 GB with a program key. A vault can hold 100,000 folders.
- **Program keys expire** after at most one year. Make a new one before then, or
  backups stop.
