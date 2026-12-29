# Connect to ShieldFive over WebDAV

For access from other devices or a headless installation, see the [Docker and NAS guide](webdav-nas.md).

## macOS Finder

Run these commands in Terminal and leave the bridge running.

```sh
npm install -g @shieldfive/cli
sf login
sf serve webdav --port=8765
```

Open the printed **Credentials file** locally. In Finder press **⌘K**, enter `http://127.0.0.1:8765/`, and choose **Registered User**. Enter the username and password from the credentials file. The volume appears under **Locations**. Eject it before stopping the bridge with **Ctrl+C**, then run `sf logout`. [Apple Finder instructions](https://support.apple.com/en-ie/guide/mac-help/mchlp1546/27/mac/27)

## rclone

Run `rclone config` and create a remote named `shieldfive`. Choose storage type `webdav`, URL `http://127.0.0.1:8765/`, and vendor `other`. Enter the username and password from the bridge’s credentials file.

Or in one command. `--obscure` is needed: without it rclone can take the
generated password for one that is already obscured, and answers 401.

```sh
rclone config create shieldfive webdav url=http://127.0.0.1:8765 vendor=other user=NAME pass=PASSWORD --obscure
```

```sh
rclone lsf shieldfive:
rclone copy ./Photos shieldfive:Photos
rclone copy shieldfive:Photos ./Photos-readback
rclone check --download ./Photos shieldfive:Photos
```

Plain WebDAV carries no checksums, and rclone does not use its times. `rclone copy`
and `rclone sync` therefore compare sizes only and skip a changed file whose size
stayed the same. Add `--ignore-times` to upload every file again, or use
[`sf serve s3`](s3.md), which keeps times and checksums.

For a read-only filesystem mount on macOS, run this in another terminal. [rclone NFS mount](https://rclone.org/commands/rclone_nfsmount/)

```sh
mkdir -p "$HOME/shieldfive-mount"
rclone nfsmount shieldfive: "$HOME/shieldfive-mount" --addr 127.0.0.1:0 --read-only --vfs-cache-mode full
```

Full VFS caching lets NFS reads reuse downloaded ranges. rclone keeps decrypted file data in its local cache directory. Use `--cache-dir` to choose its location.

Unmount with `umount "$HOME/shieldfive-mount"` before stopping rclone and the bridge.

## Windows Map Network Drive

In PowerShell, install the CLI and supply your account email and password for this session. If your vault has a separate password, set `SF_VAULT_PASSWORD` the same way. Leave the bridge running.

```powershell
npm install -g @shieldfive/cli
$env:SF_EMAIL = Read-Host "ShieldFive email"
$env:SF_PASSWORD = [System.Net.NetworkCredential]::new('', (Read-Host "ShieldFive password" -AsSecureString)).Password
sf serve webdav --port=8765
# After stopping the bridge
Remove-Item Env:SF_EMAIL, Env:SF_PASSWORD, Env:SF_VAULT_PASSWORD -ErrorAction SilentlyContinue
```

With the Windows WebDAV Redirector installed and **WebClient** running, open **This PC → Map network drive**. Use `\\127.0.0.1@8765\DavWWWRoot`, turn off **Reconnect at sign-in**, and choose **Connect using different credentials**. Enter the bridge credentials. Disconnect the drive before stopping the bridge.

To map from PowerShell, use an available drive letter. Windows prompts for the bridge password.

```powershell
$davUser = Read-Host "Username from the bridge credentials file"
net use W: '\\127.0.0.1@8765\DavWWWRoot' '*' "/user:$davUser" /persistent:no
# When finished
net use W: /delete
```

By default, Windows WebClient requires HTTPS for Basic authentication. This bridge uses HTTP on loopback. If your Windows policy blocks the mapping, use the rclone remote above. WebClient also has a file transfer size limit. [Microsoft WebDAV Redirector troubleshooting](https://learn.microsoft.com/en-us/iis/publish/using-webdav/using-the-webdav-redirector#troubleshooting-the-webdav-redirector)

Keep the bridge URL and credentials local. After restarting the bridge, use its new credentials. Deleting through WebDAV moves vault entries to the Bin.
