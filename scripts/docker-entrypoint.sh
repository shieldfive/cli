#!/bin/sh
set -eu

export HOME=/home/node

if [ "${1:-}" = webdav ]; then
    shift
    export SF_WEBDAV_AUTO_LOGIN=1
    : "${SF_WEBDAV_USERNAME:?Set SF_WEBDAV_USERNAME}"
    : "${SF_WEBDAV_PASSWORD:?Set SF_WEBDAV_PASSWORD}"
    set -- serve webdav --bind=0.0.0.0 --port=8765 "$@"
fi

uid=${PUID:-$(id -u node)}
gid=${PGID:-$(id -g node)}
for value in "$uid" "$gid"; do
    case "$value" in
        ''|*[!0-9]*) echo "PUID and PGID must be positive numeric IDs." >&2; exit 1 ;;
    esac
    if ! [ "$value" -gt 0 ] || ! [ "$value" -le 2147483647 ]; then
        echo "PUID and PGID must be positive numeric IDs." >&2
        exit 1
    fi
done

if [ "$(id -u)" -eq 0 ]; then
    state="$HOME/.shieldfive"
    for directory in "$HOME" "$state" "$state/remembered"; do
        if [ -L "$directory" ] || [ ! -d "$directory" ]; then
            echo "Expected a real directory at $directory." >&2
            exit 1
        fi
    done
    chown "$uid:$gid" "$HOME" "$state"
    # Initialize an empty volume. Leave existing sessions to the CLI's ownership checks.
    if [ -z "$(ls -A "$state/remembered")" ]; then
        if ! chown "$uid:$gid" "$state/remembered" || ! chmod 700 "$state/remembered"; then
            echo "Prepare $state/remembered on a POSIX ACL dataset owned by $uid:$gid with mode 0700." >&2
            exit 1
        fi
    fi
    exec gosu "$uid:$gid" env HOME="$HOME" sf "$@"
fi

if [ "$(id -u)" -ne "$uid" ] || [ "$(id -g)" -ne "$gid" ]; then
    echo "When using Docker --user, match PUID and PGID to that user." >&2
    exit 1
fi
exec sf "$@"
