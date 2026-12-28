#!/bin/sh
# Read the token without echoing it or saving it in shell history.
set -eu
cd "$(dirname "$0")"
umask 077
mkdir -p .secrets
chmod 700 .secrets
if [ -t 0 ]; then
    printf 'Paste the Cloudflare Tunnel token only, then press Enter: ' >&2
    previous=$(stty -g)
    trap 'stty "$previous"' EXIT
    trap 'exit 1' HUP INT TERM
    stty -echo
fi
token=''
IFS= read -r token || [ -n "$token" ]
if [ -t 0 ]; then
    stty "$previous"
    printf '\n' >&2
fi
case "$token" in
    ''|*[!A-Za-z0-9_=/+-]*)
        echo "Expected a single tunnel token, not an installation command." >&2
        exit 1 ;;
esac
tmp=$(mktemp .secrets/tunnel-token.XXXXXXXX)
printf '%s' "$token" > "$tmp"
# Only the owner can traverse .secrets. The non-root container mounts just the file.
chmod 444 "$tmp"
mv -f "$tmp" .secrets/tunnel-token
echo "Tunnel token saved. Recreate cloudflared if rotating an existing token."
