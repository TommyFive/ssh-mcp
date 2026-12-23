#!/bin/sh
# First install only. Run as root from a verified, root-private bundle.
set -eu
set -o pipefail
umask 077
v=${1:?release identifier required}
case "$v" in .*|*[!A-Za-z0-9._-]*) exit 2;; esac
[ "$(id -u)" = 0 ] && [ "$(uname -m)" = aarch64 ] || exit 1
for cmd in awk grep mktemp sha256sum tail hexdump cp mv mkdir ln find xargs chown chmod chgrp ssh-keygen dropbearkey openssl ss ip curl timeout ujail ubus cat; do
    command -v "$cmd" >/dev/null || exit 1
done
[ -x /usr/sbin/dropbear ]
[ -x /bin/ash ]
[ -x /bin/busybox ]
[ -f /etc/dropbear/dropbear_ed25519_host_key ]
[ -x /sbin/ujail ]
[ -r /etc/rc.common ]
[ -r /lib/functions/procd.sh ]
for applet in uptime id uname; do
    /bin/busybox "$applet" >/dev/null || exit 1
done
help=$(/usr/sbin/dropbear -h 2>&1 || :)
for flag in D G c j k w s; do
    echo "$help" | grep -E "^[[:space:]]*-$flag[[:space:]]" >/dev/null || exit 1
done
m=/opt/ssh-mcp
t=/opt/openai-tunnel
for p in "$m" "$t" /etc/init.d/mcp-viewer /etc/init.d/ssh-mcp /etc/init.d/openai-tunnel; do
    if [ -e "$p" ] || [ -L "$p" ]; then echo "Existing path: $p"; exit 1; fi
done
[ ! -L /opt ]
if [ -d /opt ]; then [ "$(stat -c %u:%a /opt)" = 0:755 ]; fi
[ -x ssh-mcp/runtime/bin/node ]
[ -f ssh-mcp/build/index.js ]
[ -x openai-tunnel/bin/tunnel-client ]
grep -qx /bin/ash /etc/shells
baseline=$(sha256sum /etc/passwd /etc/group /etc/shadow)
for f in passwd group shadow; do
    [ -f "/etc/$f" ] && [ ! -L "/etc/$f" ] || exit 1
    [ "$(tail -c 1 "/etc/$f" | hexdump -ve '1/1 "%02x"')" = 0a ]
    awk -F: '$1 ~ /^(sshmcp|mcpviewer|oaitunnel)$/ || (FILENAME != "/etc/shadow" && ($3 ~ /^79[1-3]$/ || $4 ~ /^79[1-3]$/)) {exit 1}' /etc/"$f"
done
# Create locked accounts with no password hash and no shadow lookup.
# Keep existing rows byte-for-byte, check concurrent changes before rename.
mkdir -p -m 755 /opt
mkdir -m 755 "$m" "$t"
mkdir -m 755 "$m/releases" "$t/releases" "$m/home" "$m/auth"
r=$m/releases/$v
cp -R ssh-mcp "$r"
cp -R deploy/embedded "$r/embedded"
cp -R openai-tunnel "$t/releases/$v"
# Only operate on actual directories and regular files. Preserve npm bin links.
for tree in "$r" "$t/releases/$v"; do
    find "$tree" -type d -print0 | xargs -0 -r chmod 755
    find "$tree" -type f -print0 | xargs -0 -r chmod 644
done
for path in "$r/embedded" "$r/embedded/forced.sh" "$r/runtime" "$r/runtime/bin" "$r/runtime/bin/node" "$t/releases/$v/bin" "$t/releases/$v/bin/tunnel-client"; do
    [ ! -L "$path" ]
done
chmod 755 "$r/embedded/forced.sh" "$r/runtime/bin/node" "$t/releases/$v/bin/tunnel-client"
ln -s "releases/$v" "$m/current"
ln -s "releases/$v" "$t/current"
c=$m/config
mkdir "$c" "$m/host" "$t/config"
ssh-keygen -q -t ed25519 -N '' -C viewer -f "$c/id_ed25519"
dropbearkey -t ed25519 -f "$m/host/key" >/dev/null
dropbearkey -y -f "$m/host/key" | awk '/^ssh-ed25519 / {print $1,$2}' > "$m/auth/host.pub"
pin=$(ssh-keygen -lf "$m/auth/host.pub" -E sha256 | awk '{print $2}')
case "$pin" in SHA256:?*) ;; *) exit 1;; esac
{ printf 'command="/opt/ssh-mcp/current/embedded/forced.sh",no-pty,no-agent-forwarding,no-port-forwarding,no-X11-forwarding '; cat "$c/id_ed25519.pub"; } > "$m/auth/authorized_keys"
chmod 644 "$m/auth/"*
openssl rand -hex 32 > "$c/token"
cat > "$c/config.toml" <<TOML
[defaults]
defaultProfile = "local"

[[profiles]]
name = "local"
host = "127.0.0.1"
port = 2222
user = "mcpviewer"
auth = "key"
keyRef = "$c/id_ed25519"
trustedHostKey = "$pin"
role = "viewer"
group = "prod"
readOnly = true
TOML
chmod 400 "$c/"* "$m/host/key"
chown 791:791 "$c/"*
chown 791:791 "$c"
chmod 500 "$c"
chgrp 792 "$m/host" "$m/host/key"
chmod 440 "$m/host/key"
chmod 750 "$m/host"
chgrp 793 "$t/config"
chmod 750 "$t/config"
# Prepare both account files and inactive service definitions before committing.
tx=$(mktemp -d /etc/.mcp-install.XXXXXX)
echo "Private recovery directory: $tx"
digest() {
    sha256sum < "$1" | awk '{print $1}'
}
for db in group passwd; do
    cp -p "/etc/$db" "$tx/$db.old"
    cp -p "$tx/$db.old" "$tx/$db.new"
done
printf '%s\n' 'sshmcp:x:791:' 'mcpviewer:x:792:' 'oaitunnel:x:793:' >> "$tx/group.new"
printf '%s\n' 'sshmcp:*:791:791::/opt/ssh-mcp:/bin/false' \
    'mcpviewer:*:792:792::/opt/ssh-mcp/home:/bin/ash' \
    'oaitunnel:*:793:793::/opt/openai-tunnel:/bin/false' >> "$tx/passwd.new"
for svc in mcp-viewer ssh-mcp; do
    cp "$r/embedded/$svc.init" "$tx/$svc"
    chmod 755 "$tx/$svc"
done
for db in group passwd; do
    digest "$tx/$db.new" > "$tx/$db.hash"
    [ -s "$tx/$db.hash" ]
done
recover() {
    trap - EXIT INT TERM HUP
    set +e
    for db in passwd group; do
        if [ ! -e "$tx/$db.new" ]; then
            if [ "$(digest "/etc/$db")" != "$(cat "$tx/$db.hash")" ]; then
                echo "Concurrent modification of $db. Manual recovery required." >&2
                exit 1
            fi
            mv "$tx/$db.old" "/etc/$db" || exit 1
        fi
    done
    echo "Install interrupted. Inactive files retained. Review $tx." >&2
    exit 1
}
[ "$baseline" = "$(sha256sum /etc/passwd /etc/group /etc/shadow)" ]
trap recover EXIT
trap 'exit 1' INT TERM HUP
for svc in mcp-viewer ssh-mcp; do
    ln "$tx/$svc" "/etc/init.d/$svc"
done
for db in group passwd; do
    [ "$(digest "/etc/$db")" = "$(digest "$tx/$db.old")" ]
    mv "$tx/$db.new" "/etc/$db"
done
trap - EXIT INT TERM HUP
echo 'Staged only. Services disabled.'
