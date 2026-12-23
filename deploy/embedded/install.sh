#!/bin/sh
# First install only. Run as root from a verified, root-private bundle.
set -eu
set -o pipefail
umask 077
ulimit -c 0
v=${1:?release identifier required}
case "$v" in .*|*[!A-Za-z0-9._-]*) exit 2;; esac
[ "$(id -u)" = 0 ] && [ "$(uname -m)" = aarch64 ] || exit 1
for cmd in awk grep mktemp sha256sum tail hexdump cp mv mkdir ln find xargs chown chmod chgrp dropbearkey env readlink openssl ss ip curl timeout ujail ubus cat; do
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
mode=${2:-install}
case "$mode" in install|--resume-keygen) ;; *) exit 2;; esac
for p in /etc/init.d/mcp-viewer /etc/init.d/ssh-mcp /etc/init.d/openai-tunnel; do
    if [ -e "$p" ] || [ -L "$p" ]; then echo "Existing path: $p"; exit 1; fi
done
[ ! -L /opt ]
root_dir() {
    [ -d "$1" ] && [ ! -L "$1" ] || exit 1
    ls -nd "$1" | awk '$3==0 && $1 ~ /^drwx(r-x|---)(r-x|---)$/ {ok=1} END{exit !ok}'
}
if [ -d /opt ]; then root_dir /opt; fi
if [ "$mode" = install ]; then
    for p in "$m" "$t"; do
        if [ -e "$p" ] || [ -L "$p" ]; then echo "Existing path: $p"; exit 1; fi
    done
    [ -x ssh-mcp/runtime/bin/node ]
    [ -f ssh-mcp/build/index.js ]
    [ -x openai-tunnel/bin/tunnel-client ]
fi
grep -qx /bin/ash /etc/shells
baseline=$(sha256sum /etc/passwd /etc/group /etc/shadow)
for f in passwd group shadow; do
    [ -f "/etc/$f" ] && [ ! -L "/etc/$f" ] || exit 1
    [ "$(tail -c 1 "/etc/$f" | hexdump -ve '1/1 "%02x"')" = 0a ]
    awk -F: '$1 ~ /^(sshmcp|mcpviewer|oaitunnel)$/ || (FILENAME != "/etc/shadow" && ($3 ~ /^79[1-3]$/ || $4 ~ /^79[1-3]$/)) {exit 1}' /etc/"$f"
done
# Create locked accounts with no password hash and no shadow lookup.
# Keep existing rows byte-for-byte, check concurrent changes before rename.
r=$m/releases/$v
c=$m/config
if [ "$mode" = install ]; then
    mkdir -p -m 755 /opt
    mkdir -m 755 "$m" "$t"
    mkdir -m 755 "$m/releases" "$t/releases" "$m/home" "$m/auth"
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
    mkdir "$c" "$m/host" "$t/config"
    dropbearkey -t ed25519 -f "$m/host/key" >/dev/null
    dropbearkey -y -f "$m/host/key" | awk '/^ssh-ed25519 / {print $1,$2}' > "$m/auth/host.pub"
else
    # Only the interrupted first-generation installer, before account creation.
    for path in "$m" "$t" "$m/releases" "$t/releases" "$r" "$t/releases/$v" "$r/embedded" "$c" "$t/config" "$m/host" "$m/auth" "$m/home"; do
        root_dir "$path"
    done
    for base in "$m" "$t"; do
        [ "$(readlink "$base/current")" = "releases/$v" ]
    done
    echo "b4749bdfdfa25086dff90c5ae70261b7fe4e3c7ef564e5e0230971277893101e  $r/embedded/install.sh" | sha256sum -c -
    for path in "$r/runtime" "$r/runtime/bin" "$r/runtime/lib"; do root_dir "$path"; done
    echo "04b2b695c8bca97a74a1f65a97680b13a985d6bbc458725babdf025b73a4e73e  $r/runtime/bin/node" | sha256sum -c -
    echo "8d3a249c5990a4ed311f76db2420585b16c0a73e5e92a7e6aa73d0794ab2fe17  $r/embedded/acceptance.mjs" | sha256sum -c -
    echo "adafc562f4b767d6656029da71ce913e17e74e281b9bcd5214fc63149f4e3633  $r/embedded/check.sh" | sha256sum -c -
    echo "3a238a5bcb50ef960fdf8ec132e7a78365f428eb0ec6ff6d666ef5255d4ad7ec  $r/embedded/forced.sh" | sha256sum -c -
    echo "b6e8585dfc532054faa0166b8fce52187b52810a3b61799796a07fe5f823ec16  $r/embedded/mcp-viewer.init" | sha256sum -c -
    echo "39753e7aa9cf5a96c6457a466232ba553bbb23ce64db38eb94ab823a17b1e15f  $r/embedded/probe.cjs" | sha256sum -c -
    echo "828205c03d0263f91555060ded3af1674d9868634a7f6230d398a66c3ad70d41  $r/embedded/rollback.sh" | sha256sum -c -
    echo "fa84150cf5075b1a4375cea06e99ef330f1c39c633afacca198845ec7fb25ccd  $r/embedded/ssh-mcp.init" | sha256sum -c -
    echo "6990f3965ab577fd60f4ade50c88c1a08cecf3b9a7a29c854ec0b2328f4eed92  $r/runtime/lib/libatomic.so.1" | sha256sum -c -
    echo "b83bc14b3e1660d66b0387077aea7e104fce3ed93bb56d05e30e4e2cdb37b473  $r/runtime/lib/libgcc_s.so.1" | sha256sum -c -
    echo "bc958507db0cacf75cbf7298c395fbc7596667b17e1283d98bd6cfe3e59df951  $r/runtime/lib/libstdc++.so.6" | sha256sum -c -
    for path in "$m/host/key" "$m/auth/host.pub" "$c/id_ed25519"; do
        [ -f "$path" ] && [ -s "$path" ] && [ ! -L "$path" ] || exit 1
        ls -nd "$path" | awk '$3==0 && $1 ~ /^-rw-/ {ok=1} END{exit !ok}'
    done
    for path in "$c/token" "$c/config.toml" "$m/auth/authorized_keys" "$m/previous-key"; do
        if [ -e "$path" ] || [ -L "$path" ]; then echo "Unexpected state: $path"; exit 1; fi
    done
    [ ! -L "$c/id_ed25519.pub" ]
    if [ -e "$c/id_ed25519.pub" ]; then
        [ -f "$c/id_ed25519.pub" ]
        oldpub=$(dropbearkey -y -f "$c/id_ed25519" | awk '/^ssh-ed25519 / {print $1,$2}')
        [ -n "$oldpub" ] && [ "$oldpub" = "$(awk '{print $1,$2}' "$c/id_ed25519.pub")" ] || exit 1
    fi
    [ -x "$r/embedded/forced.sh" ]
    [ -x "$t/current/bin/tunnel-client" ]
fi
host=$(dropbearkey -y -f "$m/host/key" | awk '/^ssh-ed25519 / {print $1,$2}')
[ -n "$host" ] && [ "$host" = "$(cat "$m/auth/host.pub")" ] || exit 1
# Derive the unpadded SHA-256 fingerprint of the wire-format public key.
pin=$(printf '%s' "${host#* }" | openssl base64 -d -A | openssl dgst -sha256 -binary | openssl base64 -A)
[ "${#pin}" -eq 44 ]
pin="SHA256:${pin%=}"
# Generate an OpenSSH-format identity with the packaged SSH library. Drop
# privileges before loading dependencies. Never pass private data via argv.
pair=$(mktemp -d "$m/.viewer.XXXXXX")
(
    cd "$r"
    env -i LD_LIBRARY_PATH="$r/runtime/lib" HOME=/nonexistent "$r/runtime/bin/node" - \
        3>"$pair/key" 4>"$pair/key.pub" <<'JS'
if (process.getuid() === 0) {
  process.setgroups([]);
  process.setgid(65534);
  process.setuid(65534);
}
if (!process.getuid() || !process.getgid()) process.exit(1);
const { utils } = require('ssh2');
const fs = require('node:fs');
// ssh2 may reject its own serialized output. Never store or use an
// unparseable pair. Recreate only transient, previously unused identities.
function freshPair(utils) {
  for (let attempt = 0; attempt < 4; attempt++) {
    const pair = utils.generateKeyPairSync('ed25519');
    const key = utils.parseKey(pair.private);
    const pub = utils.parseKey(pair.public);
    if (key instanceof Error || pub instanceof Error) continue;
    if (!key.isPrivateKey() || !key.getPublicSSH().equals(pub.getPublicSSH()))
      throw new Error('SSH identity mismatch');
    const message = Buffer.from('embedded identity validation');
    if (pub.verify(message, key.sign(message)) !== true)
      throw new Error('SSH identity validation failed');
    return pair;
  }
  throw new Error('No usable SSH identity generated');
}
const { private: secret, public: pub } = freshPair(utils);
fs.writeFileSync(3, secret);
fs.writeFileSync(4, pub.trim() + '\n');
JS
)
[ -s "$pair/key" ] && [ -s "$pair/key.pub" ] || exit 1
if [ "$mode" = --resume-keygen ]; then
    mkdir -m 700 "$m/previous-key"
    if [ -f "$c/id_ed25519.pub" ]; then
        mv "$c/id_ed25519.pub" "$m/previous-key/id_ed25519.pub"
    fi
    mv "$c/id_ed25519" "$m/previous-key/id_ed25519"
fi
mv "$pair/key" "$c/id_ed25519"
mv "$pair/key.pub" "$c/id_ed25519.pub"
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
chmod 400 "$c/id_ed25519" "$c/id_ed25519.pub" "$c/config.toml" "$c/token" "$m/host/key"
chown 791:791 "$c/id_ed25519" "$c/id_ed25519.pub" "$c/config.toml" "$c/token"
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
