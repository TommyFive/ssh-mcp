# Embedded viewer (Linux arm64, musl)

This is a first-install bundle for an OpenWrt-style target with procd, ujail,
Dropbear and BusyBox ash. It is not a generic upgrade script. Keep a separate
working administrator connection open. No service is enabled at boot.

The GitHub-hosted ARM runner builds the TypeScript package using a pinned
official Node Alpine image. Only the runtime and production dependencies are
deployed. The tunnel runtime is verified and staged offline. The application
accepts one strictly pinned non-root key profile and a file-backed bearer.
Only list-connections and read-command are registered. A dedicated loopback
SSH server additionally permits exactly id, uptime and uname -s. The main
SSH daemon, its host keys and its authorized keys remain unchanged.

Verify the archive digest against the trusted CI run before extracting in a
new root-only directory. Inspect the install script and prerequisites first.
Run sh deploy/embedded/install.sh with the reviewed commit SHA from the
extracted directory. It reserves local IDs 791 to 793 and stages inactive
services. An interrupted installation preserves files for review. Do not
retry over existing paths or blindly restore account databases.

Run sh /opt/ssh-mcp/current/embedded/check.sh with the existing local IPv4
address of the SSH listener. It performs one expected failed authentication
on that listener. Consider local lockout policies first. It starts only
mcp-viewer and ssh-mcp, checks access, performs parallel calls before and
after a restart, and stops both. Inspect with ss -lnt and the two init
scripts' status commands. To stop manually, run
sh /opt/ssh-mcp/current/embedded/rollback.sh. This is a service rollback.
It retains accounts, keys and files. No automatic removal or upgrade.

For a future update, stage a new immutable release next to the previous one,
verify its checksums, stop the local pair, atomically rename a replacement
current link on the same filesystem and repeat acceptance. Restore the
previous link on failure. Review init scripts and configuration compatibility
separately. Never replace keys as a side effect of a binary upgrade.

Audit data is volatile and rotates within each service start directory.
Resource settings constrain V8 heap and file descriptors, not total RSS.
Hosted tunnel setup and external access are outside this package.

## Recovery after a missing fingerprint option

Some firmware maps ssh-keygen to dropbearkey. Earlier bundles stopped at the
fingerprint step after staging both releases. The corrected installer uses
the packaged SSH library for the client identity and OpenSSL for the host pin.
For this specific pre-account state only, run the verified replacement
installer with the original release identifier followed by --resume-keygen.
It checks the original binaries, service definitions, keys and account state.
The unused client key is retained in a root-only directory. The isolated
server key is reused. Other partial states require inspection.
