# SSH-MCP authorization and diagnostics

## Select a profile

For a new command, call `recommend-command-profile` with the intended command and an explicit reference profile for the host and account. The planner considers Viewer and Admin profiles at or below the reference role. Eligible profiles share the exact configured hostname, port, account, bastion, host-key setting, work directory, TTY setting, and policy tier. Host aliases and OS permissions cannot be inferred. Root-backed Admin profiles are excluded. The deployed Privileged role may be internally named `privileged-admin`. Existing role names, policy matrix, and profile schemas are preserved.

The recommendation describes local policy eligibility. Use the returned tool and profile in a separate call. The actual call applies the current profile, quotas, approval requirements, mandatory denies and any independent policy. Host permissions can still refuse execution. An MCP client must explicitly adopt this workflow. After a denial, unavailable approval, authentication error, timeout, or transport failure, resolve that cause before initiating a new request. An explicitly authorized elevation still goes through `privileged-command` and the configured approval mechanism.

## Review effective permissions

For each managed profile, inspect its SSH account and role together.
A Viewer role limits the MCP operations but the remote account still has
its operating-system permissions. Prefer an unprivileged account and verify
required diagnostics on a test target before switching an existing profile.

The profile's `approvalPolicy` overrides `defaults.approvalMode`. With
`auto`, the local approval gate skips prompting. Role restrictions,
mandatory denials and external policy still apply. A client confirmation
or a temporary SSH broker grant is a separate control. Neither changes
the server's policy decision. Verify a broker's grant expiry and revocation
independently, including what happens to an already open connection.

On an isolated target, check allowed reads, explicit denials, cancellation
and approved operations under the intended policy. Confirm the correct
account and audit records. Verify the behavior with an expired grant and
when the broker cannot be reached. Keep a separate recovery path before
changing profiles, approvals or broker configuration.

## Passive diagnostic additions

The following grammars are additive to applicable existing profile packs. None is granted by enabling another role. Every command still passes common command classification and deny rules.

| Existing pack | Additional syntax |
| --- | --- |
| macOS system or macOS | `pmset -g powerstate`, `ioreg -n NODE -r -d 1..3` for selected power/display nodes, `pgrep -f PATTERN` or `-x PATTERN` with a single bounded literal token and PID-only output |
| macOS system or macOS | `lsof -nP -iTCP:PORT` or `-iUDP:PORT` using numeric ports, `sharing -l`, `ipconfig getifaddr IFACE`, `smbutil statshares -a` |
| macOS system or macOS | Absolute system application firewall global status and Tailscale application serve status |
| Linux or OpenWrt network contexts | `ip link show [IFACE]`, numeric `ss` with a single unique combination of supported flags |
| Linux service or Linux | `systemctl list-units --no-pager` with optional `--all`, `--plain`, and one service/socket/timer type |
| Linux system or Linux | `lscpu` |
| OpenWrt diagnostics or OpenWrt | Bare `date`, single-token `logread -e PATTERN` without regex operators, `iw dev IFACE link`, `opkg whatdepends PACKAGE`, `apk --version`, `zcat /proc/config.gz` |

The fixed kernel configuration path assumes the managed host supplies the kernel procfs at `/proc`. No new grammar accepts a user-supplied file path. Existing legacy guards, file transfer restrictions and independent approvals continue to apply. Full process arguments, pending configuration values, directory-service queries, Git helpers and repository configuration, command composition, arbitrary language interpreters, and packet capture require separate review. Existing command and log output redaction is applied, and the OS account remains responsible for access to sensitive data.

## Read batches and command results

Pass one array of literal words per read, and perform sorting, filtering, counting, regular expression matching or JSON processing client-side against bounded output. For example, submit `[["uname","-s"],["systemctl","list-units","--type=service","--no-pager"]]` and filter the second item's output locally. SSH's exec protocol carries a command string. The batch validates literal words before rendering that string, passes it through the ordinary read-only classifier, and uses no shell composition. Keep as separate requests any operations that depend on the success or output of a previous operation.

Batches use at most four concurrent requests across the server's sessions, one in-flight entry per request, up to 16 entries, a cooperative 45-second batch deadline (an in-flight SSH negotiation may take longer), and a five-second execution budget per entry bounded further by the profile. Output retention is limited to 4,096 bytes per remote stream for each entry, with a second display cap after redaction. Process termination is best effort when a remote SSH server cannot deliver a signal. Each entry has an audit record. Results include structured zero-based indices, status, exit status, output and a machine-readable error code when available. `expected-nonzero` denotes a plain, recognized read diagnostic that reported no matches or a false result with empty standard error. Other nonzero statuses retain their exit code and diagnostic context. Single-command responses retain their existing nonzero `isError` behavior.

Use typed guidance for policy denial, approval failure, incorrect input, and transport or execution errors. A tool cannot diagnose an outer tunnel outage if the request never reaches the MCP server. Use the tunnel's own status and logs in that case.

## Scoped ICMP

`check-icmp-health` runs one numeric IPv4 ping through the selected existing SSH profile. Require both the existing `icmp` pack and exact literal target membership in that profile's `viewer2ProbeTargets`. The dedicated tool rejects private, link-local, metadata, loopback and non-unicast ranges, accepts no hostname, URL, credentials, proxy, headers or payload, and is limited to six requests per minute per server process. It passes through ordinary policy, approvals and quotas. Execution timeout is capped at 3.5 seconds and stdout/stderr retention at 2 KiB per stream. Existing explicitly scoped ICMP command forms remain compatible except for platform service addresses. Viewer DNS queries and traceroutes with caller-selected destinations are refused. HTTP/HTTPS, TCP, DNS, VPN and proxy requests have different scope and credential requirements and receive no new structured health tool here.

## Offline replay

Build the candidate with the repository's supported Node and dependencies. Keep a versioned offline copy of the old installed build and its dependencies. Run:

```sh
node scripts/replay-authorization.mjs AUDIT_JSONL CONFIG_TOML BASELINE_BUILD [NEW_PRIVATE_DETAILS_JSONL]
```

The optional per-line output is created owner-readable and fails if the destination already exists. Keep it with the original profile snapshot outside Git. The script runs both policy implementations against the same captured rows without running historical commands, contacting hosts or resolving credentials. It excludes redact-marked commands, incompatible tool contexts, SFTP and session operations without their original resource, and missing identities. It unwraps only the exact round-trippable server-generated sudo wrapper for lower-level estimates. The strict estimates also require the same configured execution context and exclude root-backed Admin. Results represent local policy eligibility, independent of recent OS success. Store cutoff, checksums, and aggregate totals with the private replay evidence.

## Staging, deployment and rollback

1. Confirm the current executable target, compiled build, installed service identity, config digest and tunnel version. Confirm maintenance ownership and an independent management route to the Mac.
2. Run local tests and require green GitHub checks on the exact candidate. Scan the publication range and review for private infrastructure information before pushing or releasing. Build and verify the tag or exact commit locally using the same dependency lockfile.
3. Stage the build as a separate versioned release on the Mac. Keep the existing executable target and owner-only backups of the loaded configuration and previous release. Run staged stdio initialization, tool discovery and profile enumeration. Validate read-only, Admin and explicit Privileged checks, deny enforcement, per-entry audit and bounded batch results on authorized test profiles. Check SFTP with a pre-existing, safe read fixture.
4. Save the original symlink target before the cutover. Replace the symlink atomically with another symlink on the same filesystem and restart only the SSH-MCP tunnel LaunchAgent if it needs to respawn the stdio child. Confirm the client schema is refreshed, and verify authenticated broker discovery, effective profile roles, existing tunnel connectivity and the same smoke tests. Record which operating-system checks actually ran. Avoid probe operations that would create changes on a production host.
5. On a failed cutover, atomically restore the original symlink target and restart only that LaunchAgent. Restore the backed-up config only if the cutover changed it. Confirm the previous PID's replacement, MCP handshake, discovery and known read canary. Retain the prior release until the rollback window has closed.

The docs under this directory are deployment-independent. The production record and private replay evidence belong in the operator's workspace.

## Release identity and recovery evidence

Keep a private record for each release with the full Git commit, lockfile
digest, Node.js version, CI run IDs and a sorted list of relative build
paths with SHA-256 digests. Compare every staged file against the reviewed
build, checking for additional or missing files. A version string alone
cannot identify the source. Keep the previous executable, dependencies
and configuration available until the recovery check passes.

Verify the service manager's command, the resolved executable and the
running process after cutover. Test discovery, profile advice and a known
read through the client. Rehearse a rollback in staging and verify the same
checks on the restored build. Record the result privately. Retire old builds
only after checking all launchers and the rollback target.

See [offline measurement](replay.md) and [CI and audits](ci.md).
