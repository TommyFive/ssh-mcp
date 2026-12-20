import { createHash } from 'crypto';

export const TOOL_DESCRIPTIONS: Record<string, string> = {
  'check-icmp-health': 'Send one bounded IPv4 ICMP health check from the specified SSH profile to an exact operator-configured address. Uses no DNS, HTTP, proxy, or supplied command.',
  'list-connections': 'List all configured SSH profiles and their connection status. Use this to discover available hosts before running commands.',
  'list-sessions': 'List active sessions for a given SSH profile.',
  'open-session': 'Open a named session on a remote host. Use type="interactive" for stateful shell (CWD/env persists between commands) or type="background" for long-running processes.',
  'close-session': 'Close a named session. A background session\'s command is signalled on the host (INT, then TERM, then KILL) before its channel is dropped; an interactive session\'s shell is ended. The response says so if the command could not be signalled or had not stopped in time.',
  'read-session-output': 'Read recent output from a background session (e.g., tail -f logs).',
  'read-commands-batch': 'Run up to 16 independently audited, strictly literal read-only commands on one explicitly configured profile. No shell syntax, pipes, privilege escalation, or automatic write grants.',
  'recommend-command-profile': 'Before a new command, find the lowest eligible Viewer or Admin profile for the explicitly selected host and SSH account. Local policy advice only. Does not connect, execute, or authorize. Do not use a denial or failure to trigger an automatic retry or higher privilege.',
  'read-command': 'Run one allowlisted, single-line read-only command. Prefer a Viewer profile for the intended host and SSH account. If unsure, call recommend-command-profile first. Never retry a refusal with more privileges automatically.',
  'run-command': 'Run one remote shell command that may modify the host. Before a new standalone command, call recommend-command-profile and prefer the lowest eligible tool and profile. Keep existing sessions on their original profile. Never retry or elevate automatically after a denial or failure. The profile approvalPolicy can prompt, allow or refuse destructive or privileged operations. Single-line only.',
  'privileged-command': 'Run one single-line command with sudo only when elevation is necessary and explicitly authorized. First check the bare command with recommend-command-profile. A missing candidate, refusal or failure never authorizes escalation or automatic retry. The profile approvalPolicy can prompt, allow or refuse. The password is piped to sudo and the command receives /dev/null as stdin.',
  'sftp-upload': 'Upload a file to the remote server via SFTP (secure file transfer, not shell-based). Replaces an existing file at that path unconditionally — there is no overwrite flag and no way to require a new destination.',
  'sftp-download': 'Download a file from the remote server via SFTP.',
  'sftp-list': 'List a remote directory over SFTP, with a bounded number of entries and a bounded response size. Read-only.',
  'sftp-upload-file': 'Upload a local file to the remote host over SFTP, streaming it without passing the contents through model context. The local file must be inside the transferRoot directory the operator configured; without that setting this tool refuses. Use this for binary or large files; use sftp-upload for short text you already have.',
  'sftp-download-file': 'Download a remote file to local disk over SFTP, streaming it without passing the contents through model context. The destination must be inside the transferRoot directory the operator configured; without that setting this tool refuses. Use this for binary or large files; use sftp-download when you need to read the contents.',
  'signal-process': 'Send a signal (INT, TERM, KILL) to a remote process by PID.',
  'reload-config': 'Report or reload the server\'s config file. action="status" (the default) shows the config path, when it was loaded, the sha256 of its bytes and the result of the last reload; never the contents. action="reload" re-reads the file, validates it exactly as startup does, and applies it only if every check passes; a refused reload changes nothing. Command-line flags are never reloaded. Applying closes connections, with their sessions, whose profile was removed or whose connection fields changed, and clears approval grants.',
};

export function getToolHashes(): Record<string, string> {
  const hashes: Record<string, string> = {};
  for (const [name, desc] of Object.entries(TOOL_DESCRIPTIONS)) {
    hashes[name] = createHash('sha256').update(desc).digest('hex').slice(0, 16);
  }
  return hashes;
}
