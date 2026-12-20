import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const from = '2025-01-01T00:00:00Z';
const until = '2025-01-02T00:00:00.000Z';

function replay(approval = 'auto', end = until) {
  const directory = mkdtempSync(join(tmpdir(), 'offline-replay-'));
  try {
    const config = join(directory, 'config.toml');
    const log = join(directory, 'audit.jsonl');
    const source = { timestamp: from, decision: 'allow', command: 'uname -s', profile: 'admin-fixture',
      user: 'fixture-user', ruleId: 'default' };
    const events = [source, { ...source, timestamp: until }, { ...source, decision: 'deny' },
      { ...source, timestamp: '2025-02-30T00:00:00Z' }, { ...source, user: 'different-user' },
      { ...source, command: 'sftp:list sample' }, { ...source, command: '[REDACTED]' },
      { ...source, command: 'mkdir reports' }];
    writeFileSync(log, events.map(event => JSON.stringify(event)).join('\n') + '\n{bad-json\n', { mode: 0o600 });
    writeFileSync(config, ['viewer', 'admin'].map(role => `
[[profiles]]
name = "${role}-fixture"
host = "example.invalid"
port = 22
user = "fixture-user"
auth = "agent"
role = "${role}"
group = "prod"
readOnly = ${role === 'viewer'}
approvalPolicy = "${role === 'viewer' ? approval : 'auto'}"
`).join('\n'), { mode: 0o600 });
    return spawnSync(process.execPath, ['scripts/replay-authorization.mjs', log, config, 'build'], {
      encoding: 'utf8', env: { ...process.env, REPLAY_FROM_UTC: from, REPLAY_UNTIL_UTC: end },
    });
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

describe('offline replay of authorized commands', () => {
  it.each(['auto', 'ask-all'])('uses the candidate planner and counts each allowed row once (%s)', approval => {
    const result = replay(approval);
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).not.toMatch(/fixture-user|admin-fixture|uname|example\.invalid/);
    const report = JSON.parse(result.stdout);
    expect(report.rows).toBe(6);
    expect(report.window).toEqual({ from, until, outside: 1, undated: 2 });
    expect(report.allowedByRole.admin).toEqual({
      allowed: 5, comparable: 2, noLowerRole: 1,
      excluded: { 'synthetic-resource-or-session': 1, redacted: 1, 'profile-or-identity': 1 },
      eligible: approval === 'auto' ? { viewer: 1 } : {},
      needsApproval: approval === 'ask-all' ? { viewer: 1 } : {},
    });
  });
  it('refuses invalid time windows', () => {
    expect(replay('auto', from).status).toBe(2);
  });
});
