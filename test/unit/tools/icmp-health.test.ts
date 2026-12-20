import { afterEach, describe, expect, it } from 'vitest';
import { permitsIcmpHealthProbe } from '../../../src/policy/icmp-health.js';
import { makeProfile } from '../../fixtures/profile.js';
import { createHarness, textOf, type Harness } from './harness.js';

const scoped = '203.0.113.17'; // RFC 5737, executed only against a mock.
let harness: Harness;
afterEach(async () => harness?.close());

describe('scoped ICMP health', () => {
  it.each(['localhost', 'health.example.test', '127.0.0.1', '169.254.169.254', '100.100.100.200',
    '168.63.129.16', '10.0.0.10', '::ffff:169.254.169.254', '224.0.0.1'])(
    'refuses a named or restricted destination even if listed (%s)',
    (target) => {
      const profile = makeProfile({ viewer2Packs: ['icmp'], viewer2ProbeTargets: [target] });
      expect(permitsIcmpHealthProbe(profile, target)).toBe(false);
    },
  );

  it('requires an exact target and the dedicated tool, without a DNS lookup', async () => {
    harness = await createHarness({
      role: 'viewer', readOnly: true, viewer2Packs: ['icmp'], viewer2ProbeTargets: [scoped],
    });
    const check = (target: string) => harness.client.callTool({
      name: 'check-icmp-health', arguments: { profile: 'viewer', target },
    });
    expect((await check('203.0.113.18')).isError).toBe(true);
    expect((await check(scoped)).isError).toBeFalsy();
    const direct = await harness.client.callTool({
      name: 'read-command', arguments: { command: `ping -n -c 1 ${scoped}` },
    });
    expect(direct.isError).toBe(true);
    expect(harness.execCalls.map((call) => call.command)).toEqual([`ping -n -c 1 ${scoped}`]);
    expect(harness.auditRecords.map((record) => record.ruleId)).toEqual(['health-scope', 'default', 'health-scope']);
  });

  it('caps request count and retains approval requirements', async () => {
    harness = await createHarness({
      role: 'viewer', readOnly: true, approvalPolicy: 'ask-all',
      viewer2Packs: ['icmp'], viewer2ProbeTargets: [scoped],
    });
    harness.setApproval(false);
    for (let i = 0; i < 7; i++) {
      const result = await harness.client.callTool({
        name: 'check-icmp-health', arguments: { profile: 'viewer', target: scoped },
      });
      expect(result.isError).toBe(true);
    }
    expect(harness.approvalPrompts()).toBe(6);
    expect(harness.auditRecords).toHaveLength(7);
    expect(harness.execCalls).toHaveLength(0);
  });
});

describe('Viewer network scope', () => {
  it.each(['dig example.test', 'host example.test', 'nslookup example.test', 'traceroute example.test',
    '/usr/bin/ping -c 1 203.0.113.17'])('refuses %s without connecting', async (command) => {
    harness = await createHarness({ role: 'viewer', readOnly: true });
    const result = await harness.client.callTool({ name: 'read-command', arguments: { command } });
    expect(result.structuredContent).toMatchObject({ code: 'health-scope' });
    expect(harness.execCalls).toHaveLength(0);
  });

  it('keeps already authorized, scoped ICMP and Admin DNS', async () => {
    harness = await createHarness({
      role: 'viewer', readOnly: true, viewer2Packs: ['icmp'], viewer2ProbeTargets: [scoped],
    });
    let result = await harness.client.callTool({
      name: 'read-command', arguments: { command: `ping -c 1 ${scoped}` },
    });
    expect(result.isError).toBeFalsy();
    await harness.close();
    harness = await createHarness({ role: 'admin' });
    result = await harness.client.callTool({ name: 'read-command', arguments: { command: 'dig example.test' } });
    expect(result.isError).toBeFalsy();
  });
});

it('caps both displayed ICMP streams in bytes after redaction', async () => {
  harness = await createHarness({
    role: 'viewer', readOnly: true, viewer2Packs: ['icmp'], viewer2ProbeTargets: [scoped],
  });
  harness.setExecResult({ stdout: '🙂'.repeat(1500), stderr: '界'.repeat(1600) });
  const result = await harness.client.callTool({
    name: 'check-icmp-health', arguments: { profile: 'viewer', target: scoped },
  });
  const streams = textOf(result).split('\n\n[stderr]\n');
  expect(streams).toHaveLength(2);
  for (const stream of streams) {
    expect(Buffer.byteLength(stream)).toBeLessThanOrEqual(2048);
    expect(stream).toContain('[output truncated]');
    expect(Buffer.from(stream).toString()).toBe(stream);
  }
});
