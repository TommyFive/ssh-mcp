import { afterEach, describe, expect, it, vi } from 'vitest';
import { createHarness, type Harness } from './harness.js';

let h: Harness;
afterEach(async () => h?.close());

describe('read-commands-batch', () => {
  it('audits all entries, rejects unsupported forms independently, and exposes exit codes', async () => {
    h = await createHarness({ role: 'viewer', readOnly: true, viewer2Packs: ['linux'] });
    h.setExecResult({ exitCode: 1, stderr: '', stdout: 'x'.repeat(5000) });
    const result = await h.client.callTool({
      name: 'read-commands-batch',
      arguments: { commands: [
        ['uname', '-s'], ['uname', '-s\n'], ['grep', '%VALUE%', '/tmp/reports'],
        ['npm', 'install'], ['systemctl', 'list-units', '--type=service', '--no-pager'],
      ] },
    });
    expect(result.isError).toBe(true);
    expect(result.structuredContent).toMatchObject({ items: [
      { index: 0, status: 'completed', exitCode: 1, stdout: expect.stringContaining('[output truncated]') },
      { index: 1, status: 'refused' },
      { index: 2, status: 'refused' },
      { index: 3, status: 'refused' },
      { index: 4, status: 'completed', exitCode: 1 },
    ] });
    expect(h.execCalls.map((call) => call.command)).toEqual([
      'uname -s', 'systemctl list-units --type=service --no-pager',
    ]);
    expect(h.auditRecords.map((record) => record.decision)).toEqual(['allow', 'deny', 'deny', 'deny', 'allow']);
  });

  it('never asks for approval to run a command outside the read class', async () => {
    h = await createHarness({ role: 'admin', approvalPolicy: 'ask-all' });
    h.setApproval(false);
    const result = await h.client.callTool({
      name: 'read-commands-batch', arguments: { commands: [['npm', 'install'], ['uname', '-s']] },
    });
    expect(result.isError).toBe(true);
    expect(h.approvalPrompts()).toBe(1);
    expect(h.execCalls).toHaveLength(0);
    expect(h.auditRecords.map((record) => record.ruleId)).toEqual(['tool-class', 'approval-policy']);
  });

  it('bounds concurrent batches and audits an entry refused for capacity', async () => {
    h = await createHarness({ role: 'viewer', readOnly: true });
    let release!: () => void;
    h.holdExecUntil(new Promise<void>((resolve) => { release = resolve; }));
    const batch = () => h.client.callTool({
      name: 'read-commands-batch', arguments: { commands: [['uname', '-s']] },
    });
    const inFlight = [batch(), batch(), batch(), batch()];
    try {
      await vi.waitFor(() => expect(h.execCalls).toHaveLength(4));
      const refused = await batch();
      expect(refused.structuredContent).toMatchObject({ items: [{ status: 'refused', code: 'batch-capacity' }] });
      expect(h.auditRecords).toHaveLength(1);
    } finally { release(); }
    const results = await Promise.all(inFlight);
    expect(results.every((result) => !result.isError)).toBe(true);
    expect(h.auditRecords).toHaveLength(5);
  });

  it('advises without executing or asking for approval', async () => {
    h = await createHarness({ role: 'viewer', readOnly: true, approvalPolicy: 'ask-all' });
    const result = await h.client.callTool({
      name: 'recommend-command-profile',
      arguments: { profile: 'viewer', command: 'uname -s' },
    });
    expect(result.structuredContent).toMatchObject({ level: 'viewer', approvalRequiredByLocalPolicy: true });
    expect(h.execCalls).toHaveLength(0);
    expect(h.approvalPrompts()).toBe(0);
  });
});

it('counts UTF-8 bytes including the notice in each displayed batch stream', async () => {
  h = await createHarness({ role: 'viewer', readOnly: true });
  h.setExecResult({ stdout: '🙂'.repeat(2000), stderr: '界'.repeat(2000) });
  const result = await h.client.callTool({
    name: 'read-commands-batch', arguments: { commands: [['uname', '-s']] },
  });
  const { items: [item] } = result.structuredContent as { items: Array<{ stdout: string; stderr: string }> };
  for (const stream of [item.stdout, item.stderr]) {
    expect(Buffer.byteLength(stream)).toBeLessThanOrEqual(4096);
    expect(stream).toContain('[output truncated]');
    expect(Buffer.from(stream).toString()).toBe(stream);
  }
});
