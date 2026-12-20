import { afterEach, describe, expect, it } from 'vitest';
import { createHarness, textOf, type Harness } from './harness.js';

let h: Harness;
afterEach(async () => h?.close());

describe('profile advice over MCP', () => {
  it('makes a pending approval visible without requesting it or executing', async () => {
    h = await createHarness({ role: 'viewer', readOnly: true, approvalPolicy: 'ask-all' });
    const result = await h.client.callTool({
      name: 'recommend-command-profile',
      arguments: { profile: 'dev', command: 'uname -s' },
    });
    expect(result.structuredContent).toMatchObject({
      status: 'candidate', tool: 'read-command', profile: 'dev', approvalRequiredByLocalPolicy: true,
    });
    expect(textOf(result)).toContain('Local approval required.');
    expect(h.approvalPrompts()).toBe(0);
    expect(h.execCalls).toHaveLength(0);
    expect(h.auditRecords).toHaveLength(0);
  });

  it('does not elevate or retry when the selected role cannot perform a write', async () => {
    h = await createHarness({ role: 'viewer', readOnly: true });
    const result = await h.client.callTool({
      name: 'recommend-command-profile',
      arguments: { profile: 'dev', command: 'mkdir reports' },
    });
    expect(result.structuredContent).toMatchObject({ status: 'no-candidate' });
    expect(textOf(result)).toContain('Do not retry or elevate automatically.');
    expect(h.approvalPrompts()).toBe(0);
    expect(h.execCalls).toHaveLength(0);
    expect(h.auditRecords).toHaveLength(0);
  });
});
