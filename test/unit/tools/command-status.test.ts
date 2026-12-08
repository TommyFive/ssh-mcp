import { afterEach, describe, expect, it } from 'vitest';
import { failureStatus, exitStatus } from '../../../src/tools/command-status.js';
import { createHarness, type Harness } from './harness.js';

let h: Harness;
afterEach(async () => h?.close());

describe('command outcomes', () => {
  it.each([
    ['SSH connection error: All configured authentication methods failed', 'authentication'],
    ['SSH connection timeout', 'ssh-connectivity'],
    ['ProxyJump via "example" failed', 'tunnel-connectivity'],
    ['Session "example" not found', 'session-terminated'],
    ['Command timed out after 5000ms', 'execution-timeout'],
  ])('classifies %s without prescribing a higher role', (message, code) => {
    expect(failureStatus(new Error(message))).toMatchObject({ code, recovery: expect.any(String) });
  });

  it('distinguishes no matches, OS permissions, missing programs, and exit failures', () => {
    const result = { exitCode: 1, durationMs: 1, stdout: '', stderr: '', profile: 'fixture' };
    expect(exitStatus(result, 'grep needle report.txt', true).code).toBe('expected-nonzero');
    expect(exitStatus(result, 'grep needle report.txt', false).code).toBe('execution-failure');
    expect(exitStatus({ ...result, stderr: 'Permission denied' }, 'grep needle report.txt', true).code).toBe('os-permission');
    expect(exitStatus({ ...result, exitCode: 127, stderr: 'command not found' }, 'example', true).code).toBe('missing-program');
  });

  it('provides stable command outcome codes to the MCP client', async () => {
    h = await createHarness({ role: 'admin', maxChars: 50 });
    const read = (command: string) => h.client.callTool({ name: 'read-command', arguments: { command } });
    expect((await read('journalctl --example')).structuredContent).toMatchObject({ code: 'read-only-grammar' });
    expect((await read('uname -s\ntrue')).structuredContent).toMatchObject({ code: 'multiline-command' });
    expect((await read('x'.repeat(51))).structuredContent).toMatchObject({ code: 'command-length' });
    expect((await read('uname -s')).structuredContent).toMatchObject({ code: 'ok', exitCode: 0 });
  });
});
