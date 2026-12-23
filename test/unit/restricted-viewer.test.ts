import { parseArgv } from '../../src/cli.js';
import { describe, it, expect } from 'vitest';
import { chmod, mkdtemp, rm, symlink, writeFile, readdir, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { resolveBearerToken, validateRestrictedViewer } from '../../src/restricted-viewer.js';
import { registerTools } from '../../src/tools/registry.js';
import { AuditStore } from '../../src/audit/store.js';
import type { AppConfig, AuditRecord } from '../../src/types.js';

const args = { transport: 'http', hostKeyMode: 'strict', bearerTokenFile: '/token' };
const profile = { role: 'viewer', group: 'prod', auth: 'key', keyRef: '/id', readOnly: true, trustedHostKey: 'pin', user: 'viewer' };

describe('restricted viewer', () => {
  it('refuses unpinned, privileged, multiple and non-local configurations', () => {
    const config = { profiles: [profile] } as unknown as AppConfig;
    validateRestrictedViewer(args, config);
    for (const name of ['insecureHostKey', 'disableApproval', 'trustProxy']) {
      expect(() => validateRestrictedViewer({ ...args, [name]: null }, config)).toThrow();
    }
    expect(() => validateRestrictedViewer(args, { ...config, policy: {} })).toThrow();
    for (const malformed of ['--restrictedViewer=false', '--restrictedViewer=1', '--restrictedViewer=']) {
      expect(() => parseArgv([malformed])).toThrow();
    }
    expect(() => parseArgv(['--restrictedViewer', '--restrictedViewer'])).toThrow();
    for (const override of [{ role: 'admin' }, { readOnly: false }, { user: 'root' }, { trustedHostKey: '' }, { via: 'proxy' }]) {
      expect(() => validateRestrictedViewer(args, { profiles: [{ ...profile, ...override }] } as unknown as AppConfig)).toThrow();
    }
    expect(() => validateRestrictedViewer(args, { ...config, profiles: config.profiles.concat(config.profiles) })).toThrow();
    expect(() => validateRestrictedViewer({ ...args, httpHost: '0.0.0.0' }, config)).toThrow();
  });

  it('exposes only the two viewer tools', () => {
    const names: string[] = [];
    registerTools({ tool: (name: string) => names.push(name) } as never, {} as never, {} as never, {} as never, {}, true);
    expect(names.sort()).toEqual(['list-connections', 'read-command']);
  });

  it.skipIf(process.platform === 'win32')('rejects symlinks, public permissions and conflicting or malformed secrets', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'viewer-'));
    const path = join(dir, 'token');
    const options = { ...args, bearerTokenFile: path };
    try {
      const value = 'x'.repeat(48);
      await writeFile(path, value + '\n', { mode: 0o600 });
      expect(await resolveBearerToken(options)).toBe(value);
      await expect(resolveBearerToken({ ...options, bearerToken: value })).rejects.toThrow();
      await symlink(path, path + '.link');
      await expect(resolveBearerToken({ ...options, bearerTokenFile: path + '.link' })).rejects.toThrow();
      await chmod(path, 0o644);
      await expect(resolveBearerToken(options)).rejects.toThrow();
      await chmod(path, 0o600);
      await writeFile(path, value + '\nextra');
      await expect(resolveBearerToken(options)).rejects.toThrow();
    } finally {
      await rm(dir, { recursive: true });
    }
  });

  it('keeps active and archived audit logs within budget', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'audit-'));
    const store = new AuditStore(join(dir, 'audit.log'), true, false, 512, 9, true);
    try {
      for (let i = 0; i < 50; i++) await store.record({ command: 'uptime' } as AuditRecord);
      await expect(store.record({ command: 'a '.repeat(512) } as AuditRecord)).rejects.toThrow();
      await store.close();
      const files = await readdir(dir);
      expect(files.length).toBe(10);
      for (const name of files) expect((await stat(join(dir, name))).size).toBeLessThanOrEqual(512);
    } finally {
      await store.close();
      await rm(dir, { recursive: true });
    }
  });
});
