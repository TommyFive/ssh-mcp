import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import ssh2 from 'ssh2';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startE2E } from './harness.js';

// Real stdio MCP, SSH and SFTP transports. The loopback peer has no shell or
// filesystem and never sends ICMP packets. Only synthetic responses cross SSH.
const sent: string[] = [];
const published: Array<[string, string]> = [];
const passphrase = randomUUID();
const { STATUS_CODE } = ssh2.utils.sftp;
const host = new ssh2.Server({ hostKeys: [ssh2.utils.generateKeyPairSync('ed25519').private] }, (peer) => {
  peer.on('authentication', (ctx) => {
    if (ctx.method === 'password' && ctx.username === 'fixture' && ctx.password === passphrase) ctx.accept();
    else ctx.reject(['password']);
  });
  peer.on('ready', () => peer.on('session', (open) => {
    const session = open();
    session.on('exec', (accept, _reject, { command }) => {
      sent.push(command);
      const channel = accept();
      channel.write('fixture\n');
      channel.exit(0);
      channel.end();
    });
    session.on('sftp', (accept) => {
      const sftp = accept();
      const chunks: Buffer[] = [];
      sftp.on('LSTAT', (id, path) => {
        if (path === '/srv' || path === '/srv/work') {
          sftp.attrs(id, { mode: 0o040700, uid: 1, gid: 1, size: 0, atime: 0, mtime: 0 });
        } else sftp.status(id, STATUS_CODE.NO_SUCH_FILE);
      });
      sftp.on('STAT', id => sftp.status(id, STATUS_CODE.NO_SUCH_FILE));
      sftp.on('OPEN', id => sftp.handle(id, Buffer.from('file')));
      sftp.on('WRITE', (id, _handle, _offset, data) => {
        chunks.push(data);
        sftp.status(id, STATUS_CODE.OK);
      });
      sftp.on('CLOSE', id => sftp.status(id, STATUS_CODE.OK));
      sftp.on('RENAME', (id, _oldPath, path) => {
        published.push([path, Buffer.concat(chunks).toString()]);
        sftp.status(id, STATUS_CODE.OK);
      });
    });
  }));
});

let home: string;
let mcp: Awaited<ReturnType<typeof startE2E>>;

beforeAll(async () => {
  home = await mkdtemp(join(tmpdir(), 'ssh-mcp-policy-'));
  host.listen(0, '127.0.0.1');
  await once(host, 'listening');
  const address = host.address();
  if (!address || typeof address === 'string') throw new Error('Expected a TCP fixture');
  const { port } = address;
  const shared = `host = "127.0.0.1"
port = ${port}
user = "fixture"
auth = "password"
group = "dev"`;
  const now = Date.now();
  const issued = new Date(now - 120000).toISOString();
  const expired = new Date(now - 60000).toISOString();
  mcp = await startE2E({
    env: {
      HOME: home, LOCALAPPDATA: home, USERPROFILE: home, XDG_DATA_HOME: home,
      SSH_MCP_READER_PASSWORD: passphrase, SSH_MCP_WRITER_PASSWORD: passphrase,
    },
    extra: `
[[profiles]]
name = "reader"
${shared}
role = "viewer"
readOnly = true
viewer2Packs = ["icmp"]
viewer2ProbeTargets = ["203.0.113.17"]

[[profiles]]
name = "writer"
${shared}
role = "admin"
approvalPolicy = "ask-destructive"
sftpWorkspaceWrite = { roots = ["/srv/work"], maxBytes = 8 }
sftpUploadPreapproval = { paths = ["/srv/expired.txt"], maxBytes = 8, issuedAt = "${issued}", expiresAt = "${expired}" }
`,
  });
  mcp.setApproval(false);
}, 30000);

afterAll(async () => {
  try {
    await mcp?.cleanup();
  } finally {
    host.close();
    if (home) await rm(home, { recursive: true, force: true });
  }
});

async function auditRows() {
  const root = process.platform === 'darwin' ? join(home, 'Library', 'Logs') : home;
  const log = await readFile(join(root, 'ssh-mcp', 'audit.log'), 'utf8');
  return log.trim().split('\n').map(line => JSON.parse(line));
}

describe('Fork authorization over stdio and isolated loopback SSH', () => {
  it('advises without executing, then audits successful and refused reads separately', async () => {
    const offset = sent.length;
    const advice = await mcp.callTool('recommend-command-profile', { profile: 'writer', command: 'whoami' });
    expect(advice.structuredContent).toMatchObject({ profile: 'reader', level: 'viewer', tool: 'read-command' });
    expect(sent).toHaveLength(offset);

    const result = await mcp.callTool('read-commands-batch', {
      profile: 'reader', commands: [['whoami'], ['touch', 'fixture'], ['bad word'], ['uname', '-s']],
    });
    expect(result.isError).toBe(true);
    expect(result.structuredContent.items).toMatchObject([
      { index: 0, status: 'completed', exitCode: 0, stdout: 'fixture\n' },
      { index: 1, status: 'refused', code: 'role-binding' },
      { index: 2, status: 'refused', code: 'invalid-arguments' },
      { index: 3, status: 'completed', exitCode: 0 },
    ]);
    expect(sent.slice(offset)).toEqual(['whoami', 'uname -s']);
    await expect.poll(async () => {
      const rows = await auditRows();
      const id = rows.find(row => row.command === 'whoami')?.mcpRequestId;
      return id === undefined ? [] : rows.filter(row => row.mcpRequestId === id);
    }).toMatchObject([
      { profile: 'reader', decision: 'allow', command: 'whoami' },
      { profile: 'reader', decision: 'deny', command: 'touch fixture' },
      { profile: 'reader', decision: 'deny', command: '(rejected: invalid batch argv)' },
      { profile: 'reader', decision: 'allow', command: 'uname -s' },
    ]);
  }, 15000);

  it('rejects oversized batches before dispatch', async () => {
    const offset = sent.length;
    const result = await mcp.callTool('read-commands-batch', {
      profile: 'reader', commands: Array.from({ length: 17 }, () => ['whoami']),
    });
    expect(result.isError).toBe(true);
    expect(sent).toHaveLength(offset);
  });

  it('dispatches only the exact scoped ICMP request to the fixture', async () => {
    const offset = sent.length;
    const check = (target: string) => mcp.callTool('check-icmp-health', { profile: 'reader', target });
    expect((await check('203.0.113.18')).isError).toBe(true);
    expect((await check('203.0.113.17')).isError).toBeFalsy();
    expect(sent.slice(offset)).toEqual(['ping -n -c 1 203.0.113.17']);
  }, 15000);

  it('honors scoped SFTP and requests approval for siblings, excess bytes and expired grants', async () => {
    const upload = (remotePath: string, content = 'hello') => mcp.callTool('sftp-upload', {
      profile: 'writer', remotePath, content,
    });
    const initial = mcp.prompts.length;
    expect((await upload('/srv/work/document.txt')).isError).toBeFalsy();
    expect(mcp.prompts).toHaveLength(initial);
    expect((await upload('/srv/work2/document.txt')).isError).toBe(true);
    expect((await upload('/srv/work/oversize.txt', '123456789')).isError).toBe(true);
    expect((await upload('/srv/expired.txt')).isError).toBe(true);
    expect(mcp.prompts).toHaveLength(initial + 3);
    expect(published).toEqual([['/srv/work/document.txt', 'hello']]);
    await expect.poll(async () => (await auditRows())
      .filter(row => row.profile === 'writer' && row.ruleId === 'admin-sftp-workspace-scope')
      .map(row => row.decision)).toEqual(['allow']);
  }, 20000);
});
