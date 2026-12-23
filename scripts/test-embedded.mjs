// Run from the built package. No external hosts, Docker daemon or persistent keys.
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { once } from 'node:events';
import { createServer } from 'node:net';
import { spawn } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';
import ssh2 from 'ssh2';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

const dir = await mkdtemp(join(tmpdir(), 'embedded-test-'));
// ssh2 may reject its own serialized output. Never store or use an
// unparseable pair. Recreate only transient, previously unused identities.
function freshPair(utils) {
  for (let attempt = 0; attempt < 4; attempt++) {
    const pair = utils.generateKeyPairSync('ed25519');
    const key = utils.parseKey(pair.private);
    const pub = utils.parseKey(pair.public);
    if (key instanceof Error || pub instanceof Error) continue;
    if (!key.isPrivateKey() || !key.getPublicSSH().equals(pub.getPublicSSH()))
      throw new Error('SSH identity mismatch');
    const message = Buffer.from('embedded identity validation');
    if (pub.verify(message, key.sign(message)) !== true)
      throw new Error('SSH identity validation failed');
    return pair;
  }
  throw new Error('No usable SSH identity generated');
}
const host = freshPair(ssh2.utils);
const user = freshPair(ssh2.utils);
const key = ssh2.utils.parseKey(user.public);
const pin = createHash('sha256').update(ssh2.utils.parseKey(host.public).getPublicSSH()).digest('base64').replace(/=+$/, '');
const token = randomBytes(32).toString('hex');
const seen = [];
const peers = new Set();
const ssh = new ssh2.Server({ hostKeys: [host.private] }, peer => {
  peers.add(peer);
  peer.on('close', () => peers.delete(peer));
  peer.on('authentication', ctx => {
    if (ctx.username === 'viewer' && ctx.method === 'publickey' && ctx.key.data.equals(key.getPublicSSH())
        && (!ctx.signature || key.verify(ctx.blob, ctx.signature) === true)) ctx.accept();
    else ctx.reject();
  });
  peer.on('session', accept => accept().on('exec', (open, reject, {command}) => {
    seen.push(command);
    if (!/^uptime$|^uname -[armns]$/.test(command)) return reject();
    const channel = open();
    channel.write('result ' + command + '\n');
    channel.exit(0);
    channel.end();
  }));
});
const clients = [];
let child;
async function stop() {
  await Promise.allSettled(clients.splice(0).map(({client}) => client.close()));
  if (child && child.exitCode === null && !child.signalCode) {
    const exited = once(child, 'exit');
    child.kill();
    const force = setTimeout(() => child.kill('SIGKILL'), 4000);
    await exited;
    clearTimeout(force);
  }
}
try {
  ssh.listen(0, '127.0.0.1');
  await once(ssh, 'listening');
  const probe = createServer().listen(0, '127.0.0.1');
  await once(probe, 'listening');
  const port = probe.address().port;
  probe.close();
  await once(probe, 'close');
  const url = new URL('http://127.0.0.1:' + port + '/');
  const put = (name, data) => writeFile(join(dir, name), data, { mode: 0o600 });
  await put('token', token);
  await put('identity', user.private);
  await put('config.toml', `[defaults]
defaultProfile = "local"
[[profiles]]
name = "local"
host = "127.0.0.1"
port = ${ssh.address().port}
user = "viewer"
role = "viewer"
group = "prod"
readOnly = true
auth = "key"
keyRef = "${dir}/identity"
trustedHostKey = "SHA256:${pin}"
`);
  const env = { ...process.env, HOME: dir, XDG_DATA_HOME: dir, XDG_CONFIG_HOME: dir };
  delete env.SSH_MCP_DISABLE_MAIN;
  async function start() {
    child = spawn(process.execPath, ['build/index.js', '--transport=http', '--restrictedViewer',
      '--hostKeyMode=strict', '--config=' + dir + '/config.toml', '--bearerTokenFile=' + dir + '/token',
      '--httpPort=' + port], { env, stdio: ['ignore','ignore','inherit'] });
    for (let i = 0; i < 150; i++) {
      assert.equal(child.exitCode, null, 'startup failed');
      const health = await fetch(new URL('health', url)).catch(() => null);
      if (health?.ok) {
        assert.deepEqual(await health.json(), { healthy: true, configured: true });
        return;
      }
      await delay(100);
    }
    assert.fail('health timeout');
  }
  async function connect(i) {
    const client = new Client({ name: 'fixture-' + i, version: '1' });
    const transport = new StreamableHTTPClientTransport(url, {
      requestInit: { headers: { authorization: 'Bearer ' + token } },
    });
    clients.push({client, transport});
    await client.connect(transport);
    assert.ok(transport.sessionId);
    assert.equal(client.getServerCapabilities().resources, undefined);
    assert.deepEqual((await client.listTools()).tools.map(t => t.name).sort(), ['list-connections', 'read-command']);
    assert.match(JSON.stringify(await client.callTool({name:'list-connections', arguments:{}})), /local/);
    return client;
  }
  await start();
  for (const headers of [{}, {authorization:'Bearer invalid'}]) {
    assert.equal((await fetch(new URL('status', url), {headers})).status, 401);
  }
  const commands = ['uname -a','uname -r','uname -m','uname -n','uname -s'];
  const active = await Promise.all(commands.map((_, i) => connect(i)));
  assert.equal(new Set(clients.map(c => c.transport.sessionId)).size, 5);
  async function read(client,command) {
    const reply = await client.callTool({name:'read-command',arguments:{command,profile:'local'}});
    assert.ok(!reply.isError && JSON.stringify(reply).includes('result ' + command), JSON.stringify(reply));
  }
  await Promise.all(active.map((client,i) => read(client,commands[i])));
  assert.deepEqual(seen.slice().sort(),commands.slice().sort());
  const denied = await active[0].callTool({name:'read-command',arguments:{command:'touch denied',profile:'local'}});
  assert.equal(denied.isError,true);
  assert.equal(seen.length,5);
  await clients[0].transport.terminateSession();
  await read(active[1],'uptime');
  await stop();
  await start();
  await read(await connect(6),'uptime');
  console.log('PASS: authentication, discovery, five distinct sessions, SSH responses, denial, termination isolation, restart');
} finally {
  await stop();
  for (const peer of peers) peer.end();
  ssh.close();
  await rm(dir,{recursive:true,force:true});
}
