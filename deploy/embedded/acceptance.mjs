// Run as the application user. The token never leaves this process over non-loopback links.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

assert.equal(process.getuid(), 791);
const token = (await readFile('/opt/ssh-mcp/config/token', 'utf8')).trim();
const clients = [];
const sessionIds = new Set();
const endpoint = new URL('http://127.0.0.1:3000/');
async function check(i) {
  const transport = new StreamableHTTPClientTransport(endpoint, {
    requestInit: { headers: { authorization: 'Bearer ' + token } },
  });
  const client = new Client({ name: 'acceptance-' + i, version: '1' });
  clients.push({ client, transport });
  await client.connect(transport);
  assert.ok(transport.sessionId);
  sessionIds.add(transport.sessionId);
  assert.deepEqual((await client.listTools()).tools.map(t => t.name).sort(), ['list-connections', 'read-command']);
  const profiles = await client.callTool({ name: 'list-connections', arguments: {} });
  assert.ok(!profiles.isError && JSON.stringify(profiles).includes('local'));
  const call = command => client.callTool({ name: 'read-command', arguments: { command, profile: 'local' } });
  const result = await call(i % 2 ? 'id' : 'uname -s');
  assert.ok(!result.isError && JSON.stringify(result).includes(i % 2 ? 'uid=792' : 'Linux'));
  if (!i) {
    assert.equal((await call('pwd')).isError, true);
    assert.equal((await call('touch denied')).isError, true);
  }
}
try {
  await Promise.all(Array.from({ length: 5 }, (_, i) => check(i)));
  assert.equal(sessionIds.size, 5);
  console.log('PASS: five sessions, profile, commands and negative controls');
} catch {
  console.error('Local MCP acceptance failed');
  process.exitCode = 1;
} finally {
  await Promise.allSettled(clients.map(async ({ client, transport }) => {
    try { await transport.terminateSession(); } finally { await client.close(); }
  }));
}
