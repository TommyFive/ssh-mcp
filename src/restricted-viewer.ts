import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { isAbsolute } from 'node:path';
import type { Argv } from './cli.js';
import type { AppConfig } from './types.js';
import { OperatorError } from './errors.js';

export async function resolveBearerToken(argv: Argv): Promise<string | undefined> {
  if (!('bearerTokenFile' in argv)) return argv.bearerToken ?? undefined;
  const path = argv.bearerTokenFile;
  if ('bearerToken' in argv || argv.transport !== 'http' || !path || !isAbsolute(path) ||
      !process.geteuid || !constants.O_NOFOLLOW) {
    throw new OperatorError('Use --bearerTokenFile with an absolute POSIX path, HTTP and no inline token.');
  }
  try {
    // Validate the opened object. A FIFO must never block service startup.
    const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const meta = await file.stat();
      if (!meta.isFile() || meta.uid !== process.geteuid() || ![0o400, 0o600].includes(meta.mode & 0o7777) ||
          meta.size < 32 || meta.size > 4098) throw new Error();
      const token = (await file.readFile('utf8')).replace(/\r?\n$/, '');
      if (token.length < 32 || token.length > 4096 || !/^[A-Za-z0-9._~+/-]+=*$/.test(token)) throw new Error();
      return token;
    } finally {
      await file.close();
    }
  } catch {
    throw new OperatorError('Invalid bearer token file. Require a private service-owned regular file and a valid token.');
  }
}

export function validateRestrictedViewer(argv: Argv, config: AppConfig): void {
  const allowed = new Set(['restrictedViewer', 'transport', 'bearerTokenFile', 'httpHost', 'httpPort',
    'hostKeyMode', 'config', 'auditEntropyScan', 'auditTamperEvident']);
  if (Object.keys(argv).some((key) => !allowed.has(key)) || config.policy ||
      config.defaults?.approvalMode === 'auto' || config.defaults?.approvalGrantTtlMs) {
    throw new OperatorError('Restricted viewer rejects additional startup flags, custom policies and automatic approvals.');
  }
  const [p] = config.profiles;
  if (argv.transport !== 'http' || !argv.bearerTokenFile || (argv.httpHost ?? '127.0.0.1') !== '127.0.0.1' ||
      argv.hostKeyMode !== 'strict' || config.profiles.length !== 1 || !p ||
      p.role !== 'viewer' || p.group !== 'prod' || p.readOnly !== true || p.auth !== 'key' ||
      p.approvalPolicy === 'auto' || p.readOnlyExtensions?.length || p.viewer2Packs?.length ||
      p.sftpUploadPreapproval || !p.keyRef || !p.trustedHostKey || p.via || !p.user || /^(root|0)$/i.test(p.user)) {
    throw new OperatorError('Restricted viewer requires loopback HTTP, a token file and one pinned non-root production viewer key profile with readOnly and strict host keys.');
  }
}
