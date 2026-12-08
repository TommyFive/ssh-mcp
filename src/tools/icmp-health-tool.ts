import { performance } from 'node:perf_hooks';
import { z } from 'zod';
import { icmpHealthCommand } from '../policy/icmp-health.js';
import { TOOL_DESCRIPTIONS as D } from './descriptions.js';
import type { ToolDeps, Pipeline } from './pipeline.js';
import { textResult } from './results.js';

const MAX_REQUESTS = 6;
const WINDOW_MS = 60_000;
// The registry is shared by the process's stdio server or all HTTP sessions.
const requestTimes = new WeakMap<ToolDeps['registry'], number[]>();

export function registerIcmpHealthTool({ server, registry }: ToolDeps, pipeline: Pipeline) {
  const started = requestTimes.get(registry) ?? [];
  requestTimes.set(registry, started);
  server.tool(
    'check-icmp-health',
    D['check-icmp-health'],
    {
      profile: z.string().min(1).describe('Existing SSH profile with ICMP enabled'),
      target: z.ipv4().describe('One operator-configured IPv4 address'),
    },
    { readOnlyHint: true, destructiveHint: false, openWorldHint: true },
    async ({ profile, target }, extra) => {
      const now = performance.now();
      while (started.length && now - started[0] >= WINDOW_MS) started.shift();
      if (started.length >= MAX_REQUESTS) {
        const error = new Error('ICMP health check rate limit reached. Wait before checking again.');
        await pipeline.auditFailure(pipeline.makeCtx(extra, profile), profile, {
          command: icmpHealthCommand(target),
        }, 'read-only', error);
        return { ...textResult(error.message), isError: true };
      }
      started.push(now);
      return pipeline.runAudited(icmpHealthCommand(target), {
        profile, extra, toolName: 'check-icmp-health', failureClass: 'read-only',
        enforceClass: 'read-only', resource: { icmpHealthTarget: target },
      }, pipeline.execAndReport({ timeoutMs: 3500, maxOutputBytes: 2048 }));
    },
  );
}
