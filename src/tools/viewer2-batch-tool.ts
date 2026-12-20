import { limitUtf8 } from '../ssh/output-buffer.js';
import { addAbortListener } from 'node:events';
import { z } from 'zod';
import { PolicyRefusedError, type ToolDeps, type Pipeline } from './pipeline.js';
import { failureStatus, exitStatus } from './command-status.js';
import { redactText } from '../guard/redactor.js';
import { TOOL_DESCRIPTIONS as D } from './descriptions.js';

const MAX_ITEM_OUTPUT = 4096;
const MAX_ITEM_TIMEOUT_MS = 5000;
const MAX_BATCH_TIME_MS = 45000;
const MAX_ACTIVE_BATCHES = 4;
const activeBatches = new WeakMap<ToolDeps['registry'], number>();

type BatchItem = {
  index: number;
  status: 'completed' | 'refused' | 'failed' | 'cancelled';
  code?: string;
  recovery?: string;
  exitCode?: number | null;
  signal?: string;
  durationMs?: number;
  stdout?: string;
  stderr?: string;
  message?: string;
};

function boundedOutput(output: string, literalSecrets: string[], maxBytes = MAX_ITEM_OUTPUT): string {
  const clean = redactText(output, { entropyScan: true, literalSecrets });
  return limitUtf8(clean, maxBytes, '\n[output truncated]');
}

/** Each entry is an independent request to the audited read-only execution pipeline. */
export function registerReadCommandsBatch(
  { server, registry }: ToolDeps,
  { runAudited, auditFailure, makeCtx }: Pipeline,
) {
  server.tool(
    'read-commands-batch',
    D['read-commands-batch'],
    {
      commands: z.array(
        z.array(z.string().min(1).max(256)).min(1).max(24),
      ).min(1).max(16).describe('One command per literal argv array. Use unquoted words with no shell syntax.'),
      profile: z.string().optional().describe('Existing SSH profile. Every entry must qualify as read-only.'),
    },
    { readOnlyHint: true, destructiveHint: false, openWorldHint: true },
    async ({ commands, profile }, extra) => {
      const controller = new AbortController();
      const signal = controller.signal;
      const timer = setTimeout(() => controller.abort(new Error('Batch deadline reached')), MAX_BATCH_TIME_MS);
      timer.unref();
      const parent = addAbortListener(extra.signal, () => controller.abort(extra.signal.reason));
      if (extra.signal.aborted) controller.abort(extra.signal.reason);
      const active = activeBatches.get(registry) ?? 0;
      const overloaded = active >= MAX_ACTIVE_BATCHES;
      if (!overloaded) activeBatches.set(registry, active + 1);
      try {
        const batchContext = { requestId: extra.requestId, signal };
        const items: BatchItem[] = [];
        for (const [index, argv] of commands.entries()) {
          const invalid = !/^[A-Za-z0-9_./-]+$/.test(argv[0])
            || argv.some((word) => /[^A-Za-z0-9_.:@/+=,-]/.test(word) || word.startsWith('@'));
          const command = invalid ? '(rejected: invalid batch argv)' : argv.join(' ');
          if (invalid || signal.aborted || overloaded) {
            const message = invalid ? 'Use literal argv words without shell syntax or whitespace.'
              : overloaded ? 'Batch concurrency limit reached. Wait for in-flight batches to finish.'
              : 'Batch deadline or cancellation reached before this entry ran.';
            await auditFailure(
              makeCtx(extra, profile), profile ?? '(default)', { command }, 'read-only', new Error(message),
            );
            items.push({
              index, status: invalid || overloaded ? 'refused' : 'cancelled',
              code: invalid ? 'invalid-arguments' : overloaded ? 'batch-capacity' : 'cancelled', message,
            });
            continue;
          }
          try {
            let item: BatchItem | undefined;
            await runAudited(command, {
              toolName: 'read-commands-batch', failureClass: 'read-only',
              enforceClass: 'read-only', profile, extra: batchContext,
            }, async (rt) => {
              const audited = await rt.conn.exec(rt.command, {
                timeoutMs: Math.min(rt.conn.profile.timeout, MAX_ITEM_TIMEOUT_MS),
                maxOutputBytes: MAX_ITEM_OUTPUT,
                abortSignal: signal,
              });
              const sudoPassword = rt.conn.getSudoPassword?.();
              const secrets = sudoPassword ? [sudoPassword] : [];
              const maxBytes = Math.min(MAX_ITEM_OUTPUT, rt.conn.profile.maxOutputBytes);
              item = {
                index, status: 'completed', ...exitStatus(audited, rt.command, true),
                stdout: boundedOutput(audited.stdout, secrets, maxBytes),
                stderr: boundedOutput(audited.stderr, secrets, maxBytes),
              };
              return { audited, output: { content: [] } };
            });
            if (item) items.push(item);
          } catch (error) {
            const message = boundedOutput(error instanceof Error ? error.message : String(error), [], 500);
            const status = signal.aborted ? 'cancelled' : error instanceof PolicyRefusedError ? 'refused' : 'failed';
            items.push({
              index, status, message,
              ...failureStatus(error, error instanceof PolicyRefusedError ? error.evaluation : undefined),
            });
          }
        }
        const text = items.map((item) => {
          const heading = `[${item.index + 1}]`;
          if (item.status !== 'completed') return `${heading} ${item.message}`;
          const output = [item.stdout, item.stderr && `[stderr]\n${item.stderr}`].filter(Boolean).join('\n\n');
          return `${heading} [exit ${item.exitCode ?? 'unknown'}]` + (output ? '\n' + output : '');
        }).join('\n\n');
        return {
          content: [{ type: 'text' as const, text }],
          structuredContent: { items },
          isError: items.some((item) => item.status !== 'completed' || (item.code !== 'ok' && item.code !== 'expected-nonzero')),
        };
      } finally {
        if (!overloaded) activeBatches.set(registry, (activeBatches.get(registry) ?? 1) - 1);
        clearTimeout(timer);
        parent[Symbol.dispose]();
      }
    },
  );
}
