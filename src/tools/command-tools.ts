import { z } from 'zod';
import { redactText } from '../guard/redactor.js';
import { failureStatus, exitStatus } from './command-status.js';
import { shellSingleQuote } from '../guard/sanitizer.js';
import { TOOL_DESCRIPTIONS as D } from './descriptions.js';
import { commandOutput, textResult, type ToolResult } from './results.js';
import { PolicyRefusedError, type ToolDeps, type Pipeline } from './pipeline.js';
import type { CommandResult } from '../types.js';
import { recommendCommandProfile } from '../policy/profile-recommendation.js';

async function reportCommandFailure(call: () => Promise<ToolResult>) {
  try {
    return await call();
  } catch (error) {
    const status = failureStatus(error, error instanceof PolicyRefusedError ? error.evaluation : undefined);
    const message = redactText(error instanceof Error ? error.message : String(error), { entropyScan: true });
    return { ...textResult(message + '\n' + status.recovery), structuredContent: status, isError: true };
  }
}

/** Tools that run a command on the remote host. */
export function registerCommandTools(
  { server, registry, policy }: ToolDeps,
  pipeline: Pipeline,
  restrictedViewer = false,
) {
  const { runAudited, execAndReport, defaultProfileName } = pipeline;

  if (!restrictedViewer) server.tool(
    'recommend-command-profile',
    D['recommend-command-profile'],
    {
      command: z.string().describe('Proposed command without a sudo wrapper'),
      profile: z.string().min(1).describe('Existing reference profile for the intended host and SSH account'),
    },
    { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
    async ({ command, profile }) => {
      const reference = registry.getProfile(profile);
      const recommendation = recommendCommandProfile(policy, reference, registry.listAllProfiles(), command);
      const message = recommendation.status === 'candidate'
        ? `Local policy candidate: use ${recommendation.tool} with profile ${JSON.stringify(recommendation.profile)}. `
          + (recommendation.approvalRequiredByLocalPolicy ? 'Local approval required. ' : '')
          + 'Only an explicit execution request checks host permissions, approvals and external policy.'
        : 'No eligible Viewer or Admin profile was found within the selected scope. '
          + 'Check the requested operation and profile. Do not retry or elevate automatically.';
      return {
        ...textResult(message),
        structuredContent: recommendation,
      };
    },
  );

  // ─── read-command ──────────────────────────────────────────────────────
  server.tool(
    'read-command',
    D["read-command"],
    {
      command: z.string().describe('Read-only shell command (must be in the allowlist)'),
      profile: z.string().optional().describe('Profile name'),
    },
    { readOnlyHint: true, destructiveHint: false, openWorldHint: true },
    async ({ command, profile }, extra) => {
      return reportCommandFailure(() => runAudited(
        command,
        { toolName: 'read-command', failureClass: 'read-only', enforceClass: 'read-only', profile, extra },
        execAndReport({ readOnly: true }),
      ));
    },
  );

  if (restrictedViewer) return;

  // ─── run-command ───────────────────────────────────────────────────────
  server.tool(
    'run-command',
    D["run-command"],
    {
      command: z.string().describe('Shell command to execute'),
      profile: z.string().optional().describe('Profile name'),
      session: z.string().optional().describe('Run in an existing interactive session (stateful)'),
      tty: z.boolean().optional().describe('Allocate a pseudo-terminal'),
    },
    { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
    async ({ command, profile, session, tty }, extra) => {
      return reportCommandFailure(() => runAudited(
        command,
        { toolName: 'run-command', failureClass: 'safe', profile, session, extra },
        async (rt) => {
          // A session run keeps the caller's shell state; a plain exec does not.
          let audited: CommandResult;
          if (session) {
            const sess = rt.conn.getSession(session);
            if (!sess) throw new Error(`Session "${session}" not found`);
            audited = await sess.run(rt.command, undefined, rt.abortSignal);
          } else {
            audited = await rt.conn.exec(rt.command, {
              tty, onProgress: rt.onProgress, abortSignal: rt.abortSignal,
            });
          }
          return { audited, output: {
            ...commandOutput(audited),
            structuredContent: exitStatus(audited, rt.command, false),
          } };
        },
      ));
    },
  );

  // ─── privileged-command ────────────────────────────────────────────────
  server.tool(
    'privileged-command',
    D["privileged-command"],
    {
      command: z.string().describe('Command to execute with sudo'),
      profile: z.string().optional().describe('Profile name'),
    },
    { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
    async ({ command, profile }, extra) => {
      return reportCommandFailure(() => runAudited(
        command,
        {
          toolName: 'privileged-command',
          failureClass: 'privileged',
          profile,
          extra,
          // Evaluate the bare command too: the sudo wrapper would otherwise
          // hide a forbidden command inside a quoted `sh -c` argument.
          preCheck: (cleanCmd) => {
            // Resolved here rather than before `runAudited`: `defaultProfileName` reaches
            // `registry.getProfile()`, which refuses on an unconfigured server, and outside
            // the pipeline's try that refusal escaped without an audit record. `preCheck`
            // runs inside it.
            const rawEval = policy.evaluate(
              cleanCmd,
              registry.getProfile(defaultProfileName(profile)),
            );
            if (rawEval.decision === 'deny') {
              throw new PolicyRefusedError(
                `POLICY_DENIED: ${rawEval.reason || 'Command not allowed'}`,
                rawEval,
              );
            }
          },
          // `sudo -S` reads stdin only when it actually needs a password. Under
          // NOPASSWD — or any policy that skips the prompt — the password line
          // written for it stays in the pipe, and sudo exec's this `sh -c` with
          // that same stdin, so a stdin-reading command could hand the password
          // straight back (GHSA-9m75-x2ch-j4jr). Re-pointing fd 0 at /dev/null
          // before the command runs means sudo still gets its password from the
          // channel when it does prompt, and the command can never see it.
          // stdin carries nothing else the command could want: the password
          // line was the only thing ever written.
          wrap: (cleanCmd) => `sudo -p "" -S sh -c ${shellSingleQuote(`exec 0</dev/null; ${cleanCmd}`)}`,
        },
        (rt) => {
          const sudoPassword = rt.conn.getSudoPassword();
          return execAndReport({ stdin: sudoPassword ? sudoPassword + '\n' : undefined })(rt);
        },
      ));
    },
  );

  // ─── signal-process ────────────────────────────────────────────────────
  server.tool(
    'signal-process',
    D["signal-process"],
    {
      pid: z.number().int().min(1).describe('Process ID to signal (positive integer)'),
      signal: z.enum(['INT', 'TERM', 'KILL']).default('TERM').describe('Signal to send'),
      profile: z.string().optional().describe('Profile name'),
    },
    { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
    async ({ pid, signal, profile }, extra) => {
      return runAudited(
        `kill -${signal} ${pid}`,
        { toolName: 'signal-process', failureClass: 'destructive', profile, extra, synthetic: true },
        async (rt) => {
          const { audited, output } = await execAndReport()(rt);
          // `kill` is silent on success — confirm what was sent rather than
          // returning an empty result.
          const silentSuccess = !output.isError && !audited.stdout.trim() && !audited.stderr.trim();
          return {
            audited,
            output: silentSuccess ? textResult(`Signal ${signal} sent to PID ${pid}`) : output,
          };
        },
      );
    },
  );
}
