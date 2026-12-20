import { ErrorCode, McpError } from '@modelcontextprotocol/sdk/types.js';
import type { CommandResult, PolicyEvaluation } from '../types.js';

export function exitStatus(result: CommandResult, command: string, readOnly: boolean) {
  const { exitCode, signal, durationMs, stderr } = result;
  let code = 'execution-failure';
  if (signal) code = 'process-terminated';
  else if (exitCode === 0) code = 'ok';
  else if (exitCode === 1 && readOnly && !stderr.trim()
    && /^(?:(?:grep|pgrep|test)(?: |$)|false$)/.test(command)) code = 'expected-nonzero';
  else if (exitCode === 127 && /(?:command not found|not found|not recognized)/i.test(stderr)) code = 'missing-program';
  else if (/(?:permission denied|operation not permitted|access is denied)/i.test(stderr)) code = 'os-permission';
  return { code, exitCode: exitCode ?? null, signal, durationMs };
}

const guidance = {
  'approval-denied': 'Wait for an explicit new approval before making a new request.',
  'approval-policy-denied': 'The configured profile forbids this operation. Review the applicable policy with its owner.',
  'approval-unavailable': 'Restore the configured approval path before requesting the operation again.',
  'mandatory-denial': 'Choose an operation permitted by the mandatory policy.',
  'role-binding': 'Check the role and host group for the selected profile before planning another operation.',
  'read-only-grammar': 'Use supported literal arguments. Submit independent reads as a batch and process their output client-side.',
  'external-policy': 'Check the independent policy service and its decision for this profile.',
  'config-reloaded': 'Review the current profile configuration before sending a fresh request.',
  'command-quota': 'Wait for the profile quota to reset.',
  'health-scope': 'Use a supported health check and an exact destination configured for that profile.',
  'multiline-command': 'Submit one command per request or use a batch of independent reads.',
  'command-length': 'Shorten the command within the selected profile limit.',
  'invalid-arguments': 'Correct the tool arguments and profile name.',
  'authentication': 'Check credentials and the SSH account configured for this profile.',
  'ssh-connectivity': 'Check the same SSH endpoint, host key and network path.',
  'tunnel-connectivity': 'Check the existing tunnel or bastion for the selected profile.',
  'execution-timeout': 'Check whether the operation reached the host before resubmitting it.',
  'session-terminated': 'Inspect the session state on the same profile.',
  'cancelled': 'Check whether the operation reached the host before resubmitting it.',
  'execution-failure': 'Inspect the error and the audit record for this request.',
} as const;

export function failureStatus(error: unknown, evaluation?: PolicyEvaluation) {
  const message = error instanceof Error ? error.message : String(error);
  let code: keyof typeof guidance = 'execution-failure';
  if (message.startsWith('APPROVAL_DENIED:')) code = 'approval-denied';
  else if (message.startsWith('APPROVAL_UNAVAILABLE:')) code = 'approval-unavailable';
  else if (evaluation?.ruleId === 'approval-policy') code = 'approval-policy-denied';
  else if (evaluation?.ruleId === 'denylist') code = 'mandatory-denial';
  else if (evaluation?.ruleId === 'role-binding') code = 'role-binding';
  else if (evaluation?.ruleId === 'tool-class') code = 'read-only-grammar';
  else if (evaluation?.ruleId === 'opa' || evaluation?.ruleId === 'opa-unavailable') code = 'external-policy';
  else if (evaluation?.ruleId === 'config-reloaded') code = 'config-reloaded';
  else if (evaluation?.ruleId === 'command-quota') code = 'command-quota';
  else if (evaluation?.ruleId === 'health-scope') code = 'health-scope';
  else if (error instanceof McpError && error.code === ErrorCode.InvalidParams) {
    code = message.includes('line break') ? 'multiline-command'
      : message.includes('too long') ? 'command-length' : 'invalid-arguments';
  } else if ((error instanceof Error && error.name === 'AbortError') || /^Command aborted/.test(message)) code = 'cancelled';
  else if (/^Command timed out|^Batch deadline/.test(message)) code = 'execution-timeout';
  else if (/authentication methods failed|authentication failure|permission denied \(publickey|no authentication methods/i.test(message)) code = 'authentication';
  else if (/^ProxyJump|^(?:Secure )?Tunnel (?:error|failed|closed)/i.test(message)) code = 'tunnel-connectivity';
  else if (/^SSH connection|^SSH host key/i.test(message)) code = 'ssh-connectivity';
  else if (/^Session .* (?:not found|closed|terminated|expired)|^Session (?:closed|terminated|expired)/i.test(message)) code = 'session-terminated';
  else if (/^Unknown profile|^No config file found/.test(message)) code = 'invalid-arguments';
  return { code, recovery: guidance[code], grammarCause: evaluation?.readOnlyRejection?.cause };
}
