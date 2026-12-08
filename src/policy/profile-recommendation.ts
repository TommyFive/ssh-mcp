import { sanitizeCommand } from '../guard/sanitizer.js';
import type { Profile } from '../types.js';
import { type PolicyEngine, resolveProfileGroup } from './engine.js';

const LEVELS = ['viewer', 'admin', 'privileged'] as const;
type Level = typeof LEVELS[number];

function levelOf(profile: Profile): Level | undefined {
  if (profile.role === 'privileged-admin') return 'privileged';
  return LEVELS.find((level) => level === profile.role);
}

/** Exact configured endpoint and execution context. Avoid alias inference or credential resolution. */
export function sameCommandContext(candidate: Profile, reference: Profile): boolean {
  return candidate.host === reference.host && candidate.port === reference.port
    && candidate.user === reference.user && candidate.via === reference.via
    && candidate.trustedHostKey === reference.trustedHostKey
    && candidate.workdir === reference.workdir && candidate.tty === reference.tty
    && resolveProfileGroup(candidate) === resolveProfileGroup(reference);
}

export type ProfileRecommendation = {
  status: 'candidate';
  profile: string;
  level: 'viewer' | 'admin';
  tool: 'read-command' | 'run-command';
  approvalRequiredByLocalPolicy: boolean;
} | {
  status: 'no-candidate';
  reason: 'unsupported-role' | 'reference-denied' | 'no-lower-impact-option';
};

/** Offline advice for a new non-elevated command. Execution always rechecks the full policy. */
export function recommendCommandProfile(
  policy: PolicyEngine,
  reference: Profile,
  profiles: readonly Profile[],
  command: string,
): ProfileRecommendation {
  const clean = sanitizeCommand(command, reference.maxChars);
  const ceiling = levelOf(reference);
  if (!ceiling) return { status: 'no-candidate', reason: 'unsupported-role' };
  const referenceEval = policy.evaluate(clean, reference);
  if (referenceEval.decision === 'deny' && referenceEval.ruleId !== 'role-binding') {
    return { status: 'no-candidate', reason: 'reference-denied' };
  }
  for (const level of ['viewer', 'admin'] as const) {
    if (LEVELS.indexOf(level) > LEVELS.indexOf(ceiling)) break;
    const eligible = profiles.filter((profile) => levelOf(profile) === level
      && sameCommandContext(profile, reference) && clean.length <= profile.maxChars
      && (level !== 'admin' || profile.user.toLowerCase() !== 'root'));
    // Prefer the reference when both choices have the same role and context.
    eligible.sort((a, b) => Number(b === reference) - Number(a === reference));
    for (const profile of eligible) {
      const result = policy.evaluate(clean, profile);
      if (result.decision === 'deny' || result.commandClass === 'privileged') continue;
      if (level === 'viewer' && result.commandClass !== 'read-only') continue;
      if (referenceEval.decision === 'require-approval' && result.decision !== 'require-approval') continue;
      return {
        status: 'candidate',
        profile: profile.name,
        level,
        tool: result.commandClass === 'read-only' ? 'read-command' : 'run-command',
        approvalRequiredByLocalPolicy: result.decision === 'require-approval',
      };
    }
  }
  return { status: 'no-candidate', reason: 'no-lower-impact-option' };
}
