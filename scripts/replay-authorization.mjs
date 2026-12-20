#!/usr/bin/env node
import { createReadStream } from 'node:fs';
import { writeFile } from 'node:fs/promises';
import { createInterface } from 'node:readline';
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { fileURLToPath } from 'node:url';

const [auditFile, configFile, baselineBuild, detailsFile] = process.argv.slice(2);
if (!auditFile || !configFile || !baselineBuild) {
  console.error('Usage: node scripts/replay-authorization.mjs AUDIT_JSONL CONFIG_TOML BASELINE_BUILD [NEW_PRIVATE_DETAILS_JSONL]');
  process.exit(2);
}

const candidateBuild = fileURLToPath(new URL('../build', import.meta.url));

// Optional half-open interval. Match the UTC timestamp format emitted by the audit store.
function utc(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/.test(value)) return NaN;
  const time = Date.parse(value);
  const canonical = value.includes('.') ? value : value.slice(0, -1) + '.000Z';
  if (!Number.isFinite(time) || new Date(time).toISOString() !== canonical) return NaN;
  return time;
}
const from = process.env.REPLAY_FROM_UTC;
const until = process.env.REPLAY_UNTIL_UTC;
const start = from === undefined ? -Infinity : utc(from);
const end = until === undefined ? Infinity : utc(until);
const filtered = from !== undefined || until !== undefined;
if (!(start < end)) {
  console.error('Expected increasing UTC bounds REPLAY_FROM_UTC and REPLAY_UNTIL_UTC.');
  process.exit(2);
}

async function openPolicy(build) {
  const load = (file) => import(pathToFileURL(join(resolve(build), file)).href);
  const { loadConfigWithDigest } = await load('config/loader.js');
  const { PolicyEngine, resolvePolicyRules, resolveProfileGroup } = await load('policy/engine.js');
  const { sanitizeCommand, shellSingleQuote } = await load('guard/sanitizer.js');
  const { config } = await loadConfigWithDigest(configFile);
  const policy = new PolicyEngine(resolvePolicyRules(config.profiles, config.policy));
  const evaluations = new Map();
  return {
    policy,
    profiles: config.profiles,
    group: resolveProfileGroup,
    evaluate(command, profile) {
      const key = JSON.stringify([command, profile.name]);
      if (evaluations.has(key)) return evaluations.get(key);
      let decision;
      try {
        decision = policy.evaluate(sanitizeCommand(command, profile.maxChars), profile);
      } catch {
        decision = { decision: 'deny', ruleId: 'input-rejected' };
      }
      if (evaluations.size >= 4096) evaluations.clear();
      evaluations.set(key, decision);
      return decision;
    },
    plain(command) {
      // Only remove the exact server-generated wrapper after a round trip.
      const prefix = 'sudo -p "" -S sh -c ';
      const prelude = 'exec 0</dev/null; ';
      if (!command.startsWith(prefix)) return command;
      const encoded = command.slice(prefix.length);
      const decoded = encoded.slice(1, -1).replaceAll("'\\''", "'");
      return decoded.startsWith(prelude) && shellSingleQuote(decoded) === encoded
        ? decoded.slice(prelude.length) : command;
    },
  };
}

function level(profile) {
  if (profile.role === 'privileged' || profile.role === 'privileged-admin') return 'privileged';
  if (profile.role === 'viewer' || profile.role === 'admin') return profile.role;
  return 'unknown';
}

function options(runtime, source, command, ceiling, strict) {
  return runtime.profiles.flatMap((p) => {
    const role = level(p);
    if (!ceiling.includes(role) || p.host !== source.host || p.user !== source.user || p.port !== source.port) return [];
    if (strict && (p.via !== source.via || p.workdir !== source.workdir
        || p.tty !== source.tty || p.trustedHostKey !== source.trustedHostKey
        || runtime.group(p) !== runtime.group(source) || (role === 'admin' && p.user.toLowerCase() === 'root'))) return [];
    const result = runtime.evaluate(command, p);
    if (role === 'viewer' && result.commandClass !== 'read-only') return [];
    if (role === 'admin' && result.commandClass === 'privileged') return [];
    if (result.decision === 'deny') return [];
    return [{ role, decision: result.decision }];
  });
}

function increment(counts, key) {
  counts[key] = (counts[key] ?? 0) + 1;
}

const [base, proposed] = await Promise.all([openPolicy(baselineBuild), openPolicy(candidateBuild)]);
const profileByName = new Map(base.profiles.map((profile) => [profile.name, profile]));
const candidateProfileByName = new Map(proposed.profiles.map((profile) => [profile.name, profile]));
const { recommendCommandProfile, sameCommandContext } =
  await import(pathToFileURL(join(candidateBuild, 'policy/profile-recommendation.js')).href);

function roleTotals() {
  return { allowed: 0, excluded: {}, comparable: 0, eligible: {}, needsApproval: {}, noLowerRole: 0 };
}

// Use the actual candidate planner. The broader legacy counters below include denials
// and consider profiles independently, so they cannot serve as eligible fractions.
function measure(summary, source, plain, ceiling) {
  let advice;
  try {
    advice = recommendCommandProfile(proposed.policy, source, proposed.profiles, plain);
  } catch {
    increment(summary.excluded, 'planner-error');
    return;
  }
  summary.comparable++;
  if (advice.status !== 'candidate' || !ceiling.includes(advice.level)) {
    summary.noLowerRole++;
    return;
  }
  increment(advice.approvalRequiredByLocalPolicy ? summary.needsApproval : summary.eligible, advice.level);
}

const counts = {
  window: { from: from ?? null, until: until ?? null, outside: 0, undated: 0 },
  allowedByRole: { viewer: roleTotals(), admin: roleTotals(), privileged: roleTotals(), unknown: roleTotals() },
  rows: 0, roles: {}, profileCounts: {}, rootViewers: 0, autoApproval: {}, unreplayable: {},
  localPolicyTransitions: {}, localClassTransitions: {}, mandatoryDenialsPreserved: 0,
  mandatoryDenialsChanged: 0, lowerRoleSameIdentity: {}, strictLowerRole: {},
  originallyAllowedNowDenied: 0, originallyDeniedNowAllowed: 0,
};
for (const profile of base.profiles) {
  const role = level(profile);
  increment(counts.profileCounts, role);
  if (role === 'viewer' && profile.user.toLowerCase() === 'root') counts.rootViewers++;
  if (profile.approvalPolicy === 'auto') increment(counts.autoApproval, role);
}
const details = [];
const lines = createInterface({ input: createReadStream(auditFile), crlfDelay: Infinity });
let lineNumber = 0;
for await (const line of lines) {
  lineNumber++;
  let entry;
  try { entry = JSON.parse(line); } catch {
    if (filtered) counts.window.undated++;
    else { counts.rows++; increment(counts.unreplayable, 'invalid-json'); }
    continue;
  }
  if (filtered) {
    const at = utc(entry?.timestamp);
    if (!Number.isFinite(at)) { counts.window.undated++; continue; }
    if (at < start || at >= end) { counts.window.outside++; continue; }
  }
  counts.rows++;
  const profile = profileByName.get(entry?.profile);
  const role = profile ? level(profile) : 'unknown';
  increment(counts.roles, role);
  const candidate = candidateProfileByName.get(entry?.profile);
  const summary = entry?.decision === 'allow' ? counts.allowedByRole[role] : undefined;
  if (summary) summary.allowed++;
  const command = entry?.command;
  let external;
  if (!profile || role === 'unknown' || entry?.user !== profile.user) external = 'profile-or-identity';
  else if (!candidate || level(candidate) !== role || !sameCommandContext(profile, candidate)) external = 'changed-profile';
  else if (typeof command !== 'string' || !command) external = 'missing-command';
  else if (/\[REDACTED[\]:]/i.test(command)) external = 'redacted';
  else if (/^(?:sftp|session):/.test(command)) external = 'synthetic-resource-or-session';
  else if (!['default', 'role-binding', 'approval-policy', 'denylist'].includes(entry.ruleId)) external = 'tool-context';
  if (external) {
    if (summary) increment(summary.excluded, external);
    increment(counts.unreplayable, external);
    if (detailsFile) details.push({ line: lineNumber, role, external });
    continue;
  }

  const before = base.evaluate(command, profile);
  const after = proposed.evaluate(command, candidateProfileByName.get(entry.profile));
  increment(counts.localPolicyTransitions, `${before.decision}->${after.decision}`);
  increment(counts.localClassTransitions, `${before.commandClass}->${after.commandClass}`);
  if (before.ruleId === 'denylist') {
    if (after.ruleId === 'denylist') counts.mandatoryDenialsPreserved++;
    else counts.mandatoryDenialsChanged++;
  }
  if (entry.decision === 'allow' && after.decision === 'deny') counts.originallyAllowedNowDenied++;
  if (entry.decision === 'deny' && after.decision === 'allow') counts.originallyDeniedNowAllowed++;

  const ceiling = role === 'privileged' ? ['viewer', 'admin'] : role === 'admin' ? ['viewer'] : [];
  const plain = base.plain(command);
  if (summary) {
    if (after.decision === 'deny') increment(summary.excluded, 'candidate-denied');
    else if (ceiling.length) measure(summary, candidate, plain, ceiling);
    else { summary.comparable++; summary.noLowerRole++; }
  }
  const lower = {};
  if (ceiling.length) {
    for (const [label, runtime] of [['baseline', base], ['candidate', proposed]]) {
      const source = runtime.profiles.find((p) => p.name === entry.profile);
      for (const strict of [false, true]) {
        const eligible = options(runtime, source, plain, ceiling, strict);
        const first = ceiling.find((candidate) => eligible.some((p) => p.role === candidate));
        if (!first) continue;
        const authorized = eligible.some((p) => p.role === first && p.decision === 'allow');
        const target = strict ? counts.strictLowerRole : counts.lowerRoleSameIdentity;
        increment(target, `${label}:${role}->${first}:${authorized ? 'allow' : 'approval'}`);
        lower[`${label}:${strict ? 'strict' : 'identity'}`] = first;
      }
    }
  }
  if (detailsFile) details.push({
    line: lineNumber, role, binary: entry.binary, before: before.decision, after: after.decision,
    beforeClass: before.commandClass, afterClass: after.commandClass, lower,
  });
}
if (detailsFile) {
  await writeFile(detailsFile, details.map((row) => JSON.stringify(row) + '\n').join(''), { flag: 'wx', mode: 0o600 });
}
console.log(JSON.stringify(counts, null, 2));
