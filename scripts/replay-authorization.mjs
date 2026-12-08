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

async function openPolicy(build) {
  const load = (file) => import(pathToFileURL(join(resolve(build), file)).href);
  const { loadConfigWithDigest } = await load('config/loader.js');
  const { PolicyEngine, resolvePolicyRules, resolveProfileGroup } = await load('policy/engine.js');
  const { sanitizeCommand, shellSingleQuote } = await load('guard/sanitizer.js');
  const { config } = await loadConfigWithDigest(configFile);
  const policy = new PolicyEngine(resolvePolicyRules(config.profiles, config.policy));
  const evaluations = new Map();
  return {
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
        || runtime.group(p) !== runtime.group(source) || (role === 'admin' && p.user === 'root'))) return [];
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
const counts = {
  rows: 0, roles: {}, profileCounts: {}, rootViewers: 0, autoApproval: {}, unreplayable: {},
  localPolicyTransitions: {}, localClassTransitions: {}, mandatoryDenialsPreserved: 0,
  mandatoryDenialsChanged: 0, lowerRoleSameIdentity: {}, strictLowerRole: {},
  originallyAllowedNowDenied: 0, originallyDeniedNowAllowed: 0,
};
for (const profile of base.profiles) {
  const role = level(profile);
  increment(counts.profileCounts, role);
  if (role === 'viewer' && profile.user === 'root') counts.rootViewers++;
  if (profile.approvalPolicy === 'auto') increment(counts.autoApproval, role);
}
const details = [];
const lines = createInterface({ input: createReadStream(auditFile), crlfDelay: Infinity });
for await (const line of lines) {
  counts.rows++;
  let entry;
  try { entry = JSON.parse(line); } catch { increment(counts.unreplayable, 'invalid-json'); continue; }
  const profile = profileByName.get(entry?.profile);
  const role = profile ? level(profile) : 'unknown';
  increment(counts.roles, role);
  const command = entry?.command;
  let external;
  if (!profile || role === 'unknown' || entry?.user !== profile.user) external = 'profile-or-identity';
  else if (typeof command !== 'string' || !command) external = 'missing-command';
  else if (/\[REDACTED[\]:]/i.test(command)) external = 'redacted';
  else if (/^(?:sftp|session):/.test(command)) external = 'synthetic-resource-or-session';
  else if (!['default', 'role-binding', 'approval-policy', 'denylist'].includes(entry.ruleId)) external = 'tool-context';
  if (external) {
    increment(counts.unreplayable, external);
    if (detailsFile) details.push({ line: counts.rows, role, external });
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
    line: counts.rows, role, binary: entry.binary, before: before.decision, after: after.decision,
    beforeClass: before.commandClass, afterClass: after.commandClass, lower,
  });
}
if (detailsFile) {
  await writeFile(detailsFile, details.map((row) => JSON.stringify(row) + '\n').join(''), { flag: 'wx', mode: 0o600 });
}
console.log(JSON.stringify(counts, null, 2));
