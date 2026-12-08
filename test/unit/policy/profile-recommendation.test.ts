import { describe, expect, it } from 'vitest';
import { makeProfile } from '../../fixtures/profile.js';
import { DEFAULT_RULES, mergePolicyRules, PolicyEngine } from '../../../src/policy/engine.js';
import { recommendCommandProfile } from '../../../src/policy/profile-recommendation.js';

const policy = new PolicyEngine(mergePolicyRules(DEFAULT_RULES, {
  roleBindings: { 'privileged-admin': { prod: ['read-only', 'safe', 'destructive', 'privileged'] } },
  denylist: ['^uname -m$'],
}));
const admin = makeProfile({ name: 'admin', group: 'prod', user: 'service', role: 'admin', approvalPolicy: 'auto' });
const viewer = { ...admin, name: 'viewer', role: 'viewer', readOnly: true };
const privileged = { ...admin, name: 'elevated', role: 'privileged-admin' };

describe('command profile recommendation', () => {
  it('prefers a permitted Viewer and advises Admin for an ordinary modification', () => {
    expect(recommendCommandProfile(policy, privileged, [privileged, admin, viewer], 'uname -s'))
      .toMatchObject({ status: 'candidate', profile: 'viewer', tool: 'read-command' });
    expect(recommendCommandProfile(policy, privileged, [viewer, privileged, admin], 'mkdir reports'))
      .toMatchObject({ status: 'candidate', profile: 'admin', tool: 'run-command' });
  });

  it.each([{ user: 'another' }, { host: 'different.example' }, { port: 2222 },
    { via: 'other-route' }, { workdir: '/somewhere-else' }, { trustedHostKey: 'other-key' },
    { tty: true }, { group: 'staging' }])('keeps the configured context when %j differs', (different) => {
    expect(recommendCommandProfile(policy, admin, [{ ...viewer, ...different }, admin], 'uname -s'))
      .toMatchObject({ profile: 'admin' });
  });

  it('stays under the selected role ceiling and excludes root-backed Admin', () => {
    expect(recommendCommandProfile(policy, viewer, [viewer, admin], 'mkdir reports'))
      .toMatchObject({ status: 'no-candidate' });
    const rootReference = { ...privileged, user: 'root' };
    expect(recommendCommandProfile(policy, rootReference, [{ ...admin, user: 'root' }], 'mkdir reports'))
      .toMatchObject({ status: 'no-candidate' });
  });

  it('preserves deny rules and does not offer a substitute for a local approval', () => {
    expect(recommendCommandProfile(policy, privileged, [viewer, admin], 'uname -m'))
      .toEqual({ status: 'no-candidate', reason: 'reference-denied' });
    expect(recommendCommandProfile(policy, { ...admin, approvalPolicy: 'ask-all' }, [viewer], 'uname -s'))
      .toMatchObject({ status: 'no-candidate' });
    expect(recommendCommandProfile(policy, admin, [{ ...viewer, approvalPolicy: 'ask-all' }, admin], 'uname -s'))
      .toMatchObject({ profile: 'viewer', approvalRequiredByLocalPolicy: true });
    expect(recommendCommandProfile(policy, privileged, [viewer, admin], 'sudo id'))
      .toMatchObject({ status: 'no-candidate' });
  });
});
