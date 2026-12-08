import { describe, expect, it } from 'vitest';
import { makeProfile } from '../../fixtures/profile.js';
import { DEFAULT_RULES, mergePolicyRules, PolicyEngine } from '../../../src/policy/engine.js';
import { isPassiveDiagnostic } from '../../../src/policy/passive-diagnostics.js';

const groups = {
  macos: [
    ['pmset -g powerstate', 'pmset -g powerstate extra'],
    ['ioreg -n IOPMrootDomain -r -d 2', 'ioreg -n IOPMrootDomain -r -d 4'],
    ['pgrep -f Example', 'pgrep -f -Example'],
    ['lsof -nP -iTCP:8443', 'lsof -nP -iTCP:65536'],
    ['sharing -l', 'sharing -l extra'],
    ['ipconfig getifaddr en0', 'ipconfig getifaddr -en0'],
    ['smbutil statshares -a', 'smbutil statshares -a extra'],
    ['/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate',
      'socketfilterfw --getglobalstate'],
    ['/Applications/Tailscale.app/Contents/MacOS/Tailscale serve status',
      '/Applications/Tailscale.app/Contents/MacOS/Tailscale serve status extra'],
  ],
  linux: [
    ['ss -lnup', 'ss -lup'],
    ['ip link show eth0', 'ip link show -eth0'],
    ['systemctl list-units --plain --type=service --all --no-pager',
      'systemctl list-units --no-pager --type=service --type=timer'],
    ['lscpu', 'lscpu --sysroot /tmp/test'],
  ],
  openwrt: [
    ['date', 'date -s 2030-01-01'],
    ['logread -e example-17', 'logread -e example.*'],
    ['iw dev wlan0 link', 'iw dev /tmp/wlan0 link'],
    ['opkg whatdepends test-package', 'opkg whatdepends --test-package'],
    ['apk --version', 'apk --version extra'],
    ['zcat /proc/config.gz', 'zcat /proc/../tmp/config.gz'],
  ],
} as const;

describe('opt-in passive grammars', () => {
  const policy = new PolicyEngine();
  for (const pack of ['macos', 'linux', 'openwrt'] as const) {
    const profile = makeProfile({ role: 'viewer', readOnly: true, viewer2Packs: [pack] });
    it.each(groups[pack].map(([allow, refuse]) => [allow, refuse]))(
      'checks %s and declines the unsupported form',
      (allow, refuse) => {
        expect(isPassiveDiagnostic(allow, profile)).toBe(true);
        expect(isPassiveDiagnostic(refuse, profile)).toBe(false);
        expect(isPassiveDiagnostic(allow, { ...profile, viewer2Packs: [] })).toBe(false);
        expect(policy.evaluate(allow, profile)).toMatchObject({ commandClass: 'read-only', decision: 'allow' });
      },
    );
  }
  it('refuses shell composition and keeps policy deny precedence', () => {
    const profile = makeProfile({ role: 'viewer', readOnly: true, viewer2Packs: ['macos'] });
    const deny = new PolicyEngine(mergePolicyRules(DEFAULT_RULES, { denylist: ['^sharing'] }));
    expect(deny.evaluate('sharing -l', profile)).toMatchObject({ ruleId: 'denylist', decision: 'deny' });
    expect(isPassiveDiagnostic('sharing -l | true', profile)).toBe(false);
    expect(isPassiveDiagnostic('sharing -l\ntrue', profile)).toBe(false);
  });
});
