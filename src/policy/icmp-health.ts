import { BlockList, isIP } from 'node:net';
import type { Profile } from '../types.js';

const blocked = new BlockList();
for (const [prefix, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10],
  ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12],
  ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 3],
] as const) {
  blocked.addSubnet(prefix, bits);
}
blocked.addAddress('168.63.129.16'); // Azure platform virtual address.

export function permitsIcmpHealthProbe(profile: Profile, target: string): boolean {
  return isIP(target) === 4 && !blocked.check(target)
    && (profile.viewer2Packs ?? []).includes('icmp')
    && (profile.viewer2ProbeTargets ?? []).includes(target);
}

export function icmpHealthCommand(target: string): string {
  return `ping -n -c 1 ${target}`;
}
