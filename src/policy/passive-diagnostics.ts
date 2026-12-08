import type { Profile } from '../types.js';

const interfaceName = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$/;
const packageName = /^[A-Za-z0-9][A-Za-z0-9_.+-]{0,99}$/;
const plainPattern = /^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$/;
const hardwareNodes = new Set(['AppleSmartBattery', 'AppleSMC', 'IODisplayWrangler', 'IOPMrootDomain']);

function ssArguments(args: string[]): boolean {
  if (args.length !== 1 || !/^-[alnptu]{2,6}$/.test(args[0])) return false;
  const flags = new Set(args[0].slice(1));
  return flags.size === args[0].length - 1 && flags.has('n')
    && (flags.has('t') || flags.has('u')) && !(flags.has('a') && flags.has('l'));
}

function unitListArguments(args: string[]): boolean {
  if (args[0] !== 'list-units') return false;
  const flags = args.slice(1);
  return flags.includes('--no-pager') && new Set(flags).size === flags.length
    && flags.filter((flag) => flag.startsWith('--type=')).length <= 1
    && flags.every((flag) => flag === '--no-pager' || flag === '--plain' || flag === '--all'
      || /^--type=(?:service|socket|timer)$/.test(flag));
}

function macArguments(binary: string, args: string[]): boolean {
  switch (binary) {
    case 'pmset':
      return args.length === 2 && args[0] === '-g' && args[1] === 'powerstate';
    case 'ioreg':
      return args.length === 5 && args[0] === '-n' && hardwareNodes.has(args[1])
        && args[2] === '-r' && args[3] === '-d' && /^[1-3]$/.test(args[4]);
    case 'pgrep':
      return args.length === 2 && (args[0] === '-f' || args[0] === '-x') && plainPattern.test(args[1]);
    case 'lsof': {
      if (args.length !== 2 || args[0] !== '-nP') return false;
      const port = /^-i(?:TCP|UDP):([1-9][0-9]{0,4})$/.exec(args[1]);
      return port !== null && Number(port[1]) <= 65535;
    }
    case 'sharing':
      return args.length === 1 && args[0] === '-l';
    case 'ipconfig':
      return args.length === 2 && args[0] === 'getifaddr' && interfaceName.test(args[1]);
    case 'smbutil':
      return args.length === 2 && args[0] === 'statshares' && args[1] === '-a';
    case '/usr/libexec/ApplicationFirewall/socketfilterfw':
      return args.length === 1 && args[0] === '--getglobalstate';
    case '/Applications/Tailscale.app/Contents/MacOS/Tailscale':
      return args.length === 2 && args[0] === 'serve' && args[1] === 'status';
    default:
      return false;
  }
}

/** Plain argv only. A matching existing diagnostic pack remains mandatory. */
export function isPassiveDiagnostic(command: string, profile: Profile): boolean {
  if (command.length > 256 || /[^A-Za-z0-9_.:/+=, -]/.test(command) || command.startsWith(' ') || command.endsWith(' ')) return false;
  const [binary, ...args] = command.split(/ +/);
  const packs = profile.viewer2Packs ?? [];
  const extensions = profile.readOnlyExtensions ?? [];
  const mac = packs.includes('macos') || extensions.includes('macos-system-diagnostics');
  const linux = packs.includes('linux') || extensions.includes('linux-system-diagnostics');
  const openwrt = packs.includes('openwrt') || extensions.includes('openwrt-diagnostics');
  const network = linux || openwrt || extensions.includes('linux-network-diagnostics');

  if (mac && macArguments(binary, args)) return true;
  switch (binary) {
    case 'ss':
      return network && ssArguments(args);
    case 'ip':
      return network && (args.length === 2 || args.length === 3)
        && args[0] === 'link' && args[1] === 'show' && (args.length === 2 || interfaceName.test(args[2]));
    case 'systemctl':
      return (linux || extensions.includes('linux-service-diagnostics')) && unitListArguments(args);
    case 'lscpu':
      return linux && args.length === 0;
    case 'date':
      return openwrt && args.length === 0;
    case 'logread':
      return openwrt && args.length === 2 && args[0] === '-e' && plainPattern.test(args[1]);
    case 'iw':
      return openwrt && args.length === 3 && args[0] === 'dev' && interfaceName.test(args[1]) && args[2] === 'link';
    case 'opkg':
      return openwrt && args.length === 2 && args[0] === 'whatdepends' && packageName.test(args[1]);
    case 'apk':
      return openwrt && args.length === 1 && args[0] === '--version';
    case 'zcat':
      return openwrt && args.length === 1 && args[0] === '/proc/config.gz';
    default:
      return false;
  }
}
