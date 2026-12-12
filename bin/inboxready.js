#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { inspect } from '../src/index.js';
import { formatReport } from '../src/report.js';

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

const HELP = `
inboxready — check if a domain is ready to send cold email

Usage
  npx inboxready <domain> [options]

Examples
  npx inboxready example.com
  npx inboxready example.com --selector s1,s2
  npx inboxready example.com --json > report.json

Options
  -s, --selector <a,b>   DKIM selector(s) to check (otherwise common ones are guessed)
      --ip <a,b>         Sending IP(s) to check against IP blocklists
      --dns <a,b>        DNS server(s) to use, e.g. 1.1.1.1
      --no-blacklist     Skip blocklist checks
  -v, --verbose          Show raw DNS records
      --json             Print JSON instead of a report
      --no-color         Disable colours
  -h, --help             Show this help
      --version          Show version

Exit code is 1 if any check fails, so you can use it in CI.
`;

function list(value) {
  return String(value || '').split(',').map((s) => s.trim()).filter(Boolean);
}

export function parseArgs(argv) {
  const opts = { domains: [], selectors: [], ips: [], dns: [], blacklists: true, json: false, verbose: false, color: undefined };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const [flag, inline] = arg.startsWith('--') && arg.includes('=') ? [arg.slice(0, arg.indexOf('=')), arg.slice(arg.indexOf('=') + 1)] : [arg, undefined];
    const next = () => {
      if (inline !== undefined) return inline;
      i += 1;
      if (argv[i] === undefined) throw new Error(`${flag} needs a value`);
      return argv[i];
    };
    switch (flag) {
      case '-h': case '--help': opts.help = true; break;
      case '--version': opts.version = true; break;
      case '-s': case '--selector': case '--selectors': opts.selectors.push(...list(next())); break;
      case '--ip': case '--ips': opts.ips.push(...list(next())); break;
      case '--dns': opts.dns.push(...list(next())); break;
      case '--no-blacklist': case '--no-blacklists': opts.blacklists = false; break;
      case '-v': case '--verbose': opts.verbose = true; break;
      case '--json': opts.json = true; break;
      case '--no-color': opts.color = false; break;
      case '--color': opts.color = true; break;
      default:
        if (flag.startsWith('-')) throw new Error(`Unknown option ${flag}. Run inboxready --help`);
        opts.domains.push(arg);
    }
  }
  return opts;
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(err.message);
    return 2;
  }
  if (opts.version) { console.log(pkg.version); return 0; }
  if (opts.help || opts.domains.length === 0) { console.log(HELP); return opts.help ? 0 : 2; }

  const color = opts.color ?? (process.stdout.isTTY && !process.env.NO_COLOR);
  let failed = false;
  const reports = [];

  for (const domain of opts.domains) {
    try {
      const report = await inspect(domain, {
        selectors: opts.selectors,
        ips: opts.ips,
        dns: opts.dns,
        blacklists: opts.blacklists,
      });
      if (report.checks.some((c) => c.status === 'fail')) failed = true;
      if (opts.json) reports.push(report);
      else console.log(formatReport(report, { color, verbose: opts.verbose }));
    } catch (err) {
      console.error(err.message);
      return 2;
    }
  }

  if (opts.json) console.log(JSON.stringify(reports.length === 1 ? reports[0] : reports, null, 2));
  return failed ? 1 : 0;
}

main().then((code) => { process.exitCode = code; });
