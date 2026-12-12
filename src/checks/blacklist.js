import { lookupA, mapLimit } from '../dns.js';
import { buildResult } from '../result.js';

const ID = 'blacklist';
const TITLE = 'Blacklists';

export const DOMAIN_LISTS = [
  { zone: 'dbl.spamhaus.org', name: 'Spamhaus DBL', delist: 'https://check.spamhaus.org/' },
  { zone: 'multi.surbl.org', name: 'SURBL', delist: 'https://www.surbl.org/surbl-analysis' },
  { zone: 'multi.uribl.com', name: 'URIBL', delist: 'https://admin.uribl.com/' },
];

export const IP_LISTS = [
  { zone: 'zen.spamhaus.org', name: 'Spamhaus ZEN', delist: 'https://check.spamhaus.org/' },
  { zone: 'bl.spamcop.net', name: 'SpamCop', delist: 'https://www.spamcop.net/bl.shtml' },
  { zone: 'b.barracudacentral.org', name: 'Barracuda', delist: 'https://www.barracudacentral.org/rbl/removal-request' },
];

/**
 * Blocklists answer with 127.0.0.x when something is listed. Some answer with
 * special codes when they refuse the query (e.g. Spamhaus returns 127.255.255.x
 * to big public resolvers, URIBL returns 127.0.0.1) — that's "unknown", not "listed".
 */
export function interpret(addresses) {
  if (addresses.length === 0) return 'clean';
  if (addresses.every((a) => a.startsWith('127.255.255.') || a === '127.0.0.1')) return 'refused';
  return addresses.some((a) => a.startsWith('127.')) ? 'listed' : 'refused';
}

async function query(resolver, name) {
  try {
    return interpret(await lookupA(resolver, name));
  } catch {
    return 'refused';
  }
}

export function reverseIp(ip) {
  return ip.split('.').reverse().join('.');
}

export async function checkBlacklists(domain, resolver, { ips = [] } = {}) {
  const jobs = [
    ...DOMAIN_LISTS.map((list) => ({ ...list, target: domain, name_: `${domain}.${list.zone}` })),
    ...ips.flatMap((ip) => IP_LISTS.map((list) => ({ ...list, target: ip, name_: `${reverseIp(ip)}.${list.zone}` }))),
  ];

  const results = await mapLimit(jobs, 4, async (job) => ({ ...job, outcome: await query(resolver, job.name_) }));

  const listed = results.filter((r) => r.outcome === 'listed');
  const refused = results.filter((r) => r.outcome === 'refused');
  const notes = [];
  const fixes = [];

  for (const hit of listed) {
    notes.push({ level: 'fail', text: `${hit.target} is listed on ${hit.name}.` });
    fixes.push(`Find out why and request removal: ${hit.delist}`);
  }
  if (refused.length) {
    notes.push({
      level: 'info',
      text: `${refused.length} list${refused.length > 1 ? 's' : ''} refused the query (${[...new Set(refused.map((r) => r.name))].join(', ')}). Public DNS like 8.8.8.8 is often blocked; try your ISP's resolver.`,
    });
  }

  const checked = results.length - refused.length;
  if (!listed.length) {
    notes.unshift({ level: 'pass', text: `Not listed on any of the ${checked} lists that answered.` });
  }

  return buildResult({
    id: ID,
    title: TITLE,
    status: listed.length ? 'fail' : checked === 0 ? 'warn' : 'pass',
    summary: listed.length
      ? `Listed on ${listed.length} blocklist${listed.length > 1 ? 's' : ''} — mail will likely land in spam or bounce.`
      : checked === 0
        ? 'Couldn\'t check any blocklists from this network.'
        : 'Not on any major blocklist.',
    notes,
    fixes,
    details: { checked: results.map(({ name, target, outcome }) => ({ list: name, target, outcome })) },
  });
}
