import { createResolver, lookupA } from './dns.js';
import { checkMx } from './checks/mx.js';
import { checkSpf } from './checks/spf.js';
import { checkDmarc } from './checks/dmarc.js';
import { checkDkim } from './checks/dkim.js';
import { checkBlacklists } from './checks/blacklist.js';
import { PROVIDERS } from './providers.js';

export { createResolver } from './dns.js';
export { checkMx, checkSpf, checkDmarc, checkDkim, checkBlacklists };

/** How much each check contributes to the 0–100 score. */
export const WEIGHTS = { spf: 25, dkim: 25, dmarc: 25, mx: 10, blacklist: 15 };
const STATUS_FACTOR = { pass: 1, warn: 0.5, fail: 0, error: 0 };

/** Turn "https://www.Example.com/path", "me@example.com" or "example.com." into "www.example.com". */
export function normalizeDomain(input) {
  let value = String(input || '').trim().toLowerCase();
  value = value.replace(/^[a-z]+:\/\//, '');
  if (value.includes('@')) value = value.split('@').pop();
  value = value.split(/[/?#:]/)[0].replace(/\.$/, '');
  const valid = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(value);
  if (!valid) throw new Error(`"${input}" doesn't look like a domain. Try something like example.com`);
  return value;
}

export function score(results) {
  let total = 0;
  let max = 0;
  for (const result of results) {
    const weight = WEIGHTS[result.id] || 0;
    max += weight;
    total += weight * (STATUS_FACTOR[result.status] ?? 0);
  }
  return max ? Math.round((total / max) * 100) : 0;
}

/**
 * Run every check against a domain.
 * @param {string} domain
 * @param {object} [options]
 * @param {object} [options.resolver]   a node:dns/promises Resolver (or compatible mock)
 * @param {string[]} [options.dns]      DNS servers to use, e.g. ['1.1.1.1']
 * @param {string[]} [options.selectors] DKIM selectors to try first
 * @param {string[]} [options.ips]      sending IPs to check against IP blocklists
 * @param {boolean} [options.blacklists=true]
 * @param {number} [options.timeout=5000] per-query DNS timeout in ms
 */
export async function inspect(domain, options = {}) {
  const target = normalizeDomain(domain);
  const resolver = options.resolver || createResolver({ servers: options.dns, timeout: options.timeout });

  const mx = await checkMx(target, resolver);
  const provider = PROVIDERS.find((p) => p.name === mx.details.provider) || null;

  // Mailbox providers manage their own IP reputation; for self-hosted mail, check the MX server IPs.
  let ips = options.ips || [];
  if (!ips.length && !provider && mx.details.records && mx.details.records.length) {
    const hosts = mx.details.records.slice(0, 2).map((r) => r.exchange).filter((h) => h && h !== '.');
    const resolved = await Promise.all(hosts.map((h) => lookupA(resolver, h).catch(() => [])));
    ips = [...new Set(resolved.flat())].slice(0, 4);
  }

  // One check at a time: firing every query at once overwhelms many home routers.
  const spf = await checkSpf(target, resolver, { provider });
  const dmarc = await checkDmarc(target, resolver);
  const dkim = await checkDkim(target, resolver, { selectors: options.selectors || [], provider });
  const results = [mx, spf, dkim, dmarc];
  if (options.blacklists !== false) results.push(await checkBlacklists(target, resolver, { ips }));
  const order = ['spf', 'dkim', 'dmarc', 'mx', 'blacklist'];
  results.sort((a, b) => order.indexOf(a.id) - order.indexOf(b.id));

  return {
    domain: target,
    provider: provider ? provider.name : null,
    score: score(results),
    ready: results.every((r) => r.status === 'pass' || r.status === 'warn'),
    checks: results,
    checkedAt: new Date().toISOString(),
  };
}
