import { Resolver } from 'node:dns/promises';

/** Create a DNS resolver. Pass `servers` (e.g. ['1.1.1.1']) to avoid your ISP's resolver. */
export function createResolver({ servers, timeout = 5000 } = {}) {
  const resolver = new Resolver({ timeout, tries: 2 });
  if (servers && servers.length) resolver.setServers(servers);
  return resolver;
}

const MISSING_CODES = new Set(['ENOTFOUND', 'ENODATA', 'ENONAME', 'NXDOMAIN']);

/** True when the error just means "no such record" rather than a real lookup failure. */
export function isMissing(err) {
  return Boolean(err && MISSING_CODES.has(err.code));
}

// Home routers often drop or time out bursts of queries; these errors are worth a retry.
const TRANSIENT_CODES = new Set(['ETIMEOUT', 'ECONNREFUSED', 'ESERVFAIL', 'EREFUSED', 'ECANCELLED', 'EAI_AGAIN', 'ECONNRESET']);

/** Retry a DNS call on transient errors, with a short growing pause. */
export async function withRetry(fn, attempts = 3, delayMs = 250) {
  for (let i = 1; ; i += 1) {
    try {
      return await fn();
    } catch (err) {
      if (i >= attempts || !TRANSIENT_CODES.has(err && err.code)) throw err;
      await new Promise((resolve) => setTimeout(resolve, delayMs * i));
    }
  }
}

/** Run async jobs over items with at most `limit` in flight, keeping order. */
export async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const index = next++;
      results[index] = await fn(items[index], index);
    }
  });
  await Promise.all(workers);
  return results;
}

/** TXT lookup that returns [] when the name has no TXT records. Chunks are joined per record. */
export async function lookupTxt(resolver, name) {
  try {
    const records = await withRetry(() => resolver.resolveTxt(name));
    return records.map((chunks) => chunks.join(''));
  } catch (err) {
    if (isMissing(err)) return [];
    throw err;
  }
}

/** A-record lookup that returns [] when the name doesn't exist. */
export async function lookupA(resolver, name) {
  try {
    return await withRetry(() => resolver.resolve4(name));
  } catch (err) {
    if (isMissing(err)) return [];
    throw err;
  }
}
