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

/** TXT lookup that returns [] when the name has no TXT records. Chunks are joined per record. */
export async function lookupTxt(resolver, name) {
  try {
    const records = await resolver.resolveTxt(name);
    return records.map((chunks) => chunks.join(''));
  } catch (err) {
    if (isMissing(err)) return [];
    throw err;
  }
}

/** A-record lookup that returns [] when the name doesn't exist. */
export async function lookupA(resolver, name) {
  try {
    return await resolver.resolve4(name);
  } catch (err) {
    if (isMissing(err)) return [];
    throw err;
  }
}
