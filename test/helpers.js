/**
 * A fake DNS resolver backed by a plain object, so tests never touch the network.
 * zone = { 'example.com': { MX: [...], TXT: ['v=spf1 ...'], A: ['1.2.3.4'] }, ... }
 */
export function mockResolver(zone) {
  const notFound = (name) => Object.assign(new Error(`queryX ENOTFOUND ${name}`), { code: 'ENOTFOUND' });
  const get = (name, type) => {
    const entry = zone[name.toLowerCase()];
    if (!entry || !entry[type]) throw notFound(name);
    return entry[type];
  };
  return {
    async resolveMx(name) { return get(name, 'MX'); },
    async resolveTxt(name) { return get(name, 'TXT').map((r) => (Array.isArray(r) ? r : [r])); },
    async resolve4(name) { return get(name, 'A'); },
  };
}

// A 2048-bit RSA public key (base64 SubjectPublicKeyInfo) and a 1024-bit one, for DKIM tests.
export const KEY_2048 = Buffer.alloc(294, 1).toString('base64');
export const KEY_1024 = Buffer.alloc(162, 1).toString('base64');
