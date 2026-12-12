import { lookupTxt } from '../dns.js';
import { buildResult } from '../result.js';

const ID = 'dkim';
const TITLE = 'DKIM';

/** Selectors used by common providers and sending tools. DKIM can't be listed, only guessed. */
export const COMMON_SELECTORS = [
  'google', 'selector1', 'selector2', 'default', 'dkim', 'mail', 'k1', 'k2', 'k3',
  's1', 's2', 'zmail', 'zoho', 'mxvault', 'smtp', 'sig1', 'pm', 'resend',
  'mandrill', 'everlytickey1', 'hs1', 'hs2', 'mailjet', 'brevo', 'sendinblue',
];

export function parseDkim(record) {
  const tags = {};
  for (const part of record.split(';')) {
    const index = part.indexOf('=');
    if (index === -1) continue;
    tags[part.slice(0, index).trim().toLowerCase()] = part.slice(index + 1).replace(/\s+/g, '');
  }
  return tags;
}

/** Rough RSA key size from the base64 public key (SubjectPublicKeyInfo). */
export function estimateKeyBits(base64Key) {
  const bytes = Buffer.from(base64Key, 'base64').length;
  if (bytes === 0) return 0;
  if (bytes < 100) return 512;
  if (bytes < 200) return 1024;
  if (bytes < 350) return 2048;
  return 4096;
}

export async function checkDkim(domain, resolver, { selectors = [], provider } = {}) {
  const candidates = [...new Set([...selectors, ...(provider ? provider.dkimSelectors : []), ...COMMON_SELECTORS])];

  const lookups = await Promise.all(
    candidates.map(async (selector) => {
      try {
        const records = await lookupTxt(resolver, `${selector}._domainkey.${domain}`);
        const record = records.find((r) => /(^|;)\s*p=/i.test(r));
        return record ? { selector, record } : null;
      } catch {
        return null; // a timeout on one guess shouldn't fail the whole check
      }
    }),
  );
  const found = lookups.filter(Boolean);

  if (found.length === 0) {
    const fixes = provider
      ? [`Turn on DKIM signing in ${provider.dkimHelp}, then publish the TXT record it gives you.`]
      : ['Turn on DKIM signing in your email provider and publish the TXT record it gives you.'];
    fixes.push('Already set up? Re-run with your selector: --selector yourselector');
    return buildResult({
      id: ID,
      title: TITLE,
      status: selectors.length ? 'fail' : 'warn',
      summary: selectors.length
        ? `No DKIM key found for selector${selectors.length > 1 ? 's' : ''} ${selectors.join(', ')}.`
        : `No DKIM key found under ${candidates.length} common selectors.`,
      notes: [{ level: selectors.length ? 'fail' : 'warn', text: 'Without DKIM, your emails can\'t prove they weren\'t altered — a major spam signal.' }],
      fixes,
      details: { checkedSelectors: candidates, found: [] },
    });
  }

  const notes = [];
  const fixes = [];
  const keys = [];
  const revoked = [];
  for (const { selector, record } of found) {
    const tags = parseDkim(record);
    if (!tags.p) {
      revoked.push(selector);
      continue;
    }
    const keyType = (tags.k || 'rsa').toLowerCase();
    const bits = keyType === 'rsa' ? estimateKeyBits(tags.p) : null;
    keys.push({ selector, keyType, bits });
    if (bits && bits < 1024) {
      notes.push({ level: 'fail', text: `Selector "${selector}": ~${bits}-bit key is too weak and is rejected by Gmail.` });
      fixes.push(`Rotate "${selector}" to a 2048-bit key.`);
    } else if (bits && bits < 2048) {
      notes.push({ level: 'warn', text: `Selector "${selector}": 1024-bit key. Works, but 2048-bit is recommended.` });
      fixes.push(`Rotate "${selector}" to a 2048-bit key when convenient.`);
    } else {
      notes.push({ level: 'pass', text: `Selector "${selector}": ${keyType.toUpperCase()}${bits ? ` ~${bits}-bit` : ''} key published.` });
    }
  }

  // Revoked keys (empty p=) are normal after a key rotation; they only matter if nothing active is left.
  const revokedAsked = revoked.filter((sel) => selectors.includes(sel));
  if (revoked.length) {
    notes.push({ level: 'info', text: `Revoked (empty) key${revoked.length > 1 ? 's' : ''} under ${revoked.map((r) => `"${r}"`).join(', ')} — normal after a key rotation.` });
  }

  if (keys.length === 0) {
    const asked = revokedAsked.length > 0;
    notes.unshift({ level: asked ? 'fail' : 'warn', text: asked
      ? `The selector you gave (${revokedAsked.join(', ')}) has been revoked, so mail signed with it fails DKIM.`
      : 'No active DKIM key found. Without DKIM, your emails can\'t prove they weren\'t altered.' });
    fixes.push(asked
      ? 'Your provider has probably rotated keys. Check the s= value in the DKIM-Signature header of a recent email and re-run with that selector.'
      : 'Turn on DKIM signing in your email provider, or re-run with your selector: --selector yourselector');
    return buildResult({
      id: ID, title: TITLE, status: asked ? 'fail' : 'warn',
      summary: asked ? 'The DKIM key for that selector has been revoked.' : 'Only revoked DKIM keys were found.',
      notes, fixes, details: { found: [], revoked },
    });
  }

  const status = notes.some((n) => n.level === 'fail') ? 'fail' : notes.some((n) => n.level === 'warn') ? 'warn' : 'pass';
  return buildResult({
    id: ID,
    title: TITLE,
    status,
    summary: `DKIM key found (${keys.map((k) => k.selector).join(', ')}).`,
    notes,
    fixes,
    details: { found: keys, revoked },
  });
}
