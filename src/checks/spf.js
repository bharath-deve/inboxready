import { lookupTxt } from '../dns.js';
import { buildResult, errorResult } from '../result.js';

const ID = 'spf';
const TITLE = 'SPF';
const MAX_LOOKUPS = 10; // RFC 7208 §4.6.4
const LOOKUP_MECHANISMS = new Set(['include', 'a', 'mx', 'ptr', 'exists']);

export function isSpf(record) {
  return /^v=spf1(\s|$)/i.test(record.trim());
}

/** Split an SPF record into terms: { qualifier, name, value, raw }. */
export function parseSpf(record) {
  return record
    .trim()
    .split(/\s+/)
    .slice(1)
    .filter(Boolean)
    .map((raw) => {
      if (/^redirect=/i.test(raw)) return { qualifier: '', name: 'redirect', value: raw.slice(9), raw };
      if (/^exp=/i.test(raw)) return { qualifier: '', name: 'exp', value: raw.slice(4), raw };
      let rest = raw;
      let qualifier = '+';
      if ('+-~?'.includes(rest[0])) {
        qualifier = rest[0];
        rest = rest.slice(1);
      }
      const match = rest.match(/^([a-z0-9]+)(?:[:/](.*))?$/i);
      const name = match ? match[1].toLowerCase() : rest.toLowerCase();
      const value = match && match[2] ? match[2] : '';
      return { qualifier, name, value, raw };
    });
}

/**
 * Count DNS-querying mechanisms, following include: and redirect= the way
 * receiving servers do. Over 10 means SPF fails with a permanent error.
 */
export async function countLookups(domain, record, resolver, state = { seen: new Set(), problems: [], lookupErrors: [], usesPtr: false }) {
  state.seen.add(domain.toLowerCase());
  let count = 0;
  for (const term of parseSpf(record)) {
    const isLookup = LOOKUP_MECHANISMS.has(term.name) || term.name === 'redirect';
    if (!isLookup) continue;
    count += 1;
    if (term.name === 'ptr') state.usesPtr = true;
    if (term.name !== 'include' && term.name !== 'redirect') continue;

    const target = term.value.toLowerCase().replace(/\.$/, '');
    if (!target || target.includes('%')) continue; // macros can't be followed statically
    if (state.seen.has(target)) {
      state.problems.push(`${term.raw} creates a loop.`);
      continue;
    }
    let nested;
    try {
      nested = (await lookupTxt(resolver, target)).filter(isSpf);
    } catch (err) {
      state.lookupErrors.push(`Couldn't look up ${term.raw} (${err.code || err.message}), so the lookup count may be low.`);
      continue;
    }
    if (nested.length === 0) {
      state.problems.push(`${term.raw} points to a domain with no SPF record (receivers treat this as an error).`);
      continue;
    }
    count += await countLookups(target, nested[0], resolver, state);
  }
  return count;
}

export async function checkSpf(domain, resolver, { provider } = {}) {
  let records;
  try {
    records = (await lookupTxt(resolver, domain)).filter(isSpf);
  } catch (err) {
    return errorResult(ID, TITLE, err);
  }

  const suggestedInclude = provider ? provider.spfInclude.split(' ')[0] : 'include:<your-email-provider>';

  if (records.length === 0) {
    return buildResult({
      id: ID,
      title: TITLE,
      summary: 'No SPF record. Receivers can\'t tell which servers may send email for this domain.',
      notes: [{ level: 'fail', text: 'Gmail and Yahoo require SPF or DKIM for all senders, and both for bulk senders.' }],
      fixes: [
        `Add a TXT record at the root of ${domain}:  v=spf1 ${suggestedInclude} ~all`,
        provider ? null : 'Replace <your-email-provider> with the include your provider documents, and add one for each tool that sends as you.',
      ].filter(Boolean),
      details: { records: [] },
    });
  }

  if (records.length > 1) {
    return buildResult({
      id: ID,
      title: TITLE,
      summary: `Found ${records.length} SPF records. Only one is allowed, so SPF currently fails for everyone.`,
      notes: records.map((r) => ({ level: 'fail', text: r })),
      fixes: ['Merge them into a single TXT record that starts with v=spf1 and ends with one ~all or -all.'],
      details: { records },
    });
  }

  const record = records[0];
  const terms = parseSpf(record);
  const notes = [{ level: 'info', text: record }];
  const fixes = [];

  const allTerm = terms.find((t) => t.name === 'all');
  const hasRedirect = terms.some((t) => t.name === 'redirect');
  if (!allTerm && !hasRedirect) {
    notes.push({ level: 'warn', text: 'The record has no "all" at the end, so unlisted senders aren\'t flagged.' });
    fixes.push('End the record with ~all (soft fail) or -all (hard fail).');
  } else if (allTerm) {
    if (allTerm.qualifier === '+') {
      notes.push({ level: 'fail', text: '"+all" lets anyone on the internet send as your domain.' });
      fixes.push('Change +all to ~all or -all.');
    } else if (allTerm.qualifier === '?') {
      notes.push({ level: 'warn', text: '"?all" is neutral and gives receivers no protection.' });
      fixes.push('Change ?all to ~all or -all.');
    } else {
      notes.push({ level: 'pass', text: `Ends with ${allTerm.raw} — unlisted senders are ${allTerm.qualifier === '-' ? 'rejected' : 'marked as suspicious'}.` });
    }
  }

  if (provider && !provider.spfMatch.test(record)) {
    notes.push({ level: 'warn', text: `Your mail is hosted on ${provider.name}, but ${suggestedInclude} isn't in the record.` });
    fixes.push(`Add ${suggestedInclude} to the record (before the ~all).`);
  }

  let lookups;
  const state = { seen: new Set(), problems: [], lookupErrors: [], usesPtr: false };
  try {
    lookups = await countLookups(domain, record, resolver, state);
  } catch (err) {
    return errorResult(ID, TITLE, err);
  }

  if (lookups > MAX_LOOKUPS) {
    notes.push({ level: 'fail', text: `Needs ${lookups} DNS lookups; the limit is ${MAX_LOOKUPS}, so SPF fails at many receivers.` });
    fixes.push('Remove includes for tools you no longer use, or use an SPF-flattening service.');
  } else {
    notes.push({ level: lookups >= 8 ? 'warn' : 'pass', text: `Uses ${lookups} of ${MAX_LOOKUPS} allowed DNS lookups.` });
    if (lookups >= 8) fixes.push('You are close to the 10-lookup limit; adding another sending tool may break SPF.');
  }
  if (state.usesPtr) {
    notes.push({ level: 'warn', text: 'Uses the deprecated "ptr" mechanism.' });
    fixes.push('Replace ptr with ip4:/ip6: or include: entries.');
  }
  for (const problem of state.problems) {
    notes.push({ level: 'fail', text: problem });
  }
  if (state.problems.length) fixes.push('Remove or correct the broken include.');
  for (const message of state.lookupErrors) {
    notes.push({ level: 'warn', text: message });
  }

  const status = notes.some((n) => n.level === 'fail') ? 'fail' : notes.some((n) => n.level === 'warn') ? 'warn' : 'pass';
  return buildResult({
    id: ID,
    title: TITLE,
    status,
    summary: status === 'pass' ? 'SPF is set up correctly.' : status === 'warn' ? 'SPF works but could be tighter.' : 'SPF is published but broken.',
    notes,
    fixes,
    details: { records, lookups },
  });
}
