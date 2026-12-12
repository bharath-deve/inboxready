import { lookupTxt } from '../dns.js';
import { buildResult, errorResult } from '../result.js';

const ID = 'dmarc';
const TITLE = 'DMARC';

export function parseDmarc(record) {
  const tags = {};
  for (const part of record.split(';')) {
    const index = part.indexOf('=');
    if (index === -1) continue;
    const key = part.slice(0, index).trim().toLowerCase();
    const value = part.slice(index + 1).trim();
    if (key) tags[key] = value;
  }
  return tags;
}

export async function checkDmarc(domain, resolver) {
  const name = `_dmarc.${domain}`;
  let records;
  try {
    records = (await lookupTxt(resolver, name)).filter((r) => /^v=DMARC1\s*(;|$)/i.test(r.trim()));
  } catch (err) {
    return errorResult(ID, TITLE, err);
  }

  if (records.length === 0) {
    return buildResult({
      id: ID,
      title: TITLE,
      summary: 'No DMARC record. Gmail and Yahoo require one for bulk senders, and many filters penalise its absence.',
      notes: [{ level: 'fail', text: `Nothing found at ${name}.` }],
      fixes: [
        `Add a TXT record at ${name}:  v=DMARC1; p=none; rua=mailto:dmarc@${domain}`,
        'After 2–4 weeks of clean reports, change p=none to p=quarantine.',
      ],
      details: { records: [] },
    });
  }

  if (records.length > 1) {
    return buildResult({
      id: ID,
      title: TITLE,
      summary: `Found ${records.length} DMARC records. Receivers ignore DMARC when there is more than one.`,
      notes: records.map((r) => ({ level: 'fail', text: r })),
      fixes: [`Keep a single TXT record at ${name}.`],
      details: { records },
    });
  }

  const record = records[0];
  const tags = parseDmarc(record);
  const policy = (tags.p || '').toLowerCase();
  const notes = [{ level: 'info', text: record }];
  const fixes = [];

  if (!['none', 'quarantine', 'reject'].includes(policy)) {
    notes.push({ level: 'fail', text: 'The p= policy tag is missing or invalid, so the record is ignored.' });
    fixes.push(`Set a policy, e.g.  v=DMARC1; p=none; rua=mailto:dmarc@${domain}`);
  } else if (policy === 'none') {
    notes.push({ level: 'warn', text: 'Policy is p=none: monitoring only. Fine to start with, but it doesn\'t protect your domain.' });
    fixes.push('Once reports look clean, move to p=quarantine (and later p=reject).');
  } else {
    notes.push({ level: 'pass', text: `Policy is p=${policy}: spoofed mail is ${policy === 'reject' ? 'rejected' : 'sent to spam'}.` });
  }

  if (tags.pct && Number(tags.pct) < 100) {
    notes.push({ level: 'warn', text: `pct=${tags.pct}: the policy only applies to ${tags.pct}% of failing mail.` });
    fixes.push('Raise pct to 100 (or remove it) once you are confident.');
  }

  if (!tags.rua) {
    notes.push({ level: 'warn', text: 'No rua= address, so you get no reports about who is sending as you.' });
    fixes.push(`Add  rua=mailto:dmarc@${domain}  (or a free report service address).`);
  } else {
    notes.push({ level: 'pass', text: `Aggregate reports go to ${tags.rua}.` });
  }

  const status = notes.some((n) => n.level === 'fail') ? 'fail' : notes.some((n) => n.level === 'warn') ? 'warn' : 'pass';
  return buildResult({
    id: ID,
    title: TITLE,
    status,
    summary: status === 'pass' ? 'DMARC is set up and enforcing.' : status === 'warn' ? 'DMARC is published but not fully enforcing.' : 'DMARC is published but broken.',
    notes,
    fixes,
    details: { records, tags },
  });
}
