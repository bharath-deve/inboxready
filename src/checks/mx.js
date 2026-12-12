import { isMissing, withRetry } from '../dns.js';
import { buildResult, errorResult } from '../result.js';
import { detectProvider } from '../providers.js';

const ID = 'mx';
const TITLE = 'MX records';

export async function checkMx(domain, resolver) {
  let records;
  try {
    records = await withRetry(() => resolver.resolveMx(domain));
  } catch (err) {
    if (!isMissing(err)) return errorResult(ID, TITLE, err);
    records = [];
  }

  records = [...records].sort((a, b) => a.priority - b.priority);
  const hosts = records.map((r) => r.exchange.toLowerCase());

  if (records.length === 0) {
    return buildResult({
      id: ID,
      title: TITLE,
      summary: 'No MX records, so this domain cannot receive email — including replies to your outreach.',
      notes: [{ level: 'fail', text: 'Many spam filters also distrust senders whose domain cannot receive mail.' }],
      fixes: ['Add the MX records your email provider gives you (Google Workspace, Microsoft 365, Zoho, …).'],
      details: { records: [], provider: null },
    });
  }

  if (records.length === 1 && (hosts[0] === '' || hosts[0] === '.')) {
    return buildResult({
      id: ID,
      title: TITLE,
      summary: 'This domain publishes a "null MX", which says it never accepts email.',
      notes: [{ level: 'fail', text: 'Do not send outreach from a domain that refuses replies.' }],
      fixes: ['Replace the null MX with your email provider\'s MX records.'],
      details: { records, provider: null },
    });
  }

  const provider = detectProvider(hosts);
  const list = records.map((r) => `${r.exchange} (priority ${r.priority})`).join(', ');
  return buildResult({
    id: ID,
    title: TITLE,
    summary: provider
      ? `Mail is handled by ${provider.name}.`
      : `Found ${records.length} MX record${records.length > 1 ? 's' : ''}.`,
    notes: [{ level: 'pass', text: list }],
    details: { records, provider: provider ? provider.name : null },
  });
}
