/**
 * Every check returns the same shape:
 * {
 *   id, title,
 *   status: 'pass' | 'warn' | 'fail' | 'error',
 *   summary: one plain-English sentence,
 *   notes:  [{ level: 'pass'|'warn'|'fail'|'info', text }],
 *   fixes:  [string]   // what to do, in order
 *   details: {...}     // raw data for --json users
 * }
 */

const RANK = { pass: 0, info: 0, warn: 1, fail: 2, error: 2 };

export function worstStatus(levels) {
  let worst = 'pass';
  for (const level of levels) {
    if (RANK[level] > RANK[worst]) worst = level === 'info' ? worst : level;
  }
  return worst;
}

export function buildResult({ id, title, summary, notes = [], fixes = [], details = {}, status }) {
  return {
    id,
    title,
    status: status || worstStatus(notes.map((n) => n.level)),
    summary,
    notes,
    fixes,
    details,
  };
}

export function errorResult(id, title, err) {
  return buildResult({
    id,
    title,
    status: 'error',
    summary: `Couldn't complete the DNS lookup (${err.code || err.message}).`,
    fixes: ['Check your internet connection, or retry with a public resolver: --dns 1.1.1.1'],
    details: { error: err.code || err.message },
  });
}
