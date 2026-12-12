const UNICODE_ICONS = { pass: '✔', warn: '!', fail: '✖', error: '?', info: '·' };
// The classic Windows console font has no ✔/✖, so use ASCII there (Windows Terminal is fine).
const ASCII_ICONS = { pass: '+', warn: '!', fail: 'x', error: '?', info: '-' };
export function pickIcons(platform = process.platform, env = process.env) {
  return platform === 'win32' && !env.WT_SESSION ? ASCII_ICONS : UNICODE_ICONS;
}
const ICONS = pickIcons();
const COLORS = { pass: 32, warn: 33, fail: 31, error: 35, info: 90 };

export function makePaint(enabled) {
  const wrap = (code) => (text) => (enabled ? `\x1b[${code}m${text}\x1b[0m` : String(text));
  return {
    status: (status, text) => wrap(COLORS[status] || 0)(text),
    bold: wrap(1),
    dim: wrap(90),
  };
}

function verdict(report) {
  if (report.checks.some((c) => c.status === 'fail')) return { status: 'fail', text: 'Not ready — fix the red items before sending cold email.' };
  if (report.checks.some((c) => c.status === 'error')) return { status: 'error', text: 'Some checks couldn\'t run — see below.' };
  if (report.checks.some((c) => c.status === 'warn')) return { status: 'warn', text: 'Ready to send, with a few improvements to make.' };
  return { status: 'pass', text: 'Ready to send. Your domain authentication looks solid.' };
}

/** Plain-text report for the terminal. */
export function formatReport(report, { color = false, verbose = false } = {}) {
  const paint = makePaint(color);
  const lines = [];
  const v = verdict(report);

  lines.push('');
  lines.push(`${paint.bold('inboxready')} ${paint.dim('·')} ${report.domain}${report.provider ? paint.dim(`  (${report.provider})`) : ''}`);
  lines.push('');
  lines.push(`  Score  ${paint.status(v.status, paint.bold(`${report.score}/100`))}   ${v.text}`);
  lines.push('');

  for (const check of report.checks) {
    const icon = paint.status(check.status, ICONS[check.status]);
    lines.push(`  ${icon} ${paint.bold(check.title.padEnd(11))} ${check.summary}`);
    for (const note of check.notes) {
      if (note.level === 'info' && !verbose) continue;
      if (note.level === 'pass' && !verbose && check.status !== 'pass') continue;
      lines.push(`      ${paint.status(note.level, ICONS[note.level])} ${paint.dim(note.text)}`);
    }
  }

  const fixes = report.checks.flatMap((c) => c.fixes.map((fix) => ({ check: c, fix })));
  if (fixes.length) {
    lines.push('');
    lines.push(`  ${paint.bold('What to fix')}`);
    fixes.forEach(({ check, fix }, i) => {
      lines.push(`  ${String(i + 1).padStart(2)}. ${paint.status(check.status, `[${check.title}]`)} ${fix}`);
    });
  }

  lines.push('');
  if (!verbose) lines.push(paint.dim('  Run with --verbose to see the raw records.  --json for machine-readable output.'));
  lines.push('');
  return lines.join('\n');
}
