import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mockResolver, KEY_1024, KEY_2048 } from './helpers.js';
import { inspect, normalizeDomain } from '../src/index.js';
import { checkSpf, parseSpf, countLookups } from '../src/checks/spf.js';
import { checkDmarc } from '../src/checks/dmarc.js';
import { checkDkim, estimateKeyBits } from '../src/checks/dkim.js';
import { checkMx } from '../src/checks/mx.js';
import { checkBlacklists, interpret, reverseIp } from '../src/checks/blacklist.js';
import { formatReport } from '../src/report.js';
import { PROVIDERS } from '../src/providers.js';

const GOOGLE = PROVIDERS[0];

const healthyZone = {
  'good.com': {
    MX: [{ exchange: 'aspmx.l.google.com', priority: 1 }, { exchange: 'alt1.aspmx.l.google.com', priority: 5 }],
    TXT: ['v=spf1 include:_spf.google.com -all', 'google-site-verification=abc'],
  },
  '_spf.google.com': { TXT: ['v=spf1 include:_netblocks.google.com include:_netblocks2.google.com ~all'] },
  '_netblocks.google.com': { TXT: ['v=spf1 ip4:35.190.247.0/24 ~all'] },
  '_netblocks2.google.com': { TXT: ['v=spf1 ip6:2001:4860:4000::/36 ~all'] },
  '_dmarc.good.com': { TXT: ['v=DMARC1; p=quarantine; rua=mailto:dmarc@good.com'] },
  'google._domainkey.good.com': { TXT: [['v=DKIM1; k=rsa; p=', KEY_2048]] },
};

test('normalizeDomain cleans URLs and emails', () => {
  assert.equal(normalizeDomain('https://WWW.Example.com/about?x=1'), 'www.example.com');
  assert.equal(normalizeDomain('hello@example.co.in'), 'example.co.in');
  assert.equal(normalizeDomain('example.com.'), 'example.com');
  assert.throws(() => normalizeDomain('not a domain'));
  assert.throws(() => normalizeDomain(''));
});

test('healthy Google Workspace domain scores 100 and is ready', async () => {
  const report = await inspect('good.com', { resolver: mockResolver(healthyZone) });
  assert.equal(report.provider, 'Google Workspace');
  assert.equal(report.ready, true);
  assert.equal(report.score, 100);
  for (const check of report.checks) assert.equal(check.status, 'pass', `${check.id}: ${check.summary}`);
  assert.deepEqual(report.checks.map((c) => c.id), ['spf', 'dkim', 'dmarc', 'mx', 'blacklist']);
});

test('empty domain fails everything except blacklists', async () => {
  const report = await inspect('empty.com', { resolver: mockResolver({}) });
  const byId = Object.fromEntries(report.checks.map((c) => [c.id, c]));
  assert.equal(byId.mx.status, 'fail');
  assert.equal(byId.spf.status, 'fail');
  assert.equal(byId.dmarc.status, 'fail');
  assert.equal(byId.dkim.status, 'warn');
  assert.equal(byId.blacklist.status, 'pass');
  assert.equal(report.ready, false);
  assert.ok(byId.dmarc.fixes[0].includes('_dmarc.empty.com'));
});

test('SPF: parses qualifiers and mechanisms', () => {
  const terms = parseSpf('v=spf1 ip4:1.2.3.4 include:x.com ~all redirect=y.com');
  assert.deepEqual(terms.map((t) => [t.qualifier, t.name, t.value]), [
    ['+', 'ip4', '1.2.3.4'], ['+', 'include', 'x.com'], ['~', 'all', ''], ['', 'redirect', 'y.com'],
  ]);
});

test('SPF: multiple records fail', async () => {
  const r = await checkSpf('a.com', mockResolver({ 'a.com': { TXT: ['v=spf1 -all', 'v=spf1 ~all'] } }));
  assert.equal(r.status, 'fail');
  assert.match(r.summary, /Only one is allowed/);
});

test('SPF: +all fails, ?all warns, missing all warns', async () => {
  const z = (rec) => mockResolver({ 'a.com': { TXT: [rec] } });
  assert.equal((await checkSpf('a.com', z('v=spf1 ip4:1.1.1.1 +all'))).status, 'fail');
  assert.equal((await checkSpf('a.com', z('v=spf1 ip4:1.1.1.1 ?all'))).status, 'warn');
  assert.equal((await checkSpf('a.com', z('v=spf1 ip4:1.1.1.1'))).status, 'warn');
  assert.equal((await checkSpf('a.com', z('v=spf1 ip4:1.1.1.1 -all'))).status, 'pass');
});

test('SPF: counts nested lookups and fails over 10', async () => {
  const zone = { 'a.com': { TXT: [`v=spf1 ${Array.from({ length: 6 }, (_, i) => `include:i${i}.com`).join(' ')} ~all`] } };
  for (let i = 0; i < 6; i += 1) zone[`i${i}.com`] = { TXT: ['v=spf1 a mx ~all'] };
  const resolver = mockResolver(zone);
  assert.equal(await countLookups('a.com', zone['a.com'].TXT[0], resolver), 18);
  const r = await checkSpf('a.com', resolver);
  assert.equal(r.status, 'fail');
  assert.equal(r.details.lookups, 18);
});

test('SPF: broken include and loops are reported', async () => {
  const r = await checkSpf('a.com', mockResolver({
    'a.com': { TXT: ['v=spf1 include:gone.com include:b.com ~all'] },
    'b.com': { TXT: ['v=spf1 include:a.com ~all'] },
  }));
  assert.equal(r.status, 'fail');
  assert.ok(r.notes.some((n) => /no SPF record/.test(n.text)));
  assert.ok(r.notes.some((n) => /loop/.test(n.text)));
});

test('SPF: warns when provider include is missing', async () => {
  const r = await checkSpf('a.com', mockResolver({ 'a.com': { TXT: ['v=spf1 ip4:1.1.1.1 ~all'] } }), { provider: GOOGLE });
  assert.equal(r.status, 'warn');
  assert.ok(r.fixes.some((f) => f.includes('include:_spf.google.com')));
});

test('DMARC: p=none warns, missing rua warns, bad policy fails, duplicates fail', async () => {
  const z = (...recs) => mockResolver({ '_dmarc.a.com': { TXT: recs } });
  assert.equal((await checkDmarc('a.com', z('v=DMARC1; p=none; rua=mailto:x@a.com'))).status, 'warn');
  assert.equal((await checkDmarc('a.com', z('v=DMARC1; p=reject'))).status, 'warn');
  assert.equal((await checkDmarc('a.com', z('v=DMARC1; p=reject; rua=mailto:x@a.com'))).status, 'pass');
  assert.equal((await checkDmarc('a.com', z('v=DMARC1; rua=mailto:x@a.com'))).status, 'fail');
  assert.equal((await checkDmarc('a.com', z('v=DMARC1; p=none', 'v=DMARC1; p=reject'))).status, 'fail');
});

test('DKIM: finds custom selector, flags weak and revoked keys', async () => {
  const zone = {
    's9._domainkey.a.com': { TXT: [`v=DKIM1; p=${KEY_2048}`] },
    'k1._domainkey.a.com': { TXT: [`v=DKIM1; p=${KEY_1024}`] },
  };
  const r = await checkDkim('a.com', mockResolver(zone), { selectors: ['s9'] });
  assert.equal(r.status, 'warn'); // 1024-bit k1 found too
  assert.deepEqual(r.details.found.map((k) => k.selector).sort(), ['k1', 's9']);

  const revokedZone = mockResolver({ 'default._domainkey.a.com': { TXT: ['v=DKIM1; p='] } });
  assert.equal((await checkDkim('a.com', revokedZone)).status, 'warn');
  assert.equal((await checkDkim('a.com', revokedZone, { selectors: ['default'] })).status, 'fail');

  // An old revoked selector next to an active one is fine.
  const rotated = await checkDkim('a.com', mockResolver({
    'default._domainkey.a.com': { TXT: ['v=DKIM1; p='] },
    's9._domainkey.a.com': { TXT: [`v=DKIM1; p=${KEY_2048}`] },
  }), { selectors: ['s9'] });
  assert.equal(rotated.status, 'pass');

  const missing = await checkDkim('a.com', mockResolver({}), { selectors: ['nope'] });
  assert.equal(missing.status, 'fail');
});

test('DKIM: key size estimate', () => {
  assert.equal(estimateKeyBits(KEY_2048), 2048);
  assert.equal(estimateKeyBits(KEY_1024), 1024);
  assert.equal(estimateKeyBits(''), 0);
});

test('MX: null MX fails', async () => {
  const r = await checkMx('a.com', mockResolver({ 'a.com': { MX: [{ exchange: '', priority: 0 }] } }));
  assert.equal(r.status, 'fail');
});

test('Blacklists: listed, refused and clean answers', async () => {
  assert.equal(interpret([]), 'clean');
  assert.equal(interpret(['127.0.1.2']), 'listed');
  assert.equal(interpret(['127.255.255.254']), 'refused');
  assert.equal(interpret(['127.0.0.1']), 'refused');
  assert.equal(reverseIp('1.2.3.4'), '4.3.2.1');

  const listed = await checkBlacklists('bad.com', mockResolver({
    'bad.com.dbl.spamhaus.org': { A: ['127.0.1.2'] },
    '4.3.2.1.bl.spamcop.net': { A: ['127.0.0.2'] },
  }), { ips: ['1.2.3.4'] });
  assert.equal(listed.status, 'fail');
  assert.equal(listed.fixes.length, 2);

  const refused = await checkBlacklists('a.com', mockResolver({
    'a.com.dbl.spamhaus.org': { A: ['127.255.255.254'] },
    'a.com.multi.uribl.com': { A: ['127.0.0.1'] },
    'a.com.multi.surbl.org': { A: ['127.255.255.254'] },
  }));
  assert.equal(refused.status, 'warn');
});

test('self-hosted mail: MX server IPs are checked against IP lists', async () => {
  const zone = {
    'self.com': { MX: [{ exchange: 'mail.self.com', priority: 10 }] },
    'mail.self.com': { A: ['9.8.7.6'] },
    '6.7.8.9.zen.spamhaus.org': { A: ['127.0.0.4'] },
  };
  const report = await inspect('self.com', { resolver: mockResolver(zone) });
  const bl = report.checks.find((c) => c.id === 'blacklist');
  assert.equal(bl.status, 'fail');
  assert.match(bl.notes[0].text, /9\.8\.7\.6 is listed on Spamhaus ZEN/);
});

test('report formats without colour and lists fixes', async () => {
  const report = await inspect('empty.com', { resolver: mockResolver({}) });
  const text = formatReport(report, { color: false });
  assert.match(text, /Score\s+\d+\/100/);
  assert.match(text, /What to fix/);
  assert.doesNotMatch(text, /\x1b\[/);
});

test('web API: returns a report, rejects bad input and non-GET', async () => {
  const { createHandler } = await import('../api/check.js');
  const handler = createHandler((domain, opts) => inspect(domain, { ...opts, resolver: mockResolver(healthyZone) }));
  const call = async (req) => {
    const res = { code: 0, body: null, headers: {},
      status(c) { this.code = c; return this; }, json(b) { this.body = b; return this; },
      setHeader(k, v) { this.headers[k] = v; } };
    await handler({ method: 'GET', query: {}, ...req }, res);
    return res;
  };
  const ok = await call({ query: { domain: 'good.com', selector: 'x1,<bad>' } });
  assert.equal(ok.code, 200);
  assert.equal(ok.body.score, 100);
  assert.match(ok.headers['Cache-Control'], /s-maxage/);
  assert.equal((await call({ query: { domain: 'not a domain' } })).code, 400);
  assert.equal((await call({ query: {} })).code, 400);
  assert.equal((await call({ method: 'POST' })).code, 405);
});

test('SPF: redirect= to the provider counts as including it (gmail.com style)', async () => {
  const r = await checkSpf('gmail.com', mockResolver({
    'gmail.com': { TXT: ['v=spf1 redirect=_spf.google.com'] },
    '_spf.google.com': { TXT: ['v=spf1 ip4:35.190.247.0/24 ~all'] },
  }), { provider: GOOGLE });
  assert.equal(r.status, 'pass');
  assert.equal(r.fixes.length, 0);
});

test('DNS: transient errors are retried; nested SPF failures do not break the check', async () => {
  const { withRetry, mapLimit } = await import('../src/dns.js');
  let tries = 0;
  const value = await withRetry(async () => {
    tries += 1;
    if (tries < 3) throw Object.assign(new Error('t'), { code: 'ETIMEOUT' });
    return 'ok';
  }, 3, 1);
  assert.equal(value, 'ok');
  assert.equal(tries, 3);
  await assert.rejects(withRetry(async () => { throw Object.assign(new Error('x'), { code: 'EBADNAME' }); }, 3, 1));

  let inFlight = 0; let peak = 0;
  const out = await mapLimit([1, 2, 3, 4, 5, 6], 2, async (n) => {
    inFlight += 1; peak = Math.max(peak, inFlight);
    await new Promise((r) => setTimeout(r, 5));
    inFlight -= 1; return n * 2;
  });
  assert.deepEqual(out, [2, 4, 6, 8, 10, 12]);
  assert.equal(peak, 2);

  const base = mockResolver({ 'a.com': { TXT: ['v=spf1 include:flaky.com -all'] } });
  const flaky = { ...base, async resolveTxt(name) {
    if (name === 'flaky.com') throw Object.assign(new Error('t'), { code: 'ETIMEOUT' });
    return base.resolveTxt(name);
  } };
  const r = await checkSpf('a.com', flaky);
  assert.equal(r.status, 'warn');
  assert.ok(r.notes.some((n) => /Couldn't look up include:flaky\.com \(ETIMEOUT\)/.test(n.text)));
});

test('report uses ASCII icons in the classic Windows console', async () => {
  const { pickIcons } = await import('../src/report.js');
  assert.equal(pickIcons('win32', {}).pass, '+');
  assert.equal(pickIcons('win32', { WT_SESSION: '1' }).pass, '✔');
  assert.equal(pickIcons('linux', {}).pass, '✔');
});
