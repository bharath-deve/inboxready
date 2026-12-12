# inboxready

**Is your domain ready to send cold email?** One command checks SPF, DKIM, DMARC, MX and blocklists, then tells you in plain English what to fix.

```bash
npx inboxready yourdomain.com
```

No signup, no API key, no dependencies. Just DNS.

No terminal? Use the **web version at [inboxready-mu.vercel.app](https://inboxready-mu.vercel.app)**: type a domain, get the same report in your browser, with copy buttons for the DNS records and a shareable link to each report.

```
inboxready · yourdomain.com  (Google Workspace)

  Score  63/100   Ready to send, with a few improvements to make.

  ! SPF         SPF works but could be tighter.
      ! Your mail is hosted on Google Workspace, but include:_spf.google.com isn't in the record.
  ! DKIM        DKIM key found (google).
      ! Selector "google": 1024-bit key. Works, but 2048-bit is recommended.
  ! DMARC       DMARC is published but not fully enforcing.
      ! Policy is p=none: monitoring only. Fine to start with, but it doesn't protect your domain.
  ✔ MX records  Mail is handled by Google Workspace.
  ✔ Blacklists  Not on any major blocklist.

  What to fix
   1. [SPF] Add include:_spf.google.com to the record (before the ~all).
   2. [DKIM] Rotate "google" to a 2048-bit key when convenient.
   3. [DMARC] Once reports look clean, move to p=quarantine (and later p=reject).
```

## Why

Since 2024, Gmail and Yahoo reject or spam-folder mail from domains without proper authentication. Most people setting up a new outreach domain don't know what SPF, DKIM or DMARC are, and existing checkers either hide results behind a signup or show raw records with no explanation. `inboxready` gives a score, a verdict and a numbered fix list.

## What it checks

| Check | What it looks for |
|---|---|
| **SPF** | Exactly one record · a safe `all` ending (`~all`/`-all`, never `+all`) · total DNS lookups ≤ 10 across nested includes · broken or looping includes · deprecated `ptr` · your mailbox provider's include is present |
| **DKIM** | Public keys under your selector(s) or ~25 common ones (Google, Microsoft 365, Zoho, SendGrid, Mailchimp, Brevo, Postmark, HubSpot…) · revoked keys · weak key size (< 2048-bit) |
| **DMARC** | Exactly one record at `_dmarc.` · valid policy · `p=none` vs enforcing · `pct` · reporting address (`rua`) |
| **MX** | Domain can receive replies · null MX · detects Google Workspace, Microsoft 365 and Zoho for provider-specific fixes |
| **Blocklists** | Domain on Spamhaus DBL, SURBL, URIBL · self-hosted mail server IPs (or `--ip`) on Spamhaus ZEN, SpamCop, Barracuda |

## Options

```
npx inboxready <domain...> [options]

  -s, --selector <a,b>   DKIM selector(s) to check (otherwise common ones are guessed)
      --ip <a,b>         Sending IP(s) to check against IP blocklists
      --dns <a,b>        DNS server(s) to use, e.g. 1.1.1.1
      --no-blacklist     Skip blocklist checks
  -v, --verbose          Show raw DNS records
      --json             Print JSON instead of a report
      --no-color         Disable colours
```

Check several domains at once: `npx inboxready one.com two.com three.com`

The exit code is `1` if any check fails, so you can run it in CI or a cron job to catch DNS changes that break your email.

> **Tip:** DKIM selectors can't be listed through DNS, only guessed. If you use a sending tool with its own selector, pass it with `--selector`. You'll find it in the `s=` field of the `DKIM-Signature` header of any email you've sent.

> **Blocklists and public DNS:** Spamhaus and URIBL refuse queries from big public resolvers like 8.8.8.8. Those lists are reported as "refused", not "clean". Run from your normal network for full results.

## Use it in code

```js
import { inspect } from 'inboxready';

const report = await inspect('example.com', { selectors: ['s1'] });
console.log(report.score);   // 0–100
console.log(report.ready);   // true when nothing fails
for (const check of report.checks) {
  console.log(check.id, check.status, check.summary, check.fixes);
}
```

Each check is also exported on its own: `checkSpf`, `checkDkim`, `checkDmarc`, `checkMx`, `checkBlacklists`. Each takes `(domain, resolver, options)` and returns `{ id, title, status, summary, notes, fixes, details }`.

## Roadmap

- [ ] BIMI and MTA-STS checks
- [ ] Reverse DNS (PTR) check for sending IPs
- [ ] Recursive "void lookup" limit for SPF
- [ ] `--watch` mode that alerts when records change
- [x] Web version (`public/` + `api/check.js`, deploys to Vercel as-is)

Ideas and pull requests are welcome. See below.

## Run the web version yourself

The repo deploys to [Vercel](https://vercel.com) with no settings: import it, click **Deploy**. The page lives in `public/index.html` and calls `GET /api/check?domain=example.com&selector=s1`, which returns the same JSON as `--json`.

## Contributing

```bash
git clone https://github.com/bharath-deve/inboxready
cd inboxready
npm test          # runs fully offline against a mocked DNS resolver
node bin/inboxready.js example.com
```

- No runtime dependencies. Please keep it that way.
- Every check needs tests in `test/checks.test.js` that use `mockResolver`.
- Fix messages should be something a non-technical founder can follow.

## License

MIT © Bharath
