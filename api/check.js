// Vercel serverless function: GET /api/check?domain=example.com[&selector=s1,s2]
// Runs the same checks as the CLI and returns the report as JSON.
import { inspect } from '../src/index.js';

const MAX_SELECTORS = 5;

function list(value) {
  return String(value || '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter((s) => /^[a-z0-9._-]{1,63}$/.test(s))
    .slice(0, MAX_SELECTORS);
}

export function createHandler(run = inspect) {
  return async function handler(req, res) {
    if (req.method !== 'GET') {
      res.setHeader('Allow', 'GET');
      return res.status(405).json({ error: 'Use GET /api/check?domain=example.com' });
    }

    const query = req.query || {};
    const domain = String(query.domain || '').slice(0, 300);
    if (!domain) {
      return res.status(400).json({ error: 'Add a domain, e.g. /api/check?domain=example.com' });
    }

    try {
      const report = await run(domain, {
        selectors: list(query.selector || query.selectors),
        timeout: 3000,
      });
      // Let Vercel's edge cache identical lookups for 5 minutes.
      res.setHeader('Cache-Control', 's-maxage=300, stale-while-revalidate=60');
      return res.status(200).json(report);
    } catch (err) {
      const isInput = /doesn't look like a domain/.test(err.message);
      return res.status(isInput ? 400 : 500).json({ error: isInput ? err.message : 'Something went wrong running the checks. Please try again.' });
    }
  };
}

export default createHandler();
