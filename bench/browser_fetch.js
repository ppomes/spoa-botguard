#!/usr/bin/env node
/* Drives a real headless browser (Chromium family) for the bench.
 *
 * Usage: PLAYWRIGHT_CORE=/path/to/playwright-core node browser_fetch.js < plan.json
 * plan.json:  { "browser": {"channel": "chrome"} | {"executablePath": "..."},
 *               "passes": [ { "origin": "https://botguard.test:19004",
 *                             "path": "/api/login?user=x&result=200",
 *                             "cookie": "bg_token=...",   (optional)
 *                             "repeat": 1, "gapMs": 0,    (optional)
 *                             "sniff": false } ] }        (true: connect only, no fetch)
 *
 * Each pass opens a fresh context (no cache, no resumed TLS session), loads a
 * page from the origin, then runs a POST fetch INSIDE the page: the TLS and
 * HTTP stack is therefore the browser's, not Node's.
 * Output: a JSON array, one element per request: {pass, status, bg, error}.
 */
const pw = require(process.env.PLAYWRIGHT_CORE || 'playwright-core');

(async () => {
  const plan = JSON.parse(require('fs').readFileSync(0, 'utf8'));
  const browser = await pw.chromium.launch({
    headless: true,
    ...plan.browser,
    // botguard.test -> 127.0.0.1: the browser sends an SNI, as it would to a real site
    args: ['--host-resolver-rules=MAP botguard.test 127.0.0.1'],
  });
  const out = [];
  for (let i = 0; i < plan.passes.length; i++) {
    const p = plan.passes[i];
    const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
    try {
      if (p.cookie) {
        const [name, ...rest] = p.cookie.split('=');
        await ctx.addCookies([{ name, value: rest.join('='), url: p.origin }]);
      }
      const page = await ctx.newPage();
      if (p.sniff) {
        await page.goto(p.origin + '/', { timeout: 5000 }).catch(() => {});
        out.push({ pass: i, sniff: true });
        continue;
      }
      await page.goto(p.origin + '/noapi/page', { timeout: 10000 });
      for (let k = 0; k < (p.repeat || 1); k++) {
        if (k && p.gapMs) await new Promise((r) => setTimeout(r, p.gapMs));
        const r = await page.evaluate(async (path) => {
          const resp = await fetch(path, { method: 'POST' });
          return { status: resp.status, bg: resp.headers.get('x-bg') || '' };
        }, p.path);
        out.push({ pass: i, ...r });
      }
    } catch (e) {
      out.push({ pass: i, error: String(e).slice(0, 200) });
    } finally {
      await ctx.close();
    }
  }
  await browser.close();
  process.stdout.write(JSON.stringify(out));
})().catch((e) => { console.error(String(e)); process.exit(1); });
