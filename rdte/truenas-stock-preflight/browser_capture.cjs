// Public disposable stock TrueNAS UI witness. No credentials are entered.
// Runs with playwright-core against the hosted runner's existing Chrome; the
// guest itself has QEMU restrict=on and only localhost-bound host forwards.
'use strict';
const fs = require('node:fs');
const crypto = require('node:crypto');
const { chromium } = require('playwright-core');

const [url, imagePath, jsonPath, chromeBinary] = process.argv.slice(2);
const receipt = {
  schema: 'public.truenas25-browser-visual/v1',
  submitted_credentials: false,
  trust: 'UNVERIFIED_BOOTSTRAP_READONLY_ONLY',
  browser_capture: false,
  rendered_body_present: false,
  visible_setup_text: false,
  external_requests_blocked: 0,
  request_failed_count: 0,
};
(async () => {
  let browser = null;
  try {
    if (!/^https:\/\/127\.0\.0\.1:\d+\/$/.test(url)) {
      throw new Error('unapproved_browser_target');
    }
    browser = await chromium.launch({
      executablePath: chromeBinary,
      headless: true,
      args: [
        '--no-sandbox', '--disable-dev-shm-usage',
        '--disable-background-networking', '--no-proxy-server',
      ],
    });
    const context = await browser.newContext({
      viewport: { width: 1280, height: 900 },
      locale: 'en-US',
      ignoreHTTPSErrors: true, // visual bootstrap only; never authenticate
    });
    const page = await context.newPage();
    await page.route('**/*', async route => {
      const value = route.request().url();
      let target;
      try { target = new URL(value); } catch (_) { target = null; }
      if (!target || !['127.0.0.1', 'localhost'].includes(target.hostname)) {
        receipt.external_requests_blocked++;
        await route.abort();
      } else {
        await route.continue();
      }
    });
    page.on('requestfailed', request => {
      receipt.request_failed_count++;
      const failure = request.failure() || '';
      const code = failure.match(/net::ERR_[A-Z_]+/);
      if (code) receipt.last_request_failure_code = code[0];
    });
    const response = await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 30000 });
    receipt.response_status = response ? response.status() : null;
    await page.waitForTimeout(10000);
    const body = await page.locator('body').innerText({ timeout: 5000 }).catch(() => '');
    receipt.rendered_body_present = body.trim().length > 20;
    receipt.body_chars = body.length;
    receipt.visible_setup_text = /set password for truenas administrative user|truenas_admin|administrative user|authentication method|sign in/i.test(body);
    // Keep only short visible label lines from an unauthenticated page.
    receipt.visible_labels = body.split(/\r?\n/).map(s => s.trim())
      .filter(s => s.length > 1 && s.length <= 96).slice(0, 28);
    await page.screenshot({ path: imagePath, fullPage: false, animations: 'disabled' });
    const bytes = fs.readFileSync(imagePath);
    receipt.browser_capture = bytes.length > 1000;
    receipt.screenshot_sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
    receipt.screenshot_bytes = bytes.length;
    receipt.final_origin_loopback = new URL(page.url()).hostname === '127.0.0.1';
    await context.close();
  } catch (err) {
    receipt.error_class = err?.constructor?.name || 'UnknownError';
    // Error classification only; never serialize original error messages,
    // URLs, headers, body or potentially credential-bearing request data.
    const code = String(err?.message || '').match(/net::ERR_[A-Z_]+/);
    if (code) receipt.network_error_code = code[0];
    else if (/Timeout/i.test(String(err?.message || ''))) receipt.network_error_code = 'NAVIGATION_TIMEOUT';
    receipt.browser_capture = false;
  } finally {
    if (browser) await browser.close().catch(() => {});
    fs.writeFileSync(jsonPath, JSON.stringify(receipt, null, 2) + '\n');
    console.log(JSON.stringify({
      capture: receipt.browser_capture,
      visible: receipt.rendered_body_present,
      setup: receipt.visible_setup_text,
      request_failed_count: receipt.request_failed_count,
      error_class: receipt.error_class || null
    }));
    if (!receipt.browser_capture || !receipt.rendered_body_present) process.exitCode = 1;
  }
})();
