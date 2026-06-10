#!/usr/bin/env node
/**
 * BULWARK browser controller — Playwright sidecar invoked by the
 * Python agent's `browser` tool.
 *
 * Protocol (deliberately simple — process-per-call, no daemon):
 *   - Read a JSON command from stdin (single line).
 *   - Execute the requested operation against a headless Chromium.
 *   - Write a single JSON line on stdout.
 *   - Exit 0 on success, non-zero on failure (with the error in JSON).
 *
 * Each call spawns a fresh browser context using `--user-data-dir`
 * keyed by `command.session` so cookies / localStorage persist
 * across calls. Default session = "default".
 *
 * Commands:
 *   {op: "navigate", url, session?, wait_until?, timeout_ms?}
 *   {op: "screenshot", url, session?, full_page?, timeout_ms?}  → base64 PNG
 *   {op: "evaluate", url, script, session?, timeout_ms?}
 *   {op: "intercept_xhr", url, pattern, session?, timeout_ms?}
 *   {op: "fill_login", url, selector_user, selector_pass,
 *     username, password, submit_selector?, session?, timeout_ms?}
 *   {op: "dom_xss_probe", url, param, payload, session?, timeout_ms?}
 *
 * All responses share the shape:
 *   {ok: bool, op, url, console_log, network_log, ...op_specific}
 *
 * Scope safety: this script does NOT enforce scope — it trusts the
 * Python caller (which has already passed the request through the
 * ScopeGuard before invoking us). Egress filtering still happens at
 * the iptables layer for the container's network.
 */
'use strict';

const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');

const STATE_ROOT = process.env.BULWARK_BROWSER_STATE || '/tmp/hellhound/browser';
const DEFAULT_TIMEOUT_MS = 15000;
const DEFAULT_VIEWPORT = { width: 1280, height: 800 };
const MAX_CONSOLE_ENTRIES = 50;
const MAX_NETWORK_ENTRIES = 100;
const MAX_HTML_BYTES = 64 * 1024;

function fail(op, error, extra = {}) {
  process.stdout.write(JSON.stringify({
    ok: false,
    op,
    error: String(error && error.message || error),
    ...extra,
  }) + '\n');
  process.exit(1);
}

function ok(payload) {
  process.stdout.write(JSON.stringify({ ok: true, ...payload }) + '\n');
  process.exit(0);
}

function truncate(s, n) {
  if (typeof s !== 'string') return s;
  if (s.length <= n) return s;
  return s.slice(0, n) + `\n…<truncated ${s.length - n} chars>`;
}

function sessionDir(session) {
  // Sanitise: only allow [A-Za-z0-9_-], default "default".
  const clean = (session || 'default').replace(/[^A-Za-z0-9_-]/g, '_');
  return path.join(STATE_ROOT, clean);
}

async function withContext(session, fn) {
  const dir = sessionDir(session);
  fs.mkdirSync(dir, { recursive: true });
  const ctx = await chromium.launchPersistentContext(dir, {
    headless: true,
    viewport: DEFAULT_VIEWPORT,
    args: [
      '--no-sandbox',          // required when running as root in a container
      '--disable-dev-shm-usage',
      '--disable-gpu',
    ],
  });
  try {
    return await fn(ctx);
  } finally {
    await ctx.close();
  }
}

function instrumentPage(page) {
  const console_log = [];
  const network_log = [];
  page.on('console', (msg) => {
    if (console_log.length < MAX_CONSOLE_ENTRIES) {
      console_log.push(`[${msg.type()}] ${msg.text()}`);
    }
  });
  page.on('pageerror', (err) => {
    if (console_log.length < MAX_CONSOLE_ENTRIES) {
      console_log.push(`[pageerror] ${err.message}`);
    }
  });
  page.on('request', (req) => {
    if (network_log.length < MAX_NETWORK_ENTRIES) {
      network_log.push(`${req.method()} ${req.url()}`);
    }
  });
  page.on('response', (resp) => {
    // Only keep responses we don't already have in `request`-log shape.
    // Annotate status onto the matching request entry when possible — but
    // for simplicity we append a separate `<= status URL` line.
    if (network_log.length < MAX_NETWORK_ENTRIES) {
      network_log.push(`<= ${resp.status()} ${resp.url()}`);
    }
  });
  return { console_log, network_log };
}

async function cookiesAsMap(ctx) {
  const cookies = await ctx.cookies();
  const out = {};
  for (const c of cookies) {
    out[c.name] = c.value;
  }
  return out;
}

// ---------- op: navigate ----------

async function opNavigate(cmd) {
  const url = cmd.url;
  if (!url) return fail('navigate', 'url required');
  const waitUntil = cmd.wait_until || 'load';
  const timeout = cmd.timeout_ms || DEFAULT_TIMEOUT_MS;

  await withContext(cmd.session, async (ctx) => {
    const page = await ctx.newPage();
    const logs = instrumentPage(page);
    const resp = await page.goto(url, { waitUntil, timeout });
    const html = truncate(await page.content(), MAX_HTML_BYTES);
    const cookies = await cookiesAsMap(ctx);
    ok({
      op: 'navigate',
      url,
      status: resp ? resp.status() : null,
      html,
      cookies,
      console_log: logs.console_log,
      network_log: logs.network_log,
    });
  });
}

// ---------- op: screenshot ----------

async function opScreenshot(cmd) {
  const url = cmd.url;
  if (!url) return fail('screenshot', 'url required');
  const fullPage = !!cmd.full_page;
  const timeout = cmd.timeout_ms || DEFAULT_TIMEOUT_MS;

  await withContext(cmd.session, async (ctx) => {
    const page = await ctx.newPage();
    const logs = instrumentPage(page);
    await page.goto(url, { waitUntil: 'load', timeout });
    const png = await page.screenshot({ fullPage });
    ok({
      op: 'screenshot',
      url,
      png_base64: png.toString('base64'),
      console_log: logs.console_log,
      network_log: logs.network_log,
    });
  });
}

// ---------- op: evaluate ----------

async function opEvaluate(cmd) {
  const url = cmd.url;
  const script = cmd.script;
  if (!url) return fail('evaluate', 'url required');
  if (!script) return fail('evaluate', 'script required');
  const timeout = cmd.timeout_ms || DEFAULT_TIMEOUT_MS;

  await withContext(cmd.session, async (ctx) => {
    const page = await ctx.newPage();
    const logs = instrumentPage(page);
    await page.goto(url, { waitUntil: 'load', timeout });
    // Run the script as an expression — caller passes a function body
    // or an expression. Anything not JSON-serialisable becomes a string.
    let result;
    try {
      result = await page.evaluate(script);
    } catch (e) {
      result = `<<eval error: ${e.message}>>`;
    }
    ok({
      op: 'evaluate',
      url,
      result,
      console_log: logs.console_log,
      network_log: logs.network_log,
    });
  });
}

// ---------- op: intercept_xhr ----------

async function opInterceptXhr(cmd) {
  const url = cmd.url;
  const pattern = cmd.pattern;
  if (!url) return fail('intercept_xhr', 'url required');
  if (!pattern) return fail('intercept_xhr', 'pattern required');
  const timeout = cmd.timeout_ms || DEFAULT_TIMEOUT_MS;
  const re = new RegExp(pattern);

  await withContext(cmd.session, async (ctx) => {
    const page = await ctx.newPage();
    const logs = instrumentPage(page);
    const intercepted = [];
    page.on('request', (req) => {
      if (re.test(req.url())) {
        intercepted.push({
          method: req.method(),
          url: req.url(),
          headers: req.headers(),
          post_data: req.postData(),
        });
      }
    });
    await page.goto(url, { waitUntil: 'networkidle', timeout });
    ok({
      op: 'intercept_xhr',
      url,
      pattern,
      intercepted,
      console_log: logs.console_log,
      network_log: logs.network_log,
    });
  });
}

// ---------- op: fill_login ----------

async function opFillLogin(cmd) {
  const { url, selector_user, selector_pass, username, password } = cmd;
  if (!url) return fail('fill_login', 'url required');
  if (!selector_user || !selector_pass) {
    return fail('fill_login', 'selector_user + selector_pass required');
  }
  if (username == null || password == null) {
    return fail('fill_login', 'username + password required');
  }
  const submit = cmd.submit_selector || 'button[type=submit], input[type=submit]';
  const timeout = cmd.timeout_ms || DEFAULT_TIMEOUT_MS;

  await withContext(cmd.session, async (ctx) => {
    const page = await ctx.newPage();
    const logs = instrumentPage(page);
    await page.goto(url, { waitUntil: 'load', timeout });
    await page.fill(selector_user, username, { timeout });
    await page.fill(selector_pass, password, { timeout });
    // Submit and wait for the resulting navigation OR for the URL to
    // change in-place (SPA login). Either is acceptable.
    await Promise.race([
      page.click(submit, { timeout }).then(() =>
        page.waitForLoadState('networkidle', { timeout })),
      page.waitForURL(() => true, { timeout, waitUntil: 'networkidle' }),
    ]).catch(() => { /* fall through with whatever state we have */ });

    const cookies = await cookiesAsMap(ctx);
    const storage = await page.evaluate(() => {
      const out = {};
      for (let i = 0; i < window.sessionStorage.length; i++) {
        const k = window.sessionStorage.key(i);
        if (k) out[k] = window.sessionStorage.getItem(k);
      }
      return out;
    }).catch(() => ({}));
    const html = truncate(await page.content(), MAX_HTML_BYTES);
    ok({
      op: 'fill_login',
      url,
      final_url: page.url(),
      cookies,
      session_storage: storage,
      html,
      console_log: logs.console_log,
      network_log: logs.network_log,
    });
  });
}

// ---------- op: dom_xss_probe ----------

async function opDomXssProbe(cmd) {
  const { url, param, payload } = cmd;
  if (!url) return fail('dom_xss_probe', 'url required');
  if (!param) return fail('dom_xss_probe', 'param required');
  if (payload == null) return fail('dom_xss_probe', 'payload required');
  const timeout = cmd.timeout_ms || DEFAULT_TIMEOUT_MS;

  // Inject the payload into the given query parameter. Caller is
  // responsible for supplying a payload that, when reflected into the
  // DOM, calls our marker: `window.__bulwark_xss_fired = '<token>'`.
  const token = `XSS_${Date.now().toString(36)}`;
  const sentinel = `<svg onload="window.__bulwark_xss_fired='${token}'">`;
  // If caller supplied a placeholder {{TOKEN}} use it; otherwise use
  // the bare sentinel for cases where the operator only cares whether
  // *any* HTML payload renders.
  const probe = String(payload).includes('{{TOKEN}}')
    ? String(payload).replaceAll('{{TOKEN}}', token)
    : sentinel;

  const probedUrl = new URL(url);
  probedUrl.searchParams.set(param, probe);

  await withContext(cmd.session, async (ctx) => {
    const page = await ctx.newPage();
    const logs = instrumentPage(page);
    await page.goto(probedUrl.toString(), { waitUntil: 'load', timeout });
    // Give the page a tick to fire DOM events.
    await page.waitForTimeout(250);
    const fired = await page.evaluate(
      // eslint-disable-next-line no-undef
      () => typeof window.__bulwark_xss_fired === 'string'
        ? window.__bulwark_xss_fired
        : null
    );
    ok({
      op: 'dom_xss_probe',
      url: probedUrl.toString(),
      param,
      payload: probe,
      token,
      fired: fired !== null,
      fired_token: fired,
      console_log: logs.console_log,
      network_log: logs.network_log,
    });
  });
}

// ---------- main ----------

async function main() {
  // Read one line from stdin.
  let raw = '';
  for await (const chunk of process.stdin) raw += chunk;
  raw = raw.trim();
  if (!raw) return fail('?', 'empty stdin — no JSON command');
  let cmd;
  try { cmd = JSON.parse(raw); }
  catch (e) { return fail('?', `JSON parse error: ${e.message}`); }
  const op = String(cmd.op || '').trim();
  switch (op) {
    case 'navigate':       return await opNavigate(cmd);
    case 'screenshot':     return await opScreenshot(cmd);
    case 'evaluate':       return await opEvaluate(cmd);
    case 'intercept_xhr':  return await opInterceptXhr(cmd);
    case 'fill_login':     return await opFillLogin(cmd);
    case 'dom_xss_probe':  return await opDomXssProbe(cmd);
    default: return fail(op || '?', `unknown op: '${op}'`);
  }
}

main().catch((e) => fail('?', e));
