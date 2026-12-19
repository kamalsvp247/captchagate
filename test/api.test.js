'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { loadConfig, PLANS } = require('../src/config');
const { createApp } = require('../src/app');
const cg = require('../src/crypto');

const APP_SECRET = 'test-secret-0123456789abcdef0123456789abcdef';

let tmpDir;
let app;
let server;
let base;

function makeClient() {
  let cookie = '';
  const client = {
    get cookie() {
      return cookie;
    },
    async request(method, urlPath, { body, headers = {}, withCookie = true, rawBody, origin } = {}) {
      const h = { ...headers };
      if (body !== undefined || rawBody !== undefined) h['Content-Type'] = 'application/json';
      if (origin !== null && method !== 'GET' && method !== 'HEAD' && !('Origin' in h)) {
        h.Origin = origin === undefined ? base : origin;
      }
      if (withCookie && cookie) h.Cookie = cookie;
      const res = await fetch(base + urlPath, {
        method,
        headers: h,
        body: rawBody !== undefined ? rawBody : body !== undefined ? JSON.stringify(body) : undefined,
        redirect: 'manual',
      });
      const setCookies = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
      const setCookie = setCookies[0] || res.headers.get('set-cookie');
      if (setCookie) {
        const pair = setCookie.split(';')[0];
        cookie = pair.endsWith('=') ? '' : pair;
      }
      const text = await res.text();
      let data = null;
      try {
        data = text ? JSON.parse(text) : null;
      } catch {
        data = null;
      }
      return { status: res.status, headers: res.headers, data, text };
    },
    get(p, opts) {
      return this.request('GET', p, opts);
    },
    post(p, body, opts = {}) {
      return this.request('POST', p, { ...opts, body });
    },
    put(p, body, opts = {}) {
      return this.request('PUT', p, { ...opts, body });
    },
    del(p, opts) {
      return this.request('DELETE', p, opts);
    },
  };
  return client;
}

let emailCounter = 0;
async function signup(extra = {}) {
  const client = makeClient();
  emailCounter += 1;
  const email = `user${emailCounter}.${Date.now()}@example.com`;
  const password = 'supersecret123';
  const res = await client.post('/api/auth/signup', { email, password, ...extra });
  assert.equal(res.status, 201, `signup failed: ${res.text}`);
  return {
    client,
    email,
    password,
    apiKey: res.data.firstApiKey.key,
    user: res.data.user,
    siteKey: res.data.user.siteKey,
  };
}

function authHeaders(apiKey) {
  return { Authorization: `Bearer ${apiKey}` };
}

function solve(salt, difficulty) {
  const nonce = cg.findPowSolution(salt, difficulty, 5_000_000);
  assert.notEqual(nonce, null, 'could not solve proof-of-work in time');
  return nonce;
}

function findWrongNonce(salt, difficulty, correctNonce) {
  for (let n = correctNonce + 1; n < correctNonce + 1000; n += 1) {
    if (!cg.verifyPowSolution(salt, n, difficulty)) return n;
  }
  throw new Error('no wrong nonce found');
}

async function issuePassToken(client, siteKey, origin = base) {
  const challenge = await client.post('/api/widget/challenge', { siteKey, origin });
  assert.equal(challenge.status, 200, `challenge failed: ${challenge.text}`);
  const nonce = solve(challenge.data.salt, challenge.data.difficulty);
  const verified = await client.post('/api/widget/verify', {
    siteKey,
    challengeId: challenge.data.id,
    nonce,
    origin,
  });
  assert.equal(verified.status, 200, `widget verify failed: ${verified.text}`);
  return { token: verified.data.token, challenge: challenge.data, nonce };
}

test.before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'captchagate-test-'));
  const config = loadConfig({
    NODE_ENV: 'test',
    DATA_DIR: tmpDir,
    BASE_URL: 'https://app.example.test',
    APP_SECRET,
    WIDGET_DIFFICULTY: '2',
    DEMO_DIFFICULTY: '1',
  });
  app = createApp({ config });
  server = http.createServer(app.handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

test.after(async () => {
  await new Promise((resolve) => server.close(resolve));
  app.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

/* --------------------------------- static -------------------------------- */

test('pages, assets and health endpoint are served', async () => {
  const client = makeClient();

  const health = await client.get('/healthz');
  assert.equal(health.status, 200);
  assert.equal(health.data.ok, true);

  const landing = await client.get('/');
  assert.equal(landing.status, 200);
  assert.match(landing.text, /One API to verify/);
  assert.match(landing.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  assert.equal(landing.headers.get('x-frame-options'), 'DENY');
  assert.equal(landing.headers.get('x-content-type-options'), 'nosniff');
  assert.match(landing.headers.get('strict-transport-security'), /max-age=31536000/);

  for (const page of ['/docs', '/dashboard', '/login', '/signup']) {
    const res = await client.get(page);
    assert.equal(res.status, 200, `${page} should be 200`);
    assert.match(res.headers.get('content-type'), /text\/html/);
  }

  const frame = await client.get('/widget/frame?demo=1');
  assert.equal(frame.status, 200);
  assert.match(frame.headers.get('content-security-policy'), /frame-ancestors \*/);

  const widget = await client.get('/widget.js');
  assert.equal(widget.status, 200);
  assert.equal(widget.headers.get('access-control-allow-origin'), '*');
  assert.match(widget.headers.get('content-type'), /javascript/);

  const alias = await client.get('/assets/widget.js');
  assert.equal(alias.status, 200);
  assert.equal(alias.text, widget.text);

  const css = await client.get('/assets/styles.css');
  assert.equal(css.status, 200);
  assert.match(css.headers.get('content-type'), /text\/css/);

  const favicon = await client.get('/favicon.svg');
  assert.equal(favicon.status, 200);
  assert.equal(favicon.headers.get('content-type'), 'image/svg+xml');

  const robots = await client.get('/robots.txt');
  assert.equal(robots.status, 200);
  assert.match(robots.text, /Disallow: \/api\//);

  const missing = await client.get('/no-such-page');
  assert.equal(missing.status, 404);

  const missingApi = await client.get('/api/nope');
  assert.equal(missingApi.status, 404);
  assert.equal(missingApi.data.error, 'not_found');
});

/* ---------------------------------- auth ---------------------------------- */

test('signup validates input, creates a session and first API key', async () => {
  const client = makeClient();

  let res = await client.post('/api/auth/signup', { email: 'not-an-email', password: 'supersecret123' });
  assert.equal(res.status, 400);
  assert.equal(res.data.error, 'invalid_email');

  res = await client.post('/api/auth/signup', { email: 'short@example.com', password: 'short' });
  assert.equal(res.status, 400);
  assert.equal(res.data.error, 'invalid_password');

  res = await client.post(
    '/api/auth/signup',
    { email: `origin${Date.now()}@example.com`, password: 'supersecret123' },
    { origin: 'https://evil.example' }
  );
  assert.equal(res.status, 403);
  assert.equal(res.data.error, 'bad_origin');

  const email = `auth${Date.now()}@example.com`;
  res = await client.post('/api/auth/signup', { email, password: 'supersecret123' });
  assert.equal(res.status, 201);
  assert.equal(res.data.success, true);
  assert.equal(res.data.user.email, email);
  assert.equal(res.data.user.plan, 'free');
  assert.equal(res.data.user.planName, 'Free');
  assert.equal(res.data.user.quota, PLANS.free.quota);
  assert.match(res.data.user.siteKey, /^cg_site_[0-9a-f]{24}$/);
  assert.match(res.data.firstApiKey.key, /^cg_live_/);
  assert.equal(res.data.user.password_hash, undefined);
  assert.match(client.cookie, /^cg_session=/);

  const me = await client.get('/api/auth/me');
  assert.equal(me.status, 200);
  assert.equal(me.data.user.email, email);

  // Duplicate signup
  const dup = await makeClient().post('/api/auth/signup', { email, password: 'supersecret123' });
  assert.equal(dup.status, 409);
  assert.equal(dup.data.error, 'email_taken');

  // Logout invalidates the session
  const out = await client.post('/api/auth/logout', {});
  assert.equal(out.status, 200);
  const after = await client.get('/api/auth/me');
  assert.equal(after.status, 401);
  assert.equal(after.data.error, 'not_authenticated');

  // Login
  const loginClient = makeClient();
  res = await loginClient.post('/api/auth/login', { email, password: 'wrong-password' });
  assert.equal(res.status, 401);
  assert.equal(res.data.error, 'invalid_credentials');

  res = await loginClient.post('/api/auth/login', { email, password: 'supersecret123' });
  assert.equal(res.status, 200);
  assert.equal(res.data.user.email, email);
  assert.equal(res.data.firstApiKey, undefined);
  const meAgain = await loginClient.get('/api/auth/me');
  assert.equal(meAgain.status, 200);
  assert.equal(meAgain.data.user.email, email);
});

test('dashboard requires a session', async () => {
  const client = makeClient();
  for (const [method, p] of [
    ['GET', '/api/overview'],
    ['GET', '/api/keys'],
    ['GET', '/api/providers'],
    ['GET', '/api/billing'],
    ['POST', '/api/console/verify'],
  ]) {
    const res = await client.request(method, p, { body: method === 'POST' ? {} : undefined });
    assert.equal(res.status, 401, `${method} ${p} should require auth`);
  }
});

/* -------------------------------- API keys -------------------------------- */

test('API keys: create, list, revoke and enforce plan limit', async () => {
  const { client, apiKey } = await signup();

  let res = await client.get('/api/keys');
  assert.equal(res.status, 200);
  assert.equal(res.data.keys.length, 1);
  assert.equal(res.data.keys[0].name, 'Default');
  assert.ok(!JSON.stringify(res.data).includes(apiKey), 'full API key must never be listed');

  res = await client.post('/api/keys', { name: 'Staging' });
  assert.equal(res.status, 201);
  assert.match(res.data.key.key, /^cg_live_/);
  assert.ok(res.data.key.prefix.endsWith('…'));
  const stagingKey = res.data.key.key;

  res = await client.post('/api/keys', { name: 'Third' });
  assert.equal(res.status, 201);

  // Free plan allows 3 active keys.
  res = await client.post('/api/keys', { name: 'Fourth' });
  assert.equal(res.status, 403);
  assert.equal(res.data.error, 'key_limit_reached');

  res = await client.get('/api/keys');
  assert.equal(res.data.keys.length, 3);
  const stagingRecord = res.data.keys.find((k) => k.name === 'Staging');

  // Revoke one
  res = await client.del(`/api/keys/${stagingRecord.id}`);
  assert.equal(res.status, 200);
  res = await client.get('/api/keys');
  assert.equal(res.data.keys.find((k) => k.name === 'Staging').revoked, true);

  // Revoked key is rejected, active one works
  res = await makeClient().get('/v1/me', { headers: authHeaders(stagingKey) });
  assert.equal(res.status, 401);
  assert.equal(res.data.error, 'invalid_api_key');

  const me = await makeClient().get('/v1/me', { headers: authHeaders(apiKey) });
  assert.equal(me.status, 200);
  assert.equal(me.data.account.plan, 'free');
  assert.equal(me.data.account.quota, 1000);
  assert.match(me.data.key.prefix, /^cg_live_/);

  // X-API-Key header works too
  const alt = await makeClient().get('/v1/me', { headers: { 'X-API-Key': apiKey } });
  assert.equal(alt.status, 200);

  // Can create a replacement after revoking
  res = await client.post('/api/keys', { name: 'Replacement' });
  assert.equal(res.status, 201);

  // Unknown key id
  res = await client.del('/api/keys/999999');
  assert.equal(res.status, 404);
});

/* -------------------------------- providers ------------------------------- */

test('provider secrets are encrypted at rest, masked and removable', async () => {
  const { client } = await signup();
  const secret = '0x4AAAAAAATurnstileSecretValue9876';

  let res = await client.put('/api/providers/turnstile', { secret });
  assert.equal(res.status, 200);
  assert.equal(res.data.provider.configured, true);
  assert.equal(res.data.provider.secretHint, '••••9876');
  assert.ok(!res.text.includes(secret));

  // Stored encrypted, decryptable with APP_SECRET
  const row = app.db.prepare("SELECT secret_enc, secret_hint, site_key FROM provider_configs WHERE provider = 'turnstile'").get();
  assert.ok(row);
  assert.notEqual(row.secret_enc, secret);
  assert.ok(!row.secret_enc.includes(secret));
  assert.equal(cg.decryptSecret(row.secret_enc, APP_SECRET), secret);

  const providers = await client.get('/api/providers');
  assert.equal(providers.status, 200);
  assert.equal(providers.data.providers.length, 6);
  const turnstile = providers.data.providers.find((p) => p.id === 'turnstile');
  assert.equal(turnstile.configured, true);
  assert.equal(turnstile.kind, 'external');
  assert.ok(!providers.text.includes(secret), 'secret must never be returned');
  const builtin = providers.data.providers.find((p) => p.id === 'captchagate');
  assert.equal(builtin.kind, 'builtin');
  assert.equal(builtin.configured, true);

  // Validation
  res = await client.put('/api/providers/turnstile', { secret: '' });
  assert.equal(res.status, 400);
  assert.equal(res.data.error, 'missing_secret');

  res = await client.put('/api/providers/captchagate', { secret: 'x' });
  assert.equal(res.status, 400);
  assert.equal(res.data.error, 'unknown_provider');

  res = await client.put('/api/providers/recaptcha', { secret: 'recaptcha-secret', minScore: 1.5 });
  assert.equal(res.status, 400);
  assert.equal(res.data.error, 'invalid_min_score');

  res = await client.put('/api/providers/recaptcha', { secret: 'recaptcha-secret', minScore: 0.7, expectedAction: 'checkout' });
  assert.equal(res.status, 200);
  assert.deepEqual(res.data.provider.options, { min_score: 0.7, expected_action: 'checkout' });

  res = await client.put('/api/providers/friendly', { secret: 'A1friendlyKey', siteKey: 'FCpublicSiteKey' });
  assert.equal(res.status, 200);
  assert.equal(res.data.provider.siteKey, 'FCpublicSiteKey');

  // Update existing secret
  res = await client.put('/api/providers/turnstile', { secret: 'rotated-turnstile-secret-1111' });
  assert.equal(res.status, 200);
  assert.equal(res.data.provider.secretHint, '••••1111');

  // Remove
  res = await client.del('/api/providers/turnstile');
  assert.equal(res.status, 200);
  const after = await client.get('/api/providers');
  assert.equal(after.data.providers.find((p) => p.id === 'turnstile').configured, false);

  res = await client.del('/api/providers/captchagate');
  assert.equal(res.status, 400);
});

/* ----------------------------- built-in widget ---------------------------- */

test('built-in widget: challenge, proof-of-work, one-time token and verification', async () => {
  const { client, apiKey, siteKey } = await signup();

  // Challenge from an unknown site key
  let res = await client.post('/api/widget/challenge', { siteKey: 'cg_site_does_not_exist' });
  assert.equal(res.status, 404);
  assert.equal(res.data.error, 'invalid_site_key');

  res = await client.post('/api/widget/challenge', {});
  assert.equal(res.status, 400);
  assert.equal(res.data.error, 'missing_site_key');

  // Valid challenge
  res = await client.post('/api/widget/challenge', { siteKey, origin: 'https://customer.example' });
  assert.equal(res.status, 200);
  assert.equal(res.data.algorithm, 'SHA-256');
  assert.equal(res.data.difficulty, 2);
  const { id, salt, difficulty } = res.data;
  const nonce = solve(salt, difficulty);

  // Wrong nonce is rejected and does not burn the challenge
  const wrongNonce = findWrongNonce(salt, difficulty, nonce);
  res = await client.post('/api/widget/verify', { siteKey, challengeId: id, nonce: wrongNonce, origin: 'https://customer.example' });
  assert.equal(res.status, 400);
  assert.equal(res.data.error, 'invalid_solution');

  // Bad nonce type
  res = await client.post('/api/widget/verify', { siteKey, challengeId: id, nonce: 'abc' });
  assert.equal(res.status, 400);
  assert.equal(res.data.error, 'invalid_nonce');

  // Correct nonce issues a pass token
  res = await client.post('/api/widget/verify', { siteKey, challengeId: id, nonce, origin: 'https://customer.example' });
  assert.equal(res.status, 200);
  assert.equal(res.data.success, true);
  assert.ok(res.data.token);
  assert.ok(res.data.expiresAt > Math.floor(Date.now() / 1000));
  const passToken = res.data.token;

  // Challenge cannot be reused
  res = await client.post('/api/widget/verify', { siteKey, challengeId: id, nonce, origin: 'https://customer.example' });
  assert.equal(res.status, 409);
  assert.equal(res.data.error, 'challenge_used');

  // Server-side verification with the API key
  const verify = (token, headers = authHeaders(apiKey)) =>
    makeClient().post('/v1/verify', { provider: 'captchagate', token }, { headers });

  res = await verify(passToken);
  assert.equal(res.status, 200);
  assert.equal(res.data.success, true);
  assert.equal(res.data.provider, 'captchagate');
  assert.deepEqual(res.data.error_codes, []);
  assert.equal(typeof res.data.verification_id, 'number');
  assert.equal(typeof res.data.latency_ms, 'number');

  // One-time use
  res = await verify(passToken);
  assert.equal(res.status, 200);
  assert.equal(res.data.success, false);
  assert.ok(res.data.error_codes.includes('token_already_used'));

  // Malformed token
  res = await verify('not.a.valid.token');
  assert.equal(res.status, 200);
  assert.equal(res.data.success, false);
  assert.ok(res.data.error_codes.includes('token_invalid'));

  // Token issued for another account
  const other = await signup();
  const otherToken = (await issuePassToken(other.client, other.siteKey)).token;
  res = await verify(otherToken);
  assert.equal(res.status, 200);
  assert.equal(res.data.success, false);
  assert.ok(res.data.error_codes.includes('token_wrong_account'));

  // Expired token signed with the app secret
  const expired = cg.signToken({ typ: 'cgp', uid: 1, sid: siteKey, jti: 'jti_expired' }, APP_SECRET, -10);
  res = await verify(expired);
  assert.equal(res.status, 200);
  assert.equal(res.data.success, false);
  assert.ok(res.data.error_codes.includes('token_expired'));
});

test('widget allowed origins restrict third-party sites but keep the dashboard origin working', async () => {
  const { client, siteKey } = await signup();

  let res = await client.put('/api/widget/settings', { allowedOrigins: ['not a url'] });
  assert.equal(res.status, 400);
  assert.equal(res.data.error, 'invalid_origin');

  res = await client.put('/api/widget/settings', { allowedOrigins: ['https://shop.example', 'http://localhost:3000'] });
  assert.equal(res.status, 200);
  assert.deepEqual(res.data.widget.allowedOrigins, ['https://shop.example', 'http://localhost:3000']);

  // Disallowed origin
  res = await client.post('/api/widget/challenge', { siteKey, origin: 'https://evil.example' });
  assert.equal(res.status, 403);
  assert.equal(res.data.error, 'origin_not_allowed');

  // Missing origin
  res = await client.post('/api/widget/challenge', { siteKey });
  assert.equal(res.status, 403);

  // Explicitly allowed origin
  res = await client.post('/api/widget/challenge', { siteKey, origin: 'https://shop.example' });
  assert.equal(res.status, 200);
  const shopChallenge = res.data;

  // Deployment origin (dashboard console) is always allowed
  res = await client.post('/api/widget/challenge', { siteKey, origin: base });
  assert.equal(res.status, 200);

  // Configured BASE_URL origin is allowed too
  res = await client.post('/api/widget/challenge', { siteKey, origin: 'https://app.example.test' });
  assert.equal(res.status, 200);

  // Clearing the allowlist re-opens the widget
  res = await client.put('/api/widget/settings', { allowedOrigins: [] });
  assert.equal(res.status, 200);
  res = await client.post('/api/widget/challenge', { siteKey, origin: 'https://anything.example' });
  assert.equal(res.status, 200);

  // Shop challenge still works end-to-end
  const nonce = solve(shopChallenge.salt, shopChallenge.difficulty);
  res = await client.post('/api/widget/verify', {
    siteKey,
    challengeId: shopChallenge.id,
    nonce,
    origin: 'https://shop.example',
  });
  assert.equal(res.status, 200);
});

test('public demo challenge can be solved and is one-time', async () => {
  const client = makeClient();
  let res = await client.post('/api/demo/challenge', {});
  assert.equal(res.status, 200);
  assert.equal(res.data.difficulty, 1);
  const challenge = res.data;
  const nonce = solve(challenge.salt, challenge.difficulty);

  res = await client.post('/api/demo/verify', { challengeId: challenge.id, nonce });
  assert.equal(res.status, 200);
  assert.equal(res.data.success, true);

  const again = await client.post('/api/demo/verify', { challengeId: challenge.id, nonce });
  assert.equal(again.status, 409);
  assert.equal(again.data.error, 'challenge_used');

  const bogus = await client.post('/api/demo/verify', { challengeId: 'dm_nope', nonce: 0 });
  assert.equal(bogus.status, 400);
  assert.equal(bogus.data.error, 'challenge_invalid');
});

/* ------------------------------- /v1/verify ------------------------------- */

test('/v1/verify validates input and reports quota headers', async () => {
  const { client, apiKey, siteKey } = await signup();
  const fresh = makeClient();

  // Missing / invalid API key
  let res = await fresh.post('/v1/verify', { provider: 'captchagate', token: 'x' });
  assert.equal(res.status, 401);
  assert.equal(res.data.error, 'invalid_api_key');
  assert.equal(res.headers.get('www-authenticate'), 'Bearer');

  res = await fresh.post('/v1/verify', { provider: 'captchagate', token: 'x' }, { headers: { Authorization: 'Bearer cg_live_bogus' } });
  assert.equal(res.status, 401);

  // Invalid JSON
  res = await fresh.request('POST', '/v1/verify', {
    headers: authHeaders(apiKey),
    rawBody: '{not json',
  });
  assert.equal(res.status, 400);
  assert.equal(res.data.error, 'invalid_json');

  res = await fresh.request('POST', '/v1/verify', {
    headers: authHeaders(apiKey),
    rawBody: '[1,2,3]',
  });
  assert.equal(res.status, 400);
  assert.equal(res.data.error, 'invalid_json');

  // Field validation
  res = await fresh.post('/v1/verify', {}, { headers: authHeaders(apiKey) });
  assert.equal(res.status, 400);
  assert.equal(res.data.error, 'missing_provider');

  res = await fresh.post('/v1/verify', { provider: 'hcaptcha' }, { headers: authHeaders(apiKey) });
  assert.equal(res.status, 400);
  assert.equal(res.data.error, 'missing_token');

  res = await fresh.post('/v1/verify', { provider: 'nope', token: 'x' }, { headers: authHeaders(apiKey) });
  assert.equal(res.status, 400);
  assert.equal(res.data.error, 'unknown_provider');

  res = await fresh.post(
    '/v1/verify',
    { provider: 'recaptcha', token: 'x', secret: 'override', min_score: 2 },
    { headers: authHeaders(apiKey) }
  );
  assert.equal(res.status, 400);
  assert.equal(res.data.error, 'invalid_min_score');

  // Unconfigured provider: 422 and not counted against quota
  res = await fresh.post('/v1/verify', { provider: 'turnstile', token: 'x' }, { headers: authHeaders(apiKey) });
  assert.equal(res.status, 422);
  assert.equal(res.data.error, 'provider_not_configured');

  const me = await fresh.get('/v1/me', { headers: authHeaders(apiKey) });
  assert.equal(me.data.account.used, 0);

  // Successful call returns quota + rate-limit headers and increments usage
  const { token } = await issuePassToken(client, siteKey);
  res = await fresh.post('/v1/verify', { provider: 'captchagate', token }, { headers: authHeaders(apiKey) });
  assert.equal(res.status, 200);
  assert.equal(res.data.success, true);
  assert.equal(res.headers.get('x-ratelimit-limit'), '60');
  // Seven earlier requests in this test passed auth and consumed rate-limit slots.
  assert.equal(Number(res.headers.get('x-ratelimit-remaining')), 52);
  assert.equal(res.headers.get('x-quota-limit'), '1000');
  assert.equal(res.headers.get('x-quota-used'), '1');
  assert.equal(res.headers.get('x-quota-remaining'), '999');

  const after = await fresh.get('/v1/me', { headers: authHeaders(apiKey) });
  assert.equal(after.data.account.used, 1);
  assert.equal(after.data.account.remaining, 999);
});

test('rate limit returns 429 with Retry-After after 60 requests per minute', async () => {
  const { apiKey } = await signup();
  const client = makeClient();
  const headers = authHeaders(apiKey);

  for (let i = 0; i < 60; i += 1) {
    const res = await client.post('/v1/verify', { provider: 'turnstile', token: 'x' }, { headers });
    assert.equal(res.status, 422, `request ${i + 1} should reach provider check`);
  }
  const blocked = await client.post('/v1/verify', { provider: 'turnstile', token: 'x' }, { headers });
  assert.equal(blocked.status, 429);
  assert.equal(blocked.data.error, 'rate_limited');
  assert.ok(Number(blocked.headers.get('retry-after')) >= 1);
  assert.equal(blocked.headers.get('x-ratelimit-remaining'), '0');
});

test('monthly quota blocks API and console verification with 429', async () => {
  const { client, apiKey, siteKey, user } = await signup();
  const me = await makeClient().get('/v1/me', { headers: authHeaders(apiKey) });
  const userId = user.id;

  const nowS = Math.floor(Date.now() / 1000);
  const insert = app.db.prepare(
    'INSERT INTO verifications (user_id, api_key_id, provider, success, error_code, latency_ms, created_at) VALUES (?, NULL, ?, ?, ?, ?, ?)'
  );
  app.db.exec('BEGIN');
  try {
    for (let i = 0; i < 1000; i += 1) insert.run(userId, 'captchagate', 1, null, 1, nowS);
    app.db.exec('COMMIT');
  } catch (err) {
    app.db.exec('ROLLBACK');
    throw err;
  }

  const { token } = await issuePassToken(client, siteKey);
  const viaApi = await makeClient().post('/v1/verify', { provider: 'captchagate', token }, { headers: authHeaders(apiKey) });
  assert.equal(viaApi.status, 429);
  assert.equal(viaApi.data.error, 'quota_exceeded');
  assert.equal(viaApi.headers.get('x-quota-used'), '1000');
  assert.equal(viaApi.headers.get('x-quota-remaining'), '0');

  const viaConsole = await client.post('/api/console/verify', { provider: 'captchagate', token });
  assert.equal(viaConsole.status, 429);
  assert.equal(viaConsole.data.error, 'quota_exceeded');

  const overview = await client.get('/api/overview');
  assert.equal(overview.status, 200);
  assert.equal(overview.data.usage.month, 1000);
  assert.equal(overview.data.usage.percent, 100);
  assert.equal(overview.data.usage.remaining, 0);
  assert.equal(me.status, 200);
});

/* -------------------------------- console --------------------------------- */

test('console verification runs without an API key and shows up as console source', async () => {
  const { client, siteKey } = await signup();
  const { token } = await issuePassToken(client, siteKey);

  const res = await client.post('/api/console/verify', { provider: 'captchagate', token });
  assert.equal(res.status, 200);
  assert.equal(res.data.success, true);

  const overview = await client.get('/api/overview');
  assert.equal(overview.status, 200);
  assert.equal(overview.data.usage.month, 1);
  assert.equal(overview.data.stats30.total, 1);
  assert.equal(overview.data.stats30.success, 1);
  assert.equal(overview.data.stats30.successRate, 100);
  assert.equal(overview.data.recent.length, 1);
  assert.equal(overview.data.recent[0].provider, 'captchagate');
  assert.equal(overview.data.recent[0].success, true);
  assert.equal(overview.data.recent[0].source, 'console');
  assert.equal(overview.data.daily.length, 14);

  // Failed verification appears in recent with error code
  const failed = await client.post('/api/console/verify', { provider: 'captchagate', token: 'bad.token' });
  assert.equal(failed.status, 200);
  assert.equal(failed.data.success, false);
  const overview2 = await client.get('/api/overview');
  assert.equal(overview2.data.recent[0].success, false);
  assert.equal(overview2.data.recent[0].errorCode, 'token_invalid');
  assert.equal(overview2.data.stats30.successRate, 50);
});

/* -------------------------------- billing --------------------------------- */

test('billing endpoints degrade gracefully when Stripe is not configured', async () => {
  const { client } = await signup();

  const billing = await client.get('/api/billing');
  assert.equal(billing.status, 200);
  assert.equal(billing.data.billingEnabled, false);
  assert.deepEqual(billing.data.pricesConfigured, { pro: false, business: false });
  assert.deepEqual(billing.data.plans.map((p) => p.id), ['free', 'pro', 'business']);

  let res = await client.post('/api/billing/checkout', { plan: 'pro' });
  assert.equal(res.status, 503);
  assert.equal(res.data.error, 'billing_not_configured');

  res = await client.post('/api/billing/checkout', { plan: 'free' });
  assert.equal(res.status, 400);
  assert.equal(res.data.error, 'invalid_plan');

  res = await client.post('/api/billing/checkout', { plan: 'enterprise' });
  assert.equal(res.status, 400);
  assert.equal(res.data.error, 'invalid_plan');

  res = await makeClient().post('/v1/stripe/webhook', { type: 'ping' });
  assert.equal(res.status, 503);
  assert.equal(res.data.error, 'billing_not_configured');
});
