'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { verifyExternal, verifyAltcha, PROVIDER_INFO } = require('../src/providers');

function jsonResponse(body, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    text: async () => (typeof body === 'string' ? body : JSON.stringify(body)),
  };
}

function makeFakeFetch(handler) {
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    const call = { url, init };
    calls.push(call);
    const result = handler(url, init, calls.length);
    if (result instanceof Error) throw result;
    return result;
  };
  return { fetchImpl, calls };
}

test('provider metadata covers all external providers', () => {
  for (const id of ['turnstile', 'hcaptcha', 'recaptcha', 'friendly', 'altcha']) {
    assert.ok(PROVIDER_INFO[id], `missing metadata for ${id}`);
    assert.equal(PROVIDER_INFO[id].id, id);
    assert.ok(PROVIDER_INFO[id].name);
    assert.ok(PROVIDER_INFO[id].secretLabel);
  }
});

test('turnstile: posts form data to siteverify and normalizes success', async () => {
  const { fetchImpl, calls } = makeFakeFetch(() =>
    jsonResponse({ success: true, hostname: 'example.com', challenge_ts: '2026-12-19T00:00:00Z', action: 'login' })
  );
  const result = await verifyExternal({
    provider: 'turnstile',
    token: 'tok-123',
    secret: 'sec-abc',
    remoteip: '203.0.113.9',
    fetchImpl,
  });
  assert.equal(result.success, true);
  assert.deepEqual(result.error_codes, []);
  assert.equal(result.details.hostname, 'example.com');
  assert.equal(result.details.action, 'login');
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://challenges.cloudflare.com/turnstile/v0/siteverify');
  assert.equal(calls[0].init.method, 'POST');
  const body = new URLSearchParams(calls[0].init.body.toString());
  assert.equal(body.get('secret'), 'sec-abc');
  assert.equal(body.get('response'), 'tok-123');
  assert.equal(body.get('remoteip'), '203.0.113.9');
});

test('turnstile: failure passes through error codes', async () => {
  const { fetchImpl } = makeFakeFetch(() => jsonResponse({ success: false, 'error-codes': ['invalid-input-response'] }));
  const result = await verifyExternal({ provider: 'turnstile', token: 'bad', secret: 's', fetchImpl });
  assert.equal(result.success, false);
  assert.deepEqual(result.error_codes, ['invalid-input-response']);
});

test('hcaptcha: posts to hcaptcha siteverify and normalizes details', async () => {
  const { fetchImpl, calls } = makeFakeFetch(() =>
    jsonResponse({ success: true, hostname: 'app.example.com', credit: true, score: 0.9, 'error-codes': [] })
  );
  const result = await verifyExternal({ provider: 'hcaptcha', token: 'hc-token', secret: 'hc-secret', fetchImpl });
  assert.equal(result.success, true);
  assert.equal(calls[0].url, 'https://api.hcaptcha.com/siteverify');
  assert.equal(result.details.hostname, 'app.example.com');
  assert.equal(result.details.score, 0.9);
  assert.equal(result.details.credit, true);
});

test('recaptcha: score threshold and action checks', async () => {
  let payload = { success: true, score: 0.9, action: 'checkout', hostname: 'shop.example.com' };
  const { fetchImpl, calls } = makeFakeFetch(() => jsonResponse(payload));

  const pass = await verifyExternal({
    provider: 'recaptcha',
    token: 't',
    secret: 's',
    options: { min_score: 0.5, expected_action: 'checkout' },
    fetchImpl,
  });
  assert.equal(pass.success, true);
  assert.equal(pass.details.score, 0.9);
  assert.equal(pass.details.min_score, 0.5);
  assert.equal(calls[0].url, 'https://www.google.com/recaptcha/api/siteverify');

  payload = { success: true, score: 0.2, action: 'checkout' };
  const lowScore = await verifyExternal({
    provider: 'recaptcha',
    token: 't',
    secret: 's',
    options: { min_score: 0.5 },
    fetchImpl,
  });
  assert.equal(lowScore.success, false);
  assert.ok(lowScore.error_codes.includes('score-below-threshold'));

  payload = { success: true, score: 0.9, action: 'login' };
  const wrongAction = await verifyExternal({
    provider: 'recaptcha',
    token: 't',
    secret: 's',
    options: { expected_action: 'checkout' },
    fetchImpl,
  });
  assert.equal(wrongAction.success, false);
  assert.ok(wrongAction.error_codes.includes('action-mismatch'));

  // Upstream rejection
  payload = { success: false, 'error-codes': ['timeout-or-duplicate'] };
  const rejected = await verifyExternal({ provider: 'recaptcha', token: 't', secret: 's', fetchImpl });
  assert.equal(rejected.success, false);
  assert.deepEqual(rejected.error_codes, ['timeout-or-duplicate']);
});

test('friendly: uses JSON body + X-API-Key header and parses v2 response', async () => {
  let payload = {
    success: true,
    data: {
      event_id: 'evt_1',
      challenge: { timestamp: '2026-12-19T00:00:00Z', origin: 'https://example.com' },
    },
  };
  const { fetchImpl, calls } = makeFakeFetch(() => jsonResponse(payload));

  const ok = await verifyExternal({
    provider: 'friendly',
    token: 'fr-token',
    secret: 'A1key',
    options: { sitekey: 'FC123' },
    fetchImpl,
  });
  assert.equal(ok.success, true);
  assert.equal(ok.details.origin, 'https://example.com');
  assert.equal(calls[0].url, 'https://global.frcapi.com/api/v2/captcha/siteverify');
  assert.equal(calls[0].init.headers['X-API-Key'], 'A1key');
  const sent = JSON.parse(calls[0].init.body);
  assert.deepEqual(sent, { response: 'fr-token', sitekey: 'FC123' });

  payload = { success: false, error: { error_code: 'response_invalid', detail: 'bad response' } };
  const fail = await verifyExternal({ provider: 'friendly', token: 'x', secret: 'A1key', fetchImpl });
  assert.equal(fail.success, false);
  assert.deepEqual(fail.error_codes, ['response_invalid']);
  assert.equal(fail.details.upstream_message, 'bad response');
});

test('network errors and non-JSON upstream responses set upstream_error', async () => {
  const { fetchImpl: failing } = makeFakeFetch(() => new Error('connect ECONNREFUSED'));
  const unreachable = await verifyExternal({ provider: 'turnstile', token: 't', secret: 's', fetchImpl: failing });
  assert.equal(unreachable.success, false);
  assert.equal(unreachable.upstream_error, true);
  assert.deepEqual(unreachable.error_codes, ['upstream_unreachable']);

  const { fetchImpl: html } = makeFakeFetch(() => jsonResponse('<html>Bad Gateway</html>', 502));
  const upstreamError = await verifyExternal({ provider: 'hcaptcha', token: 't', secret: 's', fetchImpl: html });
  assert.equal(upstreamError.success, false);
  assert.equal(upstreamError.upstream_error, true);
  assert.deepEqual(upstreamError.error_codes, ['upstream_error']);
});

test('unknown provider returns error instead of throwing', async () => {
  const result = await verifyExternal({ provider: 'nope', token: 't', secret: 's', fetchImpl: fetch });
  assert.equal(result.success, false);
  assert.deepEqual(result.error_codes, ['unknown_provider']);
});

/* --------------------------------- ALTCHA --------------------------------- */

function makeAltcha(overrides = {}) {
  const hmacKey = 'altcha-test-hmac-key';
  const algorithm = overrides.algorithm || 'SHA-256';
  const nodeAlgo = { 'SHA-1': 'sha1', 'SHA-256': 'sha256', 'SHA-512': 'sha512' }[algorithm];
  const salt = overrides.salt || 'random-salt-123';
  const number = overrides.number !== undefined ? overrides.number : 42;
  const challenge = crypto.createHash(nodeAlgo).update(salt + number).digest('hex');
  const signature = crypto.createHmac(nodeAlgo, hmacKey).update(challenge).digest('hex');
  const payload = {
    algorithm,
    challenge: overrides.challenge || challenge,
    number,
    salt,
    signature: overrides.signature || signature,
  };
  return { token: Buffer.from(JSON.stringify(payload)).toString('base64'), hmacKey, challenge };
}

test('altcha: verifies valid SHA-256, SHA-1 and SHA-512 payloads', () => {
  for (const algorithm of ['SHA-256', 'SHA-1', 'SHA-512']) {
    const { token, hmacKey } = makeAltcha({ algorithm });
    const result = verifyAltcha(token, hmacKey);
    assert.equal(result.success, true, `${algorithm} should verify`);
    assert.deepEqual(result.error_codes, []);
    assert.equal(result.details.algorithm, algorithm);
  }
});

test('altcha: rejects wrong solution, wrong key, expired and unsupported payloads', () => {
  const { token, hmacKey } = makeAltcha();
  assert.equal(verifyAltcha(token, 'wrong-key').success, false);
  assert.deepEqual(verifyAltcha(token, 'wrong-key').error_codes, ['invalid_solution']);

  const tampered = makeAltcha({ challenge: '0'.repeat(64) });
  assert.deepEqual(verifyAltcha(tampered.token, hmacKey).error_codes, ['invalid_solution']);

  const expired = makeAltcha({ salt: 'salt-1?expires=1000000000' });
  assert.deepEqual(verifyAltcha(expired.token, hmacKey, 2_000_000_000_000).error_codes, ['expired']);

  const future = makeAltcha({ salt: `salt-2?expires=${Math.floor(Date.now() / 1000) + 3600}` });
  assert.equal(verifyAltcha(future.token, hmacKey).success, true);

  const base = makeAltcha();
  const payload = JSON.parse(Buffer.from(base.token, 'base64').toString('utf8'));
  payload.algorithm = 'MD5';
  const unsupportedToken = Buffer.from(JSON.stringify(payload)).toString('base64');
  assert.deepEqual(verifyAltcha(unsupportedToken, base.hmacKey).error_codes, ['unsupported_algorithm']);

  assert.deepEqual(verifyAltcha('not-base64-json!!', hmacKey).error_codes, ['invalid_payload']);
  assert.deepEqual(verifyAltcha(Buffer.from('{"algorithm":"SHA-256"}').toString('base64'), hmacKey).error_codes, ['invalid_payload']);
  assert.deepEqual(verifyAltcha('', hmacKey).error_codes, ['invalid_payload']);
});
