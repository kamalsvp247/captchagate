'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { openDb } = require('../src/db');
const { createCheckoutSession, verifyStripeSignature, applyStripeEvent } = require('../src/billing');

function signHeader(rawBody, secret, timestamp) {
  const sig = crypto.createHmac('sha256', secret).update(`${timestamp}.${rawBody}`).digest('hex');
  return `t=${timestamp},v1=${sig}`;
}

test('verifyStripeSignature accepts valid signatures and rejects tampering', () => {
  const secret = 'whsec_test_secret_123';
  const body = JSON.stringify({ id: 'evt_1', type: 'checkout.session.completed' });
  const now = 1_800_000_000;
  const header = signHeader(body, secret, now);

  assert.equal(verifyStripeSignature(body, header, secret, { nowSec: now }), true);
  assert.equal(verifyStripeSignature(body + ' ', header, secret, { nowSec: now }), false);
  assert.equal(verifyStripeSignature(body, header, 'wrong_secret', { nowSec: now }), false);

  // Outside the 5-minute tolerance window
  assert.equal(verifyStripeSignature(body, header, secret, { nowSec: now + 301 }), false);
  assert.equal(verifyStripeSignature(body, header, secret, { nowSec: now - 301 }), false);
  assert.equal(verifyStripeSignature(body, header, secret, { nowSec: now + 299 }), true);

  // Multiple signatures: one valid is enough
  const multi = `t=${now},v1=${'0'.repeat(64)},v1=${header.split('v1=')[1]}`;
  assert.equal(verifyStripeSignature(body, multi, secret, { nowSec: now }), true);

  // Malformed headers
  assert.equal(verifyStripeSignature(body, '', secret, { nowSec: now }), false);
  assert.equal(verifyStripeSignature(body, `v1=${'a'.repeat(64)}`, secret, { nowSec: now }), false);
  assert.equal(verifyStripeSignature(body, `t=${now}`, secret, { nowSec: now }), false);
  assert.equal(verifyStripeSignature(body, header, '', { nowSec: now }), false);
});

test('applyStripeEvent upgrades and downgrades users', () => {
  const db = openDb(':memory:');
  const now = Math.floor(Date.now() / 1000);
  db.prepare("INSERT INTO users (id, email, password_hash, plan, site_key, created_at) VALUES (1, 'a@example.com', 'x', 'free', 'cg_site_a', ?)").run(now);
  db.prepare("INSERT INTO users (id, email, password_hash, plan, site_key, created_at) VALUES (2, 'b@example.com', 'x', 'free', 'cg_site_b', ?)").run(now);

  let change = applyStripeEvent(db, {
    type: 'checkout.session.completed',
    data: { object: { client_reference_id: '1', customer: 'cus_123', metadata: { user_id: '1', plan: 'pro' } } },
  });
  assert.match(change, /upgraded user 1 to pro/);
  let user = db.prepare('SELECT * FROM users WHERE id = 1').get();
  assert.equal(user.plan, 'pro');
  assert.equal(user.stripe_customer_id, 'cus_123');

  // Subscription update to business plan
  change = applyStripeEvent(db, {
    type: 'customer.subscription.updated',
    data: { object: { customer: 'cus_123', status: 'active', metadata: { plan: 'business' } } },
  });
  assert.match(change, /updated user 1 to business/);
  assert.equal(db.prepare('SELECT plan FROM users WHERE id = 1').get().plan, 'business');

  // Past-due subscription keeps plan for now
  change = applyStripeEvent(db, {
    type: 'customer.subscription.updated',
    data: { object: { customer: 'cus_123', status: 'past_due', metadata: { plan: 'business' } } },
  });
  assert.equal(change, 'ignored');
  assert.equal(db.prepare('SELECT plan FROM users WHERE id = 1').get().plan, 'business');

  // Unpaid subscription downgrades
  change = applyStripeEvent(db, {
    type: 'customer.subscription.updated',
    data: { object: { customer: 'cus_123', status: 'unpaid', metadata: { plan: 'business' } } },
  });
  assert.match(change, /downgraded user 1 to free/);
  assert.equal(db.prepare('SELECT plan FROM users WHERE id = 1').get().plan, 'free');

  // Re-upgrade then cancel
  applyStripeEvent(db, {
    type: 'checkout.session.completed',
    data: { object: { customer: 'cus_123', metadata: { user_id: '1', plan: 'pro' } } },
  });
  change = applyStripeEvent(db, {
    type: 'customer.subscription.deleted',
    data: { object: { customer: 'cus_123' } },
  });
  assert.match(change, /downgraded user 1 to free/);

  // Unknown customer / invalid plan / bad events are ignored without throwing
  assert.equal(applyStripeEvent(db, { type: 'customer.subscription.deleted', data: { object: { customer: 'cus_unknown' } } }), 'ignored');
  assert.equal(applyStripeEvent(db, { type: 'checkout.session.completed', data: { object: { metadata: { user_id: '2', plan: 'free' } } } }), 'ignored');
  assert.equal(applyStripeEvent(db, { type: 'checkout.session.completed', data: { object: { metadata: { user_id: '999', plan: 'pro' } } } }), 'ignored');
  assert.equal(applyStripeEvent(db, null), 'ignored');
  assert.equal(applyStripeEvent(db, { type: 'ping' }), 'ignored');
  assert.equal(db.prepare('SELECT plan FROM users WHERE id = 2').get().plan, 'free');

  db.close();
});

test('createCheckoutSession posts the expected Stripe parameters', async () => {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    return { ok: true, status: 200, json: async () => ({ id: 'cs_test_1', url: 'https://checkout.stripe.com/c/pay/cs_test_1' }) };
  };

  const session = await createCheckoutSession({
    secretKey: 'sk_test_abc',
    priceId: 'price_pro_123',
    baseUrl: 'https://captchagate.fly.dev',
    user: { id: 7, email: 'buyer@example.com' },
    plan: 'pro',
    fetchImpl,
  });

  assert.equal(session.url, 'https://checkout.stripe.com/c/pay/cs_test_1');
  assert.equal(session.id, 'cs_test_1');
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://api.stripe.com/v1/checkout/sessions');
  assert.equal(calls[0].init.method, 'POST');
  assert.equal(
    calls[0].init.headers.Authorization,
    'Basic ' + Buffer.from('sk_test_abc:').toString('base64')
  );
  const params = new URLSearchParams(calls[0].init.body);
  assert.equal(params.get('mode'), 'subscription');
  assert.equal(params.get('line_items[0][price]'), 'price_pro_123');
  assert.equal(params.get('line_items[0][quantity]'), '1');
  assert.equal(params.get('client_reference_id'), '7');
  assert.equal(params.get('metadata[user_id]'), '7');
  assert.equal(params.get('metadata[plan]'), 'pro');
  assert.equal(params.get('customer_email'), 'buyer@example.com');
  assert.equal(params.get('success_url'), 'https://captchagate.fly.dev/dashboard?billing=success');
  assert.equal(params.get('cancel_url'), 'https://captchagate.fly.dev/dashboard?billing=cancelled');
});

test('createCheckoutSession surfaces Stripe errors', async () => {
  const fetchImpl = async () => ({
    ok: false,
    status: 400,
    json: async () => ({ error: { message: 'No such price: price_x' } }),
  });
  await assert.rejects(
    createCheckoutSession({
      secretKey: 'sk_test_abc',
      priceId: 'price_x',
      baseUrl: 'https://example.com',
      user: { id: 1, email: 'a@example.com' },
      plan: 'pro',
      fetchImpl,
    }),
    /No such price/
  );

  const badJson = async () => ({ ok: true, status: 200, json: async () => { throw new Error('bad json'); } });
  await assert.rejects(
    createCheckoutSession({
      secretKey: 'sk_test_abc',
      priceId: 'price_x',
      baseUrl: 'https://example.com',
      user: { id: 1, email: 'a@example.com' },
      plan: 'pro',
      fetchImpl: badJson,
    }),
    /Stripe request failed/
  );
});
