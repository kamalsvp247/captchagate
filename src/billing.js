'use strict';

const crypto = require('node:crypto');
const { PLANS } = require('./config');

function createCheckoutSession({ secretKey, priceId, baseUrl, user, plan, fetchImpl = fetch }) {
  const params = new URLSearchParams();
  params.set('mode', 'subscription');
  params.set('line_items[0][price]', priceId);
  params.set('line_items[0][quantity]', '1');
  params.set('success_url', `${baseUrl}/dashboard?billing=success`);
  params.set('cancel_url', `${baseUrl}/dashboard?billing=cancelled`);
  params.set('client_reference_id', String(user.id));
  params.set('metadata[user_id]', String(user.id));
  params.set('metadata[plan]', plan);
  params.set('customer_email', user.email);
  params.set('allow_promotion_codes', 'true');

  return fetchImpl('https://api.stripe.com/v1/checkout/sessions', {
    method: 'POST',
    headers: {
      Authorization: `Basic ${Buffer.from(`${secretKey}:`).toString('base64')}`,
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: params.toString(),
    signal: AbortSignal.timeout(15_000),
  }).then(async (res) => {
    let json = null;
    try {
      json = await res.json();
    } catch {
      json = null;
    }
    if (!res.ok || !json || !json.url) {
      const message = json?.error?.message || `Stripe request failed (HTTP ${res.status})`;
      throw new Error(message);
    }
    return json;
  });
}

/**
 * Verifies the `Stripe-Signature` header: `t=<unix>,v1=<hex hmac>[,v1=...]`.
 */
function verifyStripeSignature(
  rawBody,
  header,
  secret,
  { nowSec = Math.floor(Date.now() / 1000), toleranceSec = 300 } = {}
) {
  if (typeof header !== 'string' || !header || !secret) return false;
  let timestamp = null;
  const signatures = [];
  for (const part of header.split(',')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    if (key === 't') timestamp = Number.parseInt(value, 10);
    else if (key === 'v1' && value) signatures.push(value);
  }
  if (!Number.isFinite(timestamp) || signatures.length === 0) return false;
  if (Math.abs(nowSec - timestamp) > toleranceSec) return false;

  const expected = crypto
    .createHmac('sha256', secret)
    .update(`${timestamp}.${rawBody}`)
    .digest('hex');
  const expectedBuf = Buffer.from(expected, 'utf8');
  return signatures.some((sig) => {
    const sigBuf = Buffer.from(sig, 'utf8');
    return sigBuf.length === expectedBuf.length && crypto.timingSafeEqual(sigBuf, expectedBuf);
  });
}

function isPaidPlan(plan) {
  return plan === 'pro' || plan === 'business';
}

/**
 * Applies a Stripe event to the local user record.
 * Returns a short description of what changed (useful for logs/tests).
 */
function applyStripeEvent(db, event) {
  if (!event || typeof event !== 'object') return 'ignored';
  const object = event.data?.object || {};
  const nowSec = Math.floor(Date.now() / 1000);

  if (event.type === 'checkout.session.completed') {
    const userId = Number.parseInt(object.metadata?.user_id || object.client_reference_id, 10);
    const plan = object.metadata?.plan;
    if (!Number.isInteger(userId) || !isPaidPlan(plan)) return 'ignored';
    const user = db.prepare('SELECT id FROM users WHERE id = ?').get(userId);
    if (!user) return 'ignored';
    db.prepare('UPDATE users SET plan = ?, stripe_customer_id = COALESCE(?, stripe_customer_id) WHERE id = ?').run(
      plan,
      typeof object.customer === 'string' ? object.customer : null,
      userId
    );
    return `upgraded user ${userId} to ${plan}`;
  }

  const customerId = typeof object.customer === 'string' ? object.customer : null;
  if (!customerId) return 'ignored';
  const user = db.prepare('SELECT id, plan FROM users WHERE stripe_customer_id = ?').get(customerId);
  if (!user) return 'ignored';

  if (event.type === 'customer.subscription.deleted') {
    db.prepare('UPDATE users SET plan = ? WHERE id = ?').run('free', user.id);
    return `downgraded user ${user.id} to free`;
  }

  if (event.type === 'customer.subscription.updated') {
    const status = object.status;
    if (status === 'canceled' || status === 'unpaid' || status === 'incomplete_expired') {
      db.prepare('UPDATE users SET plan = ? WHERE id = ?').run('free', user.id);
      return `downgraded user ${user.id} to free (${status})`;
    }
    const plan = object.metadata?.plan;
    if ((status === 'active' || status === 'trialing') && isPaidPlan(plan) && PLANS[plan]) {
      db.prepare('UPDATE users SET plan = ? WHERE id = ?').run(plan, user.id);
      return `updated user ${user.id} to ${plan} (${status})`;
    }
    return 'ignored';
  }

  return 'ignored';
}

module.exports = {
  createCheckoutSession,
  verifyStripeSignature,
  applyStripeEvent,
};
