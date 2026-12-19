'use strict';

const path = require('node:path');

const PLANS = Object.freeze({
  free: Object.freeze({
    id: 'free',
    name: 'Free',
    priceMonthly: 0,
    quota: 1000,
    rpm: 60,
    maxKeys: 3,
    tagline: 'For side projects and testing the waters.',
  }),
  pro: Object.freeze({
    id: 'pro',
    name: 'Pro',
    priceMonthly: 19,
    quota: 50000,
    rpm: 600,
    maxKeys: 20,
    tagline: 'For production apps and growing SaaS products.',
  }),
  business: Object.freeze({
    id: 'business',
    name: 'Business',
    priceMonthly: 99,
    quota: 500000,
    rpm: 3000,
    maxKeys: 100,
    tagline: 'For high-traffic sites and agencies.',
  }),
});

const PROVIDERS = Object.freeze([
  'captchagate',
  'turnstile',
  'hcaptcha',
  'recaptcha',
  'friendly',
  'altcha',
]);

const EXTERNAL_PROVIDERS = Object.freeze([
  'turnstile',
  'hcaptcha',
  'recaptcha',
  'friendly',
  'altcha',
]);

const DEV_SECRET = 'captchagate-dev-secret-do-not-use-in-production';

function stripTrailingSlashes(value) {
  return String(value || '').replace(/\/+$/, '');
}

function loadConfig(env = process.env) {
  const nodeEnv = env.NODE_ENV || 'development';
  const port = Number.parseInt(env.PORT || '8080', 10) || 8080;
  const dataDir = env.DATA_DIR || path.join(process.cwd(), 'data');
  const baseUrl = stripTrailingSlashes(env.BASE_URL || `http://localhost:${port}`);
  let appSecret = env.APP_SECRET || '';
  let usingDevSecret = false;

  if (!appSecret) {
    if (nodeEnv === 'production') {
      throw new Error('APP_SECRET must be set in production (use: fly secrets set APP_SECRET=...)');
    }
    appSecret = DEV_SECRET;
    usingDevSecret = true;
  }
  if (appSecret.length < 16) {
    throw new Error('APP_SECRET must be at least 16 characters long');
  }

  const stripeSecretKey = env.STRIPE_SECRET_KEY || '';
  const stripeWebhookSecret = env.STRIPE_WEBHOOK_SECRET || '';
  const stripePrices = Object.freeze({
    pro: env.STRIPE_PRICE_PRO || '',
    business: env.STRIPE_PRICE_BUSINESS || '',
  });
  const billingEnabled = Boolean(
    stripeSecretKey && (stripePrices.pro || stripePrices.business)
  );

  return Object.freeze({
    nodeEnv,
    isProduction: nodeEnv === 'production',
    port,
    host: env.HOST || '0.0.0.0',
    dataDir,
    dbPath: env.DB_PATH || path.join(dataDir, 'captchagate.db'),
    baseUrl,
    appSecret,
    usingDevSecret,
    stripeSecretKey,
    stripeWebhookSecret,
    stripePrices,
    billingEnabled,
    widgetDifficulty: Number.parseInt(env.WIDGET_DIFFICULTY || '4', 10) || 4,
    demoDifficulty: Number.parseInt(env.DEMO_DIFFICULTY || '3', 10) || 3,
    challengeTtlSec: 300,
    passTokenTtlSec: 600,
    sessionTtlSec: 60 * 60 * 24 * 30,
    cookieName: 'cg_session',
  });
}

module.exports = {
  PLANS,
  PROVIDERS,
  EXTERNAL_PROVIDERS,
  DEV_SECRET,
  loadConfig,
};
