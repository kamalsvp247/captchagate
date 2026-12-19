'use strict';

const fs = require('node:fs');
const path = require('node:path');

const { PLANS, PROVIDERS, EXTERNAL_PROVIDERS, loadConfig } = require('./config');
const { openDb } = require('./db');
const cg = require('./crypto');
const { PROVIDER_INFO, verifyExternal } = require('./providers');
const { createRateLimiter } = require('./rateLimit');
const billing = require('./billing');
const {
  HttpError,
  parseCookies,
  serializeCookie,
  getClientIp,
  isSecureRequest,
  readRawBody,
  readJson,
  sendJson,
  sendBuffer,
  createRouter,
} = require('./http');

const PAGE_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "font-src 'self'",
  "frame-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

const FRAME_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "font-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "frame-ancestors *",
].join('; ');

const BASE_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.txt': 'text/plain; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.webmanifest': 'application/manifest+json',
};

const PAGE_ROUTES = {
  '/': { file: 'index.html', mode: 'page' },
  '/docs': { file: 'docs.html', mode: 'page' },
  '/dashboard': { file: 'dashboard.html', mode: 'page' },
  '/login': { file: 'dashboard.html', mode: 'page' },
  '/signup': { file: 'dashboard.html', mode: 'page' },
  '/widget/frame': { file: 'widget-frame.html', mode: 'frame' },
  '/robots.txt': { file: 'robots.txt', mode: 'text' },
};

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const ORIGIN_RE = /^https?:\/\/[a-z0-9.-]+(:\d{1,5})?$/;

function loadStaticDir(dir) {
  const files = new Map();
  if (!fs.existsSync(dir)) return files;
  const walk = (current, prefix) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const full = path.join(current, entry.name);
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
      if (entry.isDirectory()) walk(full, rel);
      else files.set(rel, fs.readFileSync(full));
    }
  };
  walk(dir, '');
  return files;
}

function parseOrigins(value) {
  if (!value || typeof value !== 'string') return [];
  return value.split(',').map((s) => s.trim()).filter(Boolean);
}

function normalizeOrigin(value) {
  if (typeof value !== 'string' || !value) return '';
  try {
    const url = new URL(value);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return '';
    return url.origin.toLowerCase();
  } catch {
    return '';
  }
}

function createApp(options = {}) {
  const config = options.config || loadConfig();
  if (options.config && config.isProduction && config.usingDevSecret) {
    throw new Error('APP_SECRET must be set in production');
  }
  const db = options.db || openDb(config.dbPath);
  const ownsDb = !options.db;
  const fetchImpl = options.fetchImpl || fetch;
  const staticDir = options.staticDir || path.join(__dirname, 'static');
  const staticFiles = loadStaticDir(staticDir);
  const limiter = createRateLimiter();

  const nowSec = () => Math.floor(Date.now() / 1000);
  const monthStartSec = () => {
    const d = new Date();
    return Math.floor(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1) / 1000);
  };
  const dayStartSec = () => Math.floor(Date.now() / 86_400_000) * 86_400;
  const errStatus = (err) => (err instanceof HttpError ? err.status : 500);

  /* ------------------------------ user helpers ----------------------------- */

  function publicUser(user) {
    const plan = PLANS[user.plan] || PLANS.free;
    return {
      id: user.id,
      email: user.email,
      plan: user.plan,
      planName: plan.name,
      quota: plan.quota,
      rpm: plan.rpm,
      maxKeys: plan.maxKeys,
      siteKey: user.site_key,
      allowedOrigins: parseOrigins(user.allowed_origins),
      createdAt: user.created_at,
    };
  }

  function getUserBySiteKey(siteKey) {
    return db.prepare('SELECT * FROM users WHERE site_key = ?').get(siteKey);
  }

  function getSessionUser(req) {
    const cookies = parseCookies(req.headers.cookie);
    const token = cookies[config.cookieName];
    if (!token || token.length > 500) return null;
    const hash = cg.sha256Hex(token);
    const row = db
      .prepare(
        `SELECT u.*, s.expires_at AS session_expires_at
         FROM sessions s JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = ?`
      )
      .get(hash);
    if (!row) return null;
    if (row.session_expires_at < nowSec()) {
      db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hash);
      return null;
    }
    return row;
  }

  function requireUser(req) {
    const user = getSessionUser(req);
    if (!user) throw new HttpError(401, 'not_authenticated', 'Sign in to continue.');
    return user;
  }

  function assertSameOrigin(req) {
    const origin = req.headers.origin;
    if (!origin) return;
    let parsed;
    try {
      parsed = new URL(origin);
    } catch {
      throw new HttpError(403, 'bad_origin', 'Invalid Origin header.');
    }
    const host = String(req.headers['x-forwarded-host'] || req.headers.host || '')
      .split(',')[0]
      .trim();
    if (!host || parsed.host !== host) {
      throw new HttpError(403, 'bad_origin', 'Cross-origin request blocked.');
    }
  }

  function createSession(req, res, userId) {
    const token = cg.randomToken(32);
    const nowS = nowSec();
    db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(nowS - 86_400);
    db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)').run(
      cg.sha256Hex(token),
      userId,
      nowS + config.sessionTtlSec,
      nowS
    );
    res.setHeader(
      'Set-Cookie',
      serializeCookie(config.cookieName, token, {
        maxAge: config.sessionTtlSec,
        httpOnly: true,
        sameSite: 'Lax',
        secure: isSecureRequest(req, config.baseUrl),
      })
    );
  }

  function clearSession(req, res) {
    const cookies = parseCookies(req.headers.cookie);
    const token = cookies[config.cookieName];
    if (token) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(cg.sha256Hex(token));
    res.setHeader(
      'Set-Cookie',
      serializeCookie(config.cookieName, '', {
        maxAge: 0,
        httpOnly: true,
        sameSite: 'Lax',
        secure: isSecureRequest(req, config.baseUrl),
      })
    );
  }

  function createApiKey(userId, name) {
    const raw = `cg_live_${cg.randomToken(32)}`;
    const prefix = `${raw.slice(0, 16)}…`;
    const createdAt = nowSec();
    const info = db
      .prepare('INSERT INTO api_keys (user_id, name, prefix, key_hash, created_at) VALUES (?, ?, ?, ?, ?)')
      .run(userId, name, prefix, cg.sha256Hex(raw), createdAt);
    return { id: Number(info.lastInsertRowid), name, prefix, key: raw, createdAt };
  }

  function authenticateApiKey(req) {
    let raw = '';
    const authHeader = req.headers.authorization;
    if (typeof authHeader === 'string' && authHeader.toLowerCase().startsWith('bearer ')) {
      raw = authHeader.slice(7).trim();
    } else if (typeof req.headers['x-api-key'] === 'string') {
      raw = req.headers['x-api-key'].trim();
    }
    if (!raw || !raw.startsWith('cg_live_') || raw.length > 200) return null;
    const key = db.prepare('SELECT * FROM api_keys WHERE key_hash = ? AND revoked_at IS NULL').get(cg.sha256Hex(raw));
    if (!key) return null;
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(key.user_id);
    if (!user) return null;
    const nowS = nowSec();
    if (!key.last_used_at || nowS - key.last_used_at > 30) {
      db.prepare('UPDATE api_keys SET last_used_at = ? WHERE id = ?').run(nowS, key.id);
    }
    return { key, user };
  }

  /* ------------------------------ usage helpers ---------------------------- */

  function checkQuota(user) {
    const plan = PLANS[user.plan] || PLANS.free;
    const used = Number(
      db
        .prepare('SELECT COUNT(*) AS c FROM verifications WHERE user_id = ? AND created_at >= ?')
        .get(user.id, monthStartSec()).c
    );
    return { plan, used, remaining: Math.max(0, plan.quota - used), exceeded: used >= plan.quota };
  }

  function dailyUsage(userId, days) {
    const today = dayStartSec();
    const start = today - (days - 1) * 86_400;
    const rows = db
      .prepare(
        `SELECT CAST(created_at / 86400 AS INTEGER) * 86400 AS day,
                COUNT(*) AS total,
                COALESCE(SUM(success), 0) AS success
         FROM verifications
         WHERE user_id = ? AND created_at >= ?
         GROUP BY day ORDER BY day`
      )
      .all(userId, start);
    const byDay = new Map(rows.map((r) => [Number(r.day), r]));
    const out = [];
    for (let i = 0; i < days; i += 1) {
      const day = start + i * 86_400;
      const row = byDay.get(day);
      out.push({
        date: new Date(day * 1000).toISOString().slice(0, 10),
        total: row ? Number(row.total) : 0,
        success: row ? Number(row.success) : 0,
      });
    }
    return out;
  }

  function cleanupExpired() {
    const cutoff = nowSec() - 3600;
    db.prepare('DELETE FROM challenges WHERE expires_at < ?').run(cutoff);
    db.prepare('DELETE FROM consumed_tokens WHERE expires_at < ?').run(nowSec() - 3600);
  }

  /* --------------------------- verification engine ------------------------- */

  function prepareRequest(user, body) {
    const provider = typeof body.provider === 'string' ? body.provider.trim().toLowerCase() : '';
    if (!provider) {
      throw new HttpError(400, 'missing_provider', `Field "provider" is required. Supported: ${PROVIDERS.join(', ')}.`);
    }
    if (!PROVIDERS.includes(provider)) {
      throw new HttpError(400, 'unknown_provider', `Unknown provider "${provider}". Supported: ${PROVIDERS.join(', ')}.`);
    }
    const token = typeof body.token === 'string' ? body.token.trim() : '';
    if (!token) {
      throw new HttpError(400, 'missing_token', 'Field "token" is required (the response token from the CAPTCHA widget).');
    }
    if (token.length > 20_000) {
      throw new HttpError(400, 'token_too_long', 'Token is too long (max 20,000 characters).');
    }

    let secret = null;
    let requestOptions = {};

    if (provider !== 'captchagate') {
      const info = PROVIDER_INFO[provider];
      const override = typeof body.secret === 'string' ? body.secret.trim() : '';
      const stored = db
        .prepare('SELECT * FROM provider_configs WHERE user_id = ? AND provider = ?')
        .get(user.id, provider);
      if (override) {
        secret = override;
      } else if (stored) {
        try {
          secret = cg.decryptSecret(stored.secret_enc, config.appSecret);
        } catch {
          secret = null;
        }
        if (stored.options_json) {
          try {
            requestOptions = JSON.parse(stored.options_json) || {};
          } catch {
            requestOptions = {};
          }
        }
        if (stored.site_key) requestOptions.sitekey = stored.site_key;
      }
      if (!secret) {
        throw new HttpError(
          422,
          'provider_not_configured',
          `No ${info.name} ${String(info.secretLabel).toLowerCase()} is configured. Add it in Dashboard → Providers, or pass "secret" in the request body.`
        );
      }
      if (provider === 'recaptcha') {
        if (body.min_score !== undefined && body.min_score !== null) {
          const n = Number(body.min_score);
          if (!Number.isFinite(n) || n < 0 || n > 1) {
            throw new HttpError(400, 'invalid_min_score', '"min_score" must be a number between 0 and 1.');
          }
          requestOptions.min_score = n;
        }
        const action =
          typeof body.expected_action === 'string'
            ? body.expected_action
            : typeof body.action === 'string'
              ? body.action
              : '';
        if (action) requestOptions.expected_action = action.slice(0, 128);
      }
    }

    return { provider, token, secret, options: requestOptions };
  }

  async function executeVerification({ user, apiKeyId, provider, token, secret, options, remoteip }) {
    const started = Date.now();
    let result;

    if (provider === 'captchagate') {
      const verdict = cg.verifyToken(token, config.appSecret);
      if (!verdict.valid) {
        result = { success: false, error_codes: [verdict.error], details: {} };
      } else {
        const payload = verdict.payload;
        if (payload.typ !== 'cgp' || payload.uid !== user.id) {
          result = { success: false, error_codes: ['token_wrong_account'], details: {} };
        } else if (payload.sid !== user.site_key || typeof payload.jti !== 'string') {
          result = { success: false, error_codes: ['token_invalid'], details: {} };
        } else {
          cleanupExpired();
          let consumed = false;
          try {
            const info = db
              .prepare('INSERT OR IGNORE INTO consumed_tokens (jti, user_id, expires_at) VALUES (?, ?, ?)')
              .run(payload.jti, user.id, payload.exp);
            consumed = info.changes > 0;
          } catch {
            consumed = false;
          }
          result = consumed
            ? { success: true, error_codes: [], details: { site_key: payload.sid } }
            : { success: false, error_codes: ['token_already_used'], details: {} };
        }
      }
    } else {
      result = await verifyExternal({
        provider,
        token,
        secret,
        options,
        remoteip: typeof remoteip === 'string' ? remoteip.slice(0, 64) : undefined,
        fetchImpl,
      });
    }

    const latencyMs = Math.max(0, Date.now() - started);
    const errorCode = result.success ? null : result.error_codes[0] || 'verification_failed';
    const info = db
      .prepare(
        `INSERT INTO verifications (user_id, api_key_id, provider, success, error_code, latency_ms, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(user.id, apiKeyId, provider, result.success ? 1 : 0, errorCode, latencyMs, nowSec());
    const verificationId = Number(info.lastInsertRowid);

    const body = {
      success: result.success,
      provider,
      verification_id: verificationId,
      latency_ms: latencyMs,
      error_codes: result.error_codes || [],
      details: result.details || {},
      timestamp: new Date().toISOString(),
    };
    if (result.upstream_error) body.upstream_error = true;
    return body;
  }

  function providerEntries(user) {
    const rows = db.prepare('SELECT * FROM provider_configs WHERE user_id = ?').all(user.id);
    const byProvider = new Map(rows.map((row) => [row.provider, row]));
    return PROVIDERS.map((id) => {
      const info = PROVIDER_INFO[id];
      const row = byProvider.get(id);
      let options = {};
      if (row?.options_json) {
        try {
          options = JSON.parse(row.options_json) || {};
        } catch {
          options = {};
        }
      }
      return {
        id: info.id,
        name: info.name,
        short: info.short,
        kind: info.kind,
        description: info.description,
        needsSecret: info.needsSecret,
        secretLabel: info.secretLabel,
        keyUrl: info.keyUrl,
        configured: info.needsSecret ? Boolean(row) : true,
        secretHint: row?.secret_hint || null,
        siteKey: row?.site_key || null,
        options,
        updatedAt: row?.updated_at || null,
      };
    });
  }

  /* --------------------------------- router -------------------------------- */

  const router = createRouter();

  /* ---------------------------- auth endpoints ----------------------------- */

  router.post('/api/auth/signup', async ({ req, res }) => {
    assertSameOrigin(req);
    const ip = getClientIp(req);
    const rl = limiter.check(`signup:${ip}`, 20, 60 * 60 * 1000);
    if (!rl.allowed) throw new HttpError(429, 'rate_limited', 'Too many sign-up attempts. Try again later.');
    const body = await readJson(req);
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    const password = typeof body.password === 'string' ? body.password : '';
    if (!EMAIL_RE.test(email) || email.length > 254) {
      throw new HttpError(400, 'invalid_email', 'Enter a valid email address.');
    }
    if (password.length < 8 || password.length > 200) {
      throw new HttpError(400, 'invalid_password', 'Password must be at least 8 characters long.');
    }
    if (db.prepare('SELECT id FROM users WHERE email = ?').get(email)) {
      throw new HttpError(409, 'email_taken', 'An account with this email already exists. Try signing in.');
    }
    const nowS = nowSec();
    const siteKey = `cg_site_${cg.randomHex(12)}`;
    const info = db
      .prepare('INSERT INTO users (email, password_hash, plan, site_key, created_at) VALUES (?, ?, ?, ?, ?)')
      .run(email, cg.hashPassword(password), 'free', siteKey, nowS);
    const userId = Number(info.lastInsertRowid);
    createSession(req, res, userId);
    const firstKey = createApiKey(userId, 'Default');
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
    sendJson(res, 201, {
      success: true,
      user: publicUser(user),
      firstApiKey: { id: firstKey.id, name: firstKey.name, prefix: firstKey.prefix, key: firstKey.key, createdAt: firstKey.createdAt },
    });
  });

  router.post('/api/auth/login', async ({ req, res }) => {
    assertSameOrigin(req);
    const ip = getClientIp(req);
    const rl = limiter.check(`login:${ip}`, 20, 5 * 60 * 1000);
    if (!rl.allowed) throw new HttpError(429, 'rate_limited', 'Too many login attempts. Try again in a few minutes.');
    const body = await readJson(req);
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    const password = typeof body.password === 'string' ? body.password : '';
    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    if (!user || !cg.verifyPassword(password, user.password_hash)) {
      throw new HttpError(401, 'invalid_credentials', 'Incorrect email or password.');
    }
    createSession(req, res, user.id);
    sendJson(res, 200, { success: true, user: publicUser(user) });
  });

  router.post('/api/auth/logout', async ({ req, res }) => {
    assertSameOrigin(req);
    clearSession(req, res);
    sendJson(res, 200, { success: true });
  });

  router.get('/api/auth/me', async ({ req, res }) => {
    const user = requireUser(req);
    sendJson(res, 200, { authenticated: true, user: publicUser(user) });
  });

  /* --------------------------- dashboard endpoints ------------------------- */

  router.get('/api/overview', async ({ req, res }) => {
    const user = requireUser(req);
    const plan = PLANS[user.plan] || PLANS.free;
    const quota = checkQuota(user);
    const since30 = nowSec() - 30 * 86_400;
    const totals30 = db
      .prepare(
        `SELECT COUNT(*) AS total, COALESCE(SUM(success), 0) AS success, COALESCE(AVG(latency_ms), 0) AS avg_latency
         FROM verifications WHERE user_id = ? AND created_at >= ?`
      )
      .get(user.id, since30);
    const today = Number(
      db
        .prepare('SELECT COUNT(*) AS c FROM verifications WHERE user_id = ? AND created_at >= ?')
        .get(user.id, dayStartSec()).c
    );
    const recent = db
      .prepare(
        `SELECT id, provider, success, error_code, latency_ms, created_at, api_key_id
         FROM verifications WHERE user_id = ? ORDER BY id DESC LIMIT 12`
      )
      .all(user.id)
      .map((row) => ({
        id: row.id,
        provider: row.provider,
        success: Boolean(row.success),
        errorCode: row.error_code,
        latencyMs: row.latency_ms,
        createdAt: row.created_at,
        source: row.api_key_id ? 'api' : 'console',
      }));
    const activeKeys = Number(
      db.prepare('SELECT COUNT(*) AS c FROM api_keys WHERE user_id = ? AND revoked_at IS NULL').get(user.id).c
    );
    sendJson(res, 200, {
      user: publicUser(user),
      usage: {
        month: quota.used,
        quota: plan.quota,
        remaining: quota.remaining,
        percent: Math.min(100, Math.round((quota.used / plan.quota) * 100)),
        today,
      },
      stats30: {
        total: Number(totals30.total),
        success: Number(totals30.success),
        successRate: Number(totals30.total) > 0 ? Math.round((Number(totals30.success) / Number(totals30.total)) * 1000) / 10 : null,
        avgLatencyMs: Math.round(Number(totals30.avg_latency) || 0),
      },
      daily: dailyUsage(user.id, 14),
      recent,
      activeKeys,
      billingEnabled: config.billingEnabled,
      pricesConfigured: {
        pro: Boolean(config.stripeSecretKey && config.stripePrices.pro),
        business: Boolean(config.stripeSecretKey && config.stripePrices.business),
      },
    });
  });

  router.get('/api/usage', async ({ req, res, url }) => {
    const user = requireUser(req);
    let days = Number.parseInt(url.searchParams.get('days') || '30', 10);
    if (!Number.isFinite(days)) days = 30;
    days = Math.min(90, Math.max(1, days));
    sendJson(res, 200, { success: true, days, daily: dailyUsage(user.id, days) });
  });

  router.get('/api/verifications', async ({ req, res, url }) => {
    const user = requireUser(req);
    let limit = Number.parseInt(url.searchParams.get('limit') || '50', 10);
    if (!Number.isFinite(limit)) limit = 50;
    limit = Math.min(100, Math.max(1, limit));
    const provider = url.searchParams.get('provider') || '';
    let rows;
    if (provider && PROVIDERS.includes(provider)) {
      rows = db
        .prepare(
          `SELECT id, provider, success, error_code, latency_ms, created_at, api_key_id
           FROM verifications WHERE user_id = ? AND provider = ? ORDER BY id DESC LIMIT ?`
        )
        .all(user.id, provider, limit);
    } else {
      rows = db
        .prepare(
          `SELECT id, provider, success, error_code, latency_ms, created_at, api_key_id
           FROM verifications WHERE user_id = ? ORDER BY id DESC LIMIT ?`
        )
        .all(user.id, limit);
    }
    sendJson(res, 200, {
      success: true,
      verifications: rows.map((row) => ({
        id: row.id,
        provider: row.provider,
        success: Boolean(row.success),
        errorCode: row.error_code,
        latencyMs: row.latency_ms,
        createdAt: row.created_at,
        source: row.api_key_id ? 'api' : 'console',
      })),
    });
  });

  router.get('/api/keys', async ({ req, res }) => {
    const user = requireUser(req);
    const rows = db
      .prepare('SELECT id, name, prefix, created_at, last_used_at, revoked_at FROM api_keys WHERE user_id = ? ORDER BY id DESC')
      .all(user.id);
    sendJson(res, 200, {
      success: true,
      keys: rows.map((row) => ({
        id: row.id,
        name: row.name,
        prefix: row.prefix,
        createdAt: row.created_at,
        lastUsedAt: row.last_used_at,
        revoked: Boolean(row.revoked_at),
      })),
    });
  });

  router.post('/api/keys', async ({ req, res }) => {
    assertSameOrigin(req);
    const user = requireUser(req);
    const body = await readJson(req);
    const plan = PLANS[user.plan] || PLANS.free;
    const active = Number(
      db.prepare('SELECT COUNT(*) AS c FROM api_keys WHERE user_id = ? AND revoked_at IS NULL').get(user.id).c
    );
    if (active >= plan.maxKeys) {
      throw new HttpError(
        403,
        'key_limit_reached',
        `The ${plan.name} plan allows ${plan.maxKeys} active API keys. Revoke an old key or upgrade to create more.`
      );
    }
    let name = typeof body.name === 'string' ? body.name.trim() : '';
    if (!name) name = `Key ${active + 1}`;
    if (name.length > 60) throw new HttpError(400, 'invalid_name', 'Key name must be 60 characters or fewer.');
    const created = createApiKey(user.id, name);
    sendJson(res, 201, {
      success: true,
      key: created,
      record: { id: created.id, name: created.name, prefix: created.prefix, createdAt: created.createdAt },
    });
  });

  router.del('/api/keys/:id', async ({ req, res, params }) => {
    assertSameOrigin(req);
    const user = requireUser(req);
    const id = Number.parseInt(params.id, 10);
    if (!Number.isInteger(id)) throw new HttpError(400, 'invalid_key_id', 'Invalid key id.');
    const row = db.prepare('SELECT id, revoked_at FROM api_keys WHERE id = ? AND user_id = ?').get(id, user.id);
    if (!row) throw new HttpError(404, 'key_not_found', 'API key not found.');
    if (!row.revoked_at) db.prepare('UPDATE api_keys SET revoked_at = ? WHERE id = ?').run(nowSec(), id);
    sendJson(res, 200, { success: true });
  });

  router.get('/api/providers', async ({ req, res }) => {
    const user = requireUser(req);
    sendJson(res, 200, {
      success: true,
      providers: providerEntries(user),
      widget: { siteKey: user.site_key, allowedOrigins: parseOrigins(user.allowed_origins) },
    });
  });

  router.put('/api/providers/:provider', async ({ req, res, params }) => {
    assertSameOrigin(req);
    const user = requireUser(req);
    const provider = params.provider;
    if (!EXTERNAL_PROVIDERS.includes(provider)) {
      throw new HttpError(400, 'unknown_provider', 'This provider does not accept a secret. The built-in CaptchaGate widget works without configuration.');
    }
    const info = PROVIDER_INFO[provider];
    const body = await readJson(req);
    const secret = typeof body.secret === 'string' ? body.secret.trim() : '';
    if (!secret) throw new HttpError(400, 'missing_secret', `${info.secretLabel} is required.`);
    if (secret.length > 2000) throw new HttpError(400, 'secret_too_long', 'Secret is too long.');
    const siteKey = typeof body.siteKey === 'string' ? body.siteKey.trim().slice(0, 200) : '';
    const options = {};
    if (provider === 'recaptcha') {
      if (body.minScore !== undefined && body.minScore !== null && body.minScore !== '') {
        const n = Number(body.minScore);
        if (!Number.isFinite(n) || n < 0 || n > 1) {
          throw new HttpError(400, 'invalid_min_score', 'Minimum score must be a number between 0 and 1.');
        }
        options.min_score = n;
      }
      const expectedAction = typeof body.expectedAction === 'string' ? body.expectedAction.trim().slice(0, 128) : '';
      if (expectedAction) options.expected_action = expectedAction;
    }
    const hint = secret.length >= 8 ? `••••${secret.slice(-4)}` : '••••';
    const nowS = nowSec();
    db.prepare(
      `INSERT INTO provider_configs (user_id, provider, secret_enc, secret_hint, site_key, options_json, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(user_id, provider) DO UPDATE SET
         secret_enc = excluded.secret_enc,
         secret_hint = excluded.secret_hint,
         site_key = excluded.site_key,
         options_json = excluded.options_json,
         updated_at = excluded.updated_at`
    ).run(user.id, provider, cg.encryptSecret(secret, config.appSecret), hint, siteKey || null, JSON.stringify(options), nowS, nowS);
    sendJson(res, 200, {
      success: true,
      provider: providerEntries(user).find((entry) => entry.id === provider),
    });
  });

  router.del('/api/providers/:provider', async ({ req, res, params }) => {
    assertSameOrigin(req);
    const user = requireUser(req);
    if (!EXTERNAL_PROVIDERS.includes(params.provider)) {
      throw new HttpError(400, 'unknown_provider', 'The built-in CaptchaGate widget cannot be removed.');
    }
    db.prepare('DELETE FROM provider_configs WHERE user_id = ? AND provider = ?').run(user.id, params.provider);
    sendJson(res, 200, { success: true });
  });

  router.put('/api/widget/settings', async ({ req, res }) => {
    assertSameOrigin(req);
    const user = requireUser(req);
    const body = await readJson(req);
    let raw = body.allowedOrigins;
    if (typeof raw === 'string') raw = raw.split(/[\s,]+/);
    if (!Array.isArray(raw)) throw new HttpError(400, 'invalid_origins', 'allowedOrigins must be an array of origins.');
    const origins = [];
    for (const item of raw) {
      const value = normalizeOrigin(typeof item === 'string' ? item.trim() : '');
      if (!value || !ORIGIN_RE.test(value)) {
        throw new HttpError(400, 'invalid_origin', `Invalid origin "${String(item).slice(0, 80)}". Use the format https://example.com (no paths).`);
      }
      if (!origins.includes(value)) origins.push(value);
    }
    if (origins.length > 25) throw new HttpError(400, 'too_many_origins', 'You can allow up to 25 origins.');
    db.prepare('UPDATE users SET allowed_origins = ? WHERE id = ?').run(origins.length ? origins.join(',') : null, user.id);
    const updated = db.prepare('SELECT * FROM users WHERE id = ?').get(user.id);
    sendJson(res, 200, { success: true, widget: { siteKey: updated.site_key, allowedOrigins: parseOrigins(updated.allowed_origins) } });
  });

  router.post('/api/console/verify', async ({ req, res }) => {
    assertSameOrigin(req);
    const user = requireUser(req);
    const quota = checkQuota(user);
    if (quota.exceeded) {
      throw new HttpError(429, 'quota_exceeded', `Monthly quota of ${quota.plan.quota} verifications reached on the ${quota.plan.name} plan. Upgrade to keep verifying.`);
    }
    const body = await readJson(req);
    const prepared = prepareRequest(user, body);
    const result = await executeVerification({
      user,
      apiKeyId: null,
      provider: prepared.provider,
      token: prepared.token,
      secret: prepared.secret,
      options: prepared.options,
      remoteip: body.remoteip,
    });
    sendJson(res, 200, result);
  });

  router.get('/api/billing', async ({ req, res }) => {
    const user = requireUser(req);
    sendJson(res, 200, {
      success: true,
      plan: user.plan,
      billingEnabled: config.billingEnabled,
      pricesConfigured: {
        pro: Boolean(config.stripeSecretKey && config.stripePrices.pro),
        business: Boolean(config.stripeSecretKey && config.stripePrices.business),
      },
      plans: Object.values(PLANS).map((p) => ({
        id: p.id,
        name: p.name,
        priceMonthly: p.priceMonthly,
        quota: p.quota,
        rpm: p.rpm,
        maxKeys: p.maxKeys,
        tagline: p.tagline,
      })),
    });
  });

  router.post('/api/billing/checkout', async ({ req, res }) => {
    assertSameOrigin(req);
    const user = requireUser(req);
    const body = await readJson(req);
    const planId = typeof body.plan === 'string' ? body.plan : '';
    if (!PLANS[planId] || PLANS[planId].priceMonthly === 0) {
      throw new HttpError(400, 'invalid_plan', 'Choose a paid plan: "pro" or "business".');
    }
    if (user.plan === planId) {
      throw new HttpError(400, 'already_on_plan', `You are already on the ${PLANS[planId].name} plan.`);
    }
    const priceId = config.stripePrices[planId];
    if (!config.stripeSecretKey || !priceId) {
      throw new HttpError(
        503,
        'billing_not_configured',
        'Billing is not configured yet. Set STRIPE_SECRET_KEY, STRIPE_PRICE_PRO, STRIPE_PRICE_BUSINESS and STRIPE_WEBHOOK_SECRET as server secrets, then redeploy.'
      );
    }
    try {
      const session = await billing.createCheckoutSession({
        secretKey: config.stripeSecretKey,
        priceId,
        baseUrl: config.baseUrl,
        user,
        plan: planId,
        fetchImpl,
      });
      sendJson(res, 200, { success: true, url: session.url, id: session.id || null });
    } catch (err) {
      console.error('[stripe] checkout failed:', err.message);
      throw new HttpError(502, 'stripe_error', `Could not start checkout: ${err.message}`);
    }
  });

  /* ------------------------------ public API ------------------------------- */

  router.post('/v1/verify', async ({ req, res }) => {
    const auth = authenticateApiKey(req);
    if (!auth) {
      throw new HttpError(
        401,
        'invalid_api_key',
        'Missing or invalid API key. Pass "Authorization: Bearer cg_live_..." or "X-API-Key: cg_live_...".',
        { 'WWW-Authenticate': 'Bearer' }
      );
    }
    const { key, user } = auth;
    const plan = PLANS[user.plan] || PLANS.free;

    const rl = limiter.check(`verify:key:${key.id}`, plan.rpm, 60_000);
    const rlHeaders = {
      'X-RateLimit-Limit': String(rl.limit),
      'X-RateLimit-Remaining': String(rl.remaining),
      'X-RateLimit-Reset': String(Math.ceil(rl.resetAt / 1000)),
    };
    if (!rl.allowed) {
      return sendJson(
        res,
        429,
        {
          success: false,
          provider: null,
          error: 'rate_limited',
          message: `Rate limit of ${plan.rpm} requests/min on the ${plan.name} plan exceeded.`,
          retry_after: rl.retryAfterSec,
        },
        { ...rlHeaders, 'Retry-After': String(rl.retryAfterSec) }
      );
    }

    const quota = checkQuota(user);
    const quotaHeaders = {
      'X-Quota-Limit': String(quota.plan.quota),
      'X-Quota-Used': String(quota.used),
      'X-Quota-Remaining': String(quota.remaining),
    };
    if (quota.exceeded) {
      return sendJson(
        res,
        429,
        {
          success: false,
          provider: null,
          error: 'quota_exceeded',
          message: `Monthly quota of ${quota.plan.quota} verifications reached on the ${quota.plan.name} plan. Upgrade in the dashboard to keep verifying.`,
        },
        { ...rlHeaders, ...quotaHeaders }
      );
    }

    const body = await readJson(req, 65536);
    const prepared = prepareRequest(user, body);
    const result = await executeVerification({
      user,
      apiKeyId: key.id,
      provider: prepared.provider,
      token: prepared.token,
      secret: prepared.secret,
      options: prepared.options,
      remoteip: body.remoteip,
    });
    sendJson(res, 200, result, {
      ...rlHeaders,
      ...quotaHeaders,
      'X-Quota-Used': String(quota.used + 1),
      'X-Quota-Remaining': String(Math.max(0, quota.remaining - 1)),
    });
  });

  router.get('/v1/me', async ({ req, res }) => {
    const auth = authenticateApiKey(req);
    if (!auth) {
      throw new HttpError(401, 'invalid_api_key', 'Missing or invalid API key.', { 'WWW-Authenticate': 'Bearer' });
    }
    const { key, user } = auth;
    const quota = checkQuota(user);
    sendJson(res, 200, {
      success: true,
      account: {
        email: user.email,
        plan: user.plan,
        plan_name: quota.plan.name,
        quota: quota.plan.quota,
        used: quota.used,
        remaining: quota.remaining,
        rpm: quota.plan.rpm,
        site_key: user.site_key,
        allowed_origins: parseOrigins(user.allowed_origins),
      },
      key: { id: key.id, name: key.name, prefix: key.prefix },
    });
  });

  router.post('/v1/stripe/webhook', async ({ req, res }) => {
    if (!config.stripeWebhookSecret) {
      throw new HttpError(503, 'billing_not_configured', 'Stripe webhooks are not configured.');
    }
    const raw = await readRawBody(req, 1024 * 1024);
    const rawText = raw.toString('utf8');
    if (!billing.verifyStripeSignature(rawText, req.headers['stripe-signature'], config.stripeWebhookSecret)) {
      throw new HttpError(400, 'invalid_signature', 'Invalid Stripe signature.');
    }
    let event;
    try {
      event = JSON.parse(rawText);
    } catch {
      throw new HttpError(400, 'invalid_json', 'Invalid JSON payload.');
    }
    const change = billing.applyStripeEvent(db, event);
    console.log(`[stripe] ${event?.type || 'unknown'}: ${change}`);
    sendJson(res, 200, { received: true });
  });

  /* ------------------------- widget & demo endpoints ----------------------- */

  function resolveWidgetUser(body, req) {
    const siteKey =
      typeof body.siteKey === 'string'
        ? body.siteKey.trim()
        : typeof body.site_key === 'string'
          ? body.site_key.trim()
          : '';
    if (!siteKey) throw new HttpError(400, 'missing_site_key', 'siteKey is required.');
    const user = getUserBySiteKey(siteKey);
    if (!user) throw new HttpError(404, 'invalid_site_key', 'Unknown site key.');
    const allowed = parseOrigins(user.allowed_origins);
    if (allowed.length > 0) {
      const origin = normalizeOrigin(body.origin);
      const ownOrigins = new Set();
      const baseOrigin = normalizeOrigin(config.baseUrl);
      if (baseOrigin) ownOrigins.add(baseOrigin);
      const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
      const hostProto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
      if (host) {
        for (const proto of [hostProto, 'http', 'https']) {
          if (!proto) continue;
          const hostOrigin = normalizeOrigin(`${proto}://${host}`);
          if (hostOrigin) ownOrigins.add(hostOrigin);
        }
      }
      if (!origin || (!allowed.includes(origin) && !ownOrigins.has(origin))) {
        throw new HttpError(
          403,
          'origin_not_allowed',
          'This origin is not allowed for the site key. Add it under Dashboard → Providers → CaptchaGate widget.'
        );
      }
    }
    return user;
  }

  function widgetRateLimit(req) {
    const ip = getClientIp(req);
    const rl = limiter.check(`widget:${ip}`, 60, 60_000);
    if (!rl.allowed) {
      throw new HttpError(429, 'rate_limited', 'Too many requests — slow down.', { 'Retry-After': String(rl.retryAfterSec) });
    }
  }

  router.post('/api/widget/challenge', async ({ req, res }) => {
    assertSameOrigin(req);
    widgetRateLimit(req);
    const body = await readJson(req);
    const user = resolveWidgetUser(body, req);
    cleanupExpired();
    const nowS = nowSec();
    const id = `ch_${cg.randomToken(16)}`;
    const salt = cg.randomHex(16);
    const difficulty = config.widgetDifficulty;
    const expiresAt = nowS + config.challengeTtlSec;
    db.prepare(
      'INSERT INTO challenges (id, user_id, kind, salt, difficulty, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
    ).run(id, user.id, 'widget', salt, difficulty, expiresAt, nowS);
    sendJson(res, 200, { success: true, id, algorithm: 'SHA-256', salt, difficulty, expiresAt });
  });

  router.post('/api/widget/verify', async ({ req, res }) => {
    assertSameOrigin(req);
    widgetRateLimit(req);
    const body = await readJson(req);
    const user = resolveWidgetUser(body, req);
    const challengeId = typeof body.challengeId === 'string' ? body.challengeId : '';
    if (!challengeId) throw new HttpError(400, 'missing_challenge', 'challengeId is required.');
    const nonce = body.nonce;
    if (!Number.isSafeInteger(nonce) || nonce < 0) {
      throw new HttpError(400, 'invalid_nonce', 'nonce must be a non-negative integer.');
    }
    const challenge = db.prepare('SELECT * FROM challenges WHERE id = ?').get(challengeId);
    if (!challenge || challenge.kind !== 'widget' || challenge.user_id !== user.id) {
      throw new HttpError(400, 'challenge_invalid', 'Unknown challenge.');
    }
    const nowS = nowSec();
    if (challenge.used_at) throw new HttpError(409, 'challenge_used', 'Challenge was already used.');
    if (challenge.expires_at < nowS) throw new HttpError(410, 'challenge_expired', 'Challenge expired — request a new one.');
    if (!cg.verifyPowSolution(challenge.salt, nonce, challenge.difficulty)) {
      throw new HttpError(400, 'invalid_solution', 'Incorrect proof-of-work solution.');
    }
    const updated = db.prepare('UPDATE challenges SET used_at = ? WHERE id = ? AND used_at IS NULL').run(nowS, challengeId);
    if (updated.changes === 0) throw new HttpError(409, 'challenge_used', 'Challenge was already used.');
    const token = cg.signToken(
      { typ: 'cgp', uid: user.id, sid: user.site_key, jti: `jti_${cg.randomToken(12)}` },
      config.appSecret,
      config.passTokenTtlSec
    );
    sendJson(res, 200, { success: true, token, expiresAt: nowS + config.passTokenTtlSec });
  });

  function demoRateLimit(req) {
    const ip = getClientIp(req);
    const rl = limiter.check(`demo:${ip}`, 30, 60_000);
    if (!rl.allowed) {
      throw new HttpError(429, 'rate_limited', 'Too many demo attempts — try again in a minute.', {
        'Retry-After': String(rl.retryAfterSec),
      });
    }
  }

  router.post('/api/demo/challenge', async ({ req, res }) => {
    assertSameOrigin(req);
    demoRateLimit(req);
    await readJson(req);
    cleanupExpired();
    const nowS = nowSec();
    const id = `dm_${cg.randomToken(16)}`;
    const salt = cg.randomHex(16);
    const difficulty = config.demoDifficulty;
    const expiresAt = nowS + config.challengeTtlSec;
    db.prepare(
      'INSERT INTO challenges (id, user_id, kind, salt, difficulty, expires_at, created_at) VALUES (?, NULL, ?, ?, ?, ?, ?)'
    ).run(id, 'demo', salt, difficulty, expiresAt, nowS);
    sendJson(res, 200, { success: true, id, algorithm: 'SHA-256', salt, difficulty, expiresAt });
  });

  router.post('/api/demo/verify', async ({ req, res }) => {
    assertSameOrigin(req);
    demoRateLimit(req);
    const body = await readJson(req);
    const challengeId = typeof body.challengeId === 'string' ? body.challengeId : '';
    const nonce = body.nonce;
    if (!challengeId) throw new HttpError(400, 'missing_challenge', 'challengeId is required.');
    if (!Number.isSafeInteger(nonce) || nonce < 0) {
      throw new HttpError(400, 'invalid_nonce', 'nonce must be a non-negative integer.');
    }
    const challenge = db.prepare('SELECT * FROM challenges WHERE id = ?').get(challengeId);
    if (!challenge || challenge.kind !== 'demo') throw new HttpError(400, 'challenge_invalid', 'Unknown challenge.');
    const nowS = nowSec();
    if (challenge.used_at) throw new HttpError(409, 'challenge_used', 'Challenge was already used.');
    if (challenge.expires_at < nowS) throw new HttpError(410, 'challenge_expired', 'Challenge expired — request a new one.');
    if (!cg.verifyPowSolution(challenge.salt, nonce, challenge.difficulty)) {
      throw new HttpError(400, 'invalid_solution', 'Incorrect proof-of-work solution.');
    }
    const updated = db.prepare('UPDATE challenges SET used_at = ? WHERE id = ? AND used_at IS NULL').run(nowS, challengeId);
    if (updated.changes === 0) throw new HttpError(409, 'challenge_used', 'Challenge was already used.');
    sendJson(res, 200, {
      success: true,
      message: 'Verified — you are human.',
      elapsedMs: Math.max(0, Date.now() - challenge.created_at * 1000),
    });
  });

  /* ------------------------------- static pages ---------------------------- */

  function servePage(res, file, mode, pathname) {
    const content = staticFiles.get(file);
    if (!content) return notFound(res, pathname);
    if (mode === 'text') {
      return sendBuffer(res, 200, content, {
        'Content-Type': 'text/plain; charset=utf-8',
        'Cache-Control': 'public, max-age=3600',
      });
    }
    const headers = {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-cache',
      'Content-Security-Policy': mode === 'frame' ? FRAME_CSP : PAGE_CSP,
    };
    if (mode !== 'frame') headers['X-Frame-Options'] = 'DENY';
    sendBuffer(res, 200, content, headers);
  }

  function serveAsset(res, rel, content) {
    const ext = path.extname(rel).toLowerCase();
    const headers = {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      'Cache-Control': rel === 'assets/widget.js' ? 'public, max-age=300' : 'public, max-age=3600',
    };
    if (rel === 'assets/widget.js') headers['Access-Control-Allow-Origin'] = '*';
    sendBuffer(res, 200, content, headers);
  }

  function notFound(res, pathname) {
    if (pathname.startsWith('/api/') || pathname.startsWith('/v1/')) {
      return sendJson(res, 404, { success: false, error: 'not_found', message: 'Route not found.' });
    }
    return sendBuffer(
      res,
      404,
      Buffer.from('<!doctype html><html><head><meta charset="utf-8"><title>404 — CaptchaGate</title></head><body><h1>404 — Not found</h1><p><a href="/">Back to CaptchaGate</a></p></body></html>'),
      { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': PAGE_CSP }
    );
  }

  async function handler(req, res) {
    for (const [key, value] of Object.entries(BASE_HEADERS)) res.setHeader(key, value);
    if (config.isProduction || config.baseUrl.startsWith('https://')) {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
    let pathname = '/';
    try {
      const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      pathname = url.pathname;
      if (pathname.length > 1 && pathname.endsWith('/')) pathname = pathname.slice(0, -1);

      if (req.method === 'GET' || req.method === 'HEAD') {
        const page = PAGE_ROUTES[pathname];
        if (page) return servePage(res, page.file, page.mode, pathname);
        if (pathname === '/widget.js') {
          const content = staticFiles.get('assets/widget.js');
          if (content) return serveAsset(res, 'assets/widget.js', content);
        }
        if (pathname.startsWith('/assets/')) {
          const rel = pathname.slice(1);
          const content = staticFiles.get(rel);
          if (content) return serveAsset(res, rel, content);
        }
        if (pathname === '/favicon.ico' || pathname === '/favicon.svg') {
          const icon = staticFiles.get('favicon.svg');
          if (icon) {
            return sendBuffer(res, 200, icon, {
              'Content-Type': 'image/svg+xml',
              'Cache-Control': 'public, max-age=86400',
            });
          }
        }
      }

      if (pathname === '/healthz') {
        return sendJson(res, 200, { ok: true, uptime_s: Math.round(process.uptime()) });
      }

      const { route, params, pathMatched } = router.match(req.method, pathname);
      if (!route) {
        if (pathMatched) {
          return sendJson(res, 405, { success: false, error: 'method_not_allowed', message: 'Method not allowed.' });
        }
        return notFound(res, pathname);
      }
      return await route.handler({ req, res, url, params, pathname });
    } catch (err) {
      if (err instanceof HttpError) {
        if (!res.headersSent) {
          sendJson(res, err.status, { success: false, error: err.code, message: err.message }, err.headers || {});
        }
        return;
      }
      console.error(`[error] ${req.method} ${pathname}:`, err && err.message ? err.message : err);
      if (!res.headersSent) {
        sendJson(res, 500, { success: false, error: 'internal_error', message: 'Something went wrong on our side.' });
      } else {
        try {
          res.end();
        } catch {
          /* ignore */
        }
      }
    }
  }

  function close() {
    if (ownsDb) {
      try {
        db.close();
      } catch {
        /* ignore */
      }
    }
  }

  return { handler, config, db, close, errStatus };
}

module.exports = { createApp };
