'use strict';

const crypto = require('node:crypto');
const { timingSafeEqualHex } = require('./crypto');

const PROVIDER_INFO = Object.freeze({
  captchagate: Object.freeze({
    id: 'captchagate',
    name: 'CaptchaGate Challenge',
    short: 'Built-in widget',
    kind: 'builtin',
    needsSecret: false,
    secretLabel: null,
    description:
      'Privacy-first proof-of-work widget. No third-party account, no cookies, no puzzles — works out of the box.',
    keyUrl: null,
  }),
  turnstile: Object.freeze({
    id: 'turnstile',
    name: 'Cloudflare Turnstile',
    short: 'Turnstile',
    kind: 'external',
    needsSecret: true,
    secretLabel: 'Secret Key',
    description: 'Verify Cloudflare Turnstile tokens (siteverify).',
    keyUrl: 'https://dash.cloudflare.com/',
  }),
  hcaptcha: Object.freeze({
    id: 'hcaptcha',
    name: 'hCaptcha',
    short: 'hCaptcha',
    kind: 'external',
    needsSecret: true,
    secretLabel: 'Secret Key',
    description: 'Verify hCaptcha response tokens.',
    keyUrl: 'https://dashboard.hcaptcha.com/sites',
  }),
  recaptcha: Object.freeze({
    id: 'recaptcha',
    name: 'Google reCAPTCHA v2 / v3',
    short: 'reCAPTCHA',
    kind: 'external',
    needsSecret: true,
    secretLabel: 'Secret Key',
    description: 'Verify reCAPTCHA v2 and v3 tokens, with optional score and action checks.',
    keyUrl: 'https://www.google.com/recaptcha/admin',
  }),
  friendly: Object.freeze({
    id: 'friendly',
    name: 'Friendly Captcha',
    short: 'Friendly Captcha',
    kind: 'external',
    needsSecret: true,
    secretLabel: 'API Key',
    description: 'Verify Friendly Captcha v2 responses.',
    keyUrl: 'https://app.friendlycaptcha.eu/dashboard/accounts/-/keys',
  }),
  altcha: Object.freeze({
    id: 'altcha',
    name: 'ALTCHA',
    short: 'ALTCHA',
    kind: 'external',
    needsSecret: true,
    secretLabel: 'HMAC Key',
    description: 'Verify self-hosted ALTCHA v1 proof-of-work payloads locally with your HMAC key.',
    keyUrl: 'https://altcha.org/docs/',
  }),
});

const DEFAULT_TIMEOUT_MS = 10_000;

function compact(obj) {
  const out = {};
  for (const [key, value] of Object.entries(obj)) {
    if (value !== undefined && value !== null && value !== '') out[key] = value;
  }
  return out;
}

function toErrorCodes(value) {
  if (Array.isArray(value)) return value.filter((v) => typeof v === 'string' && v.length > 0);
  if (typeof value === 'string' && value) return [value];
  return [];
}

async function parseUpstream(res) {
  let text = '';
  try {
    text = typeof res.text === 'function' ? await res.text() : JSON.stringify(await res.json());
  } catch {
    text = '';
  }
  let json = null;
  if (text) {
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
  }
  return { status: res.status ?? 0, ok: Boolean(res.ok ?? (res.status >= 200 && res.status < 300)), json, text };
}

function upstreamFailure(status, text) {
  return {
    success: false,
    error_codes: ['upstream_error'],
    details: { upstream_http_status: status, upstream_body: String(text || '').slice(0, 200) },
    upstream_error: true,
  };
}

async function postForm(url, params, headers, fetchImpl, timeoutMs) {
  const body = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== '') body.set(key, String(value));
  }
  const res = await fetchImpl(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...headers },
    body: body.toString(),
    signal: AbortSignal.timeout(timeoutMs),
  });
  return parseUpstream(res);
}

function verifyAltcha(token, hmacKey, nowMs = Date.now()) {
  const fail = (code) => ({ success: false, error_codes: [code], details: {} });
  if (typeof token !== 'string' || !token) return fail('invalid_payload');

  let payload;
  try {
    const decoded = Buffer.from(token, 'base64').toString('utf8');
    payload = JSON.parse(decoded);
  } catch {
    return fail('invalid_payload');
  }
  if (!payload || typeof payload !== 'object') return fail('invalid_payload');

  const algorithms = { 'SHA-1': 'sha1', 'SHA-256': 'sha256', 'SHA-512': 'sha512' };
  const algorithm = payload.algorithm || 'SHA-256';
  if (!Object.prototype.hasOwnProperty.call(algorithms, algorithm)) {
    return fail('unsupported_algorithm');
  }
  if (
    !Number.isInteger(payload.number) ||
    payload.number < 0 ||
    typeof payload.salt !== 'string' ||
    typeof payload.challenge !== 'string' ||
    typeof payload.signature !== 'string'
  ) {
    return fail('invalid_payload');
  }

  // ALTCHA embeds parameters such as `expires` in the salt query string.
  const queryIndex = payload.salt.indexOf('?');
  if (queryIndex !== -1) {
    const params = new URLSearchParams(payload.salt.slice(queryIndex + 1));
    const expires = params.get('expires') || params.get('expire');
    if (expires) {
      const parsed = Number.parseInt(expires, 10);
      if (!Number.isFinite(parsed) || parsed * 1000 < nowMs) return fail('expired');
    }
  }

  const nodeAlgo = algorithms[algorithm];
  const challenge = crypto.createHash(nodeAlgo).update(payload.salt + payload.number).digest('hex');
  const signature = crypto
    .createHmac(nodeAlgo, String(hmacKey))
    .update(challenge)
    .digest('hex');

  const challengeOk = timingSafeEqualHex(challenge, payload.challenge.toLowerCase());
  const signatureOk = timingSafeEqualHex(signature, payload.signature.toLowerCase());
  if (!challengeOk || !signatureOk) return fail('invalid_solution');

  return {
    success: true,
    error_codes: [],
    details: compact({ algorithm, challenge: payload.challenge }),
  };
}

/**
 * Verifies a token against an external CAPTCHA provider.
 * Never throws: network/upstream failures are returned as `upstream_error`.
 */
async function verifyExternal({
  provider,
  token,
  secret,
  options = {},
  remoteip,
  fetchImpl = fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  nowMs = Date.now(),
}) {
  try {
    if (provider === 'turnstile') {
      const url = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
      const { status, json, text } = await postForm(
        url,
        { secret, response: token, remoteip },
        {},
        fetchImpl,
        timeoutMs
      );
      if (!json) return upstreamFailure(status, text);
      return {
        success: json.success === true,
        error_codes: toErrorCodes(json['error-codes']),
        details: compact({
          hostname: json.hostname,
          challenge_ts: json.challenge_ts,
          action: json.action,
          cdata: json.cdata,
        }),
      };
    }

    if (provider === 'hcaptcha') {
      const url = 'https://api.hcaptcha.com/siteverify';
      const { status, json, text } = await postForm(
        url,
        { secret, response: token, remoteip },
        {},
        fetchImpl,
        timeoutMs
      );
      if (!json) return upstreamFailure(status, text);
      return {
        success: json.success === true,
        error_codes: toErrorCodes(json['error-codes']),
        details: compact({
          hostname: json.hostname,
          challenge_ts: json.challenge_ts,
          credit: json.credit,
          score: json.score,
        }),
      };
    }

    if (provider === 'recaptcha') {
      const url = 'https://www.google.com/recaptcha/api/siteverify';
      const { status, json, text } = await postForm(
        url,
        { secret, response: token, remoteip },
        {},
        fetchImpl,
        timeoutMs
      );
      if (!json) return upstreamFailure(status, text);
      const errorCodes = toErrorCodes(json['error-codes']);
      let success = json.success === true;
      const details = compact({
        hostname: json.hostname,
        challenge_ts: json.challenge_ts,
        score: json.score,
        action: json.action,
      });

      if (success && typeof json.score === 'number') {
        const minScore = typeof options.min_score === 'number' ? options.min_score : 0.5;
        details.min_score = minScore;
        if (json.score < minScore) {
          success = false;
          errorCodes.push('score-below-threshold');
        }
      }
      if (success && options.expected_action && json.action && json.action !== options.expected_action) {
        success = false;
        errorCodes.push('action-mismatch');
      }
      return { success, error_codes: errorCodes, details };
    }

    if (provider === 'friendly') {
      const url = 'https://global.frcapi.com/api/v2/captcha/siteverify';
      const requestBody = { response: token };
      if (options.sitekey) requestBody.sitekey = options.sitekey;
      const res = await fetchImpl(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-API-Key': String(secret),
        },
        body: JSON.stringify(requestBody),
        signal: AbortSignal.timeout(timeoutMs),
      });
      const { status, json, text } = await parseUpstream(res);
      if (!json) return upstreamFailure(status, text);
      if (json.success === true) {
        const data = json.data || {};
        const challenge = data.challenge || {};
        return {
          success: true,
          error_codes: [],
          details: compact({
            event_id: data.event_id,
            challenge_ts: challenge.timestamp,
            origin: challenge.origin,
          }),
        };
      }
      const code = json.error?.error_code || 'verification_failed';
      return {
        success: false,
        error_codes: [code],
        details: compact({ upstream_message: json.error?.detail }),
      };
    }

    if (provider === 'altcha') {
      return verifyAltcha(token, secret, nowMs);
    }

    return { success: false, error_codes: ['unknown_provider'], details: {} };
  } catch (err) {
    return {
      success: false,
      error_codes: ['upstream_unreachable'],
      details: { message: String(err?.message || err).slice(0, 200) },
      upstream_error: true,
    };
  }
}

module.exports = {
  PROVIDER_INFO,
  verifyExternal,
  verifyAltcha,
};
