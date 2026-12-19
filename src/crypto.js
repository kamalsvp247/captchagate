'use strict';

const crypto = require('node:crypto');

const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 64;
const SCRYPT_MAXMEM = 64 * 1024 * 1024;

const encKeyCache = new Map();

function sha256Hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

function randomHex(bytes = 16) {
  return crypto.randomBytes(bytes).toString('hex');
}

function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function timingSafeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (a.length !== b.length || a.length === 0 || a.length % 2 !== 0) return false;
  if (!/^[0-9a-fA-F]+$/.test(a) || !/^[0-9a-fA-F]+$/.test(b)) return false;
  const bufA = Buffer.from(a, 'hex');
  const bufB = Buffer.from(b, 'hex');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/* ------------------------------- passwords ------------------------------- */

function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, SCRYPT_KEYLEN, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: SCRYPT_MAXMEM,
  });
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString('hex')}$${hash.toString('hex')}`;
}

function verifyPassword(password, stored) {
  try {
    const parts = String(stored).split('$');
    if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
    const N = Number.parseInt(parts[1], 10);
    const r = Number.parseInt(parts[2], 10);
    const p = Number.parseInt(parts[3], 10);
    const salt = Buffer.from(parts[4], 'hex');
    const expected = Buffer.from(parts[5], 'hex');
    const actual = crypto.scryptSync(password, salt, expected.length, {
      N,
      r,
      p,
      maxmem: SCRYPT_MAXMEM,
    });
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

/* ---------------------------- secret encryption --------------------------- */

function deriveEncryptionKey(appSecret) {
  const cacheKey = sha256Hex(`enc:${appSecret}`);
  let key = encKeyCache.get(cacheKey);
  if (!key) {
    key = crypto.scryptSync(appSecret, 'captchagate:provider-secrets:v1', 32, {
      N: SCRYPT_N,
      r: SCRYPT_R,
      p: SCRYPT_P,
      maxmem: SCRYPT_MAXMEM,
    });
    if (encKeyCache.size >= 8) encKeyCache.clear();
    encKeyCache.set(cacheKey, key);
  }
  return key;
}

function encryptSecret(plaintext, appSecret) {
  const key = deriveEncryptionKey(appSecret);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([
    cipher.update(String(plaintext), 'utf8'),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  return `v1.${iv.toString('base64url')}.${tag.toString('base64url')}.${ciphertext.toString('base64url')}`;
}

function decryptSecret(payload, appSecret) {
  const parts = String(payload).split('.');
  if (parts.length !== 4 || parts[0] !== 'v1') {
    throw new Error('Unsupported ciphertext format');
  }
  const key = deriveEncryptionKey(appSecret);
  const iv = Buffer.from(parts[1], 'base64url');
  const tag = Buffer.from(parts[2], 'base64url');
  const ciphertext = Buffer.from(parts[3], 'base64url');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
}

/* ------------------------------ signed tokens ----------------------------- */

function signToken(payload, secret, ttlSec) {
  const nowSec = Math.floor(Date.now() / 1000);
  const body = { ...payload, iat: nowSec, exp: nowSec + ttlSec };
  const bodyB64 = Buffer.from(JSON.stringify(body), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(bodyB64).digest('base64url');
  return `${bodyB64}.${sig}`;
}

function verifyToken(token, secret) {
  if (typeof token !== 'string' || token.length === 0 || token.length > 4096) {
    return { valid: false, error: 'token_invalid' };
  }
  const parts = token.split('.');
  if (parts.length !== 2) return { valid: false, error: 'token_invalid' };
  const [bodyB64, sigB64] = parts;
  const expected = crypto.createHmac('sha256', secret).update(bodyB64).digest();
  let provided;
  try {
    provided = Buffer.from(sigB64, 'base64url');
  } catch {
    return { valid: false, error: 'token_invalid' };
  }
  if (provided.length !== expected.length || !crypto.timingSafeEqual(provided, expected)) {
    return { valid: false, error: 'token_invalid' };
  }
  let payload;
  try {
    payload = JSON.parse(Buffer.from(bodyB64, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, error: 'token_invalid' };
  }
  if (!payload || typeof payload !== 'object' || typeof payload.exp !== 'number') {
    return { valid: false, error: 'token_invalid' };
  }
  if (payload.exp < Math.floor(Date.now() / 1000)) {
    return { valid: false, error: 'token_expired', payload };
  }
  return { valid: true, payload };
}

/* ----------------------------- proof of work ------------------------------ */

function powHash(salt, nonce) {
  return sha256Hex(`${salt}${nonce}`);
}

function verifyPowSolution(salt, nonce, difficulty) {
  if (!Number.isSafeInteger(nonce) || nonce < 0) return false;
  if (!Number.isInteger(difficulty) || difficulty < 1 || difficulty > 8) return false;
  const hash = powHash(salt, nonce);
  return hash.startsWith('0'.repeat(difficulty));
}

function findPowSolution(salt, difficulty, maxIterations = 5_000_000) {
  for (let nonce = 0; nonce < maxIterations; nonce += 1) {
    if (verifyPowSolution(salt, nonce, difficulty)) return nonce;
  }
  return null;
}

module.exports = {
  sha256Hex,
  randomToken,
  randomHex,
  timingSafeEqualStr,
  timingSafeEqualHex,
  hashPassword,
  verifyPassword,
  encryptSecret,
  decryptSecret,
  signToken,
  verifyToken,
  powHash,
  verifyPowSolution,
  findPowSolution,
};
