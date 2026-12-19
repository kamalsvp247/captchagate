'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const cg = require('../src/crypto');

test('sha256Hex matches Node crypto for ASCII and unicode input', () => {
  const inputs = ['', 'abc', 'hello world', 'héllo wörld 🚀', 'a'.repeat(1000)];
  for (const input of inputs) {
    const expected = crypto.createHash('sha256').update(input, 'utf8').digest('hex');
    assert.equal(cg.sha256Hex(input), expected);
  }
});

test('browser sha256.js matches Node crypto', () => {
  const browserSha = require('../src/static/assets/sha256.js');
  const inputs = ['', 'abc', 'a'.repeat(55), 'a'.repeat(56), 'a'.repeat(64), 'a'.repeat(65), 'héllo wörld 🚀'];
  for (const input of inputs) {
    const expected = crypto.createHash('sha256').update(input, 'utf8').digest('hex');
    assert.equal(browserSha(input), expected, `mismatch for length ${input.length}`);
  }
});

test('random tokens and hex have expected shape and uniqueness', () => {
  const a = cg.randomToken(32);
  const b = cg.randomToken(32);
  assert.notEqual(a, b);
  assert.equal(Buffer.from(a, 'base64url').length, 32);
  const hex = cg.randomHex(16);
  assert.match(hex, /^[0-9a-f]{32}$/);
  assert.notEqual(hex, cg.randomHex(16));
});

test('timingSafeEqualStr and timingSafeEqualHex', () => {
  assert.equal(cg.timingSafeEqualStr('secret', 'secret'), true);
  assert.equal(cg.timingSafeEqualStr('secret', 'secreT'), false);
  assert.equal(cg.timingSafeEqualStr('short', 'longer'), false);
  assert.equal(cg.timingSafeEqualHex('abcd', 'abcd'), true);
  assert.equal(cg.timingSafeEqualHex('ABCD', 'abcd'), true);
  assert.equal(cg.timingSafeEqualHex('abcd', 'abce'), false);
});

test('hashPassword and verifyPassword use salted scrypt', () => {
  const hash1 = cg.hashPassword('correct horse battery staple');
  const hash2 = cg.hashPassword('correct horse battery staple');
  assert.notEqual(hash1, hash2, 'two hashes of the same password must differ (random salt)');
  assert.equal(cg.verifyPassword('correct horse battery staple', hash1), true);
  assert.equal(cg.verifyPassword('wrong password', hash1), false);
  assert.equal(cg.verifyPassword('anything', 'not-a-valid-hash'), false);
  assert.equal(cg.verifyPassword('', hash1), false);
});

test('encryptSecret / decryptSecret round-trips and rejects tampering', () => {
  const secret = 'super-secret-provider-key-1234567890';
  const appSecret = 'test-app-secret-that-is-long-enough-0001';
  const encrypted = cg.encryptSecret(secret, appSecret);
  assert.notEqual(encrypted, secret);
  assert.ok(encrypted.startsWith('v1.'));
  assert.equal(cg.decryptSecret(encrypted, appSecret), secret);

  // Randomized IV -> different ciphertext each time.
  assert.notEqual(encrypted, cg.encryptSecret(secret, appSecret));

  // Wrong key fails authentication.
  assert.throws(() => cg.decryptSecret(encrypted, 'another-app-secret-also-long-enough-0002'));

  // Tampered ciphertext fails the GCM tag.
  const parts = encrypted.split('.');
  const tampered = parts.slice(0, 3).concat(Buffer.from('x' + parts[3]).toString('base64url')).join('.');
  assert.throws(() => cg.decryptSecret(tampered, appSecret));

  // Malformed payload is rejected.
  assert.throws(() => cg.decryptSecret('v2.a.b.c', appSecret));
  assert.throws(() => cg.decryptSecret('garbage', appSecret));
});

test('signToken / verifyToken lifecycle', async () => {
  const secret = 'signing-secret-for-tests-1234567890';
  const token = cg.signToken({ typ: 'cgp', uid: 7 }, secret, 60);
  const result = cg.verifyToken(token, secret);
  assert.equal(result.valid, true);
  assert.equal(result.payload.uid, 7);
  assert.equal(result.payload.typ, 'cgp');
  assert.ok(result.payload.exp > result.payload.iat);

  // Wrong secret
  assert.deepEqual(cg.verifyToken(token, secret + 'x'), { valid: false, error: 'token_invalid' });

  // Tampered payload
  const [body, sig] = token.split('.');
  const forgedBody = Buffer.from(JSON.stringify({ typ: 'cgp', uid: 999, exp: 9999999999 })).toString('base64url');
  assert.equal(cg.verifyToken(`${forgedBody}.${sig}`, secret).valid, false);
  assert.equal(cg.verifyToken(`${body}.${sig.slice(0, -2)}xx`, secret).valid, false);

  // Malformed
  assert.equal(cg.verifyToken('', secret).error, 'token_invalid');
  assert.equal(cg.verifyToken('one', secret).error, 'token_invalid');
  assert.equal(cg.verifyToken(12345, secret).error, 'token_invalid');
  assert.equal(cg.verifyToken('a.b.c', secret).error, 'token_invalid');

  // Expired (negative TTL)
  const expired = cg.signToken({ typ: 'cgp' }, secret, -5);
  assert.equal(cg.verifyToken(expired, secret).error, 'token_expired');
});

test('proof-of-work helpers find and verify solutions', () => {
  const salt = '0123456789abcdef0123456789abcdef';
  assert.equal(cg.powHash(salt, 0), crypto.createHash('sha256').update(salt + '0').digest('hex'));

  for (const difficulty of [1, 2, 3]) {
    const nonce = cg.findPowSolution(salt, difficulty, 2_000_000);
    assert.notEqual(nonce, null);
    assert.equal(cg.verifyPowSolution(salt, nonce, difficulty), true);
  }

  assert.equal(cg.verifyPowSolution(salt, -1, 2), false);
  assert.equal(cg.verifyPowSolution(salt, 1.5, 2), false);
  assert.equal(cg.verifyPowSolution(salt, 1, 0), false);
  assert.equal(cg.verifyPowSolution(salt, 1, 9), false);
});
