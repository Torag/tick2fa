import test from 'node:test';
import assert from 'node:assert/strict';

import { decodeBase32, encodeBase32, normalizeBase32 } from '../src/base32.js';
import { isCurrentCode, generateTOTP, getTotpWindow } from '../src/totp.js';

// Official RFC 6238 Appendix B secrets (ASCII strings)
const SECRET_SHA1 = new TextEncoder().encode('12345678901234567890');
const SECRET_SHA256 = new TextEncoder().encode('12345678901234567890123456789012');
const SECRET_SHA512 = new TextEncoder().encode(
  '1234567890123456789012345678901234567890123456789012345678901234'
);

// RFC 6238 Appendix B test vectors (time in seconds, 8 digits, period 30)
const RFC_6238_VECTORS = [
  { timeSec: 59, sha1: '94287082', sha256: '46119246', sha512: '90693936' },
  { timeSec: 1111111109, sha1: '07081804', sha256: '68084774', sha512: '25091201' },
  { timeSec: 1111111111, sha1: '14050471', sha256: '67062674', sha512: '99943326' },
  { timeSec: 1234567890, sha1: '89005924', sha256: '91819424', sha512: '93441116' },
  { timeSec: 2000000000, sha1: '69279037', sha256: '90698825', sha512: '38618901' },
  { timeSec: 20000000000, sha1: '65353130', sha256: '77737706', sha512: '47863826' },
];

test('RFC 6238 Appendix B test vectors (SHA1, SHA256, SHA512)', async () => {
  for (const vec of RFC_6238_VECTORS) {
    const timestampMs = vec.timeSec * 1000;

    const r1 = await generateTOTP({
      secret: SECRET_SHA1,
      algorithm: 'SHA1',
      digits: 8,
      period: 30,
      timestampMs,
    });
    assert.equal(r1.code, vec.sha1, `SHA1 mismatch at t=${vec.timeSec}`);

    const r256 = await generateTOTP({
      secret: SECRET_SHA256,
      algorithm: 'SHA256',
      digits: 8,
      period: 30,
      timestampMs,
    });
    assert.equal(r256.code, vec.sha256, `SHA256 mismatch at t=${vec.timeSec}`);

    const r512 = await generateTOTP({
      secret: SECRET_SHA512,
      algorithm: 'SHA512',
      digits: 8,
      period: 30,
      timestampMs,
    });
    assert.equal(r512.code, vec.sha512, `SHA512 mismatch at t=${vec.timeSec}`);
  }
});

test('Base32 encode/decode and TOTP generation with Base32 secret', async () => {
  const b32 = encodeBase32(SECRET_SHA1);
  assert.equal(b32, 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');

  // Case-insensitive & spaces/dashes ignored
  const decoded = decodeBase32('gezd gnbv-gy3t qojq gezd gnbv gy3t qojq====');
  assert.deepEqual(decoded, SECRET_SHA1);
  assert.equal(normalizeBase32(' jbsw y3dp '), 'JBSWY3DP');

  const res = await generateTOTP({
    secret: b32,
    algorithm: 'SHA1',
    digits: 8,
    period: 30,
    timestampMs: 59_000,
  });
  assert.equal(res.code, '94287082');

  assert.throws(() => decodeBase32('INVALID1!'), /Invalid Base32 character/);
  assert.throws(() => decodeBase32(''), /Secret cannot be empty/);
  assert.throws(() => decodeBase32('===='), /Secret cannot be empty/);
});

test('TOTP window timing calculation', () => {
  const w1 = getTotpWindow(30, 0);
  assert.equal(w1.counter, 0n);
  assert.equal(w1.remainingSeconds, 30);

  const w2 = getTotpWindow(30, 29_500);
  assert.equal(w2.counter, 0n);
  assert.equal(w2.remainingSeconds, 1);

  const w3 = getTotpWindow(30, 30_000);
  assert.equal(w3.counter, 1n);
  assert.equal(w3.remainingSeconds, 30);
});

test('Cached codes expire exactly at rollover, including custom periods', () => {
  const entry = { code: '123456', counter: '1' };
  assert.equal(isCurrentCode(entry, 30, 59999), true);
  assert.equal(isCurrentCode(entry, 30, 60000), false);
  assert.equal(isCurrentCode(entry, 60, 60000), true);
  assert.equal(isCurrentCode(null, 30, 59999), false);
});
