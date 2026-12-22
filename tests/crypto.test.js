import test from 'node:test';
import assert from 'node:assert/strict';

import {
  DEFAULT_KDF_ITERATIONS,
  MIN_KDF_ITERATIONS,
  constantTimeEqual,
  decryptWithKey,
  decryptWithPassword,
  encryptWithKey,
  encryptWithPassword,
  exportSessionKey,
  importSessionKey,
  stripDangerousKeys,
} from '../src/crypto.js';

test('Vault encryption constants enforce >= 600,000 PBKDF2 iterations', () => {
  assert.ok(DEFAULT_KDF_ITERATIONS >= 600_000);
  assert.ok(MIN_KDF_ITERATIONS >= 600_000);
});

test('AES-GCM + PBKDF2 (600k) roundtrip, wrong-password rejection, and IV uniqueness', async () => {
  const samplePayload = {
    accounts: [
      {
        id: '1',
        issuer: 'GitHub',
        name: 'alice@example.com',
        secret: 'JBSWY3DPEHPK3PXP',
        algorithm: 'SHA1',
        digits: 6,
        period: 30,
      },
    ],
  };

  const { envelope, key, kdfMeta } = await encryptWithPassword(
    samplePayload,
    'correct-horse-battery-staple',
    { extractable: true }
  );

  assert.equal(envelope.version, 2);
  assert.equal(envelope.kdf.name, 'PBKDF2');
  assert.equal(envelope.kdf.iterations, 600_000);
  assert.equal(envelope.cipher.name, 'AES-GCM');
  assert.ok(!envelope.ciphertext.includes('JBSWY3DPEHPK3PXP'));

  // Decrypt with correct password
  const decrypted = await decryptWithPassword(
    envelope,
    'correct-horse-battery-staple'
  );
  assert.deepEqual(decrypted.data, samplePayload);

  // Wrong password must fail GCM authentication
  await assert.rejects(
    () => decryptWithPassword(envelope, 'wrong-password'),
    /operation/i
  );

  // Downgrade attack (low iterations) must be rejected
  const downgraded = structuredClone(envelope);
  downgraded.kdf.iterations = 1000;
  await assert.rejects(
    () => decryptWithPassword(downgraded, 'correct-horse-battery-staple'),
    /Invalid KDF iteration count/
  );

  // AAD tampering: swapping kind from authenticator-vault to authenticator-backup must fail
  const tamperedKind = structuredClone(envelope);
  tamperedKind.kind = 'authenticator-backup';
  await assert.rejects(
    () => decryptWithPassword(tamperedKind, 'correct-horse-battery-staple'),
    /operation/i
  );
  await assert.rejects(
    () =>
      decryptWithPassword(envelope, 'correct-horse-battery-staple', {
        expectedKind: 'authenticator-backup',
      }),
    /Unexpected encrypted envelope kind/
  );

  // IV uniqueness across repeated encryptions with same key
  const jwk = await exportSessionKey(key);
  const sessionKey = await importSessionKey(jwk);
  const ivs = new Set([envelope.cipher.iv]);
  for (let i = 0; i < 20; i += 1) {
    const env = await encryptWithKey({ accounts: [], seq: i }, sessionKey, kdfMeta);
    assert.equal(ivs.has(env.cipher.iv), false, 'AES-GCM IV reused');
    ivs.add(env.cipher.iv);
    const out = await decryptWithKey(env, sessionKey);
    assert.equal(out.seq, i);
  }
});

test('stripDangerousKeys prevents prototype pollution and constantTimeEqual works', () => {
  const polluted = JSON.parse('{"__proto__":{"polluted":true},"constructor":{"x":1},"ok":"yes"}');
  const cleaned = stripDangerousKeys(polluted);
  assert.equal(cleaned.ok, 'yes');
  assert.equal({}.polluted, undefined);
  assert.equal(Object.hasOwn(cleaned, '__proto__'), false);
  assert.equal(Object.hasOwn(cleaned, 'constructor'), false);

  assert.equal(constantTimeEqual('123456', '123456'), true);
  assert.equal(constantTimeEqual('123456', '123457'), false);
  assert.equal(constantTimeEqual('123456', '12345'), false);
});
