import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

import { installBackupPageGlobals } from './helpers/backupTestEnv.mjs';
installBackupPageGlobals();

import {
  BACKUP_FORMAT,
  BACKUP_VERSION,
  MAX_BACKUP_FILE_BYTES,
  createBackup,
  createEncryptedBackup,
  generateRecoveryPassphrase,
  inspectBackupFile,
  parseAndDecryptBackup,
  restoreBackup,
  runBackupSelfTest,
  safeJsonParse,
  validateBackupAccountSchema,
  validateBackupPassword,
} from '../src/backup/backupEngine.js';
import {
  bytesToBase64,
  base64ToBytes,
  deriveMasterKey,
  encryptWithKey,
  encryptWithPassword,
} from '../src/crypto.js';
import { accountDedupeKey } from '../src/accountUtils.js';
import { PASSPHRASE_WORDS } from '../src/backup/wordlist.js';

const SAMPLE_PASS = 'correct-backup-passphrase-2026!';
const SAMPLE_ACCOUNTS = [
  {
    issuer: 'GitHub',
    name: 'alice@example.com',
    domain: 'github.com',
    secret: 'JBSWY3DPEHPK3PXP',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
  },
  {
    issuer: 'Cloudflare',
    name: 'ops@corp.example',
    domain: 'cloudflare.com',
    secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
    algorithm: 'SHA256',
    digits: 8,
    period: 60,
  },
];

function flipBase64Bit(b64) {
  const bytes = base64ToBytes(b64);
  bytes[0] ^= 0x01;
  return bytesToBase64(bytes);
}

test('Backup password validation & unbiased 10-word passphrase generator', () => {
  assert.equal(validateBackupPassword('short123').valid, false);
  assert.equal(validateBackupPassword('password1234').valid, false);
  assert.equal(validateBackupPassword('aaaaaaaaaaaa').valid, false);
  assert.equal(validateBackupPassword(SAMPLE_PASS).valid, true);

  const wordSet = new Set(PASSPHRASE_WORDS);
  const seen = new Set();
  for (let i = 0; i < 20; i += 1) {
    const phrase = generateRecoveryPassphrase();
    const words = phrase.split('-');
    assert.equal(words.length, 10, 'F9: 10 words of 8 bits each');
    for (const w of words) {
      assert.equal(wordSet.has(w), true);
    }
    seen.add(phrase);
  }
  assert.ok(seen.size >= 19);
});

test('Encrypted .authbackup round trip, wrong password, and generic error message', async () => {
  const env = await createEncryptedBackup(SAMPLE_ACCOUNTS, SAMPLE_PASS);
  assert.equal(env.format, BACKUP_FORMAT);
  assert.equal(env.v, BACKUP_VERSION);
  assert.equal(env.kdf.name, 'PBKDF2');
  assert.equal(env.kdf.hash, 'SHA-256');
  assert.equal(env.kdf.iter, 600_000);
  assert.equal(env.cipher.name, 'AES-256-GCM');

  const raw = JSON.stringify(env);
  const restored = await parseAndDecryptBackup(raw, SAMPLE_PASS);
  assert.equal(restored.isLegacyFormat, false);
  assert.equal(restored.accounts.length, 2);
  assert.equal(restored.accounts[0].issuer, 'GitHub');
  assert.equal(restored.accounts[1].digits, 8);
  assert.equal(restored.accounts[1].period, 60);

  // Wrong password produces generic message
  await assert.rejects(
    () => parseAndDecryptBackup(raw, 'wrong-backup-password-123'),
    /Wrong password or damaged file/
  );
});

test('Tampering detection: flipped bit in ct, iv, salt, and header fields all fail', async () => {
  const env = await createEncryptedBackup(SAMPLE_ACCOUNTS, SAMPLE_PASS);

  // Flip bit in ct
  const badCt = structuredClone(env);
  badCt.ct = flipBase64Bit(badCt.ct);
  await assert.rejects(
    () => parseAndDecryptBackup(JSON.stringify(badCt), SAMPLE_PASS),
    /Wrong password or damaged file/
  );

  // Flip bit in iv
  const badIv = structuredClone(env);
  badIv.cipher.iv = flipBase64Bit(badIv.cipher.iv);
  await assert.rejects(
    () => parseAndDecryptBackup(JSON.stringify(badIv), SAMPLE_PASS),
    /Wrong password or damaged file/
  );

  // Flip bit in salt
  const badSalt = structuredClone(env);
  badSalt.kdf.salt = flipBase64Bit(badSalt.kdf.salt);
  await assert.rejects(
    () => parseAndDecryptBackup(JSON.stringify(badSalt), SAMPLE_PASS),
    /Wrong password or damaged file/
  );

  // Header tampering (AAD mismatch or envelope validation)
  const badVersion = structuredClone(env);
  badVersion.v = 2;
  await assert.rejects(
    () => parseAndDecryptBackup(JSON.stringify(badVersion), SAMPLE_PASS),
    /Unsupported or corrupted backup format/
  );

  const badFormat = structuredClone(env);
  badFormat.format = 'other';
  await assert.rejects(
    () => parseAndDecryptBackup(JSON.stringify(badFormat), SAMPLE_PASS),
    /Unsupported or corrupted backup format/
  );
});

test('Anti-downgrade and anti-DoS KDF iteration floors and ceilings', async () => {
  const env = await createEncryptedBackup(SAMPLE_ACCOUNTS, SAMPLE_PASS);

  // Downgraded iterations
  const lowIter = structuredClone(env);
  lowIter.kdf.iter = 599_999;
  await assert.rejects(
    () => parseAndDecryptBackup(JSON.stringify(lowIter), SAMPLE_PASS),
    /below minimum floor/
  );

  // Huge iteration count (DoS protection)
  const hugeIter = structuredClone(env);
  hugeIter.kdf.iter = 100_000_000;
  await assert.rejects(
    () => parseAndDecryptBackup(JSON.stringify(hugeIter), SAMPLE_PASS),
    /exceed safety ceiling/
  );
});

test('Oversized file, invalid JSON, __proto__ payload, XSS issuer, and schema validation', async () => {
  // Oversized file (> 2 MB)
  const hugeText = ' '.repeat(MAX_BACKUP_FILE_BYTES + 10);
  await assert.rejects(
    () => parseAndDecryptBackup(hugeText, SAMPLE_PASS),
    /maximum allowed size/
  );

  // Invalid JSON
  await assert.rejects(
    () => parseAndDecryptBackup('{not-json', SAMPLE_PASS),
    /Invalid backup JSON/
  );

  // __proto__ pollution payload stripped safely
  const parsedSafe = safeJsonParse('{"__proto__":{"pwned":true},"constructor":{"bad":1},"ok":1}');
  assert.equal({}.pwned, undefined);
  assert.equal(parsedSafe.ok, 1);
  assert.equal(Object.hasOwn(parsedSafe, '__proto__'), false);

  // XSS issuer sanitized and schema rejects invalid period/digits
  const xssEnv = await createEncryptedBackup(
    [
      {
        issuer: '<img src=x onerror=alert(1)>\u202E',
        name: '"><script>alert(1)</script>',
        secret: 'JBSWY3DPEHPK3PXP',
        algorithm: 'SHA1',
        digits: 6,
        period: 30,
      },
    ],
    SAMPLE_PASS
  );
  const xssRes = await parseAndDecryptBackup(JSON.stringify(xssEnv), SAMPLE_PASS);
  assert.equal(xssRes.accounts[0].issuer, '<img src=x onerror=alert(1)>');
  assert.equal(xssRes.accounts[0].name, '"><script>alert(1)</script>');

  assert.throws(
    () => validateBackupAccountSchema({ issuer: 'A', name: 'b', secret: 'JBSWY3DPEHPK3PXP', algorithm: 'SHA1', digits: 6, period: 4 }),
    /invalid period/
  );
  assert.throws(
    () => validateBackupAccountSchema({ issuer: 'A', name: 'b', secret: 'JBSWY3DPEHPK3PXP', algorithm: 'SHA1', digits: 7, period: 30 }),
    /invalid digit count/
  );
});

test('Backward-compatible legacy backup restore & duplicate detection', async () => {
  const { envelope: legacyEnv } = await encryptWithPassword(
    { kind: 'authenticator-backup', exportedAt: '2026-01-01T00:00:00.000Z', accounts: SAMPLE_ACCOUNTS },
    SAMPLE_PASS,
    { kind: 'authenticator-backup' }
  );
  const res = await parseAndDecryptBackup(JSON.stringify(legacyEnv), SAMPLE_PASS);
  assert.equal(res.isLegacyFormat, true);
  assert.equal(res.accounts.length, 2);
  assert.equal(accountDedupeKey(res.accounts[0]), accountDedupeKey(SAMPLE_ACCOUNTS[0]));

  // Tampering a v2 authenticator-backup envelope to version: 1 must NEVER succeed via AAD-less v1 fallback
  const downgradedLegacy = structuredClone(legacyEnv);
  downgradedLegacy.version = 1;
  await assert.rejects(
    () => parseAndDecryptBackup(JSON.stringify(downgradedLegacy), SAMPLE_PASS),
    /Wrong password or damaged file/
  );
});

test('IV uniqueness across 1,000 encryptions with the same derived key', async () => {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveMasterKey(SAMPLE_PASS, salt, 600_000, false);
  const kdfMeta = {
    saltBase64: bytesToBase64(salt),
    iterations: 600_000,
    kind: 'authbackup',
  };

  const ivs = new Set();
  for (let i = 0; i < 1000; i += 1) {
    const env = await encryptWithKey({ seq: i }, key, kdfMeta);
    assert.equal(ivs.has(env.cipher.iv), false, `Duplicate IV at index ${i}`);
    ivs.add(env.cipher.iv);
  }
  assert.equal(ivs.size, 1000);
});

test('Shared createBackup -> Blob & restoreBackup(Blob) handle UTF-8 BOM, NFKC, errors, and 7-check self-test', async () => {
  const composed = 'Café-Backup-🔐-2026!';
  const decomposed = 'Cafe\u0301-Backup-🔐-2026!';

  const spacedSecretAccounts = [
    ...SAMPLE_ACCOUNTS,
    {
      issuer: 'GitLab',
      name: 'ci@example.com',
      domain: 'gitlab.com',
      secret: 'jbsw y3dp ehpk 3pxp====', // lowercase, spaces, padding
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
    },
  ];

  const blob = await createBackup(composed, { accounts: spacedSecretAccounts });
  assert.ok(blob instanceof Blob);
  assert.ok(blob.size > 100);

  // Simulate UTF-8 BOM + trailing whitespace injected by external editors
  const withBom = new Blob(['\uFEFF  ' + (await blob.text()) + '\r\n\r\n'], {
    type: 'application/json',
  });
  const { accounts: restored, report } = await restoreBackup(withBom, decomposed);
  assert.equal(restored.length, 3);
  assert.equal(report.total, 3);
  assert.equal(report.isLegacyFormat, false);
  assert.equal(restored[0].issuer, 'GitHub');
  assert.equal(restored[1].secret, SAMPLE_ACCOUNTS[1].secret);
  assert.equal(restored[2].secret, 'JBSWY3DPEHPK3PXP');

  // Clear error taxonomy for invalid non-backup files & unsupported versions
  await assert.rejects(() => restoreBackup('{"hello":1}', composed), /not a backup file/i);
  await assert.rejects(() => restoreBackup('{bad-json', composed), /Invalid backup JSON/);
  const v2Blob = new Blob([JSON.stringify({ format: 'authbackup', v: 99, kdf: {}, cipher: {}, ct: '' })]);
  await assert.rejects(() => restoreBackup(v2Blob, composed), /made by a newer version/i);

  // inspectBackupFile validates unencrypted header metadata cleanly before password prompt
  const meta = await inspectBackupFile(blob);
  assert.equal(meta.valid, true);
  assert.equal(meta.format, 'authbackup');
  assert.equal(meta.version, 1);
  assert.equal(meta.kdfIterations, 600_000);
  await assert.rejects(() => inspectBackupFile(v2Blob), /made by a newer version/i);

  // Console self-test covers roundtrip, wrong password, header/salt/iv/ct bit-flips, and legacy warning
  const selfTest = await runBackupSelfTest({ debug: false });
  assert.equal(selfTest.passed, true);
  assert.equal(selfTest.checks.length, 7);
  assert.ok(selfTest.checks.every((c) => c.ok));
});

test('F3: every account the vault accepts can be backed up and restored', async () => {
  const accounts = Array.from({ length: 1000 }, (_, i) => ({
    ...SAMPLE_ACCOUNTS[0],
    name: `user${i}@example.com`,
    period: [5, 10, 30, 180, 300][i % 5],
  }));
  const blob = await createBackup(SAMPLE_PASS, accounts);
  const { accounts: restored } = await restoreBackup(await blob.text(), SAMPLE_PASS);
  assert.deepEqual(restored.map((a) => a.period), accounts.map((a) => a.period));
  // The edit form must not change a stored period.
  assert.match(fs.readFileSync('src/popup/popup.html', 'utf8'), /id="accPeriod" type="number" min="5" max="300"/);
});

test('F-07: new passwords refuse repeats, keyboard runs and padded common words, in any alphabet', async () => {
  const { newMasterPasswordError, passwordLength } = await import('../src/passwordPolicy.js');
  for (const weak of ['qwertyqwerty', 'abcdabcdabcd', 'ab12ab12ab12', 'iloveyou2026', 'Password1234!', 'P@ssw0rd2026!', 'zyxwvutsrqpo', '!!Welcome2026!!']) {
    assert.ok(newMasterPasswordError(weak), `master: ${weak}`);
    assert.equal(validateBackupPassword(weak).valid, false, `backup: ${weak}`);
  }
  for (const ok of ['пароль-зима-окно-река', 'আমার সোনার বাংলা আমি', 'Café-Vault-E2E-2026!', 'tr0ub4dor&3xyz', '4829103756284910']) {
    assert.equal(newMasterPasswordError(ok), null, `master: ${ok}`);
    assert.equal(validateBackupPassword(ok).valid, true, `backup: ${ok}`);
  }
  // Length counts characters as people see them.
  assert.equal(passwordLength('\u{1F468}\u200D\u{1F469}\u200D\u{1F467}\u{1F1E7}\u{1F1E9}'), 2);
  for (let i = 0; i < 300; i += 1) {
    const phrase = generateRecoveryPassphrase();
    assert.equal(newMasterPasswordError(phrase), null, phrase);
    assert.equal(validateBackupPassword(phrase).valid, true, phrase);
  }
});

test('F-07: a backup made before the stricter rules still restores with its old password', async () => {
  const oldPassword = 'Password1234!';
  assert.equal(validateBackupPassword(oldPassword).valid, false, 'refused for new backups');
  // Build the file by hand, as older code wrote it, because new code refuses this password.
  const accounts = [{ issuer: 'Example', name: 'old@example.com', secret: 'GEZDGNBVGY3TQOJQ', algorithm: 'SHA1', digits: 6, period: 30 }];
  const inner = { schema: 'authbackup-payload', v: 1, exportedAt: '2026-01-01T00:00:00.000Z', count: 1, accounts };
  inner.checksum = await checksumLikeOldCode(accounts);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const b64 = (u8) => Buffer.from(u8).toString('base64');
  const kdf = { name: 'PBKDF2', hash: 'SHA-256', iter: 600_000, salt: b64(salt) };
  const aad = new TextEncoder().encode(JSON.stringify({ format: 'authbackup', v: 1, kdf, cipher: { name: 'AES-256-GCM' } }));
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(oldPassword.normalize('NFKC')), 'PBKDF2', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 600_000 }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, new TextEncoder().encode(JSON.stringify(inner))));
  const file = JSON.stringify({ format: 'authbackup', v: 1, kdf, cipher: { name: 'AES-256-GCM', iv: b64(iv) }, ct: b64(ct) });
  const restored = await restoreBackup(file, oldPassword);
  assert.deepEqual(restored.accounts.map((a) => a.name), ['old@example.com']);
});

async function checksumLikeOldCode(accounts) {
  const canonical = accounts.map((a) => ({
    issuer: a.issuer || '', name: a.name || '', domain: a.domain || '', secret: a.secret,
    algorithm: a.algorithm, digits: a.digits, period: a.period,
  }));
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify(canonical)));
  return Buffer.from(digest).toString('hex');
}
