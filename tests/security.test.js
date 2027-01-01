import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import * as accountUtils from '../src/accountUtils.js';

import { installBackupPageGlobals } from './helpers/backupTestEnv.mjs';
import { accountDedupeKey, accountLabelKey } from '../src/accountUtils.js';
import {
  MAX_MIGRATION_BYTES,
  MAX_MIGRATION_ENTRIES,
  MAX_MIGRATION_URI_LENGTH,
  decodeMigrationPayload,
  encodeMigrationUri,
  parseMigrationUri,
  parseOtpAuthUri,
  parseTextFileImport,
  toOtpAuthUri,
} from '../src/backup/migration.js';
import {
  createBackup,
  createEncryptedBackup,
  inspectBackupFile,
  parseAndDecryptBackup,
  restoreBackup,
  runBackupSelfTest,
} from '../src/backup/backupEngine.js';
import { decodeQrFromImage } from '../src/backup/qr.js';
import { decodeQrFromSource } from '../src/qrCore.js';
import { parseSingleTotpQrUri, scanSingleTotpFromTabImage } from '../src/totpQrScan.js';

function createMockChrome() {
  const localStore = new Map();
  const sessionStore = new Map();

  const makeArea = (store) => ({
    async get(keys) {
      if (typeof keys === 'string') {
        return store.has(keys) ? { [keys]: structuredClone(store.get(keys)) } : {};
      }
      if (Array.isArray(keys)) {
        const out = {};
        for (const k of keys) {
          if (store.has(k)) out[k] = structuredClone(store.get(k));
        }
        return out;
      }
      const out = {};
      for (const [k, v] of store.entries()) out[k] = structuredClone(v);
      return out;
    },
    async set(obj) {
      for (const [k, v] of Object.entries(obj)) {
        store.set(k, structuredClone(v));
      }
    },
    async remove(keys) {
      for (const k of Array.isArray(keys) ? keys : [keys]) {
        store.delete(k);
      }
    },
  });

  return {
    runtime: {
      id: 'test-extension-id',
      getURL: (p) => `chrome-extension://test-extension-id/${p}`,
    },
    storage: {
      local: makeArea(localStore),
      session: {
        ...makeArea(sessionStore),
        async setAccessLevel() {},
      },
    },
  };
}

test('Rejects malformed, truncated, oversized, and invalid protobuf migration payloads', () => {
  const cleanup = installBackupPageGlobals();
  try {
    assert.throws(() => parseMigrationUri('https://example.com?data=AA=='), /otpauth-migration/);
    assert.throws(() => parseMigrationUri('otpauth-migration://evil.com?data=AA=='), /otpauth-migration:\/\/offline/);
    assert.throws(() => parseMigrationUri('otpauth-migration://offline'), /otpauth-migration/);
    assert.throws(() => parseMigrationUri('otpauth-migration://offline?foo=bar'), /Missing "data"/);

    const hugeUri = `otpauth-migration://offline?data=${'A'.repeat(MAX_MIGRATION_URI_LENGTH + 10)}`;
    assert.throws(() => parseMigrationUri(hugeUri), /maximum allowed length/);

    assert.throws(
      () => decodeMigrationPayload(new Uint8Array(MAX_MIGRATION_BYTES + 1)),
      /maximum allowed size/
    );

    const truncated = new Uint8Array([0x0a, 0x20, 0x01, 0x02]);
    assert.throws(() => decodeMigrationPayload(truncated), /Invalid or oversized protobuf/);

    assert.throws(() => decodeMigrationPayload(new Uint8Array([0x80])), /Unexpected end of protobuf/);
    assert.throws(() => decodeMigrationPayload(new Uint8Array([0x0b])), /Expected embedded message/);
    assert.throws(() => decodeMigrationPayload(new Uint8Array([0x9b, 0x06])), /Unsupported protobuf wire type/);

    const manyEntries = Array.from({ length: MAX_MIGRATION_ENTRIES + 1 }, (_, i) => ({
      secretBytes: new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]),
      name: `user${i}`,
      issuer: 'Acme',
      algorithm: 1,
      digits: 1,
      type: 2,
    }));
    const overEntriesUri = encodeMigrationUri({ entries: manyEntries });
    assert.throws(() => parseMigrationUri(overEntriesUri), /exceeds 100 entries/);

    const badBatchUri = encodeMigrationUri({
      batchSize: 2,
      batchIndex: 3,
      entries: [
        {
          secretBytes: new Uint8Array([1, 2, 3, 4, 5]),
          name: 'a',
          issuer: 'b',
          algorithm: 1,
          digits: 1,
          type: 2,
        },
      ],
    });
    assert.throws(() => parseMigrationUri(badBatchUri), /batch_index exceeds batch_size/);

    assert.throws(
      () => parseOtpAuthUri('otpauth://user:pass@totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP'),
      /authority/
    );
  } finally {
    cleanup();
  }
});

test('Sanitizes XSS payloads, control chars, bidi overrides, and detects conflicting accounts', () => {
  const cleanup = installBackupPageGlobals();
  try {
    const xss1 = '<img src=x onerror=alert(1)>\u0000\u202Eevil';
    const xss2 = '"><script>alert(1)</script>';
    const uri = encodeMigrationUri({
      entries: [
        {
          secretBytes: new TextEncoder().encode('1234567890'),
          name: `${xss1}:alice@example.com`,
          issuer: xss1,
          algorithm: 1,
          digits: 1,
          type: 2,
        },
        {
          secretBytes: new TextEncoder().encode('1234567890'),
          name: 'bob',
          issuer: xss2,
          algorithm: 1,
          digits: 1,
          type: 2,
        },
      ],
    });

    const parsed = parseMigrationUri(uri);
    assert.equal(parsed.entries.length, 2);
    assert.equal(parsed.entries[0].issuer, '<img src=x onerror=alert(1)>evil');
    assert.equal(parsed.entries[1].issuer, '"><script>alert(1)</script>');
    assert.ok(!parsed.entries[0].issuer.includes('\u0000'));
    assert.ok(!parsed.entries[0].issuer.includes('\u202E'));

    const otpUri = `otpauth://totp/${encodeURIComponent(`${xss2}:bob`)}?secret=JBSWY3DPEHPK3PXP&issuer=${encodeURIComponent(xss2)}`;
    const otpParsed = parseOtpAuthUri(otpUri);
    assert.equal(otpParsed.issuer, xss2);
    assert.equal(otpParsed.name, 'bob');

    const jsSchemeUri = `otpauth://totp/${encodeURIComponent('javascript:alert(1)')}:${encodeURIComponent('javascript:evil')}?secret=JBSWY3DPEHPK3PXP&issuer=${encodeURIComponent('javascript:alert(1)')}`;
    const jsParsed = parseOtpAuthUri(jsSchemeUri);
    assert.equal(jsParsed.issuer, 'javascript:alert(1)');
    assert.equal(jsParsed.name, 'javascript:evil');

    const existing = { issuer: 'Google', name: 'alice@gmail.com', secret: 'JBSWY3DPEHPK3PXP' };
    const attackerSameLabel = { issuer: 'google', name: 'ALICE@GMAIL.COM', secret: 'GEZDGNBVGY3TQOJQ' };
    assert.equal(accountLabelKey(existing), accountLabelKey(attackerSameLabel));
    assert.notEqual(accountDedupeKey(existing), accountDedupeKey(attackerSameLabel));
  } finally {
    cleanup();
  }
});

test('Message sender spoofing, brute-force throttling, and unlocked reset protection', async () => {
  globalThis.chrome = createMockChrome();
  const { dispatchRuntimeMessage } = await import('../src/background.js');

  const trustedSender = {
    id: 'test-extension-id',
    url: 'chrome-extension://test-extension-id/src/popup/popup.html',
  };

  const badExt = await dispatchRuntimeMessage(
    { type: 'VAULT_STATUS' },
    { id: 'attacker-extension-id', url: 'chrome-extension://attacker/bg.html' }
  );
  assert.equal(badExt.ok, false);
  assert.match(badExt.error, /Unauthorized/);

  const badTab = await dispatchRuntimeMessage(
    { type: 'VAULT_GET_ACCOUNTS' },
    { id: 'test-extension-id', tab: { id: 42 }, url: 'https://evil.example/' }
  );
  assert.equal(badTab.ok, false);
  assert.match(badTab.error, /Unauthorized/);

  const extTab = await dispatchRuntimeMessage(
    { type: 'VAULT_STATUS' },
    { id: 'test-extension-id', tab: { id: 43 }, frameId: 0, url: 'chrome-extension://test-extension-id/backup.html' }
  );
  assert.equal(extTab.ok, true);

  const setup = await dispatchRuntimeMessage(
    { type: 'VAULT_SETUP', password: 'master-password-123' },
    trustedSender
  );
  assert.equal(setup.ok, true);

  const untypedReset = await dispatchRuntimeMessage(
    { type: 'VAULT_RESET', confirm: true, password: 'master-password-123' },
    trustedSender
  );
  assert.equal(untypedReset.ok, false);
  assert.match(untypedReset.error, /Type RESET/);

  const badReset = await dispatchRuntimeMessage(
    { type: 'VAULT_RESET', confirm: true, confirmText: 'RESET' },
    trustedSender
  );
  assert.equal(badReset.ok, false);
  assert.match(badReset.error, /Incorrect master password/);

  await dispatchRuntimeMessage({ type: 'VAULT_LOCK' }, trustedSender);
  for (let i = 0; i < 3; i += 1) {
    const fail = await dispatchRuntimeMessage(
      { type: 'VAULT_UNLOCK', password: `wrong-${i}` },
      trustedSender
    );
    assert.equal(fail.ok, false);
  }
  const throttled = await dispatchRuntimeMessage(
    { type: 'VAULT_UNLOCK', password: 'master-password-123' },
    trustedSender
  );
  assert.equal(throttled.ok, false);
  assert.match(throttled.error, /Too many failed attempts|Try again in/);
});

test('Static security audit: zero inline styles, innerHTML, eval, Math.random, or network calls in src/ and HTML', async () => {
  const fs = await import('node:fs');
  const path = await import('node:path');

  const files = [
    'src/accountUtils.js',
    'src/background.js',
    'src/base32.js',
    'src/clipboard.js',
    'src/crypto.js',
    'src/passphrase.js',
    'src/passwordPolicy.js',
    'src/qrCore.js',
    'src/recoveryKey.js',
    'src/totp.js',
    'src/totpQrScan.js',
    'src/themeInit.js',
    'src/urlMatch.js',
    'src/popup/popup.js',
    'src/popup/popup.html',
    'src/popup/reauth.js',
    'src/backup/guard.js',
    'src/backup/backup.js',
    'src/backup/backupEngine.js',
    'src/backup/migration.js',
    'src/backup/qr.js',
    'src/backup/wordlist.js',
    'backup.html',
  ];

  const forbiddenPatterns = [
    /\.innerHTML\b/,
    /\.outerHTML\b/,
    /\binsertAdjacentHTML\b/,
    /\bdocument\.write\b/,
    /\beval\s*\(/,
    /\bnew\s+Function\b/,
    /\bfetch\s*\(/,
    /\bXMLHttpRequest\b/,
    /\bnew\s+WebSocket\b/,
    /\bnavigator\.sendBeacon\b/,
    /\bMath\.random\s*\(/,
    /\bconsole\.log\b/,
    /\bsetAttribute\s*\(\s*['"]style['"]/,
    /\.cssText\b/,
    /\.style\./,
    /\bjavascript:/i,
  ];

  for (const rel of files) {
    const content = fs.readFileSync(path.resolve(rel), 'utf8');
    for (const pat of forbiddenPatterns) {
      assert.equal(
        pat.test(content),
        false,
        `Forbidden pattern ${pat} found in ${rel}`
      );
    }
    if (rel.endsWith('.html')) {
      assert.equal(/\bon(?:click|error|load|submit|change)\s*=/i.test(content), false, `Inline HTML handler found in ${rel}`);
      assert.equal(/\sstyle\s*=/i.test(content), false, `Inline style="..." attribute found in ${rel}`);
      assert.equal(/<style\b/i.test(content), false, `Inline <style> tag found in ${rel}`);
    }
  }
});

test('Isolation audit: popup & background never load backup/migration/qr-file modules; tab QR scanner rejects migration & HOTP', async () => {
  const fs = await import('node:fs');
  const path = await import('node:path');

  const isolatedFiles = [
    'src/background.js',
    'src/popup/popup.js',
    'src/popup/popup.html',
    'src/popup/reauth.js',
  ];

  const forbiddenImportsOrRefs = [
    /backupEngine/,
    /backup\/migration/,
    /backup\/qr/,
    /backup\/wordlist/,
    /backup\/guard/,
    /src\/backup\.js/,
    /src\/migration\.js/,
    /decodeMigrationPayload/,
    /parseMigrationUri/,
    /parseOtpAuthUri/,
    /createEncryptedBackup/,
    /createBackup\b/,
    /restoreBackup\b/,
    /decodeQrFromImage/,
    /otpauth-migration/i,
    /<input[^>]*type=["']file["']/i,
  ];

  for (const rel of isolatedFiles) {
    const content = fs.readFileSync(path.resolve(rel), 'utf8');
    for (const pat of forbiddenImportsOrRefs) {
      assert.equal(
        pat.test(content),
        false,
        `Isolated file ${rel} must not contain ${pat}`
      );
    }
  }

  // Background worker must also never load jsQR or tab QR scan helpers
  const bgContent = fs.readFileSync(path.resolve('src/background.js'), 'utf8');
  assert.equal(/jsqr|totpQrScan|qrCore/i.test(bgContent), false);

  // Only one backup/restore trigger exists in popup.html (#menuBackupBtn -> Backup & Restore)
  const popupHtml = fs.readFileSync(path.resolve('src/popup/popup.html'), 'utf8');
  assert.match(popupHtml, /id="menuBackupBtn"[\s\S]*Backup &amp; Restore/);
  assert.equal(/id="menuImportBtn"/.test(popupHtml), false);
  assert.equal(/id="emptyImportBtn"/.test(popupHtml), false);
  assert.equal(/id="panel-backup"/.test(popupHtml), false);

  // Manifest enforces strict zero-inline CSP and blocks framing/external access
  const manifest = JSON.parse(fs.readFileSync(path.resolve('manifest.json'), 'utf8'));
  assert.equal(manifest.web_accessible_resources, undefined);
  assert.equal(manifest.externally_connectable, undefined);
  assert.equal(manifest.permissions.includes('downloads'), false);
  const csp = manifest.content_security_policy.extension_pages;
  for (const requiredDirective of [
    "script-src 'self'",
    "style-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
    "connect-src 'none'",
    "img-src 'self' data:",
  ]) {
    assert.ok(csp.includes(requiredDirective), `CSP must include ${requiredDirective}`);
  }
  assert.equal(/unsafe-inline|unsafe-eval|unsafe-hashes|\bblob:/i.test(csp), false);

  // Popup single-TOTP tab scanner accepts single otpauth://totp/ and rejects migration & HOTP
  assert.throws(() => parseSingleTotpQrUri('otpauth-migration://offline?data=AA=='), /Backup & Restore/);
  assert.throws(() => parseSingleTotpQrUri('otpauth://hotp/Acme:a?secret=JBSWY3DPEHPK3PXP&counter=1'), /TOTP/);
  const single = parseSingleTotpQrUri('otpauth://totp/GitHub:alice%40example.com?secret=jbswy3dpehpk3pxp&issuer=GitHub&algorithm=SHA256&digits=8&period=60');
  assert.equal(single.issuer, 'GitHub');
  assert.equal(single.name, 'alice@example.com');
  assert.equal(single.secret, 'JBSWY3DPEHPK3PXP');
  assert.equal(single.algorithm, 'SHA256');
  assert.equal(single.digits, 8);
  assert.equal(single.period, 60);
});

test('Origin & top-level guard: export/import functions throw in popup, worker, framed iframe, and query-param contexts', async () => {
  const sampleAcc = [
    {
      issuer: 'GitHub',
      name: 'alice@example.com',
      secret: 'JBSWY3DPEHPK3PXP',
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
    },
  ];

  const badContexts = [
    { label: 'popup', url: 'chrome-extension://test-extension-id/src/popup/popup.html', framed: false },
    { label: 'url-param', url: 'chrome-extension://test-extension-id/backup.html?mode=export', framed: false },
    { label: 'url-hash', url: 'chrome-extension://test-extension-id/backup.html#export', framed: false },
    { label: 'iframe', url: 'chrome-extension://test-extension-id/backup.html', framed: true },
  ];

  for (const ctx of badContexts) {
    const cleanup = installBackupPageGlobals(ctx.url, ctx.framed);
    try {
      await assert.rejects(() => createBackup('StrongPassphrase-2026!', sampleAcc), /Blocked/);
      await assert.rejects(() => createEncryptedBackup(sampleAcc, 'StrongPassphrase-2026!'), /Blocked/);
      await assert.rejects(() => restoreBackup('{}', 'StrongPassphrase-2026!'), /Blocked/);
      await assert.rejects(() => parseAndDecryptBackup('{}', 'StrongPassphrase-2026!'), /Blocked/);
      await assert.rejects(() => inspectBackupFile('{}'), /Blocked/);
      await assert.rejects(() => runBackupSelfTest(), /Blocked/);
      await assert.rejects(() => decodeQrFromImage('data:image/png;base64,AA=='), /Blocked/);
      assert.throws(() => parseMigrationUri('otpauth-migration://offline?data=AA=='), /Blocked/);
      assert.throws(() => decodeMigrationPayload(new Uint8Array([1])), /Blocked/);
      assert.throws(() => parseOtpAuthUri('otpauth://totp/Acme:a?secret=JBSWY3DPEHPK3PXP'), /Blocked/);
      assert.throws(() => toOtpAuthUri(sampleAcc[0]), /Blocked/);
      assert.throws(() => parseTextFileImport('a,JBSWY3DPEHPK3PXP'), /Blocked/);
    } finally {
      cleanup();
    }
  }

  const prevWin = globalThis.window;
  const prevLoc = globalThis.location;
  delete globalThis.window;
  delete globalThis.location;
  try {
    await assert.rejects(() => createBackup('StrongPassphrase-2026!', sampleAcc), /Blocked/);
    assert.throws(() => toOtpAuthUri(sampleAcc[0]), /Blocked/);
  } finally {
    if (prevWin !== undefined) globalThis.window = prevWin;
    if (prevLoc !== undefined) globalThis.location = prevLoc;
  }
});

test('Spoofed and internal export/backup/import/restore runtime messages are completely ignored by background.js', async () => {
  globalThis.chrome = createMockChrome();
  const { dispatchRuntimeMessage } = await import('../src/background.js');

  const senders = [
    { id: 'test-extension-id', url: 'chrome-extension://test-extension-id/src/popup/popup.html' },
    { id: 'test-extension-id', tab: { id: 1 }, frameId: 0, url: 'chrome-extension://test-extension-id/backup.html' },
    { id: 'attacker-ext', url: 'https://evil.example/' },
  ];

  const blockedTypes = [
    'VAULT_EXPORT_BACKUP',
    'VAULT_EXPORT_PLAINTEXT',
    'VAULT_UNDO_RESTORE',
    'BACKUP_CREATE',
    'EXPORT_ACCOUNTS',
    'IMPORT_ACCOUNTS',
    'RESTORE_CHECK_THROTTLE',
    'RESTORE_RECORD_FAILURE',
  ];

  for (const sender of senders) {
    for (const type of blockedTypes) {
      const res = await dispatchRuntimeMessage({ type, confirmText: 'EXPORT' }, sender);
      assert.equal(res, undefined, `${type} from ${sender.url} must be ignored with undefined`);
    }
  }

  // Deleted VAULT_SAVE_ACCOUNTS must reject, and popup sender cannot batch-add >1 account
  const popupSender = {
    id: 'test-extension-id',
    url: 'chrome-extension://test-extension-id/src/popup/popup.html',
  };
  await dispatchRuntimeMessage({ type: 'VAULT_SETUP', password: 'master-password-123' }, popupSender);
  const deadSave = await dispatchRuntimeMessage(
    { type: 'VAULT_SAVE_ACCOUNTS', accounts: [] },
    popupSender
  );
  assert.equal(deadSave.ok, false);
  assert.match(deadSave.error, /Unknown message type/);

  const twoAccs = [
    { issuer: 'A', name: '1', secret: 'JBSWY3DPEHPK3PXP' },
    { issuer: 'B', name: '2', secret: 'GEZDGNBVGY3TQOJQ' },
  ];
  const popupBatch = await dispatchRuntimeMessage(
    { type: 'VAULT_ADD_ACCOUNTS', accounts: twoAccs },
    popupSender
  );
  assert.equal(popupBatch.ok, false);
  assert.match(popupBatch.error, /restricted to top-level backup\.html/);

  await assert.rejects(() => decodeQrFromSource('https://evil.example/qr.png'), /Only local/);
  await assert.rejects(() => scanSingleTotpFromTabImage('data:image/png;base64,' + 'A'.repeat(22 * 1024 * 1024)), /maximum allowed size/);
});

test('SEC-01/SEC-05 PoC: combined migration text-import cap, inspectBackupFile RTLO sanitization, and saltBase64 validation', async () => {
  const { encryptWithKey, deriveMasterKey } = await import('../src/crypto.js');
  const cleanup = installBackupPageGlobals();
  try {
    // SEC-01: 11 migration URIs * 100 entries = 1,100 cumulative entries in one text file (> 1,000 limit)
    const batch100 = Array.from({ length: 100 }, (_, i) => ({
      secretBytes: new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]),
      name: `user${i}@example.com`,
      issuer: 'DoSIssuer',
      algorithm: 1,
      digits: 1,
      type: 2,
    }));
    const singleUri = encodeMigrationUri({ entries: batch100 });
    const bigText = Array.from({ length: 11 }, () => singleUri).join('\n');
    assert.throws(() => parseTextFileImport(bigText), /Too many entries/);

    // SEC-05b: inspectBackupFile strips Unicode bidi override (RTLO) from untrusted OS filename
    const blob = await createBackup('Backup-Strong-2026!', [
      { issuer: 'GitHub', name: 'alice@example.com', secret: 'JBSWY3DPEHPK3PXP', algorithm: 'SHA1', digits: 6, period: 30 },
    ]);
    const evilFile = {
      name: 'evil\u202Etxt.authbackup',
      size: blob.size,
      text: () => blob.text(),
      arrayBuffer: () => blob.arrayBuffer(),
    };
    const meta = await inspectBackupFile(evilFile);
    assert.equal(meta.fileName.includes('\u202E'), false);
  } finally {
    cleanup();
  }

  // SEC-05a: encryptWithKey rejects empty saltBase64
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await deriveMasterKey('Vault-Key-Pass-2026!', salt, 600_000, false);
  await assert.rejects(
    () => encryptWithKey({ accounts: [] }, key, { saltBase64: '', iterations: 600_000 }),
    /salt/i
  );
});

test('SEC-02/SEC-03 PoC: whitespace password rejected, disabling security controls needs fresh auth, and session clear cannot reset throttle', async () => {
  const chrome = createMockChrome();
  globalThis.chrome = chrome;
  const bg = await import(`../src/background.js?auditPoc=${Date.now()}`);
  const trustedSender = {
    id: 'test-extension-id',
    url: 'chrome-extension://test-extension-id/src/popup/popup.html',
  };

  // SEC-02b: whitespace-only master password must be rejected
  const blankSetup = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_SETUP', password: '      ' },
    trustedSender
  );
  assert.equal(blankSetup.ok, false);

  const realPw = 'Real-Master-Pw-2026!';
  const goodSetup = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_SETUP', password: realPw },
    trustedSender
  );
  assert.equal(goodSetup.ok, true);

  // SEC-02a: right after setup/unlock (within 60s), weakening autoLockMinutes=0 or maskCodes=false MUST require fresh password
  const disableAutoLock = await bg.dispatchRuntimeMessage(
    { type: 'SETTINGS_UPDATE', autoLockMinutes: 0 },
    trustedSender
  );
  assert.equal(disableAutoLock.ok, false);
  assert.equal(disableAutoLock.reauthRequired, true);

  const disableMask = await bg.dispatchRuntimeMessage(
    { type: 'SETTINGS_UPDATE', maskCodes: false },
    trustedSender
  );
  assert.equal(disableMask.ok, false);
  assert.equal(disableMask.reauthRequired, true);

  // SEC-03: trigger 3 unlock failures -> lockout -> wipe chrome.storage.session -> worker MUST STILL throttle
  await bg.dispatchRuntimeMessage({ type: 'VAULT_LOCK' }, trustedSender);
  for (let i = 0; i < 3; i += 1) {
    await bg.dispatchRuntimeMessage({ type: 'VAULT_UNLOCK', password: `bad-${i}` }, trustedSender);
  }
  await chrome.storage.session.remove('authThrottle');
  const bypassTry = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_UNLOCK', password: realPw },
    trustedSender
  );
  assert.equal(bypassTry.ok, false);
  assert.match(bypassTry.error, /Too many failed attempts|Try again in/);
});

test('F15: invisible characters cannot hide a duplicate or conflicting account', () => {
  const { accountDedupeKey, accountLabelKey, sanitizeLabel } = accountUtils;
  const real = { issuer: 'GitHub', name: 'alice', secret: 'GEZDGNBVGY3TQOJQ' };
  for (const ch of ['\u200B', '\u200C', '\u200D', '\u2060', '\uFEFF', '\u00AD', '\u061C', '\u3164', '\u{E0041}']) {
    const fake = { ...real, issuer: `Git${ch}Hub` };
    assert.equal(accountDedupeKey(fake), accountDedupeKey(real), ch.codePointAt(0).toString(16));
    assert.equal(accountLabelKey(fake), accountLabelKey(real));
  }
  assert.equal(sanitizeLabel('Git\u200BHub', 80), 'GitHub');
  assert.equal(sanitizeLabel('👩\u200D💻 Work', 80), '👩\u200D💻 Work');
  assert.notEqual(accountLabelKey({ issuer: 'GitHub', name: 'bob' }), accountLabelKey(real));
});

test('Labels lose every invisible character and are cut on whole characters', () => {
  const { sanitizeLabel, hasMixedScripts } = accountUtils;
  for (const ch of ['\uFFF9', '\uFFFA', '\uFFFB', '\u{1BCA0}', '\u{1BCA3}', '\u{1D173}', '\u2067', '\u202E']) {
    assert.equal(sanitizeLabel(`Goo${ch}gle`, 80), 'Google', `U+${ch.codePointAt(0).toString(16)} must be removed`);
  }
  // An accent is never split from its letter at the length limit.
  const accented = sanitizeLabel(`${'x'.repeat(79)}e\u0301`, 80);
  assert.equal(accented, 'x'.repeat(79));
  // A family emoji (one character built from several) is kept whole or left out whole.
  const family = '\u{1F468}\u200D\u{1F469}\u200D\u{1F467}';
  assert.equal(sanitizeLabel(`${'x'.repeat(75)}${family}`, 80), 'x'.repeat(75));
  assert.equal(sanitizeLabel(`${'x'.repeat(72)}${family}`, 80), `${'x'.repeat(72)}${family}`);
  // Lookalike letters are flagged, plain names are not.
  assert.equal(hasMixedScripts('G\u043E\u043Egle'), true);
  assert.equal(hasMixedScripts('Google'), false);
  assert.equal(hasMixedScripts('\u042F\u043D\u0434\u0435\u043A\u0441'), false);
});

test('F23: the backup page exposes no self-test global', () => {
  const source = fs.readFileSync('src/backup/backup.js', 'utf8');
  assert.doesNotMatch(source, /(?:globalThis|window)\.runBackupSelfTest/);
});

test('L2: a QR scanned in the popup must use whole-second periods from 5 to 300', () => {
  const uri = (period) => `otpauth://totp/Acme:alice?secret=JBSWY3DPEHPK3PXP&issuer=Acme&period=${period}`;
  assert.equal(parseSingleTotpQrUri(uri('45')).period, 45);
  assert.equal(parseSingleTotpQrUri('otpauth://totp/Acme:alice?secret=JBSWY3DPEHPK3PXP').period, 30);
  for (const bad of ['30.4', '29.6', '0x1E', '3e1', '4', '301', '']) {
    assert.throws(() => parseSingleTotpQrUri(uri(bad)), /whole number from 5 to 300 seconds/, bad);
  }
});
