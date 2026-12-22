import test from 'node:test';
import assert from 'node:assert/strict';

import {
  bytesToBase64,
  decryptWithPassword,
  deriveMasterKey,
  encryptWithKey,
} from '../src/crypto.js';
import { restoreBackup } from '../src/backup/backupEngine.js';
import { installBackupPageGlobals } from './helpers/backupTestEnv.mjs';

const BASELINE_VAULT_V2 = {
  version: 2,
  kind: 'authenticator-vault',
  kdf: {
    name: 'PBKDF2',
    hash: 'SHA-256',
    iterations: 600000,
    salt: '9++umq2oSXfR2/MwYmo4Aw==',
  },
  cipher: { name: 'AES-GCM', iv: 'D/aduPdbCL0JNT6E' },
  ciphertext:
    'knuTnJDWsrqwBz4mUHW9pqAyB+UcQFqnHRugLsi5AF7fi0gU4qCh5HHkIwWpmFYdpp1ZYxiokXAa9p6zoFb1NUCSIyPWkcF2auR9HrjTTVdsmpC2NweHqeGATheUXKYhY2ZOX8ugkmNYmvzFFplfotHWck92f3qTrSw8/xRETX2Zfh8kfPYcRSkZj012/1e18HpgN/s2/LG5lpq/c/ARJPwpNJPgtV7WpWYdWhISd5kdu6rCLqjvivCkIvY=',
};

const BASELINE_AUTHBACKUP_V1 = {
  format: 'authbackup',
  v: 1,
  kdf: {
    name: 'PBKDF2',
    hash: 'SHA-256',
    iter: 600000,
    salt: 'BAQ5RURknDe6gJ9skH3j1w==',
  },
  cipher: { name: 'AES-256-GCM', iv: '6KqbFWhiIkaHMkob' },
  ct: '/Uq4jtOwHLmmP71JNzzU71YeJgno4HIAJMe12cGJxP1ulK/svFDFD2s1ZmukC8Kb16UGqquOZgeMBIBE4stK1Oc4tNnZE82Em29S+x+Fvl0vIRE+Ox3Gf2icp+FNY4N0bCDb+Yt4cg4lR/ynWJxnrXOZ7Wyd96vJeue6nEWwEbKbcjehWWeNOyUJDtNL7ZDlTGh5fvgXGyI5wseSur7LsSnwanxE4ADqfE4K89r/jZDvsSeyGtiUJLZQxDttXgX5r8xuHW78jwOOeqgmM/5uCAjePaIaTUUD9g1+OkGHKrKTpFHMiTs8i+9Ru6RyGZfoEnVrNqR6vl2F7YjUMRg5dkbFu9OQd/ir+hzMXn35D5pbVWCkriBh19YUEPADaBW44MZdY19WrIWCwImjwNO5EfOo4ratHNopgXe37ZR0CJj9UR5ucgPiOj7NFpA8f4dzwBI=',
};

function createTestChrome() {
  const localStore = new Map();
  const sessionStore = new Map();
  const alarmListeners = [];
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
    chrome: {
      runtime: {
        id: 'baseline-ext-id',
        getURL: (p) => `chrome-extension://baseline-ext-id/${p}`,
      },
      alarms: {
        onAlarm: { addListener: (fn) => alarmListeners.push(fn) },
        create: () => {},
        clear: () => {},
      },
      storage: {
        local: makeArea(localStore),
        session: {
          ...makeArea(sessionStore),
          async setAccessLevel() {},
        },
      },
    },
    localStore,
    sessionStore,
    alarmListeners,
  };
}

test('Baseline compatibility: frozen vaultV2 and authbackupV1 fixtures decrypt cleanly', async () => {
  const vRes = await decryptWithPassword(BASELINE_VAULT_V2, 'Baseline-Master-2026!', {
    expectedKind: 'authenticator-vault',
  });
  assert.equal(vRes.data.accounts.length, 1);
  assert.equal(vRes.data.accounts[0].issuer, 'RFCService');
  assert.equal(vRes.data.accounts[0].secret, 'GEZDGNBVGY3TQOJQ');

  const cleanup = installBackupPageGlobals();
  try {
    const bRes = await restoreBackup(
      JSON.stringify(BASELINE_AUTHBACKUP_V1),
      'Baseline-Backup-2026!'
    );
    assert.equal(bRes.accounts.length, 1);
    assert.equal(bRes.accounts[0].issuer, 'RFCService');
    assert.equal(bRes.accounts[0].secret, 'GEZDGNBVGY3TQOJQ');
    assert.equal(bRes.report.isLegacyFormat, false);
  } finally {
    cleanup();
  }
});

test('Baseline regression: legacy v1 AAD-less vault unlocks & auto-upgrades to v2; v2 cannot downgrade to v1', async () => {
  const pw = 'Legacy-Vault-Pass-2026!';
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveMasterKey(pw, salt, 600_000, false);
  const accs = [
    {
      id: 'leg-1',
      issuer: 'LegacySvc',
      name: 'alice@example.com',
      secret: 'GEZDGNBVGY3TQOJQ',
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
    },
  ];
  // Construct true legacy v1 vault encrypted WITHOUT AAD
  const pt = new TextEncoder().encode(JSON.stringify({ accounts: accs }));
  const ctBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, pt);
  const legacyVaultV1 = {
    version: 1,
    kind: 'authenticator-vault',
    kdf: {
      name: 'PBKDF2',
      hash: 'SHA-256',
      iterations: 600_000,
      salt: bytesToBase64(salt),
    },
    cipher: {
      name: 'AES-GCM',
      iv: bytesToBase64(iv),
    },
    ciphertext: bytesToBase64(new Uint8Array(ctBuf)),
  };

  const { chrome, localStore, sessionStore, alarmListeners } = createTestChrome();
  globalThis.chrome = chrome;
  await chrome.storage.local.set({ vault: legacyVaultV1 });

  const bg = await import(`../src/background.js?base=${Date.now()}`);
  const sender = {
    id: 'baseline-ext-id',
    url: 'chrome-extension://baseline-ext-id/src/popup/popup.html',
  };

  // Unlocking legacy v1 succeeds and auto-upgrades storage to v2 with AAD
  const unlockRes = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_UNLOCK', password: pw },
    sender
  );
  assert.equal(unlockRes.ok, true);
  assert.equal(unlockRes.accounts.length, 1);
  assert.equal(unlockRes.accounts[0].issuer, 'LegacySvc');
  assert.equal(sessionStore.has('sessionKeyJwk'), true);

  const upgradedVault = localStore.get('vault');
  assert.equal(upgradedVault.version, 2);

  // Tampering a v2 envelope to claim version: 1 must NOT succeed via AAD-less v1 fallback
  const downgraded = structuredClone(upgradedVault);
  downgraded.version = 1;
  await assert.rejects(
    () => decryptWithPassword(downgraded, pw, { expectedKind: 'authenticator-vault' })
  );

  // Verify sessionKeyJwk is deleted on auto-lock alarm and on locked VAULT_RESET
  for (const fn of alarmListeners) {
    fn({ name: 'vaultAutoLock' });
  }
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(sessionStore.has('sessionKeyJwk'), false);

  const resetLocked = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_RESET', confirm: true, confirmText: 'RESET' },
    sender
  );
  assert.equal(resetLocked.ok, true);
  assert.equal(localStore.has('vault'), false);
  assert.equal(sessionStore.has('sessionKeyJwk'), false);
});
