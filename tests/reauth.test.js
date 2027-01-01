import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

function createPersistentMockChrome() {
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
    chrome: {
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
    },
    localStore,
    sessionStore,
  };
}

const TRUSTED = {
  id: 'test-extension-id',
  url: 'chrome-extension://test-extension-id/src/popup/popup.html',
};
const BACKUP_PAGE = {
  id: 'test-extension-id',
  tab: { id: 10 },
  frameId: 0,
  url: 'chrome-extension://test-extension-id/backup.html',
};

const SAMPLE_ACC = {
  id: 'acc-1',
  issuer: 'GitHub',
  name: 'alice@example.com',
  domain: 'github.com',
  secret: 'JBSWY3DPEHPK3PXP',
  algorithm: 'SHA1',
  digits: 6,
  period: 30,
};

let importNonce = 0;
async function loadFreshWorker(mockChrome) {
  globalThis.chrome = mockChrome;
  importNonce += 1;
  return import(`../src/background.js?worker=${importNonce}`);
}

test('Unicode NFKC + special characters pass verifyMasterPassword, empty/wrong fail everywhere', async () => {
  const { chrome } = createPersistentMockChrome();
  const bg = await loadFreshWorker(chrome);

  const composedPw = 'café-🔐-P@ss! 2026';
  const decomposedNfdPw = 'cafe\u0301-🔐-P@ss! 2026';

  const setup = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_SETUP', password: composedPw },
    TRUSTED
  );
  assert.equal(setup.ok, true);

  // Empty & wrong fail (2 attempts — below 3-strike lockout, reset on success below)
  assert.equal(await bg.verifyMasterPassword(''), false);
  assert.equal(await bg.verifyMasterPassword('wrong-password'), false);

  // Unicode composed & decomposed (NFKC) match cleanly and clear failure counter
  assert.equal(await bg.verifyMasterPassword(composedPw), true);
  assert.equal(await bg.verifyMasterPassword(decomposedNfdPw), true);
  assert.equal(await bg.verifyMasterPassword(null), false);
  assert.equal(await bg.verifyMasterPassword(composedPw), true);

  const add = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_ADD_ACCOUNTS', accounts: [SAMPLE_ACC] },
    TRUSTED
  );
  assert.equal(add.ok, true);
  assert.equal(add.accounts[0].secret, undefined, 'VAULT_ADD_ACCOUNTS must not leak secret');

  // VAULT_GET_ACCOUNTS must redact secrets; VAULT_GET_CODES returns current OTP without secret
  const listRes = await bg.dispatchRuntimeMessage({ type: 'VAULT_GET_ACCOUNTS' }, TRUSTED);
  assert.equal(listRes.ok, true);
  assert.equal(listRes.accounts[0].secret, undefined);

  const codesRes = await bg.dispatchRuntimeMessage({ type: 'VAULT_GET_CODES' }, TRUSTED);
  assert.equal(codesRes.ok, true);
  assert.match(codesRes.codes['acc-1'].code, /^\d{6}$/);

  // Wrong password fails on reveal (below 3-strike lockout, then verify valid works)
  const wrongReveal = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_REVEAL_SECRET', accountId: 'acc-1', password: 'wrong' },
    TRUSTED
  );
  assert.equal(wrongReveal.ok, false);

  // Succeed with decomposed Unicode password on reveal (also resets failure counter)
  const reveal = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_REVEAL_SECRET', accountId: 'acc-1', password: decomposedNfdPw },
    TRUSTED
  );
  assert.equal(reveal.ok, true);
  assert.equal(reveal.secret, 'JBSWY3DPEHPK3PXP');

  // Wrong password fails on reveal, delete, settings, and change password
  const wrongDelete = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_DELETE_ACCOUNT', accountId: 'acc-1', password: 'wrong' },
    TRUSTED
  );
  assert.equal(wrongDelete.ok, false);

  // Blocked export messages return undefined (ignored) regardless of password/sender
  for (const msg of [
    { type: 'VAULT_EXPORT_BACKUP', password: composedPw, backupPassword: 'distinct-backup-password-2026!' },
    { type: 'VAULT_EXPORT_PLAINTEXT', confirmText: 'EXPORT', password: composedPw },
  ]) {
    assert.equal(await bg.dispatchRuntimeMessage(msg, TRUSTED), undefined);
    assert.equal(await bg.dispatchRuntimeMessage(msg, BACKUP_PAGE), undefined);
  }
});

test('Service worker restart preserves session key but wipes recentVerifiedAt and rejects unverified actions', async () => {
  const { chrome } = createPersistentMockChrome();
  let bg = await loadFreshWorker(chrome);
  const pw = 'Master#Vault_2026!';

  await bg.dispatchRuntimeMessage({ type: 'VAULT_SETUP', password: pw }, TRUSTED);
  await bg.dispatchRuntimeMessage(
    { type: 'VAULT_ADD_ACCOUNTS', accounts: [SAMPLE_ACC] },
    TRUSTED
  );

  // Immediately after setup, recent window works for low-risk action while in same SW instance
  const checkBefore = await bg.dispatchRuntimeMessage({ type: 'VAULT_CHECK_REAUTH' }, TRUSTED);
  assert.equal(checkBefore.recentlyVerified, true);

  // Simulate Chrome MV3 service worker restart (new module instance, same chrome.storage)
  bg = await loadFreshWorker(chrome);

  // Session key survives restart in chrome.storage.session -> reading accounts & OTP works
  const status = await bg.dispatchRuntimeMessage({ type: 'VAULT_STATUS' }, TRUSTED);
  assert.equal(status.initialized, true);
  assert.equal(status.locked, false);

  // Recent verification timestamp does NOT survive SW restart
  const checkAfter = await bg.dispatchRuntimeMessage({ type: 'VAULT_CHECK_REAUTH' }, TRUSTED);
  assert.equal(checkAfter.recentlyVerified, false);

  // Spoofed/unverified protected messages fail after SW restart
  const delFail = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_DELETE_ACCOUNT', accountId: 'acc-1' },
    TRUSTED
  );
  assert.equal(delFail.ok, false);
  assert.equal(delFail.reauthRequired, true);

  const settingsFail = await bg.dispatchRuntimeMessage(
    { type: 'SETTINGS_UPDATE', autoLockMinutes: 0 },
    TRUSTED
  );
  assert.equal(settingsFail.ok, false);
  assert.equal(settingsFail.reauthRequired, true);

  const saveDropFail = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_SAVE_ACCOUNTS', accounts: [] },
    TRUSTED
  );
  assert.equal(saveDropFail.ok, false);
  assert.match(saveDropFail.error, /Unknown message type/);

  // Any export/backup/import/restore runtime message is ignored with undefined (no data)
  const spoofExport = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_EXPORT_BACKUP', backupPassword: 'distinct-backup-password-2026!' },
    TRUSTED
  );
  assert.equal(spoofExport, undefined);

  // VAULT_REPLACE_ACCOUNTS from popup (non-backup.html) is blocked even with password
  const popupReplaceRejected = await bg.dispatchRuntimeMessage(
    {
      type: 'VAULT_REPLACE_ACCOUNTS',
      accounts: [{ ...SAMPLE_ACC, id: 'acc-2', issuer: 'GitLab' }],
      confirmText: 'REPLACE',
      password: pw,
    },
    TRUSTED
  );
  assert.equal(popupReplaceRejected.ok, false);
  assert.match(popupReplaceRejected.error, /backup\.html/);

  // Security settings & restore replace & delete succeed with password after restart
  const settingsOk = await bg.dispatchRuntimeMessage(
    { type: 'SETTINGS_UPDATE', autoLockMinutes: 10, password: pw },
    TRUSTED
  );
  assert.equal(settingsOk.ok, true);
  assert.equal(settingsOk.settings.autoLockMinutes, 10);

  const replaceMissingConfirm = await bg.dispatchRuntimeMessage(
    {
      type: 'VAULT_REPLACE_ACCOUNTS',
      accounts: [{ ...SAMPLE_ACC, id: 'acc-2', issuer: 'GitLab' }],
      password: pw,
    },
    BACKUP_PAGE
  );
  assert.equal(replaceMissingConfirm.ok, false);
  assert.match(replaceMissingConfirm.error, /REPLACE/);

  const replaceOk = await bg.dispatchRuntimeMessage(
    {
      type: 'VAULT_REPLACE_ACCOUNTS',
      accounts: [{ ...SAMPLE_ACC, id: 'acc-2', issuer: 'GitLab' }],
      confirmText: 'REPLACE',
      password: pw,
    },
    BACKUP_PAGE
  );
  assert.equal(replaceOk.ok, true);
  assert.equal(replaceOk.accounts[0].issuer, 'GitLab');

  const delOk = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_DELETE_ACCOUNT', accountId: 'acc-2', password: pw },
    TRUSTED
  );
  assert.equal(delOk.ok, true);
  assert.equal(delOk.accounts.length, 0);
});

test('Shared brute-force throttling locks out after repeated verify failures', async () => {
  const { chrome } = createPersistentMockChrome();
  const bg = await loadFreshWorker(chrome);
  const pw = 'Throttle-Test-Pw-123';

  await bg.dispatchRuntimeMessage({ type: 'VAULT_SETUP', password: pw }, TRUSTED);

  // 3 wrong attempts through verifyMasterPassword / VAULT_VERIFY_PASSWORD share throttle counter
  assert.equal(await bg.verifyMasterPassword('wrong-1'), false);
  const f2 = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_VERIFY_PASSWORD', password: 'wrong-2' },
    TRUSTED
  );
  assert.equal(f2.ok, false);

  const f3 = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_REVEAL_SECRET', accountId: 'x', password: 'wrong-3' },
    TRUSTED
  );
  assert.equal(f3.ok, false);
  assert.match(f3.error, /Try again in/);

  // Even the CORRECT password is blocked during exponential backoff
  assert.equal(await bg.verifyMasterPassword(pw), false);
  const unlockBlocked = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_UNLOCK', password: pw },
    TRUSTED
  );
  assert.equal(unlockBlocked.ok, false);
  assert.match(unlockBlocked.error, /Too many failed attempts/);
});

test('Change master password uses new salt/IV, invalidates session, and rejects old password', async () => {
  const { chrome, localStore, sessionStore } = createPersistentMockChrome();
  const bg = await loadFreshWorker(chrome);
  const oldPw = 'Old-Master-Pw-1!';
  const newPw = 'New-Master-Pw-2@';

  await bg.dispatchRuntimeMessage({ type: 'VAULT_SETUP', password: oldPw }, TRUSTED);
  await bg.dispatchRuntimeMessage(
    { type: 'VAULT_ADD_ACCOUNTS', accounts: [SAMPLE_ACC] },
    TRUSTED
  );
  const beforeVault = localStore.get('vault');

  // Wrong current password rejected
  const badChange = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_CHANGE_PASSWORD', currentPassword: 'wrong', newPassword: newPw },
    TRUSTED
  );
  assert.equal(badChange.ok, false);

  // Valid change succeeds and locks the session
  const changeOk = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_CHANGE_PASSWORD', currentPassword: oldPw, newPassword: newPw },
    TRUSTED
  );
  assert.equal(changeOk.ok, true);
  assert.equal(changeOk.locked, true);
  assert.equal(sessionStore.has('sessionKeyJwk'), false, 'sessionKeyJwk must be removed on password change');

  const afterVault = localStore.get('vault');
  assert.notEqual(afterVault.kdf.salt, beforeVault.kdf.salt);
  assert.notEqual(afterVault.cipher.iv, beforeVault.cipher.iv);
  assert.equal(localStore.has('vaultNext'), false);

  // Session invalidated -> VAULT_GET_ACCOUNTS is locked
  const lockedCheck = await bg.dispatchRuntimeMessage({ type: 'VAULT_GET_ACCOUNTS' }, TRUSTED);
  assert.equal(lockedCheck.ok, false);
  assert.equal(lockedCheck.locked, true);

  // Old password is rejected everywhere; new password unlocks and reveals preserved account
  assert.equal(await bg.verifyMasterPassword(oldPw), false);
  const oldUnlock = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_UNLOCK', password: oldPw },
    TRUSTED
  );
  assert.equal(oldUnlock.ok, false);

  const newUnlock = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_UNLOCK', password: newPw },
    TRUSTED
  );
  assert.equal(newUnlock.ok, true);
  assert.equal(newUnlock.accounts.length, 1);
  assert.equal(newUnlock.accounts[0].issuer, 'GitHub');

  // Reset while unlocked requires fresh new password
  const resetNoPw = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_RESET', confirm: true, confirmText: 'RESET' },
    TRUSTED
  );
  assert.equal(resetNoPw.ok, false);

  const resetOk = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_RESET', confirm: true, confirmText: 'RESET', password: newPw },
    TRUSTED
  );
  assert.equal(resetOk.ok, true);
  assert.equal(sessionStore.has('sessionKeyJwk'), false, 'sessionKeyJwk must be removed on unlocked reset');

  // Verify importSessionKey produces non-extractable CryptoKey
  const { deriveMasterKey, exportSessionKey, importSessionKey } = await import('../src/crypto.js');
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const extKey = await deriveMasterKey(newPw, salt, 600_000, true);
  assert.equal(extKey.extractable, true);
  const jwk = await exportSessionKey(extKey);
  const nonExt = await importSessionKey(jwk);
  assert.equal(nonExt.extractable, false);
});

test('chrome.alarms idle auto-lock clears session key and 60-account batch save/code generation succeeds', async () => {
  const alarmListeners = [];
  const createdAlarms = [];
  const { chrome, sessionStore } = createPersistentMockChrome();
  chrome.alarms = {
    onAlarm: { addListener: (fn) => alarmListeners.push(fn) },
    create: (name, info) => createdAlarms.push({ name, info }),
    clear: () => {},
  };

  const bg = await loadFreshWorker(chrome);
  const pw = 'Scale-Alarm-Pw-2026!';
  await bg.dispatchRuntimeMessage({ type: 'VAULT_SETUP', password: pw }, TRUSTED);
  assert.ok(createdAlarms.some((a) => a.name === 'vaultAutoLock'));

  const batch60 = Array.from({ length: 60 }, (_, i) => ({
    id: `acc-${i}`,
    issuer: `Service-${i}`,
    name: `user${i}@example.com`,
    domain: `service${i}.example.com`,
    secret: 'JBSWY3DPEHPK3PXP',
    algorithm: i % 3 === 0 ? 'SHA1' : i % 3 === 1 ? 'SHA256' : 'SHA512',
    digits: i % 2 === 0 ? 6 : 8,
    period: 30,
  }));
  const popupBatchBlocked = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_ADD_ACCOUNTS', accounts: batch60 },
    TRUSTED
  );
  assert.equal(popupBatchBlocked.ok, false);
  assert.match(popupBatchBlocked.error, /backup\.html/);

  const addRes = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_ADD_ACCOUNTS', accounts: batch60 },
    BACKUP_PAGE
  );
  assert.equal(addRes.ok, true);
  assert.equal(addRes.accounts.length, 60);

  const codesRes = await bg.dispatchRuntimeMessage({ type: 'VAULT_GET_CODES' }, TRUSTED);
  assert.equal(codesRes.ok, true);
  assert.equal(Object.keys(codesRes.codes).length, 60);
  assert.match(codesRes.codes['acc-0'].code, /^\d{6}$/);
  assert.match(codesRes.codes['acc-1'].code, /^\d{8}$/);

  // Simulate MV3 chrome.alarms firing while worker was suspended
  assert.equal(sessionStore.has('sessionKeyJwk'), true);
  for (const listener of alarmListeners) {
    listener({ name: 'vaultAutoLock' });
  }
  await new Promise((r) => setTimeout(r, 30));

  const afterAlarm = await bg.dispatchRuntimeMessage({ type: 'VAULT_GET_ACCOUNTS' }, TRUSTED);
  assert.equal(afterAlarm.ok, false);
  assert.equal(afterAlarm.locked, true);
  assert.equal(sessionStore.has('sessionKeyJwk'), false);
});

test('Merge/Replace safety snapshots, Undo restores exact vault, lock clears undo, and crash leaves old vault intact', async () => {
  const { chrome, localStore } = createPersistentMockChrome();
  const bg = await loadFreshWorker(chrome);
  const pw = 'Restore-Safety-Pw-2026!';

  await bg.dispatchRuntimeMessage({ type: 'VAULT_SETUP', password: pw }, TRUSTED);
  await bg.dispatchRuntimeMessage(
    { type: 'VAULT_ADD_ACCOUNTS', accounts: [SAMPLE_ACC] },
    TRUSTED
  );

  // Merge restore with safety snapshot from backup.html -> Undo restores exact original vault
  const mergedAcc = { ...SAMPLE_ACC, id: 'acc-merged', issuer: 'GitLab', name: 'bob@gitlab.com' };
  const mergeRes = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_ADD_ACCOUNTS', accounts: [mergedAcc], saveSnapshot: true },
    BACKUP_PAGE
  );
  assert.equal(mergeRes.ok, true);
  assert.equal(mergeRes.accounts.length, 2);
  assert.ok(mergeRes.snapshotExpiresAt > Date.now());

  const hasSnap = await bg.dispatchRuntimeMessage({ type: 'VAULT_HAS_SNAPSHOT' }, BACKUP_PAGE);
  assert.equal(hasSnap.hasSnapshot, true);

  // Popup cannot query or undo snapshot
  const popupUndo = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_UNDO_SNAPSHOT', password: pw },
    TRUSTED
  );
  assert.equal(popupUndo.ok, false);

  const undoMerge = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_UNDO_SNAPSHOT', password: pw },
    BACKUP_PAGE
  );
  assert.equal(undoMerge.ok, true);
  assert.equal(undoMerge.accounts.length, 1);
  assert.equal(undoMerge.accounts[0].issuer, 'GitHub');

  // Lock clears any pending preRestoreSnapshot
  await bg.dispatchRuntimeMessage(
    { type: 'VAULT_ADD_ACCOUNTS', accounts: [mergedAcc], saveSnapshot: true },
    BACKUP_PAGE
  );
  assert.equal(localStore.has('preRestoreSnapshot'), true);
  await bg.dispatchRuntimeMessage({ type: 'VAULT_LOCK' }, TRUSTED);
  assert.equal(localStore.has('preRestoreSnapshot'), false);

  // Unlock and simulate a crash while writing staged `vaultNext` -> old vault remains intact!
  await bg.dispatchRuntimeMessage({ type: 'VAULT_UNLOCK', password: pw }, TRUSTED);
  const originalVaultSnapshot = structuredClone(localStore.get('vault'));
  const realSet = chrome.storage.local.set.bind(chrome.storage.local);
  chrome.storage.local.set = async (obj) => {
    if (obj && Object.hasOwn(obj, 'vaultNext')) {
      throw new Error('Simulated crash during staged write');
    }
    return realSet(obj);
  };

  const crashedReplace = await bg.dispatchRuntimeMessage(
    {
      type: 'VAULT_REPLACE_ACCOUNTS',
      accounts: [{ ...SAMPLE_ACC, id: 'acc-new', issuer: 'ReplacedOnly' }],
      confirmText: 'REPLACE',
      password: pw,
    },
    BACKUP_PAGE
  );
  assert.equal(crashedReplace.ok, false);
  assert.deepEqual(localStore.get('vault'), originalVaultSnapshot);

  chrome.storage.local.set = realSet;
  const listAfterCrash = await bg.dispatchRuntimeMessage({ type: 'VAULT_GET_ACCOUNTS' }, TRUSTED);
  assert.equal(listAfterCrash.ok, true);
  assert.equal(listAfterCrash.accounts.length, 2);
});

test('FIX 3: changing timeOffsetSeconds needs fresh re-authentication; removed autofill settings are ignored', async () => {
  const { chrome } = createPersistentMockChrome();
  const bg = await loadFreshWorker(chrome);
  const pw = 'Settings-Reauth-Pw-2026!';
  await bg.dispatchRuntimeMessage({ type: 'VAULT_SETUP', password: pw }, TRUSTED);

  const clockNoPw = await bg.dispatchRuntimeMessage(
    { type: 'SETTINGS_UPDATE', timeOffsetSeconds: 15 },
    TRUSTED
  );
  assert.equal(clockNoPw.ok, false);
  assert.equal(clockNoPw.reauthRequired, true);

  const clockOk = await bg.dispatchRuntimeMessage(
    { type: 'SETTINGS_UPDATE', timeOffsetSeconds: 15, password: pw },
    TRUSTED
  );
  assert.equal(clockOk.ok, true);
  assert.equal(clockOk.settings.timeOffsetSeconds, 15);

  const retired = await bg.dispatchRuntimeMessage(
    { type: 'SETTINGS_UPDATE', autoFillOnClick: true, contextMenuEnabled: true },
    TRUSTED
  );
  assert.equal(retired.ok, true);
  assert.equal('autoFillOnClick' in retired.settings, false);
  assert.equal('contextMenuEnabled' in retired.settings, false);
});

test('FIX 4: the clipboard reminder keeps no hash of the copied text and is raised on expiry and lock', async () => {
  const { chrome, sessionStore } = createPersistentMockChrome();
  const bg = await loadFreshWorker(chrome);
  const pw = 'Clipboard-Fix4-Pw-2026!';
  await bg.dispatchRuntimeMessage({ type: 'VAULT_SETUP', password: pw }, TRUSTED);

  const futureDeadline = Date.now() + 30_000;
  await bg.dispatchRuntimeMessage(
    { type: 'SET_CLIPBOARD_DEADLINE', deadline: futureDeadline, codeHash: 'a'.repeat(64) },
    TRUSTED
  );
  assert.equal(sessionStore.get('clipboardClearDeadline'), futureDeadline);
  assert.equal(sessionStore.has('clipboardCodeHash'), false, 'a hash of a 6-digit code is the code');

  const stActive = await bg.dispatchRuntimeMessage({ type: 'VAULT_STATUS' }, TRUSTED);
  assert.equal(stActive.clipboardNeedsClear, false);
  assert.equal('clipboardCodeHash' in stActive, false);

  await bg.dispatchRuntimeMessage({ type: 'VAULT_LOCK' }, TRUSTED);
  const stLocked = await bg.dispatchRuntimeMessage({ type: 'VAULT_STATUS' }, TRUSTED);
  assert.equal(stLocked.clipboardNeedsClear, true);

  await bg.dispatchRuntimeMessage({ type: 'SET_CLIPBOARD_DEADLINE', deadline: Date.now() - 1000 }, TRUSTED);
  const stExpired = await bg.dispatchRuntimeMessage({ type: 'VAULT_STATUS' }, TRUSTED);
  assert.equal(stExpired.clipboardNeedsClear, true);

  await bg.dispatchRuntimeMessage({ type: 'SET_CLIPBOARD_DEADLINE', deadline: null }, TRUSTED);
  assert.equal(sessionStore.has('clipboardClearDeadline'), false);
  assert.equal(sessionStore.has('clipboardClearPending'), false);
});

test('F24: changing the master password removes the undo snapshot and never rewrites it', async () => {
  const { chrome, localStore } = createPersistentMockChrome();
  const bg = await loadFreshWorker(chrome);
  const pw = 'Snapshot-Change-Pw-2026!';
  await bg.dispatchRuntimeMessage({ type: 'VAULT_SETUP', password: pw }, TRUSTED);
  await bg.dispatchRuntimeMessage({ type: 'VAULT_ADD_ACCOUNTS', accounts: [SAMPLE_ACC], saveSnapshot: true }, BACKUP_PAGE);
  assert.equal(localStore.has('preRestoreSnapshot'), true);
  const written = [];
  const realSet = chrome.storage.local.set;
  chrome.storage.local.set = async (obj) => { written.push(...Object.keys(obj)); return realSet(obj); };
  const res = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_CHANGE_PASSWORD', currentPassword: pw, newPassword: 'Snapshot-Change-Pw-2027!' },
    TRUSTED
  );
  assert.equal(res.ok, true);
  assert.equal(written.includes('preRestoreSnapshot'), false);
  assert.equal(localStore.has('preRestoreSnapshot'), false);
});

test('F13: status polling does not postpone the auto-lock alarm', async () => {
  const { chrome, sessionStore } = createPersistentMockChrome();
  const alarms = new Map();
  chrome.alarms = {
    onAlarm: { addListener() {} },
    create: (name, info) => alarms.set(name, info),
    clear: (name) => alarms.delete(name),
  };
  const bg = await loadFreshWorker(chrome);
  await bg.dispatchRuntimeMessage({ type: 'VAULT_SETUP', password: 'Alarm-Polling-Pw-2026!' }, TRUSTED);
  const lastActivityAt = Date.now() - 4 * 60_000;
  sessionStore.set('lastActivityAt', lastActivityAt);
  const status = await bg.dispatchRuntimeMessage({ type: 'VAULT_STATUS' }, TRUSTED);
  assert.equal(status.locked, false);
  assert.equal(alarms.get('vaultAutoLock').when, lastActivityAt + 5 * 60_000);
  await bg.dispatchRuntimeMessage({ type: 'VAULT_LOCK' }, TRUSTED);
});

test('F12: undo snapshot is deleted at browser startup and when its 10 minutes end', async () => {
  const { chrome, localStore, sessionStore } = createPersistentMockChrome();
  const startup = [];
  const onAlarm = [];
  const alarms = new Map();
  chrome.runtime.onStartup = { addListener: (fn) => startup.push(fn) };
  chrome.alarms = {
    onAlarm: { addListener: (fn) => onAlarm.push(fn) },
    create: (name, info) => alarms.set(name, info),
    clear: (name) => alarms.delete(name),
  };
  const bg = await loadFreshWorker(chrome);
  await bg.dispatchRuntimeMessage({ type: 'VAULT_SETUP', password: 'Snapshot-Expiry-Pw-2026!' }, TRUSTED);
  const restore = () => bg.dispatchRuntimeMessage(
    { type: 'VAULT_ADD_ACCOUNTS', accounts: [SAMPLE_ACC], saveSnapshot: true },
    BACKUP_PAGE
  );
  const { snapshotExpiresAt } = await restore();
  assert.equal(alarms.get('undoSnapshotExpiry')?.when, snapshotExpiresAt);
  onAlarm.forEach((fn) => fn({ name: 'undoSnapshotExpiry' }));
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(localStore.has('preRestoreSnapshot'), false);

  await restore();
  assert.equal(localStore.has('preRestoreSnapshot'), true);
  sessionStore.clear(); // closing the browser empties chrome.storage.session
  startup.forEach((fn) => fn());
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(localStore.has('preRestoreSnapshot'), false);
  await bg.dispatchRuntimeMessage({ type: 'VAULT_LOCK' }, TRUSTED);
});

test('F20: resetting the vault also resets every setting', async () => {
  const { chrome } = createPersistentMockChrome();
  const bg = await loadFreshWorker(chrome);
  const pw = 'Reset-Settings-Pw-2026!';
  const defaults = (await bg.dispatchRuntimeMessage({ type: 'VAULT_STATUS' }, TRUSTED)).settings;
  await bg.dispatchRuntimeMessage({ type: 'VAULT_SETUP', password: pw }, TRUSTED);
  const changed = await bg.dispatchRuntimeMessage(
    { type: 'SETTINGS_UPDATE', maskCodes: false, timeOffsetSeconds: 90, theme: 'dark', password: pw },
    TRUSTED
  );
  assert.equal(changed.settings.maskCodes, false);
  assert.equal((await bg.dispatchRuntimeMessage({ type: 'VAULT_RESET', confirm: true, confirmText: 'RESET', password: pw }, TRUSTED)).ok, true);
  assert.deepEqual((await bg.dispatchRuntimeMessage({ type: 'VAULT_STATUS' }, TRUSTED)).settings, defaults);
});

test('F8: new master passwords need 12 characters and must not be common; old vaults still open', async () => {
  const { chrome, localStore } = createPersistentMockChrome();
  const bg = await loadFreshWorker(chrome);
  const send = (msg) => bg.dispatchRuntimeMessage(msg, TRUSTED);
  for (const password of ['Short-pw-1!', 'password1234', 'Password-1234', 'aaaaaaaaaaaaaa', ' '.repeat(14)]) {
    assert.equal((await send({ type: 'VAULT_SETUP', password })).ok, false, password);
  }

  // A vault created before this rule, with a 6-character password.
  const { encryptWithPassword } = await import('../src/crypto.js');
  const { envelope } = await encryptWithPassword({ accounts: [SAMPLE_ACC] }, 'abc123', {
    iterations: 600_000,
    kind: 'authenticator-vault',
  });
  localStore.set('vault', envelope);
  const unlocked = await send({ type: 'VAULT_UNLOCK', password: 'abc123' });
  assert.equal(unlocked.ok, true);
  assert.equal(unlocked.accounts.length, 1);
  assert.equal((await send({ type: 'VAULT_CHANGE_PASSWORD', currentPassword: 'abc123', newPassword: 'abcd1234' })).ok, false);
  assert.equal((await send({ type: 'VAULT_CHANGE_PASSWORD', currentPassword: 'abc123', newPassword: 'Longer-Master-Pw-2026' })).ok, true);
});

test('F14: deleting an account always needs the password', async () => {
  const { chrome } = createPersistentMockChrome();
  const bg = await loadFreshWorker(chrome);
  const send = (msg) => bg.dispatchRuntimeMessage(msg, TRUSTED);
  const password = 'Always-Ask-Pw-2026!';
  await send({ type: 'VAULT_SETUP', password });
  await send({ type: 'VAULT_ADD_ACCOUNTS', accounts: [SAMPLE_ACC] });

  // Within the 60 seconds after setup, delete still asks.
  const msg = { type: 'VAULT_DELETE_ACCOUNT', accountId: SAMPLE_ACC.id };
  const refused = await send(msg);
  assert.equal(refused.ok, false);
  assert.equal(refused.reauthRequired, true);
  assert.equal((await send({ ...msg, password })).ok, true);
});

test('F-01: websites, autofill and the right-click menu are gone, including data saved by older versions', async () => {
  const { chrome, localStore } = createPersistentMockChrome();
  const bg = await loadFreshWorker(chrome);
  const send = (msg) => bg.dispatchRuntimeMessage(msg, TRUSTED);
  const password = 'Retired-Fields-Pw-2026!';

  // A vault and settings written by a version that still had websites and autofill.
  const { encryptWithPassword, decryptWithPassword } = await import('../src/crypto.js');
  const { envelope } = await encryptWithPassword({ accounts: [SAMPLE_ACC] }, password, {
    iterations: 600_000,
    kind: 'authenticator-vault',
  });
  localStore.set('vault', envelope);
  localStore.set('settings', { theme: 'dark', autoFillOnClick: true, contextMenuEnabled: true });

  const status = await send({ type: 'VAULT_STATUS' });
  assert.equal(status.settings.theme, 'dark');
  assert.equal('autoFillOnClick' in status.settings, false);
  assert.equal('contextMenuEnabled' in status.settings, false);

  const unlocked = await send({ type: 'VAULT_UNLOCK', password });
  assert.equal(unlocked.ok, true);
  assert.equal('domain' in unlocked.accounts[0], false);
  // Unlocking rewrites the vault without the saved website.
  const { data } = await decryptWithPassword(localStore.get('vault'), password, { expectedKind: 'authenticator-vault' });
  assert.equal('domain' in data.accounts[0], false);

  // A website sent by an old page is ignored, and needs no password because it does nothing.
  const upd = await send({ type: 'VAULT_UPDATE_ACCOUNT', account: { ...SAMPLE_ACC, secret: undefined, domain: 'evil.example' } });
  assert.equal(upd.ok, true);
  assert.equal('domain' in upd.accounts[0], false);

  const manifest = JSON.parse(fs.readFileSync('manifest.json', 'utf8'));
  assert.deepEqual([...manifest.permissions].sort(), ['activeTab', 'alarms', 'clipboardWrite', 'storage']);
  assert.equal(fs.existsSync('src/autofill.js'), false);
  for (const file of ['src/background.js', 'src/popup/popup.js', 'src/popup/popup.html']) {
    assert.doesNotMatch(fs.readFileSync(file, 'utf8'), /contextMenus|executeScript|chrome\.scripting|autoFillOnClick|accDomain/, file);
  }
});

test('F-03: the popup asking for new codes does not postpone the auto-lock', async () => {
  const { chrome, sessionStore } = createPersistentMockChrome();
  const alarms = new Map();
  chrome.alarms = {
    onAlarm: { addListener() {} },
    create: (name, info) => alarms.set(name, info),
    clear: (name) => alarms.delete(name),
  };
  const bg = await loadFreshWorker(chrome);
  const send = (msg) => bg.dispatchRuntimeMessage(msg, TRUSTED);
  await send({ type: 'VAULT_SETUP', password: 'Code-Poll-Pw-2026!' });
  await send({ type: 'VAULT_ADD_ACCOUNTS', accounts: [SAMPLE_ACC] });
  const lastActivityAt = Date.now() - 4 * 60_000;
  sessionStore.set('lastActivityAt', lastActivityAt);
  const codes = await send({ type: 'VAULT_GET_CODES', ids: [SAMPLE_ACC.id] });
  assert.equal(codes.ok, true);
  assert.equal(sessionStore.get('lastActivityAt'), lastActivityAt);
  assert.equal(alarms.get('vaultAutoLock').when, lastActivityAt + 5 * 60_000);

  // Once the idle time has passed, asking for codes finds the vault locked.
  sessionStore.set('lastActivityAt', Date.now() - 6 * 60_000);
  assert.equal((await send({ type: 'VAULT_GET_CODES' })).locked, true);
});

test('F-08: deleting a locked vault needs RESET typed, enforced by the service worker', async () => {
  const { chrome, localStore } = createPersistentMockChrome();
  const bg = await loadFreshWorker(chrome);
  const send = (msg) => bg.dispatchRuntimeMessage(msg, TRUSTED);
  await send({ type: 'VAULT_SETUP', password: 'Locked-Reset-Pw-2026!' });
  await send({ type: 'VAULT_LOCK' });
  for (const msg of [
    { type: 'VAULT_RESET', confirm: true },
    { type: 'VAULT_RESET', confirm: true, confirmText: 'reset please' },
    { type: 'VAULT_RESET', confirmText: 'RESET' },
  ]) {
    assert.equal((await send(msg)).ok, false, JSON.stringify(msg));
    assert.equal(localStore.has('vault'), true);
  }
  // A forgotten password can still be recovered from by starting over.
  assert.equal((await send({ type: 'VAULT_RESET', confirm: true, confirmText: 'RESET' })).ok, true);
  assert.equal(localStore.has('vault'), false);
});

test('Periods and digit counts out of range are refused, not silently changed', async () => {
  const { chrome } = createPersistentMockChrome();
  const bg = await loadFreshWorker(chrome);
  const send = (msg) => bg.dispatchRuntimeMessage(msg, TRUSTED);
  await send({ type: 'VAULT_SETUP', password: 'Range-Check-Pw-2026!' });
  for (const bad of [{ period: 301 }, { period: 4 }, { period: 30.5 }, { digits: 7 }]) {
    assert.equal((await send({ type: 'VAULT_ADD_ACCOUNTS', accounts: [{ ...SAMPLE_ACC, ...bad }] })).ok, false, JSON.stringify(bad));
  }
  assert.equal((await send({ type: 'VAULT_ADD_ACCOUNTS', accounts: [{ ...SAMPLE_ACC, period: 300 }] })).ok, true);
  const upd = await send({ type: 'VAULT_UPDATE_ACCOUNT', account: { id: SAMPLE_ACC.id, issuer: 'GitHub', name: 'alice@example.com', period: 301 } });
  assert.equal(upd.ok, false);
  const kept = await send({ type: 'VAULT_GET_ACCOUNTS' });
  assert.equal(kept.accounts[0].period, 300);
});

test('Accounts sent with a repeated ID get their own, so deleting one keeps the other', async () => {
  const { chrome } = createPersistentMockChrome();
  const bg = await loadFreshWorker(chrome);
  const password = 'Repeated-Ids-Pw-2026!';
  await bg.dispatchRuntimeMessage({ type: 'VAULT_SETUP', password }, TRUSTED);
  await bg.dispatchRuntimeMessage({ type: 'VAULT_ADD_ACCOUNTS', accounts: [SAMPLE_ACC] }, TRUSTED);
  const added = await bg.dispatchRuntimeMessage(
    { type: 'VAULT_ADD_ACCOUNTS', accounts: [{ ...SAMPLE_ACC, issuer: 'Second' }, { ...SAMPLE_ACC, issuer: 'Third' }] },
    BACKUP_PAGE
  );
  assert.equal(added.accounts[0].id, SAMPLE_ACC.id, 'the account already in the vault keeps its ID');
  assert.equal(new Set(added.accounts.map((a) => a.id)).size, 3);
  const deleted = await bg.dispatchRuntimeMessage({ type: 'VAULT_DELETE_ACCOUNT', accountId: SAMPLE_ACC.id, password }, TRUSTED);
  assert.deepEqual(deleted.accounts.map((a) => a.issuer), ['Second', 'Third']);
});

test('F11: undo does not silently discard accounts added after the restore', async () => {
  const { chrome } = createPersistentMockChrome();
  const bg = await loadFreshWorker(chrome);
  const password = 'Undo-Later-Edit-Pw-2026!';
  await bg.dispatchRuntimeMessage({ type: 'VAULT_SETUP', password }, TRUSTED);
  await bg.dispatchRuntimeMessage({ type: 'VAULT_ADD_ACCOUNTS', accounts: [SAMPLE_ACC], saveSnapshot: true }, BACKUP_PAGE);
  await bg.dispatchRuntimeMessage(
    { type: 'VAULT_ADD_ACCOUNTS', accounts: [{ ...SAMPLE_ACC, id: 'later', issuer: 'AddedLater' }] },
    TRUSTED
  );
  const undo = (extra) => bg.dispatchRuntimeMessage({ type: 'VAULT_UNDO_SNAPSHOT', password, ...extra }, BACKUP_PAGE);
  const refused = await undo({});
  assert.equal(refused.ok, false);
  assert.equal(refused.vaultChanged, true);
  const kept = await bg.dispatchRuntimeMessage({ type: 'VAULT_GET_ACCOUNTS' }, TRUSTED);
  assert.equal(kept.accounts.length, 2);
  const confirmed = await undo({ discardChanges: true });
  assert.equal(confirmed.ok, true);
  assert.equal(confirmed.accounts.length, 0);
});
