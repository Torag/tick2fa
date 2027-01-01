import test from 'node:test';
import assert from 'node:assert/strict';
import { decryptWithPassword, encryptWithKey, importSessionKey } from '../src/crypto.js';
import { generatePassphrase, MEMORABLE_WORDS } from '../src/passphrase.js';
import { newMasterPasswordError, passwordHintError } from '../src/passwordPolicy.js';
import {
  RECOVERY_ALPHABET,
  RECOVERY_KEY_LEN,
  formatRecoveryKey,
  generateRecoveryKey,
  normalizeRecoveryKey,
} from '../src/recoveryKey.js';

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

const MASTER = 'Recovery-Test-Master-2026!';
const NEW_MASTER = 'Recovered-Vault-Pass-2027!';
const SAMPLE_ACC = {
  id: 'acc-1',
  issuer: 'GitHub',
  name: 'alice@example.com',
  secret: 'JBSWY3DPEHPK3PXP',
  algorithm: 'SHA1',
  digits: 6,
  period: 30,
};

let importNonce = 0;
async function loadFreshWorker(mockChrome) {
  globalThis.chrome = mockChrome;
  importNonce += 1;
  return import(`../src/background.js?rec=${importNonce}`);
}

/** A fresh worker with a vault, one account and helpers to restart it. */
async function vault(setup = {}) {
  const mock = createPersistentMockChrome();
  let bg = await loadFreshWorker(mock.chrome);
  const send = (m) => bg.dispatchRuntimeMessage(m, TRUSTED);
  assert.equal((await send({ type: 'VAULT_SETUP', password: MASTER, ...setup })).ok, true);
  assert.equal((await send({ type: 'VAULT_ADD_ACCOUNTS', accounts: [SAMPLE_ACC] })).ok, true);
  return {
    ...mock,
    send,
    async createKey(password = MASTER) {
      const created = await send({ type: 'VAULT_CREATE_RECOVERY_KEY', password });
      assert.equal(created.ok, true, created.error);
      return created;
    },
    confirmKey: (recoveryKey) => send({ type: 'VAULT_CONFIRM_RECOVERY_KEY', recoveryKey }),
    async restartChrome() {
      mock.sessionStore.clear();
      bg = await loadFreshWorker(mock.chrome);
    },
  };
}

test('Generated master passphrases always have eight words (64 bits) and pass the password policy', () => {
  assert.equal(MEMORABLE_WORDS.length, 256);
  assert.equal(new Set(MEMORABLE_WORDS).size, 256);
  for (let i = 0; i < 25; i += 1) {
    const phrase = generatePassphrase(5); // Asking for fewer words has no effect.
    assert.equal(phrase.split('-').length, 8);
    assert.equal(newMasterPasswordError(phrase), null, phrase);
  }
});

test('A hint is refused when it gives away more than half of the password', () => {
  for (const [hint, password] of [
    ['Blue bike 2026', 'Blue-Bike-2026!!'],
    ['it is b l u e b i k e 2 0 2 6', 'Blue-Bike-2026!!'],
    ['stone river lamp tiger', 'tiger-lamp-river-stone'],
    ['my childhood street + pet name', 'mychildhoodstreet'],
    ['\uFF22\uFF4C\uFF55\uFF45 \uFF22\uFF49\uFF4B\uFF45', 'blue-bike-77'],
    ['abc123', 'abc123'],
  ]) {
    assert.match(passwordHintError(hint, password) || '', /gives away too much/, `${hint} / ${password}`);
  }
  for (const [hint, password] of [
    ['', 'Blue-Bike-2026!!'],
    ['Childhood street + pet name', 'MapleStreetRex99'],
    ['Something about the mountain', 'morningfountain'],
    ['the one on the red card', 'xK9#vQ2!mZ7$pL4'],
    ['ask mum', '!!!???...,,,;;;'],
  ]) {
    assert.equal(passwordHintError(hint, password), null, `${hint} / ${password}`);
  }
});

test('Recovery key generator and normalizer enforce unambiguous 24-character format', () => {
  const key = generateRecoveryKey();
  assert.match(key, /^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}(?:-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}){5}$/);
  const norm = normalizeRecoveryKey(key);
  assert.equal(norm.length, RECOVERY_KEY_LEN);
  assert.equal(normalizeRecoveryKey(`  ${key.toLowerCase().replace(/-/g, ' ')}  `), norm);
  assert.equal(formatRecoveryKey(norm), key);

  for (const ch of ['0', 'O', '1', 'I', 'L']) {
    assert.equal(RECOVERY_ALPHABET.includes(ch), false);
    assert.equal(normalizeRecoveryKey(`${ch}${norm.slice(1)}`), '');
  }
  assert.equal(normalizeRecoveryKey('SHORT'), '');
});

test('Password hint saves on setup, updates via settings, and clears on reset', async () => {
  const mock = createPersistentMockChrome();
  const bg = await loadFreshWorker(mock.chrome);
  const send = (m) => bg.dispatchRuntimeMessage(m, TRUSTED);

  const setup = await send({
    type: 'VAULT_SETUP',
    password: MASTER,
    passwordHint: 'First dog + street\u202E',
  });
  assert.equal(setup.ok, true);
  assert.equal(setup.settings.passwordHint, 'First dog + street');

  await send({ type: 'VAULT_LOCK' });
  const lockedStatus = await send({ type: 'VAULT_STATUS' });
  assert.equal(lockedStatus.settings.passwordHint, 'First dog + street');

  assert.equal((await send({ type: 'VAULT_UNLOCK', password: MASTER })).ok, true);
  const upd = await send({ type: 'SETTINGS_UPDATE', passwordHint: 'Blue bicycle 99', password: MASTER });
  assert.equal(upd.ok, true, upd.error);
  assert.equal(upd.settings.passwordHint, 'Blue bicycle 99');

  await send({ type: 'VAULT_RESET', confirm: true, confirmText: 'RESET', password: MASTER });
  const resetStatus = await send({ type: 'VAULT_STATUS' });
  assert.equal(resetStatus.settings.passwordHint, '');
});

test('No path saves a hint that gives the password away, and refusing one changes nothing', async () => {
  const leaking = 'recovery test master 2026';
  const mock = createPersistentMockChrome();
  const bg = await loadFreshWorker(mock.chrome);
  const setup = await bg.dispatchRuntimeMessage({ type: 'VAULT_SETUP', password: MASTER, passwordHint: leaking }, TRUSTED);
  assert.match(setup.error, /gives away too much/);
  assert.equal(mock.localStore.has('vault'), false);

  const v = await vault({ passwordHint: 'Old hint' });
  const { recoveryKey } = await v.createKey();
  assert.equal((await v.confirmKey(recoveryKey)).ok, true);
  const before = structuredClone(Object.fromEntries(v.localStore));
  const settings = await v.send({ type: 'SETTINGS_UPDATE', passwordHint: leaking, password: MASTER });
  assert.match(settings.error, /gives away too much/);
  const change = await v.send({ type: 'VAULT_CHANGE_PASSWORD', currentPassword: MASTER, newPassword: NEW_MASTER, passwordHint: 'recovered vault pass' });
  assert.match(change.error, /gives away too much/);
  await v.send({ type: 'VAULT_LOCK' });
  const recover = await v.send({ type: 'VAULT_RECOVER_WITH_KEY', recoveryKey, newPassword: NEW_MASTER, passwordHint: 'recovered vault pass' });
  assert.match(recover.error, /gives away too much/);
  assert.deepEqual(Object.fromEntries(v.localStore), before);
});

test('Saving a hint needs the master password typed; clearing it does not', async () => {
  const v = await vault({ passwordHint: 'Old hint' });
  assert.equal((await v.send({ type: 'VAULT_SET_PIN', pin: '48273', password: MASTER })).ok, true);
  // Neither the PIN nor a master password checked seconds ago gives the worker a password to compare with.
  for (const auth of [{}, { pin: '48273' }, { password: '' }]) {
    const refused = await v.send({ type: 'SETTINGS_UPDATE', passwordHint: 'Blue bicycle 99', ...auth });
    assert.equal(refused.ok, false);
    assert.equal(refused.reauthRequired, true);
  }
  assert.equal((await v.send({ type: 'SETTINGS_UPDATE', passwordHint: 'Blue bicycle 99', password: 'wrong-password-1' })).ok, false);
  assert.equal((await v.send({ type: 'VAULT_STATUS' })).settings.passwordHint, 'Old hint');

  // Other settings sent with an unchanged hint keep working with the PIN.
  const same = await v.send({ type: 'SETTINGS_UPDATE', passwordHint: 'Old hint', maskCodes: false, pin: '48273' });
  assert.equal(same.ok, true, same.error);
  const cleared = await v.send({ type: 'SETTINGS_UPDATE', passwordHint: '', pin: '48273' });
  assert.equal(cleared.ok, true, cleared.error);
  assert.equal(cleared.settings.passwordHint, '');
});

test('A hint for the old password never outlives it', async () => {
  const v = await vault({ passwordHint: 'Old hint' });
  const changed = await v.send({ type: 'VAULT_CHANGE_PASSWORD', currentPassword: MASTER, newPassword: NEW_MASTER });
  assert.equal(changed.ok, true, changed.error);
  assert.equal(changed.settings.passwordHint, '');
  assert.equal((await v.send({ type: 'VAULT_STATUS' })).settings.passwordHint, '');

  assert.equal((await v.send({ type: 'VAULT_UNLOCK', password: NEW_MASTER })).ok, true);
  const again = await v.send({
    type: 'VAULT_CHANGE_PASSWORD', currentPassword: NEW_MASTER, newPassword: MASTER, passwordHint: 'Second hint',
  });
  assert.equal(again.settings.passwordHint, 'Second hint');

  await v.send({ type: 'VAULT_UNLOCK', password: MASTER });
  const { recoveryKey } = await v.createKey();
  await v.confirmKey(recoveryKey);
  await v.send({ type: 'VAULT_LOCK' });
  const recovered = await v.send({ type: 'VAULT_RECOVER_WITH_KEY', recoveryKey, newPassword: NEW_MASTER });
  assert.equal(recovered.ok, true, recovered.error);
  assert.equal(recovered.settings.passwordHint, '');
});

test('A new Recovery Key replaces the old one only after it is confirmed', async () => {
  const v = await vault();
  const first = await v.createKey();
  assert.deepEqual(first.recovery, { set: false, pending: true }, 'creating a key does not confirm it');
  assert.equal(v.localStore.has('recoveryRecord'), false);
  assert.deepEqual((await v.confirmKey(first.recoveryKey)).recovery, { set: true, pending: false });
  const confirmedRecord = v.localStore.get('recoveryRecord');

  // A second key is made, but the popup closes before it is saved.
  const second = await v.createKey();
  assert.deepEqual(second.recovery, { set: true, pending: true });
  assert.deepEqual(v.localStore.get('recoveryRecord'), confirmedRecord, 'the working key is untouched');

  // Wrong keys, however many, do not confirm it and do not slow down the master password.
  for (const wrong of [first.recoveryKey, 'AAAA-BBBB-CCCC-DDDD-EEEE-FFFF', 'short', '', null, undefined]) {
    assert.equal((await v.confirmKey(wrong)).ok, false, String(wrong));
  }
  assert.deepEqual((await v.send({ type: 'VAULT_STATUS' })).recovery, { set: true, pending: true });
  assert.equal(v.sessionStore.has('authThrottle'), false);

  await v.restartChrome();
  assert.equal((await v.confirmKey(second.recoveryKey)).locked, true, 'confirming needs an open vault');
  const recovered = await v.send({ type: 'VAULT_RECOVER_WITH_KEY', recoveryKey: first.recoveryKey, newPassword: NEW_MASTER });
  assert.equal(recovered.ok, true, 'the old key still works');
  assert.equal(recovered.accounts[0].issuer, 'GitHub');
  assert.equal(recovered.newerKeyDropped, true, 'the popup must say that the unfinished key is gone');
  assert.deepEqual(recovered.recovery, { set: true, pending: false });

  // Confirming a replacement ends the old key.
  const third = await v.createKey(NEW_MASTER);
  assert.equal((await v.confirmKey(`  ${third.recoveryKey.toLowerCase().replace(/-/g, ' ')} `)).ok, true);
  assert.equal((await v.confirmKey(third.recoveryKey)).ok, false, 'nothing is waiting any more');
  await v.send({ type: 'VAULT_LOCK' });
  assert.equal((await v.send({ type: 'VAULT_RECOVER_WITH_KEY', recoveryKey: first.recoveryKey, newPassword: MASTER })).ok, false);
  const last = await v.send({ type: 'VAULT_RECOVER_WITH_KEY', recoveryKey: third.recoveryKey, newPassword: MASTER });
  assert.equal(last.ok, true, last.error);
  assert.equal(last.newerKeyDropped, false);
});

test('A Recovery Key that was saved but never confirmed still recovers the vault', async () => {
  const v = await vault();
  const older = await v.createKey();
  await v.confirmKey(older.recoveryKey);
  const { recoveryKey } = await v.createKey();
  await v.restartChrome();

  // Trying both records counts as one failed attempt, not two.
  await v.send({ type: 'VAULT_RECOVER_WITH_KEY', recoveryKey: 'AAAA-BBBB-CCCC-DDDD-EEEE-FFFF', newPassword: NEW_MASTER });
  assert.equal(v.sessionStore.get('authThrottle').failedCount, 1);

  const recovered = await v.send({ type: 'VAULT_RECOVER_WITH_KEY', recoveryKey, newPassword: NEW_MASTER });
  assert.equal(recovered.ok, true, recovered.error);
  assert.equal(recovered.newerKeyDropped, false);
  assert.deepEqual(recovered.recovery, { set: true, pending: false }, 'using it proves that it was saved');
  await v.send({ type: 'VAULT_LOCK' });
  assert.equal((await v.send({ type: 'VAULT_RECOVER_WITH_KEY', recoveryKey, newPassword: MASTER })).ok, true, 'and it keeps working');
});

test('Removing the key, changing the password and resetting the vault clear an unconfirmed key too', async () => {
  const removed = await vault();
  await removed.createKey();
  assert.deepEqual((await removed.send({ type: 'VAULT_REMOVE_RECOVERY_KEY', password: MASTER })).recovery, { set: false, pending: false });
  assert.equal(removed.localStore.has('recoveryPending'), false);

  const changed = await vault();
  await changed.createKey();
  const result = await changed.send({ type: 'VAULT_CHANGE_PASSWORD', currentPassword: MASTER, newPassword: NEW_MASTER });
  assert.equal(result.hadRecoveryKey, true);
  assert.deepEqual(result.recovery, { set: false, pending: false });
  assert.equal(changed.localStore.has('recoveryPending'), false);

  const reset = await vault();
  await reset.createKey();
  await reset.send({ type: 'VAULT_LOCK' });
  assert.equal((await reset.send({ type: 'VAULT_RESET', confirm: true, confirmText: 'RESET' })).ok, true);
  assert.deepEqual([...reset.localStore.keys()], ['settings']);
});

test('Recovery key wraps vault key safely, survives restarts, and recovers accounts after forgotten password', async () => {
  const mock = createPersistentMockChrome();
  let bg = await loadFreshWorker(mock.chrome);
  const send = (m) => bg.dispatchRuntimeMessage(m, TRUSTED);

  await send({ type: 'VAULT_SETUP', password: MASTER, passwordHint: 'Old hint' });
  await send({ type: 'VAULT_ADD_ACCOUNTS', accounts: [SAMPLE_ACC] });
  await send({ type: 'VAULT_SET_PIN', pin: '48273', password: MASTER });

  // Creating a recovery key requires fresh master password entry
  assert.equal((await send({ type: 'VAULT_CREATE_RECOVERY_KEY' })).ok, false);
  assert.equal((await send({ type: 'VAULT_CREATE_RECOVERY_KEY', password: 'wrong-password' })).ok, false);

  const created = await send({ type: 'VAULT_CREATE_RECOVERY_KEY', password: MASTER });
  assert.equal(created.ok, true, created.error);
  const recoveryKey = created.recoveryKey;
  assert.ok(normalizeRecoveryKey(recoveryKey));
  assert.equal((await send({ type: 'VAULT_CONFIRM_RECOVERY_KEY', recoveryKey })).recovery.set, true);

  // Storage on disk must never contain plaintext JWK or raw recovery key
  const localDump = JSON.stringify([...mock.localStore.entries()]);
  assert.doesNotMatch(localDump, /"kty"|JBSWY3DPEHPK3PXP/);
  assert.equal(localDump.includes(normalizeRecoveryKey(recoveryKey)), false);
  const recRecord = mock.localStore.get('recoveryRecord');
  assert.equal(recRecord.kind, 'authenticator-recovery');
  await assert.rejects(decryptWithPassword(recRecord, '23456789ABCDEFGHJKMNPQRS'));

  // Simulate full browser restart (session cleared) and forgotten master password
  mock.sessionStore.clear();
  bg = await loadFreshWorker(mock.chrome);

  const statusBefore = await send({ type: 'VAULT_STATUS' });
  assert.equal(statusBefore.locked, true);
  assert.equal(statusBefore.recovery.set, true);

  // Weak new password is rejected cleanly without consuming vault
  const weakRecover = await send({
    type: 'VAULT_RECOVER_WITH_KEY',
    recoveryKey,
    newPassword: 'short',
  });
  assert.equal(weakRecover.ok, false);
  assert.match(weakRecover.error, /12 characters/i);

  // Wrong recovery key fails and triggers throttle after 3 attempts
  for (let i = 0; i < 3; i += 1) {
    const bad = await send({
      type: 'VAULT_RECOVER_WITH_KEY',
      recoveryKey: 'AAAA-BBBB-CCCC-DDDD-EEEE-FFFF',
      newPassword: NEW_MASTER,
    });
    assert.equal(bad.ok, false);
  }
  const throttled = await send({
    type: 'VAULT_RECOVER_WITH_KEY',
    recoveryKey,
    newPassword: NEW_MASTER,
  });
  assert.equal(throttled.ok, false);
  assert.equal(throttled.throttled, true);

  // Clear throttle for deterministic test continuation and recover with lowercase/spaces
  mock.sessionStore.clear();
  bg = await loadFreshWorker(mock.chrome);

  const recovered = await send({
    type: 'VAULT_RECOVER_WITH_KEY',
    recoveryKey: `  ${recoveryKey.toLowerCase().replace(/-/g, ' ')}  `,
    newPassword: NEW_MASTER,
    passwordHint: 'New hint',
  });
  assert.equal(recovered.ok, true, recovered.error);
  assert.equal(recovered.accounts.length, 1);
  assert.equal(recovered.accounts[0].issuer, 'GitHub');
  assert.equal(recovered.recovery.set, true);
  assert.equal(recovered.pin.set, false, 'old PIN is cleared when master password is reset');
  assert.equal(recovered.settings.passwordHint, 'New hint');

  // TOTP generation works immediately and old password no longer unlocks
  const codes = await send({ type: 'VAULT_GET_CODES' });
  assert.match(codes.codes['acc-1'].code, /^\d{6}$/);

  await send({ type: 'VAULT_LOCK' });
  assert.equal((await send({ type: 'VAULT_UNLOCK', password: MASTER })).ok, false);
  assert.equal((await send({ type: 'VAULT_UNLOCK', password: NEW_MASTER })).ok, true);

  // Same recovery key continues to work a second time
  await send({ type: 'VAULT_LOCK' });
  const recoveredAgain = await send({
    type: 'VAULT_RECOVER_WITH_KEY',
    recoveryKey,
    newPassword: 'Third-Recovered-Pass-2028!',
  });
  assert.equal(recoveredAgain.ok, true, recoveredAgain.error);

  // Changing password normally clears the recovery key and reports hadRecoveryKey
  const changed = await send({
    type: 'VAULT_CHANGE_PASSWORD',
    currentPassword: 'Third-Recovered-Pass-2028!',
    newPassword: 'Fourth-Normal-Pass-2029!',
  });
  assert.equal(changed.ok, true);
  assert.equal(changed.hadRecoveryKey, true);
  assert.equal(mock.localStore.has('recoveryRecord'), false);

  // Unlock, re-create recovery key, and remove it explicitly
  await send({ type: 'VAULT_UNLOCK', password: 'Fourth-Normal-Pass-2029!' });
  const rec2 = await send({ type: 'VAULT_CREATE_RECOVERY_KEY', password: 'Fourth-Normal-Pass-2029!' });
  assert.equal((await send({ type: 'VAULT_CONFIRM_RECOVERY_KEY', recoveryKey: rec2.recoveryKey })).ok, true);
  const removed = await send({ type: 'VAULT_REMOVE_RECOVERY_KEY', password: 'Fourth-Normal-Pass-2029!' });
  assert.equal(removed.ok, true);
  assert.equal(removed.recovery.set, false);
  assert.equal(mock.localStore.has('recoveryRecord'), false);
});

test('Recovery preserves the original vault if the decrypted account list is malformed', async () => {
  const v = await vault();
  const { recoveryKey } = await v.createKey();
  assert.equal((await v.confirmKey(recoveryKey)).ok, true);
  const key = await importSessionKey(v.sessionStore.get('sessionKeyJwk'));
  const invalid = await encryptWithKey({ accounts: {} }, key, v.sessionStore.get('kdfMeta'));
  v.localStore.set('vault', invalid);
  await v.send({ type: 'VAULT_LOCK' });
  const result = await v.send({ type: 'VAULT_RECOVER_WITH_KEY', recoveryKey, newPassword: NEW_MASTER });
  assert.equal(result.ok, false);
  assert.deepEqual(v.localStore.get('vault'), invalid);
  assert.equal(v.localStore.has('vaultNext'), false);
});
