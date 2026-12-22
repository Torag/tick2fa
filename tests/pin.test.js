import test from 'node:test';
import assert from 'node:assert/strict';
import { decryptWithPassword } from '../src/crypto.js';
import { pinError } from '../src/passwordPolicy.js';

// PIN unlock: a 5 to 8 digit PIN reopens a vault the master password already opened in this
// browser session. Nothing a PIN alone can open is ever written to chrome.storage.local.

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

const MASTER = 'Pin-Test-Master-2026!';
const PIN = '48273';
const SAMPLE_ACC = {
  id: 'acc-1', issuer: 'Example', name: 'alice@example.com', domain: 'example.com',
  secret: 'JBSWY3DPEHPK3PXP', algorithm: 'SHA1', digits: 6, period: 30,
};

let importNonce = 0;
async function loadFreshWorker(mockChrome) {
  globalThis.chrome = mockChrome;
  importNonce += 1;
  return import(`../src/background.js?pin=${importNonce}`);
}

async function vaultWithPin() {
  const mock = createPersistentMockChrome();
  let bg = await loadFreshWorker(mock.chrome);
  const send = (m) => bg.dispatchRuntimeMessage(m, TRUSTED);
  assert.equal((await send({ type: 'VAULT_SETUP', password: MASTER })).ok, true);
  assert.equal((await send({ type: 'VAULT_ADD_ACCOUNTS', accounts: [SAMPLE_ACC] })).ok, true);
  const set = await send({ type: 'VAULT_SET_PIN', pin: PIN, password: MASTER });
  assert.equal(set.ok, true, set.error);
  assert.deepEqual(set.pin, { set: true, ready: true, attemptsLeft: 5 });
  return {
    ...mock,
    send: (m) => bg.dispatchRuntimeMessage(m, TRUSTED),
    async restartWorker() { bg = await loadFreshWorker(mock.chrome); },
  };
}

test('PIN rules: 5 to 8 digits, no repeats, patterns or counting runs', () => {
  for (const ok of ['48273', '90817', '583920', '02468', '73914026']) assert.equal(pinError(ok), null, ok);
  for (const bad of ['1234', '123456789', '12a45', ' 48273', '11111', '12121', '123123', '12345', '54321', '89012', '']) {
    assert.notEqual(pinError(bad), null, bad);
  }
  assert.notEqual(pinError(48273), null, 'a number is not a PIN string');
});

test('Setting a PIN needs the vault unlocked, a fresh master password and a valid PIN', async () => {
  const mock = createPersistentMockChrome();
  const bg = await loadFreshWorker(mock.chrome);
  const send = (m) => bg.dispatchRuntimeMessage(m, TRUSTED);
  await send({ type: 'VAULT_SETUP', password: MASTER });
  assert.equal((await send({ type: 'VAULT_SET_PIN', pin: PIN })).ok, false, 'no password');
  assert.equal((await send({ type: 'VAULT_SET_PIN', pin: PIN, password: 'wrong-master-pw' })).ok, false);
  const weak = await send({ type: 'VAULT_SET_PIN', pin: '12345', password: MASTER });
  assert.equal(weak.ok, false);
  assert.match(weak.error, /too easy/);
  assert.equal(mock.localStore.has('pinRecord'), false);
  await send({ type: 'VAULT_LOCK' });
  assert.equal((await send({ type: 'VAULT_SET_PIN', pin: PIN, password: MASTER })).locked, true);
});

test('Nothing in local storage opens with the PIN alone', async () => {
  const { localStore, sessionStore } = await vaultWithPin();
  const record = localStore.get('pinRecord');
  assert.ok(record?.ciphertext, 'pinRecord is an encrypted envelope');
  const localText = JSON.stringify([...localStore.entries()]);
  assert.doesNotMatch(localText, /pinKeyJwk|"kty"|authenticator-pin-unlock/, 'no key material or PIN envelope on disk');
  for (const [name, value] of localStore.entries()) {
    if (value && typeof value === 'object' && value.ciphertext) {
      await assert.rejects(decryptWithPassword(value, PIN), `${name} must not open with the PIN`);
    }
  }
  assert.ok(sessionStore.get('pinUnlock')?.envelope, 'the PIN envelope lives in session storage only');
});

test('PIN unlocks after a lock, but never counts as a master-password check', async () => {
  const v = await vaultWithPin();
  await v.send({ type: 'VAULT_LOCK' });
  const status = await v.send({ type: 'VAULT_STATUS' });
  assert.equal(status.locked, true);
  assert.deepEqual(status.pin, { set: true, ready: true, attemptsLeft: 5 });

  // Worker restarts (Chrome stops idle workers) keep the PIN usable.
  await v.restartWorker();
  const opened = await v.send({ type: 'VAULT_PIN_UNLOCK', pin: PIN });
  assert.equal(opened.ok, true, opened.error);
  assert.equal(opened.accounts[0].issuer, 'Example');
  assert.equal(opened.accounts[0].secret, undefined, 'PIN unlock must not return secrets');
  assert.match((await v.send({ type: 'VAULT_GET_CODES' })).codes['acc-1'].code, /^\d{6}$/);

  assert.equal((await v.send({ type: 'VAULT_CHECK_REAUTH' })).recentlyVerified, false);
  const reveal = await v.send({ type: 'VAULT_REVEAL_SECRET', accountId: 'acc-1' });
  assert.equal(reveal.ok, false, 'revealing a secret still needs the master password');
  assert.equal((await v.send({ type: 'VAULT_REVEAL_SECRET', accountId: 'acc-1', password: PIN })).ok, false, 'the PIN is not a password');
  assert.equal((await v.send({ type: 'VAULT_DELETE_ACCOUNT', accountId: 'acc-1' })).ok, false);
});

test('Five wrong PINs, even across worker restarts, require the master password', async () => {
  const v = await vaultWithPin();
  await v.send({ type: 'VAULT_LOCK' });
  for (let i = 0; i < 2; i += 1) {
    const r = await v.send({ type: 'VAULT_PIN_UNLOCK', pin: `9${i}817` });
    assert.equal(r.ok, false);
    assert.equal(r.pinAttemptsLeft, 4 - i);
  }
  await v.restartWorker();
  // Parallel guesses are serialised and each one is counted.
  const parallel = await Promise.all(['90816', '90815', 'abcde'].map((pin) => v.send({ type: 'VAULT_PIN_UNLOCK', pin })));
  assert.deepEqual(parallel.map((r) => r.ok), [false, false, false]);
  assert.equal(parallel[2].pinUnavailable, true);

  const right = await v.send({ type: 'VAULT_PIN_UNLOCK', pin: PIN });
  assert.equal(right.ok, false, 'the correct PIN is refused once the tries are used up');
  assert.equal(right.pinUnavailable, true);
  assert.equal(v.sessionStore.has('pinUnlock'), false);
  assert.deepEqual((await v.send({ type: 'VAULT_STATUS' })).pin, { set: true, ready: false, attemptsLeft: 0 });

  // The master password re-arms the PIN with fresh tries.
  assert.equal((await v.send({ type: 'VAULT_UNLOCK', password: MASTER })).ok, true);
  await v.send({ type: 'VAULT_LOCK' });
  assert.equal((await v.send({ type: 'VAULT_PIN_UNLOCK', pin: PIN })).ok, true);
});

test('A correct PIN resets the wrong-PIN count', async () => {
  const v = await vaultWithPin();
  await v.send({ type: 'VAULT_LOCK' });
  for (const pin of ['90817', '90816', '90815', '90814']) await v.send({ type: 'VAULT_PIN_UNLOCK', pin });
  assert.equal((await v.send({ type: 'VAULT_PIN_UNLOCK', pin: PIN })).ok, true);
  await v.send({ type: 'VAULT_LOCK' });
  assert.equal((await v.send({ type: 'VAULT_STATUS' })).pin.attemptsLeft, 5);
});

test('After Chrome restarts, the PIN needs one master-password unlock first', async () => {
  const v = await vaultWithPin();
  v.sessionStore.clear(); // Chrome closed: session storage is gone.
  await v.restartWorker();
  assert.deepEqual((await v.send({ type: 'VAULT_STATUS' })).pin, { set: true, ready: false, attemptsLeft: 0 });
  const r = await v.send({ type: 'VAULT_PIN_UNLOCK', pin: PIN });
  assert.equal(r.ok, false);
  assert.equal(r.pinUnavailable, true);
  assert.equal((await v.send({ type: 'VAULT_UNLOCK', password: MASTER })).ok, true);
  await v.send({ type: 'VAULT_LOCK' });
  assert.equal((await v.send({ type: 'VAULT_PIN_UNLOCK', pin: PIN })).ok, true);
});

test('Changing the master password, resetting the vault or removing the PIN forgets it', async () => {
  const a = await vaultWithPin();
  const changed = await a.send({ type: 'VAULT_CHANGE_PASSWORD', currentPassword: MASTER, newPassword: 'Pin-Test-New-Master-2027!' });
  assert.equal(changed.ok, true, changed.error);
  assert.equal(a.localStore.has('pinRecord'), false);
  assert.equal(a.sessionStore.has('pinUnlock'), false);
  assert.equal((await a.send({ type: 'VAULT_PIN_UNLOCK', pin: PIN })).ok, false);

  // "Forgot password? Reset vault" on the lock screen.
  const b = await vaultWithPin();
  await b.send({ type: 'VAULT_LOCK' });
  assert.equal((await b.send({ type: 'VAULT_RESET', confirm: true, confirmText: 'RESET' })).ok, true);
  assert.equal(b.localStore.has('pinRecord'), false);
  assert.equal(b.sessionStore.has('pinUnlock'), false);

  const c = await vaultWithPin();
  const removed = await c.send({ type: 'VAULT_REMOVE_PIN' });
  assert.deepEqual(removed.pin, { set: false, ready: false, attemptsLeft: 0 });
  await c.send({ type: 'VAULT_LOCK' });
  assert.equal((await c.send({ type: 'VAULT_PIN_UNLOCK', pin: PIN })).ok, false);
});

test('A PIN record that no longer matches the vault is dropped at the next unlock', async () => {
  const v = await vaultWithPin();
  const record = v.localStore.get('pinRecord');
  v.localStore.set('pinRecord', { ...record, ciphertext: `${record.ciphertext.slice(0, -4)}AAAA` });
  v.sessionStore.clear();
  await v.restartWorker();
  assert.equal((await v.send({ type: 'VAULT_UNLOCK', password: MASTER })).ok, true, 'the master password still unlocks');
  assert.equal(v.localStore.has('pinRecord'), false);
  assert.equal((await v.send({ type: 'VAULT_STATUS' })).pin.set, false);
});

test('After idle auto-lock, the PIN reopens the vault and it stays open', async () => {
  const v = await vaultWithPin();
  // The 5-minute default idle timeout passed with no activity.
  v.sessionStore.set('lastActivityAt', Date.now() - 6 * 60_000);
  await v.restartWorker();
  const status = await v.send({ type: 'VAULT_STATUS' });
  assert.equal(status.locked, true);
  assert.deepEqual(status.pin, { set: true, ready: true, attemptsLeft: 5 });
  const opened = await v.send({ type: 'VAULT_PIN_UNLOCK', pin: PIN });
  assert.equal(opened.ok, true, opened.error);
  const after = await v.send({ type: 'VAULT_STATUS' });
  assert.equal(after.locked, false, 'a PIN unlock restarts the idle timer');
  assert.match((await v.send({ type: 'VAULT_GET_CODES' })).codes['acc-1'].code, /^\d{6}$/);
});
