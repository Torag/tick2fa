import test from 'node:test';
import assert from 'node:assert/strict';

const nodes = {};
const node = () => ({
  value: '',
  handlers: {},
  classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
  addEventListener(type, fn) { this.handlers[type] = fn; },
  querySelector: () => null,
  setAttribute() {},
  focus() {},
});
globalThis.document = {
  getElementById: (id) => (nodes[id] ??= node()),
  querySelector: () => null,
  createElementNS: () => node(),
};
const { initReauthDialog, runWithMasterPassword } = await import('../src/popup/reauth.js');
const wait = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); });
let verifyDelay = 1;
initReauthDialog({
  openModal() {},
  closeModal() {},
  triggerShake() {},
  onLocked() {},
  sendMessage: async (msg) => {
    if (msg.type === 'VAULT_CHECK_REAUTH') return { ok: true, recentlyVerified: true };
    await wait(verifyDelay);
    return { ok: true };
  },
});
const type = (password) => {
  nodes.reauthPassword.value = password;
  return nodes.reauthForm.handlers.submit({ preventDefault() {} });
};

test('R3: a setting that is still saving does not lose the password typed for the next action', async () => {
  const setting = runWithMasterPassword({ fresh: false }, () => wait(30));
  await wait(5);
  const change = runWithMasterPassword({ fresh: true }, async (pw) => pw);
  await setting;
  await type('typed-password');
  assert.deepEqual(await change, { verified: true, result: 'typed-password' });
});

test('R3: a password typed for one request is never used for another', async () => {
  verifyDelay = 30;
  const first = runWithMasterPassword({ fresh: true }, async () => 'first ran');
  await wait(1);
  const submitted = type('typed-for-first');
  await wait(5);
  let secondRan = false;
  runWithMasterPassword({ fresh: true }, async () => { secondRan = true; });
  await submitted;
  await wait(5);
  assert.deepEqual(await first, { verified: false });
  assert.equal(secondRan, false);
});
