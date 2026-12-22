import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

import { installBackupPageGlobals } from './helpers/backupTestEnv.mjs';
installBackupPageGlobals();

import { restoreBackup } from '../src/backup/backupEngine.js';
import { decryptWithPassword } from '../src/crypto.js';

const old = JSON.parse(fs.readFileSync(new URL('./fixtures/pre-hardening.json', import.meta.url), 'utf8'));

test('A backup written by older code still opens, even with a label that is now cleaned', async () => {
  const { accounts } = await restoreBackup(JSON.stringify(old.backup), old.backupPassword);
  assert.deepEqual(accounts.map((a) => a.issuer), ['GitHub', 'Example']);
  assert.deepEqual(accounts.map((a) => a.secret), ['GEZDGNBVGY3TQOJQ', 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ']);
  // The first account was saved with a website (github.com). Websites were removed, so the
  // checksum still has to accept it and the restored account must not carry it.
  assert.ok(accounts.every((a) => !('domain' in a)));
});

test('A vault written by older code still opens with its short password', async () => {
  const { data } = await decryptWithPassword(old.vault, old.vaultPassword, { expectedKind: 'authenticator-vault' });
  assert.equal(data.accounts.length, 2);
});
