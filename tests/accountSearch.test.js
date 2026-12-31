import assert from 'node:assert/strict';
import test from 'node:test';
import { searchAccounts } from '../src/popup/accountSearch.js';

const accounts = Object.freeze([
  Object.freeze({ issuer: 'Example Mail', name: 'alice+work@example.com' }),
  Object.freeze({ issuer: 'Example Mail', name: 'bob@example.com' }),
  Object.freeze({ issuer: 'Café', name: 'alice@example.com' }),
]);

test('search combines issuer and account fragments in either order on the same card', () => {
  assert.deepEqual(searchAccounts(accounts, '  ALICE  mail  '), [accounts[0]]);
  assert.deepEqual(searchAccounts(accounts, 'Mai\tBo'), [accounts[1]]);
  assert.deepEqual(searchAccounts(accounts, 'bob café'), []);
});

test('search keeps saved order, handles whitespace and never rewrites displayed labels', () => {
  assert.deepEqual(searchAccounts(accounts, '   '), accounts);
  assert.deepEqual(searchAccounts(accounts, 'alice'), [accounts[0], accounts[2]]);
  assert.equal(searchAccounts(accounts, 'cafe\u0301')[0], accounts[2]);
  assert.deepEqual(searchAccounts(accounts, 'cafe'), []);
});

test('search treats punctuation literally and only reads the two public labels', () => {
  assert.deepEqual(searchAccounts(accounts, '+work@'), [accounts[0]]);
  assert.deepEqual(searchAccounts(accounts, '.*'), []);
  assert.deepEqual(searchAccounts([{ ...accounts[0], id: 'internal-id' }], 'internal-id'), []);
  assert.deepEqual(searchAccounts([], 'mail'), []);
});
