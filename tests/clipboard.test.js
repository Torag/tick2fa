import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

function fakeNavigator(t, { content, refuseWrite = false }) {
  const saved = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  t.after(() => Object.defineProperty(globalThis, 'navigator', saved));
  const box = { content, reads: 0, permissionQueries: 0 };
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: {
      // Reading is allowed here on purpose: the code must still never read.
      permissions: { query: async () => { box.permissionQueries += 1; return { state: 'granted' }; } },
      clipboard: {
        readText: async () => { box.reads += 1; return box.content; },
        writeText: async (value) => {
          if (refuseWrite) throw new Error('Document is not focused.');
          box.content = value;
        },
      },
    },
  });
  return box;
}

test('F2: a copied code is erased by overwriting, without reading the clipboard first', async (t) => {
  const { eraseClipboard } = await import('../src/clipboard.js');
  const box = fakeNavigator(t, { content: '123456' });
  assert.equal(await eraseClipboard(), true);
  assert.equal(box.content, '');
  assert.equal(box.reads, 0, 'the clipboard is never read');
  assert.equal(box.permissionQueries, 0, 'clipboard-read permission is never asked about');
});

test('F2: a refused write is reported and both pages keep the reminder', async (t) => {
  const { eraseClipboard } = await import('../src/clipboard.js');
  const box = fakeNavigator(t, { content: '123456', refuseWrite: true });
  assert.equal(await eraseClipboard(), false);
  assert.equal(box.content, '123456');
  for (const file of ['src/popup/popup.js', 'src/backup/backup.js']) {
    const source = fs.readFileSync(file, 'utf8');
    assert.match(source, /if \(await eraseClipboard\(\)\) \{\n\s+await sendMsg\(\{ type: 'SET_CLIPBOARD_DEADLINE', deadline: null \}\)/);
    assert.equal(source.split('deadline: null').length, 2, 'the reminder is cleared in one place only');
  }
});

test('No source reads the clipboard or keeps a hash of copied text', () => {
  for (const file of ['src/clipboard.js', 'src/popup/popup.js', 'src/backup/backup.js', 'src/background.js']) {
    const source = fs.readFileSync(file, 'utf8');
    assert.doesNotMatch(source, /clipboard\.readText|clipboard-read|codeHash/i, file);
  }
});
