import test from 'node:test';
import assert from 'node:assert/strict';

import { CdpSession } from './e2e/cdpClient.mjs';

test('R7: a browser that stops answering fails the test instead of hanging it', async (t) => {
  const RealWebSocket = globalThis.WebSocket;
  t.after(() => { globalThis.WebSocket = RealWebSocket; });
  globalThis.WebSocket = class { addEventListener() {} send() {} };
  const session = new CdpSession('ws://127.0.0.1:1');
  const outcome = await Promise.race([
    session.send('Runtime.evaluate', {}, 50).catch((err) => err.message),
    new Promise((resolve) => { setTimeout(() => resolve('still waiting'), 500); }),
  ]);
  assert.match(outcome, /No answer from the browser/);
});
