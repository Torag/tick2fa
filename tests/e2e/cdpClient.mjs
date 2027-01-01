import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export function findBrowserExecutable() {
  if (process.env.CHROME_PATH && fs.existsSync(process.env.CHROME_PATH)) {
    return process.env.CHROME_PATH;
  }
  const candidates = [
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    process.env.LOCALAPPDATA
      ? path.join(process.env.LOCALAPPDATA, 'Google\\Chrome\\Application\\chrome.exe')
      : '',
    // Linux and macOS. Unbranded Chromium comes first: recent Google Chrome builds ignore --load-extension.
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
    '/usr/local/share/chromium/chrome-linux/chrome',
    '/usr/bin/microsoft-edge',
    '/usr/bin/google-chrome',
    '/Applications/Chromium.app/Contents/MacOS/Chromium',
  ].filter(Boolean);

  for (const exe of candidates) {
    if (fs.existsSync(exe)) return exe;
  }
  throw new Error('No Chromium/Edge executable found. Set CHROME_PATH env var.');
}

export class CdpSession {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.nextId = 1;
    this.pending = new Map();
    this.events = [];
    this.consoleErrors = [];
    this.pageExceptions = [];
    this.externalRequests = [];

    this.ready = new Promise((resolve, reject) => {
      this.ws.addEventListener('open', () => resolve());
      this.ws.addEventListener('error', (err) => reject(err));
    });

    this.ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id) {
        const entry = this.pending.get(msg.id);
        if (entry) {
          this.pending.delete(msg.id);
          if (msg.error) entry.reject(new Error(msg.error.message || JSON.stringify(msg.error)));
          else entry.resolve(msg.result);
        }
        return;
      }
      this.events.push(msg);
      if (msg.method === 'Runtime.exceptionThrown') {
        const det = msg.params?.exceptionDetails;
        const text =
          det?.exception?.description || det?.text || 'Uncaught exception';
        this.pageExceptions.push(text);
      }
      if (msg.method === 'Runtime.consoleAPICalled' && msg.params?.type === 'error') {
        const text = (msg.params.args || []).map((a) => a.value ?? a.description ?? '').join(' ');
        this.consoleErrors.push(text);
      }
      if (msg.method === 'Network.requestWillBeSent') {
        const url = msg.params?.request?.url || '';
        if (/^https?:/i.test(url) || /^wss?:/i.test(url)) {
          this.externalRequests.push(url);
        }
      }
    });
  }

  async init() {
    await this.ready;
    await this.send('Runtime.enable');
    await this.send('Page.enable');
    await this.send('DOM.enable');
    await this.send('Network.enable');
  }

  send(method, params = {}, timeoutMs = 30_000) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      // Without this limit a stopped browser would leave the test waiting forever.
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`No answer from the browser to ${method} after ${timeoutMs} ms`));
      }, timeoutMs);
      this.pending.set(id, {
        resolve: (value) => { clearTimeout(timer); resolve(value); },
        reject: (err) => { clearTimeout(timer); reject(err); },
      });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async evaluate(expression) {
    const res = await this.send('Runtime.evaluate', {
      expression: `(async () => { return (${expression}); })()`,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res?.exceptionDetails) {
      const desc =
        res.exceptionDetails.exception?.description ||
        res.exceptionDetails.text ||
        'Evaluate failed';
      throw new Error(desc);
    }
    return res?.result?.value;
  }

  async waitFor(fnExpr, timeoutMs = 8000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const ok = await this.evaluate(fnExpr);
      if (ok) return;
      await new Promise((r) => setTimeout(r, 50));
    }
    throw new Error(`Timed out waiting for: ${fnExpr}`);
  }

  async waitForVisible(selector, timeoutMs = 8000) {
    await this.waitFor(
      `(() => { const n = document.querySelector(${JSON.stringify(selector)}); if (!n) return false; if (n.closest('details:not([open])') && !n.closest('summary')) return false; const s = getComputedStyle(n); return s.display !== 'none' && s.visibility !== 'hidden' && n.getBoundingClientRect().width > 0; })()`,
      timeoutMs
    );
  }

  async click(selector) {
    await this.waitForVisible(selector);
    await this.send('Page.bringToFront');
    const pt = await this.evaluate(`(async () => {
      const n = document.querySelector(${JSON.stringify(selector)});
      if (!n || n.disabled) return null;
      const anims = (document.getAnimations ? document.getAnimations() : []).filter((a) => {
        const target = a.effect && a.effect.target;
        const timing = a.effect && a.effect.getComputedTiming ? a.effect.getComputedTiming() : null;
        if (!target || (timing && timing.iterations === Infinity)) return false;
        return target === n || target.contains(n) || n.contains(target);
      });
      if (anims.length > 0) {
        await Promise.race([
          Promise.allSettled(anims.map((a) => a.finished)),
          new Promise((res) => setTimeout(res, 450)),
        ]);
      }
      await new Promise((res) => setTimeout(res, 25));
      n.scrollIntoView({ block: 'center', inline: 'center' });
      await new Promise((res) => requestAnimationFrame(() => requestAnimationFrame(res)));
      const r = n.getBoundingClientRect();
      return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
    })()`);
    if (!pt) throw new Error(`Element not clickable or disabled: ${selector}`);
    await this.send('Input.dispatchMouseEvent', {
      type: 'mouseMoved',
      x: pt.x,
      y: pt.y,
    });
    await this.send('Input.dispatchMouseEvent', {
      type: 'mousePressed',
      x: pt.x,
      y: pt.y,
      button: 'left',
      clickCount: 1,
    });
    await this.send('Input.dispatchMouseEvent', {
      type: 'mouseReleased',
      x: pt.x,
      y: pt.y,
      button: 'left',
      clickCount: 1,
    });
  }

  async fill(selector, value) {
    await this.waitForVisible(selector);
    await this.evaluate(`(() => {
      const n = document.querySelector(${JSON.stringify(selector)});
      n.focus();
      n.value = ${JSON.stringify(value)};
      n.dispatchEvent(new Event('input', { bubbles: true }));
      n.dispatchEvent(new Event('change', { bubbles: true }));
    })()`);
  }

  async selectOption(selector, value) {
    await this.waitForVisible(selector);
    await this.evaluate(`(() => {
      const n = document.querySelector(${JSON.stringify(selector)});
      n.value = ${JSON.stringify(value)};
      n.dispatchEvent(new Event('change', { bubbles: true }));
    })()`);
  }

  async uploadFile(selector, filePath) {
    const doc = await this.send('DOM.getDocument', { depth: -1 });
    const q = await this.send('DOM.querySelector', {
      nodeId: doc.root.nodeId,
      selector,
    });
    if (!q?.nodeId) throw new Error(`File input not found: ${selector}`);
    await this.send('DOM.setFileInputFiles', {
      nodeId: q.nodeId,
      files: [path.resolve(filePath)],
    });
  }

  async text(selector) {
    return this.evaluate(
      `document.querySelector(${JSON.stringify(selector)})?.textContent ?? ''`
    );
  }

  /**
   * Press the left mouse button at one point of an element, move in steps and release at another,
   * as a person dragging would. Points are fractions of the element's box, e.g. { x: 0.5, y: 0.5 }.
   */
  async drag(selector, from, to, steps = 8) {
    await this.waitForVisible(selector);
    await this.send('Page.bringToFront');
    const r = await this.evaluate(`(() => {
      const b = document.querySelector(${JSON.stringify(selector)}).getBoundingClientRect();
      return { left: b.left, top: b.top, width: b.width, height: b.height };
    })()`);
    const at = (p) => ({ x: r.left + p.x * r.width, y: r.top + p.y * r.height });
    const a = at(from);
    const b = at(to);
    await this.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: a.x, y: a.y });
    await this.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: a.x, y: a.y, button: 'left', buttons: 1, clickCount: 1 });
    for (let i = 1; i <= steps; i += 1) {
      const t = i / steps;
      await this.send('Input.dispatchMouseEvent', {
        type: 'mouseMoved', x: a.x + (b.x - a.x) * t, y: a.y + (b.y - a.y) * t, button: 'left', buttons: 1,
      });
    }
    await this.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: b.x, y: b.y, button: 'left', buttons: 0, clickCount: 1 });
  }

  async pressKey(key, code = key, keyCode = 0) {
    await this.send('Input.dispatchKeyEvent', { type: 'keyDown', key, code, windowsVirtualKeyCode: keyCode });
    await this.send('Input.dispatchKeyEvent', { type: 'keyUp', key, code, windowsVirtualKeyCode: keyCode });
  }

  async isVisible(selector) {
    return this.evaluate(
      `(() => { const n = document.querySelector(${JSON.stringify(selector)}); if (!n) return false; const s = getComputedStyle(n); return s.display !== 'none' && s.visibility !== 'hidden' && n.getBoundingClientRect().width > 0; })()`
    );
  }

  async screenshot(outPath) {
    const res = await this.send('Page.captureScreenshot', { format: 'png' });
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, Buffer.from(res.data, 'base64'));
  }

  async close() {
    this.ws.close();
  }
}

export async function launchExtensionBrowser({ extDir, userDataDir, port = 9245 }) {
  const exe = findBrowserExecutable();
  const absExt = path.resolve(extDir);
  const ownedTmp = !userDataDir;
  const profileDir =
    userDataDir || fs.mkdtempSync(path.join(os.tmpdir(), 'auth-vault-e2e-'));

  const proc = spawn(
    exe,
    [
      '--headless=new',
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-background-networking',
      '--window-size=900,800',
      `--user-data-dir=${profileDir}`,
      `--remote-debugging-port=${port}`,
      `--disable-extensions-except=${absExt}`,
      `--load-extension=${absExt}`,
      'about:blank',
    ],
    { stdio: 'ignore' }
  );

  let extId = null;
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/json/list`);
      const targets = await res.json();
      const sw = targets.find(
        (t) =>
          t.type === 'service_worker' &&
          t.url.endsWith('/src/background.js')
      );
      if (sw) {
        extId = new URL(sw.url).hostname;
        break;
      }
    } catch {
      // Wait for CDP server
    }
    await new Promise((r) => setTimeout(r, 150));
  }

  if (!extId) {
    proc.kill();
    throw new Error('Extension service worker did not register in Chromium.');
  }

  async function attachTarget(target, width = 760, height = 760) {
    const cdp = new CdpSession(target.webSocketDebuggerUrl);
    await cdp.init();
    // No clipboard permission is granted here: the extension must work with its manifest's
    // clipboardWrite alone, exactly as installed.
    await cdp.send('Emulation.setDeviceMetricsOverride', {
      width,
      height,
      deviceScaleFactor: 1,
      mobile: false,
    });
    return cdp;
  }

  async function listTargets() {
    const res = await fetch(`http://127.0.0.1:${port}/json/list`);
    return res.json();
  }

  async function openPage(relUrl, width = 372, height = 560) {
    const fullUrl = `chrome-extension://${extId}/${relUrl}`;
    const targetRes = await fetch(
      `http://127.0.0.1:${port}/json/new?${encodeURIComponent(fullUrl)}`,
      { method: 'PUT' }
    );
    const target = await targetRes.json();
    const page = await attachTarget(target, width, height);
    // Until the stylesheet has loaded nothing is hidden, so every view would count as visible.
    await page.waitFor("location.protocol === 'chrome-extension:' && document.readyState === 'complete'", 20_000);
    return page;
  }

  async function close() {
    proc.kill();
    await new Promise((r) => setTimeout(r, 400));
    if (ownedTmp) {
      fs.rmSync(profileDir, { recursive: true, force: true });
    }
  }

  return { extId, profileDir, port, listTargets, attachTarget, openPage, close };
}
