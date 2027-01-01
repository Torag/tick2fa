import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { createBackup } from '../src/backup/backupEngine.js';
import { encodeMigrationUri } from '../src/backup/migration.js';
import { installBackupPageGlobals } from './helpers/backupTestEnv.mjs';
import { launchExtensionBrowser } from './e2e/cdpClient.mjs';

const EXT_DIR = path.resolve('.');
const PORT = Number(process.env.E2E_PORT || 9246);
const FAILURE_SHOT_DIR = path.resolve('tests/e2e-failures');

test('Full Chromium E2E: isolation guards, popup core flows, backup.html single entry point, and browser restart', async () => {
  const profileDir = fs.mkdtempSync(path.join(os.tmpdir(), 'auth-e2e-prof-'));
  const workTmp = fs.mkdtempSync(path.join(os.tmpdir(), 'auth-e2e-files-'));
  const masterPw1 = 'Café-Vault-E2E-2026!';
  const masterPw2 = 'New-Master-Vault-2026!';
  const backupPw = 'Backup-Pass-E2E-2026!';

  let browser = await launchExtensionBrowser({
    extDir: EXT_DIR,
    userDataDir: profileDir,
    port: PORT,
  });
  let page = null;
  let backupPage = null;

  try {
    page = await browser.openPage('src/popup/popup.html', 360, 560);
    await page.waitForVisible('#setupView');
    assert.match(await page.text('#masterPasswordAdvisory'), /cannot be recovered/);
    if (process.env.E2E_SNIP_SHOTS) await page.screenshot(path.join(process.env.E2E_SNIP_SHOTS, 'setup-advisory.png'));

    // 1. Setup eye toggles & validation
    await page.fill('#setupPassword', 'abc');
    await page.fill('#setupPasswordConfirm', 'def');
    await page.click('[data-toggle-pw="setupPassword"]');
    assert.equal(await page.evaluate("document.querySelector('#setupPassword').type"), 'text');
    await page.click('[data-toggle-pw="setupPassword"]');
    assert.equal(await page.evaluate("document.querySelector('#setupPassword').type"), 'password');

    await page.click('#setupForm button[type="submit"]');
    assert.match(await page.text('#setupError'), /at least 12/i);

    await page.fill('#setupPassword', masterPw1);
    await page.fill('#setupPasswordConfirm', masterPw1);
    await page.click('#setupForm button[type="submit"]');
    await page.waitForVisible('#emptyState');
    assert.match(await page.text('#emptyTitle'), /No accounts yet/);

    // Verify all import/backup/export UI controls were deleted from popup DOM
    const removedSelectorsFound = await page.evaluate(
      "(['#menuImportBtn','#emptyImportBtn','#paneScan','#paneUpload','#panePaste','#panel-backup','#uploadAnyFile','#exportEncryptedBtn','[data-option-panel=\"backup\"]'].filter(s => !!document.querySelector(s))).length"
    );
    assert.equal(removedSelectorsFound, 0, 'Popup must not contain deleted import/export controls');

    // 360px horizontal overflow check
    const overflow = await page.evaluate(
      'document.documentElement.scrollWidth <= window.innerWidth + 1'
    );
    assert.equal(overflow, true, 'Popup should fit 360px width without horizontal overflow');

    // 2. Spoofed runtime messages requesting export/backup/import are ignored with undefined
    const blockedMsgReplies = await page.evaluate(`Promise.all([
      new Promise(r => chrome.runtime.sendMessage({ type: 'VAULT_EXPORT_BACKUP' }, r)),
      new Promise(r => chrome.runtime.sendMessage({ type: 'VAULT_EXPORT_PLAINTEXT', confirmText: 'EXPORT' }, r)),
      new Promise(r => chrome.runtime.sendMessage({ type: 'IMPORT_ACCOUNTS' }, r)),
    ])`);
    assert.deepEqual(blockedMsgReplies, [null, null, null]);

    // 3. Add TOTP via Scan QR tab error check on system page + Manual Add tab (2 accounts) + Menu Add & Esc focus return
    await page.click('#emptyAddBtn');
    await page.waitForVisible('#accountForm');
    await page.click('#tabScanQr');
    await page.waitForVisible('#scanTabQrBtn');
    await page.click('#scanTabQrBtn');
    await page.waitForVisible('#sheetError');
    assert.match(await page.text('#sheetError'), /Browser system pages cannot be captured/);

    // Select QR Area, at the size the real popup widens to (about 760x600 on screen), with real QR codes
    // decoded by the bundled jsQR. The fake 1920x950 screenshot holds two synthetic QR codes:
    // "left" at 200-422 x 250-472 and "right" at 1300-1546 x 300-546 (6 px per module).
    const snipQr = JSON.parse(fs.readFileSync(path.resolve('tests/fixtures/snip-qr.json'), 'utf8')).codes;
    const SHOT_W = 1920;
    const SHOT_H = 950;
    const imagePoint = (x, y) => ({ x: x / SHOT_W, y: y / SHOT_H });
    const snipWidth = () => page.evaluate("document.querySelector('#snipCanvas').width");
    const isSnipping = () => page.evaluate("document.documentElement.classList.contains('is-snipping')");
    const fieldValue = (id) => page.evaluate(`document.querySelector('#${id}').value`);
    const setScale = (scale) => page.evaluate(`(() => { document.documentElement.dataset.scale = '${scale}'; })()`);
    const prevScale = await page.evaluate("document.documentElement.dataset.scale || '100'");
    await page.send('Emulation.setDeviceMetricsOverride', { width: 760, height: 600, deviceScaleFactor: 1, mobile: false });
    await page.evaluate(`(() => {
      const codes = ${JSON.stringify(snipQr)};
      const shot = document.createElement('canvas');
      shot.width = ${SHOT_W};
      shot.height = ${SHOT_H};
      const g = shot.getContext('2d');
      g.fillStyle = '#ffffff';
      g.fillRect(0, 0, shot.width, shot.height);
      g.fillStyle = '#000000';
      const draw = (rows, left, top, size) => rows.forEach((row, y) => {
        for (let x = 0; x < row.length; x += 1) if (row[x] === '1') g.fillRect(left + x * size, top + y * size, size, size);
      });
      draw(codes.left.rows, 200, 250, 6);
      draw(codes.right.rows, 1300, 300, 6);
      const shotUrl = shot.toDataURL('image/png');
      window.__snipReal = { query: chrome.tabs.query, capture: chrome.tabs.captureVisibleTab };
      chrome.tabs.query = async () => [{ url: 'https://example.com/enable-2fa', windowId: 1 }];
      chrome.tabs.captureVisibleTab = async () => shotUrl;
    })()`);
    const startSnip = async () => {
      await page.click('#tabScanQr');
      await page.click('#snipQrBtn');
      await page.waitForVisible('#snipCanvas');
    };
    // Fully inside the scrolling sheet body and the viewport, without the user having to scroll.
    const onScreen = (selector) => page.evaluate(`(() => {
      const n = document.querySelector('${selector}');
      const b = n.closest('.sheet-body').getBoundingClientRect();
      const r = n.getBoundingClientRect();
      const visible = r.height > 0 && r.top >= b.top - 1 && r.bottom <= b.bottom + 1 && r.bottom <= innerHeight + 1;
      return { visible, rect: [Math.round(r.top), Math.round(r.bottom)], sheet: [Math.round(b.top), Math.round(b.bottom)], viewport: innerHeight };
    })()`);

    // At every UI scale an empty box finds nothing, the message is fully on screen, and the screenshot stays.
    for (const scale of ['100', '85', '115', '125']) {
      await setScale(scale);
      await startSnip();
      assert.equal(await isSnipping(), true, 'the popup widens while selecting');
      assert.deepEqual(await page.evaluate("[document.querySelector('#snipCanvas').width, document.querySelector('#snipCanvas').height]"), [SHOT_W, SHOT_H]);
      assert.equal(await page.isVisible('#scanTabQrBtn'), false);
      assert.equal(await page.evaluate("document.querySelector('#snipScanBtn').disabled"), true, 'nothing to scan before a box is drawn');
      for (const selector of ['#snipCanvas', '#snipCancelBtn', '#snipScanBtn']) {
        const placement = await onScreen(selector);
        assert.ok(placement.visible, `at ${scale}% ${selector} must be fully visible: ${JSON.stringify(placement)}`);
      }
      await page.drag('#snipCanvas', imagePoint(600, 150), imagePoint(1100, 700));
      await page.waitForVisible('#snipError', 15_000);
      assert.match(await page.text('#snipError'), /No QR code found in the selected area/);
      assert.equal(await page.isVisible('#snipHint'), false, 'the message takes the place of the hint');
      for (const selector of ['#snipError', '#snipCanvas', '#snipCancelBtn', '#snipScanBtn']) {
        const placement = await onScreen(selector);
        assert.ok(placement.visible, `at ${scale}% after a failed scan ${selector} must be fully visible: ${JSON.stringify(placement)}`);
      }
      if (process.env.E2E_SNIP_SHOTS) await page.screenshot(path.join(process.env.E2E_SNIP_SHOTS, `snip-error-${scale}.png`));
      assert.equal(await snipWidth(), SHOT_W, 'a failed scan keeps the screenshot so the box can be redrawn');
      await page.pressKey('Escape', 'Escape', 27);
      await page.waitForVisible('#snipQrBtn');
      assert.equal(await snipWidth(), 0, 'Esc wipes the screenshot');
      assert.equal(await page.isVisible('#snipError'), false, 'Esc clears the message');
      assert.equal(await page.isVisible('#accountModal'), true, 'Esc cancels the selection, not the sheet');
    }

    // Boxing one of two real QR codes decodes only that one: the right code at 100%, the left code at 125%.
    await setScale('100');
    await startSnip();
    await page.drag('#snipCanvas', imagePoint(1270, 270), imagePoint(1576, 576));
    await page.waitForVisible('#accountForm', 15_000);
    assert.equal(await fieldValue('accIssuer'), 'Other');
    assert.equal(await fieldValue('accName'), 'dave@example.com');
    assert.equal(await fieldValue('accSecret'), 'JBSWY3DPEHPK3PXP');
    assert.equal(await fieldValue('accPeriod'), '60');
    assert.equal(await snipWidth(), 0, 'the screenshot is wiped after a successful scan');
    assert.equal(await isSnipping(), false);
    await setScale('125');
    await startSnip();
    await page.drag('#snipCanvas', imagePoint(170, 220), imagePoint(452, 502));
    await page.waitForVisible('#accountForm', 15_000);
    assert.equal(await fieldValue('accIssuer'), 'Snip');
    assert.equal(await fieldValue('accName'), 'carol@example.com');
    assert.equal(await fieldValue('accSecret'), 'GEZDGNBVGY3TQOJQ');
    assert.equal(await fieldValue('accPeriod'), '30');
    await setScale(prevScale);

    // Cancel, switching to the Manual tab and closing the sheet also wipe the screenshot.
    await startSnip();
    await page.click('#snipCancelBtn');
    await page.waitForVisible('#snipQrBtn');
    assert.equal(await snipWidth(), 0, 'Cancel wipes the screenshot');
    await page.click('#snipQrBtn');
    await page.waitForVisible('#snipCanvas');
    await page.click('#tabManualAdd');
    await page.waitForVisible('#accountForm');
    assert.equal(await snipWidth(), 0, 'switching to Manual wipes the screenshot');
    assert.equal(await isSnipping(), false);
    await startSnip();
    await page.click('#accountModal .icon-btn[data-close-modal="accountModal"]');
    await page.waitFor("document.querySelector('#accountModal').classList.contains('hidden')");
    assert.equal(await snipWidth(), 0, 'closing the sheet wipes the screenshot');
    assert.equal(await isSnipping(), false);
    await page.evaluate('(() => { const r = window.__snipReal; chrome.tabs.query = r.query; chrome.tabs.captureVisibleTab = r.capture; delete window.__snipReal; })()');
    await page.send('Emulation.setDeviceMetricsOverride', { width: 360, height: 560, deviceScaleFactor: 1, mobile: false });
    await page.click('#emptyAddBtn');
    await page.waitForVisible('#accountForm');

    await page.click('#tabManualAdd');
    await page.waitForVisible('#accIssuer');

    await page.click('#toggleSecretVisBtn');
    assert.equal(await page.evaluate("document.querySelector('#accSecret').type"), 'text');
    await page.click('#toggleSecretVisBtn');
    assert.equal(await page.evaluate("document.querySelector('#accSecret').type"), 'password');

    await page.fill('#accIssuer', 'GitHub');
    await page.fill('#accName', 'alice@example.com');
    await page.fill('#accSecret', 'INVALID1!');
    await page.click('#saveAccountBtn');
    assert.match(await page.text('#sheetError'), /valid Base32/i);

    await page.fill('#accSecret', 'jbsw y3dp ehpk 3pxp====');
    await page.click('#saveAccountBtn');
    await page.waitForVisible('#accountList .account-card');

    // Also test Overflow menu -> Add account + Esc focus restore
    await page.click('#overflowMenuBtn');
    await page.waitForVisible('#overflowMenu');
    await page.click('#menuAddBtn');
    await page.waitForVisible('#accountForm');
    await page.evaluate("document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))");
    await page.waitFor("document.querySelector('#accountModal').classList.contains('hidden')");

    await page.click('#openAddBtn');
    await page.waitForVisible('#accountForm');
    await page.fill('#accIssuer', 'Stripe With A Very Long Enterprise Issuer Name');
    await page.fill('#accName', 'ops@stripe.com');
    await page.fill('#accSecret', 'GEZDGNBVGY3TQOJQ');
    await page.click('#saveAccountBtn');
    await page.waitFor("document.querySelectorAll('#accountList .account-card').length === 2");

    // Verify Clock-Bow countdown wedge, removed Fill card button, card layout >= 55% meta width, titles, XSS safety, and overflow menu
    assert.equal(await page.evaluate("document.querySelectorAll('#accountList .account-card .ring-wedge').length"), 2);
    assert.equal(await page.evaluate("document.querySelectorAll('#accountList .account-card .mini-btn[title=\"Fill on page\"]').length"), 0);
    assert.equal(await page.evaluate("document.documentElement.scrollWidth <= 360"), true);

    const cardLayout = await page.evaluate(`(() => {
      const card = document.querySelector('#accountList .account-card:nth-child(2)');
      const issuerEl = card.querySelector('.account-issuer');
      const nameEl = card.querySelector('.account-name');
      const copyBtn = card.querySelector('.account-copy-btn');
      const moreBtn = card.querySelector('.card-more-btn');
      const metaRect = card.querySelector('.account-meta').getBoundingClientRect();
      const cardRect = card.getBoundingClientRect();
      return {
        metaPct: Math.round((metaRect.width / cardRect.width) * 100),
        issuerTitle: issuerEl.getAttribute('title'),
        nameTitle: nameEl.getAttribute('title'),
        issuerChildren: issuerEl.children.length,
        nameChildren: nameEl.children.length,
        copyAria: copyBtn.getAttribute('aria-label'),
        hasMoreBtn: !!moreBtn,
        actionTitles: Array.from(card.querySelectorAll('.mini-btn')).map((b) => b.getAttribute('title')),
      };
    })()`);
    assert.ok(cardLayout.metaPct >= 55, `Expected meta column >= 55% of card width, got ${cardLayout.metaPct}%`);
    assert.equal(cardLayout.issuerTitle, 'Stripe With A Very Long Enterprise Issuer Name');
    assert.equal(cardLayout.nameTitle, 'ops@stripe.com');
    assert.equal(cardLayout.issuerChildren, 0, 'Issuer element must not contain child elements');
    assert.equal(cardLayout.nameChildren, 0, 'Account name element must not contain child elements');
    assert.match(cardLayout.copyAria, /Stripe With A Very Long Enterprise Issuer Name/);
    assert.match(cardLayout.copyAria, /ops@stripe\.com/);
    assert.equal(cardLayout.hasMoreBtn, true);
    for (const reqTitle of ['Copy code', 'Move up', 'Move down', 'Edit', 'Delete']) {
      assert.ok(cardLayout.actionTitles.includes(reqTitle), `Missing action button title: ${reqTitle}`);
    }

    // Overflow menu keyboard open + Esc closes and returns focus to "..." button
    await page.click('#accountList .account-card:nth-child(2) .card-more-btn');
    assert.equal(await page.evaluate("document.querySelector('#accountList .account-card:nth-child(2) .card-more-btn').getAttribute('aria-expanded')"), 'true');
    assert.equal(await page.evaluate("document.querySelector('#accountList .account-card:nth-child(2) .account-actions').classList.contains('hidden')"), false);
    await page.evaluate("document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))");
    assert.equal(await page.evaluate("document.querySelector('#accountList .account-card:nth-child(2) .account-actions').classList.contains('hidden')"), true);
    assert.equal(await page.evaluate("document.activeElement === document.querySelector('#accountList .account-card:nth-child(2) .card-more-btn')"), true);

    // Check 320px and 400px viewports stay overflow-free and keep meta >= 55%
    for (const vw of [320, 400]) {
      await page.send('Emulation.setDeviceMetricsOverride', { width: vw, height: 560, deviceScaleFactor: 1, mobile: false });
      const vm = await page.evaluate(`({
        scrollW: document.documentElement.scrollWidth,
        innerW: window.innerWidth,
        metaPct: Math.round(document.querySelector('#accountList .account-card').querySelector('.account-meta').getBoundingClientRect().width / document.querySelector('#accountList .account-card').getBoundingClientRect().width * 100),
      })`);
      assert.ok(vm.scrollW <= vm.innerW + 1, `Horizontal overflow at ${vw}px: ${vm.scrollW} > ${vm.innerW}`);
      assert.ok(vm.metaPct >= 55, `Meta width too narrow at ${vw}px: ${vm.metaPct}%`);
    }
    await page.send('Emulation.setDeviceMetricsOverride', { width: 360, height: 560, deviceScaleFactor: 1, mobile: false });

    // 4. Copy code + toast + clipboard banner + Clear now.
    // The harness grants no clipboard-read, so record writes instead of reading the clipboard.
    await page.evaluate(`(() => {
      const realWrite = navigator.clipboard.writeText.bind(navigator.clipboard);
      window.clipboardWrites = [];
      window.clipboardReads = 0;
      navigator.clipboard.writeText = (v) => { window.clipboardWrites.push(v); return realWrite(v); };
      navigator.clipboard.readText = async () => { window.clipboardReads += 1; return ''; };
      return true;
    })()`);
    await page.click('#accountList .account-card .account-copy-btn');
    await page.waitFor("document.querySelector('#toastText')?.textContent === 'Copied' && !document.querySelector('#toast').classList.contains('hidden')");
    await page.waitForVisible('#clipboardBanner');
    await page.click('#clearClipboardNowBtn');
    await page.waitFor("new Promise((r) => chrome.storage.session.get('clipboardClearDeadline', (v) => r(!v.clipboardClearDeadline)))");
    const clip = await page.evaluate('({ writes: window.clipboardWrites, reads: window.clipboardReads })');
    assert.equal(clip.writes.length, 2, 'F2: copy, then one overwrite');
    assert.match(clip.writes[0], /^\d{6,8}$/);
    assert.equal(clip.writes[1], '', 'F2: Clear now overwrites the clipboard');
    assert.equal(clip.reads, 0, 'F2: the clipboard is never read');

    // 5. Search, Reorder, Edit + Reveal Secret (with re-auth), Delete
    await page.pressKey('/', 'Slash', 191);
    assert.equal(await page.evaluate("document.activeElement.id"), 'searchInput');
    await page.fill('#searchInput', 'ops ENTERPRISE');
    assert.equal(await page.evaluate("document.querySelectorAll('#accountList .account-card').length"), 1);
    assert.match(await page.text('#siteFilterLabel'), /1 of 2 accounts/);
    assert.equal(await page.isVisible('#toggleSiteFilterBtn'), false);
    await page.pressKey('ArrowDown', 'ArrowDown', 40);
    assert.match(await page.evaluate("document.activeElement.getAttribute('aria-label')"), /ops@stripe/);
    assert.equal(await page.evaluate('window.clipboardWrites.length'), 2, 'focus alone never copies');
    await page.pressKey('Escape', 'Escape', 27);
    assert.equal(await fieldValue('searchInput'), '');
    assert.equal(await page.evaluate("document.activeElement.id"), 'searchInput');
    await page.fill('#searchInput', 'GitHub ops');
    assert.equal(await page.text('#emptyTitle'), 'No matching accounts');
    await page.pressKey('ArrowUp', 'ArrowUp', 38);
    assert.equal(await page.evaluate("document.activeElement.id"), 'searchInput');
    await page.click('#clearSearchBtn');
    assert.equal(await fieldValue('searchInput'), '');
    assert.equal(await page.isVisible('#siteFilterBanner'), false);
    await page.pressKey('ArrowUp', 'ArrowUp', 38);
    assert.equal(await page.evaluate("document.activeElement === document.querySelector('#accountList li:last-child .account-copy-btn')"), true);
    assert.equal(await page.evaluate("document.querySelectorAll('#accountList .account-card').length"), 2);

    const firstBefore = await page.text('#accountList .account-card:first-child .account-issuer');
    await page.evaluate("document.querySelector('#accountList .account-card:first-child .mini-btn[title=\"Move down\"]').click()");
    await page.waitFor(`document.querySelector('#accountList .account-card:first-child .account-issuer').textContent !== ${JSON.stringify(firstBefore)}`);

    await page.evaluate("document.querySelector('#accountList .account-card:first-child .mini-btn[title=\"Edit\"]').click()");
    await page.waitForVisible('#accountForm');
    await page.click('#toggleSecretVisBtn');
    await page.waitForVisible('#reauthModal');
    await page.fill('#reauthPassword', 'wrong-pw');
    await page.click('#reauthSubmitBtn');
    await page.waitForVisible('#reauthError');
    await page.fill('#reauthPassword', masterPw1);
    await page.click('#reauthSubmitBtn');
    await page.waitFor("document.querySelector('#accSecret').type === 'text' && document.querySelector('#accSecret').value.length > 0");
    await page.fill('#accIssuer', 'StripeRenamed');
    await page.click('#saveAccountBtn');
    await page.waitFor("document.querySelector('#accountModal').classList.contains('hidden')");

    // Delete 2nd account -> 1 remains (StripeRenamed)
    await page.evaluate("document.querySelector('#accountList .account-card:last-child .mini-btn[title=\"Delete\"]').click()");
    await page.waitForVisible('#confirmModal');
    await page.click('#confirmOkBtn');
    // F14: deleting always asks for the password, even right after another check
    await page.waitForVisible('#reauthModal');
    await page.fill('#reauthPassword', masterPw1);
    await page.click('#reauthSubmitBtn');
    await page.waitFor("document.querySelectorAll('#accountList .account-card').length === 1");

    // 6. Security guards: backup.html?mode=export blocked by URL guard, and iframe blocked by frame-ancestors 'none'
    const paramPage = await browser.openPage('backup.html?mode=export', 640, 480);
    await paramPage.waitForVisible('#guardErrorCard');
    assert.match(await paramPage.text('#guardErrorText'), /Blocked/i);
    assert.equal(await paramPage.isVisible('#backupWorkspace'), false);
    assert.equal(await paramPage.isVisible('#lockedNoticeCard'), false);
    await paramPage.close();

    const frameCheck = await page.evaluate(`new Promise((resolve) => {
      const f = document.createElement('iframe');
      f.src = chrome.runtime.getURL('backup.html');
      f.onload = () => {
        try {
          resolve({ href: f.contentWindow?.location?.href || null, blocked: !f.contentDocument || f.contentDocument.body.children.length === 0 });
        } catch {
          resolve({ href: null, blocked: true });
        } finally {
          f.remove();
        }
      };
      document.body.appendChild(f);
    })`);
    assert.equal(frameCheck.blocked, true, 'backup.html in an iframe must be refused');

    // Web page reachability check: from about:blank / non-extension origin, backup.html is not web_accessible
    const webPage = await browser.attachTarget(
      await (await fetch(`http://127.0.0.1:${browser.port}/json/new?${encodeURIComponent('about:blank')}`, { method: 'PUT' })).json(),
      400,
      400
    );
    const webFetchBlocked = await webPage.evaluate(`fetch('chrome-extension://${browser.extId}/backup.html').then(() => false).catch(() => true)`);
    assert.equal(webFetchBlocked, true, 'Web origin must not be able to reach backup.html');

    await webPage.close();

    // 7. Single popup menu item "Backup & Restore" opens backup.html (exact URL) and reuses existing tab
    await page.click('#overflowMenuBtn');
    await page.waitForVisible('#overflowMenu');
    assert.match(await page.text('#menuBackupBtn'), /Backup & Restore/);
    await page.click('#menuBackupBtn');

    const expectedBackupUrl = `chrome-extension://${browser.extId}/backup.html`;
    let backupTargets = [];
    for (let i = 0; i < 30; i += 1) {
      const allTargets = await browser.listTargets();
      backupTargets = allTargets.filter((t) => t.type === 'page' && t.url === expectedBackupUrl);
      if (backupTargets.length > 0) break;
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.equal(backupTargets.length, 1, 'Clicking Backup & Restore should open exact chrome-extension://<id>/backup.html');

    // Open a second popup to confirm clicking Backup & Restore again reuses the existing tab instead of creating a duplicate
    const popup2 = await browser.openPage('src/popup/popup.html', 360, 560);
    await popup2.waitForVisible('#mainView');
    await popup2.click('#overflowMenuBtn');
    await popup2.waitForVisible('#overflowMenu');
    await popup2.click('#menuBackupBtn');
    await new Promise((r) => setTimeout(r, 350));
    const allTargetsAfterSecond = await browser.listTargets();
    const backupTabsAfterSecond = allTargetsAfterSecond.filter((t) => t.type === 'page' && t.url === expectedBackupUrl);
    assert.equal(backupTabsAfterSecond.length, 1, 'Backup & Restore must focus/reuse existing backup.html tab');
    await popup2.close().catch(() => {});

    // Re-open popup for later checks (first popup called window.close() as intended)
    page = await browser.openPage('src/popup/popup.html', 360, 560);
    await page.waitForVisible('#mainView');

    // Attach to the opened backup.html tab at wide desktop layout
    backupPage = await browser.attachTarget(backupTargets[0], 960, 760);
    await backupPage.waitForVisible('#backupWorkspace');

    // 8. On backup.html: Self-Test, Import Accounts (Google Auth migration + HOTP + .txt), Export & Plaintext, Restore 4-step + Undo, Lock wipe
    await backupPage.click('#debugModeToggle');
    await backupPage.click('#runSelfTestBtn');
    await backupPage.waitForVisible('#selfTestCard');
    const selfReport = JSON.parse(await backupPage.text('#selfTestOutput'));
    assert.equal(selfReport.passed, true);
    assert.equal(selfReport.checks.length, 7);

    // Import Accounts tab: multi-batch Google Auth migration + HOTP warning + standard otpauth:// + .txt upload
    await backupPage.click('#tabModeImport');
    await backupPage.waitForVisible('#importAccountsPane');

    let batch1Uri;
    let batch2Uri;
    let validBackupBytes;
    const cleanupGlobals = installBackupPageGlobals();
    try {
      const secBytes1 = new TextEncoder().encode('12345678901234567890');
      const secBytes2 = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
      batch1Uri = encodeMigrationUri({
        batchSize: 2,
        batchIndex: 0,
        batchId: 99,
        entries: [
          { secretBytes: secBytes1, name: 'dev@cloudflare.com', issuer: 'Cloudflare', algorithm: 2, digits: 2, type: 2 },
        ],
      });
      batch2Uri = encodeMigrationUri({
        batchSize: 2,
        batchIndex: 1,
        batchId: 99,
        entries: [
          { secretBytes: secBytes2, name: 'hotp@legacy', issuer: 'LegacyHOTP', algorithm: 1, digits: 1, type: 1, counter: 5 },
        ],
      });
      const restoreBlob = await createBackup(backupPw, [
        { issuer: 'StripeRenamed', name: 'ops@stripe.com', domain: 'stripe.com', secret: 'GEZDGNBVGY3TQOJQ', algorithm: 'SHA1', digits: 6, period: 30 },
        { issuer: 'RestoredOne', name: 'new@example.com', domain: 'restored.example', secret: 'JBSWY3DPEHPK3PXP', algorithm: 'SHA1', digits: 6, period: 30 },
      ]);
      validBackupBytes = await restoreBlob.text();
    } finally {
      cleanupGlobals();
    }

    await backupPage.fill('#pageImportUriInput', batch1Uri);
    await backupPage.click('#pageParseUriBtn');
    await backupPage.waitForVisible('#pageBatchBanner');
    assert.match(await backupPage.text('#pageBatchBannerText'), /Scanned 1 of 2/);

    await backupPage.fill('#pageImportUriInput', `${batch2Uri}\notpauth://totp/GitLab:ci@gitlab.com?secret=JBSWY3DPEHPK3PXP&issuer=GitLab`);
    await backupPage.click('#pageParseUriBtn');
    assert.match(await backupPage.text('#pageBatchBannerText'), /All 2 of 2/);
    assert.match(await backupPage.text('#pageImportPreviewList'), /HOTP/);
    await backupPage.click('#pageConfirmImportBtn');
    await backupPage.waitForVisible('#pageImportInfo');
    assert.match(await backupPage.text('#pageImportInfo'), /Imported 2 accounts/);

    const txtImportPath = path.join(workTmp, 'import.txt');
    fs.writeFileSync(txtImportPath, 'NPM,ci@npmjs.com,JBSWY3DPEHPK3PXP,SHA1,6,30\n');
    await backupPage.uploadFile('#importFileInput', txtImportPath);
    await backupPage.waitForVisible('#pageImportPreviewSection');
    await backupPage.click('#pageConfirmImportBtn');
    await backupPage.waitFor("document.querySelector('#pageImportInfo')?.textContent.includes('Imported 1 account')");

    // Create Backup tab + Passphrase generator + Fresh Reauth Export + Advanced Plaintext Export tab
    await backupPage.click('#tabModeExport');
    await backupPage.waitForVisible('#exportBackupPane');
    assert.equal(await backupPage.isVisible('#railRestoreSteps'), false);
    await backupPage.click('#pageGenPhraseBtn');
    assert.equal((await backupPage.text('#pageGenPhraseText')).split('-').length, 10);
    await backupPage.click('[data-toggle-pw="pageExportPw"]');
    assert.equal(await backupPage.evaluate("document.querySelector('#pageExportPw').type"), 'text');
    await backupPage.click('[data-toggle-pw="pageExportPw"]');
    await backupPage.fill('#pageExportPw', backupPw);
    await backupPage.fill('#pageExportPwConfirm', backupPw);
    await backupPage.click('#pageExportBtn');
    await backupPage.waitForVisible('#reauthModal');
    await backupPage.fill('#reauthPassword', masterPw1);
    await backupPage.click('#reauthSubmitBtn');
    await backupPage.waitForVisible('#pageExportStatus');
    assert.match(await backupPage.text('#pageExportStatus'), /Downloaded authenticator-backup-/);

    // Advanced Plaintext Export tab inside backup.html only
    await backupPage.click('#tabModeAdvanced');
    await backupPage.waitForVisible('#advancedExportPane');
    assert.equal(await backupPage.isVisible('#railRestoreSteps'), false);
    await backupPage.fill('#pagePlaintextConfirm', 'WRONG');
    await backupPage.click('#pageExportOtpAuthBtn');
    assert.match(await backupPage.text('#pagePlaintextError'), /Type EXPORT/);

    await backupPage.fill('#pagePlaintextConfirm', 'EXPORT');
    await backupPage.click('#pageExportOtpAuthBtn');
    await backupPage.waitForVisible('#reauthModal');
    await backupPage.fill('#reauthPassword', masterPw1);
    await backupPage.click('#reauthSubmitBtn');
    await backupPage.waitForVisible('#pageOtpAuthBox');
    assert.match(await backupPage.evaluate("document.querySelector('#pageOtpAuthText').value"), /otpauth:\/\/totp\//);

    // Restore Backup tab: invalid file + downgraded KDF + valid .authbackup + wrong pw + Test without importing + Merge + Undo
    const badFilePath = path.join(workTmp, 'not-backup.txt');
    fs.writeFileSync(badFilePath, 'not a json backup');
    const downgradedEnv = JSON.parse(validBackupBytes);
    downgradedEnv.kdf.iter = 1000;
    const downgradedPath = path.join(workTmp, 'downgraded.authbackup');
    fs.writeFileSync(downgradedPath, JSON.stringify(downgradedEnv));
    const validBackupPath = path.join(workTmp, 'sample.authbackup');
    fs.writeFileSync(validBackupPath, validBackupBytes);

    await backupPage.click('#tabModeRestore');
    await backupPage.waitForVisible('#step1Pane');
    assert.equal(await backupPage.isVisible('#railRestoreSteps'), true);
    assert.equal(await backupPage.evaluate("document.querySelector('#railStep1').classList.contains('active')"), true);

    // Tab switch cleared plaintext export textarea automatically
    assert.equal(await backupPage.evaluate("document.querySelector('#pageOtpAuthText').value"), '');

    await backupPage.uploadFile('#pageRestoreFile', badFilePath);
    await backupPage.waitForVisible('#wizardAlert');
    assert.match(await backupPage.text('#wizardAlert'), /not a backup file/i);

    await backupPage.uploadFile('#pageRestoreFile', downgradedPath);
    await backupPage.waitForVisible('#wizardAlert');
    assert.match(await backupPage.text('#wizardAlert'), /minimum floor/i);

    await backupPage.uploadFile('#pageRestoreFile', validBackupPath);
    await backupPage.waitForVisible('#step1NextBtn');
    assert.match(await backupPage.text('#recFileMeta'), /PBKDF2 600,000/);
    await backupPage.click('#step1NextBtn');
    await backupPage.waitForVisible('#step2Pane');

    await backupPage.fill('#pageRestorePw', 'wrong-backup-pass');
    await backupPage.click('#step2UnlockBtn');
    await backupPage.waitForVisible('#wizardAlert');
    assert.match(await backupPage.text('#wizardAlert'), /Wrong password or damaged file/);

    await backupPage.fill('#pageRestorePw', backupPw);
    await backupPage.click('#step2TestBtn');
    await backupPage.waitForVisible('#wizardInfo');
    assert.match(await backupPage.text('#wizardInfo'), /Backup is valid, 2 accounts verified/);

    await backupPage.fill('#pageRestorePw', backupPw);
    await backupPage.click('#step2UnlockBtn');
    await backupPage.waitForVisible('#step3Pane');
    assert.match(await backupPage.text('#pagePreviewList'), /RestoredOne/);
    await backupPage.click('#step3CommitBtn');
    await backupPage.waitForVisible('#step4Pane');
    assert.match(await backupPage.text('#step4Summary'), /Restored/);

    await backupPage.click('#step4UndoBtn');
    await backupPage.waitFor("document.querySelector('#step4Heading').textContent.includes('Previous vault restored')");

    // Lock from backup.html -> wipes workspace and shows unlock gate!
    await backupPage.click('#pageLockNowBtn');
    await backupPage.waitForVisible('#lockedNoticeCard');
    assert.equal(await backupPage.isVisible('#backupWorkspace'), false);

    // F10: slow decryption that ends after a lock must not show secrets
    const lockPage = await browser.openPage('backup.html', 960, 760);
    const unlockLockPage = async () => {
      await lockPage.waitForVisible('#lockedNoticeCard');
      await lockPage.fill('#pageUnlockPassword', masterPw1);
      await lockPage.click('#pageUnlockBtn');
      await lockPage.waitForVisible('#backupWorkspace');
    };
    await unlockLockPage();
    await lockPage.evaluate(`['deriveKey', 'deriveBits'].forEach((k) => {
      const real = SubtleCrypto.prototype[k];
      SubtleCrypto.prototype[k] = async function (...args) {
        await new Promise((r) => setTimeout(r, 900));
        return real.apply(this, args);
      };
    })`);
    await lockPage.click('#tabModeAdvanced');
    await lockPage.fill('#pagePlaintextConfirm', 'EXPORT');
    await lockPage.click('#pageExportOtpAuthBtn');
    await lockPage.waitForVisible('#reauthModal');
    await lockPage.fill('#reauthPassword', masterPw1);
    await lockPage.click('#reauthSubmitBtn');
    await lockPage.waitFor("document.querySelector('#reauthModal').classList.contains('hidden')");
    await lockPage.click('#pageLockNowBtn');
    await lockPage.waitForVisible('#lockedNoticeCard');
    await new Promise((r) => setTimeout(r, 2500));
    assert.equal(await lockPage.evaluate("document.querySelector('#pageOtpAuthText').value"), '', 'F10: plaintext export after lock');
    await unlockLockPage();
    await lockPage.click('#tabModeRestore');
    await lockPage.uploadFile('#pageRestoreFile', validBackupPath);
    await lockPage.waitForVisible('#step1NextBtn');
    await lockPage.click('#step1NextBtn');
    await lockPage.waitForVisible('#step2Pane');
    await lockPage.fill('#pageRestorePw', backupPw);
    await lockPage.click('#step2UnlockBtn');
    await lockPage.click('#pageLockNowBtn');
    await lockPage.waitForVisible('#lockedNoticeCard');
    await new Promise((r) => setTimeout(r, 2500));
    assert.equal(await lockPage.evaluate("document.querySelector('#pagePreviewList').textContent"), '', 'F10: restore preview after lock');
    await lockPage.close();
    await backupPage.waitForVisible('#lockedNoticeCard');

    // Unlock again from backup.html
    await backupPage.fill('#pageUnlockPassword', masterPw1);
    await backupPage.click('#pageUnlockBtn');
    await backupPage.waitForVisible('#backupWorkspace');

    // 9. Popup Settings: Clock delta, Translate, Security + Change Master Password -> lock & restart check
    // Ensure popup refreshes unlocked state
    await page.close();
    page = await browser.openPage('src/popup/popup.html', 360, 560);
    await page.waitForVisible('#mainView');
    assert.equal(await page.evaluate("document.querySelectorAll('#accountList .account-card').length"), 4);

    // First click on light system immediately flips to dark without needing 2 clicks, second flips to light
    const firstExpected = await page.evaluate(
      "window.matchMedia('(prefers-color-scheme: dark)').matches ? 'light' : 'dark'"
    );
    await page.click('#themeToggleBtn');
    assert.equal(await page.evaluate('document.documentElement.dataset.theme'), firstExpected);
    await page.waitFor("document.documentElement.classList.contains('theme-switching') === false");
    await page.click('#themeToggleBtn');
    assert.equal(
      await page.evaluate('document.documentElement.dataset.theme'),
      firstExpected === 'dark' ? 'light' : 'dark'
    );

    await page.click('#overflowMenuBtn');
    await page.waitForVisible('#overflowMenu');
    await page.click('#settingsBtn');
    await page.waitForVisible('#settingsModal');

    for (const panel of ['advisor', 'permissions', 'clock', 'preferences', 'feedback', 'translate', 'source', 'about', 'security']) {
      await page.click(`[data-option-panel="${panel}"]`);
      await page.waitForVisible(`#panel-${panel}`);
      if (panel === 'permissions') {
        const permText = await page.text('#permissionsList');
        for (const p of ['storage', 'activeTab', 'clipboardWrite', 'alarms']) assert.match(permText, new RegExp(p));
        assert.doesNotMatch(permText, /scripting|contextMenus/);
      }
      if (panel === 'preferences') {
        await page.selectOption('#scaleSelect', '115');
        assert.equal(await page.evaluate('document.documentElement.dataset.scale'), '115');
        await page.selectOption('#scaleSelect', '100');
        assert.equal(await page.evaluate('Boolean(document.querySelector("#autoFillOnClickCheckbox, #contextMenuCheckbox, #accDomain"))'), false, 'autofill, menu and website controls are gone');
      }
      if (panel === 'about') {
        assert.equal(await page.text('#aboutName'), 'Tick2FA');
        assert.equal(await page.text('#aboutAuthor'), 'Minhaj Ul Karim Torag');
      }
      if (panel === 'clock') {
        await page.click('[data-clock-delta="5"]');
        await page.waitForVisible('#reauthModal');
        await page.fill('#reauthPassword', masterPw1);
        await page.click('#reauthSubmitBtn');
        await page.waitFor("document.querySelector('#clockOffsetLabel')?.textContent === '+5s'");
        assert.match(await page.text('#clockOffsetLabel'), /\+5s/);
        await page.click('#clockResetBtn');
        await page.waitForVisible('#reauthModal');
        await page.fill('#reauthPassword', masterPw1);
        await page.click('#reauthSubmitBtn');
        await page.waitFor("document.querySelector('#clockOffsetLabel')?.textContent === '+0s'");
        assert.match(await page.text('#clockOffsetLabel'), /\+0s/);
      }
      if (panel === 'translate') {
        await page.selectOption('#languageSelect', 'es');
        assert.match(await page.text('.brand-title'), /Autenticador/);
        await page.selectOption('#languageSelect', 'en');
      }
      if (panel === 'security') {
        await page.selectOption('#autoLockSelect', '15');
        await page.selectOption('#clipboardClearSelect', '60');
        await page.click('#panel-security details.advanced-details:not(#pinSetupDetails) summary');
        // Leaving the panel clears what was typed or generated in it.
        await page.click('#changeGenPassphraseBtn');
        assert.equal(await page.text('[data-passphrase-for="newMasterPw"] strong'), await fieldValue('newMasterPw'));
        await page.click('#optionsBackBtn');
        assert.equal(await fieldValue('newMasterPw'), '');
        assert.equal(await page.text('[data-passphrase-for="newMasterPw"] strong'), '');
        await page.click('[data-option-panel="security"]');
        await page.fill('#newMasterPw', masterPw2);
        await page.fill('#newMasterPwConfirm', masterPw2);
        // A hint that repeats the password is refused without discarding the password.
        await page.fill('#newMasterHint', 'new master vault 2026');
        await page.click('#changePasswordForm button[type="submit"]');
        await page.waitForVisible('#changePasswordError');
        assert.match(await page.text('#changePasswordError'), /gives away too much/);
        assert.equal(await page.isVisible('#reauthModal'), false);
        assert.equal(await fieldValue('newMasterPw'), masterPw2);
        await page.fill('#newMasterHint', 'Red notebook');
        await page.click('#changePasswordForm button[type="submit"]');
        await page.waitForVisible('#reauthModal');
        await page.fill('#reauthPassword', masterPw1);
        await page.click('#reauthSubmitBtn');
        await page.waitForVisible('#lockView');
        await page.click('#showHintBtn');
        assert.equal(await page.text('#lockHintBox'), 'Hint: Red notebook', 'the lock screen shows the new hint at once');
        // backupPage reacts via chrome.storage.onChanged when sessionKeyJwk is cleared!
        await backupPage.waitForVisible('#lockedNoticeCard');
        break;
      }
      await page.click('#optionsBackBtn');
    }

    // Old password rejected, new password unlocks
    await page.fill('#unlockPassword', masterPw1);
    await page.click('#unlockSubmitBtn');
    await page.waitForVisible('#unlockError');
    await page.fill('#unlockPassword', masterPw2);
    await page.click('#unlockSubmitBtn');
    await page.waitForVisible('#mainView');

    // PIN unlock: turning it on needs the master password; easy PINs are refused.
    await page.click('#overflowMenuBtn');
    await page.waitForVisible('#overflowMenu');
    await page.click('#settingsBtn');
    await page.waitForVisible('#settingsModal');
    await page.click('[data-option-panel="security"]');
    await page.waitForVisible('#panel-security');
    // At 125% the popup is shorter than this page, and Back and Close must stay on screen.
    const titleBarReachable = await page.evaluate(`(async () => {
      const root = document.documentElement;
      const scale = root.dataset.scale;
      root.dataset.scale = '125';
      const sheet = document.querySelector('#settingsModal .sheet-panel');
      await Promise.all(sheet.getAnimations().map((a) => a.finished));
      const reachable = ['#optionsBackBtn', '#settingsModal .icon-btn[data-close-modal]'].map((selector) => {
        const button = document.querySelector(selector);
        const box = button.getBoundingClientRect();
        return button.contains(document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2));
      });
      if (scale) root.dataset.scale = scale;
      else delete root.dataset.scale;
      return reachable;
    })()`);
    assert.deepEqual(titleBarReachable, [true, true]);
    assert.match(await page.text('#pinStatusText'), /^Off/);
    assert.equal(await page.isVisible('#removePinBtn'), false);
    await page.click('#pinSetupSummary');
    await page.waitForVisible('#newPin');
    assert.match(await page.text('#pinSetupForm'), /does not replace your master password/);
    if (process.env.E2E_SNIP_SHOTS) await page.screenshot(path.join(process.env.E2E_SNIP_SHOTS, 'pin-settings.png'));
    await page.fill('#newPin', '12345');
    await page.fill('#newPinConfirm', '12345');
    await page.click('#pinSetupForm button[type="submit"]');
    await page.waitForVisible('#pinSetupError');
    assert.match(await page.text('#pinSetupError'), /too easy/);
    await page.fill('#newPin', '48273');
    await page.fill('#newPinConfirm', '48273');
    await page.click('#pinSetupForm button[type="submit"]');
    await page.waitForVisible('#reauthModal');
    await page.fill('#reauthPassword', masterPw2);
    await page.click('#reauthSubmitBtn');
    await page.waitFor("document.querySelector('#pinStatusText').textContent.startsWith('On.')");
    assert.equal(await page.isVisible('#removePinBtn'), true);

    // Locked: the PIN form shows; a wrong PIN counts down; the right one opens the vault.
    await page.click('#settingsLockNowBtn');
    await page.waitForVisible('#pinLockForm');
    assert.equal(await page.isVisible('#lockForm'), false);
    await page.fill('#unlockPin', '90817');
    await page.click('#pinUnlockSubmitBtn');
    await page.waitForVisible('#pinUnlockError');
    assert.match(await page.text('#pinUnlockError'), /4 tries left/);
    if (process.env.E2E_SNIP_SHOTS) await page.screenshot(path.join(process.env.E2E_SNIP_SHOTS, 'pin-lock.png'));
    await page.fill('#unlockPin', '48273');
    await page.click('#pinUnlockSubmitBtn');
    await page.waitForVisible('#mainView');
    assert.equal(await page.evaluate("document.querySelectorAll('#accountList .account-card').length"), 4);

    // Disabling & re-enabling code masking uses PIN when PIN is active
    await page.click('#maskToggleBtn');
    await page.waitForVisible('#reauthPin');
    assert.equal(await page.isVisible('#reauthPassword'), false);
    assert.match(await page.text('#reauthMessage'), /Enter your PIN to disable code masking/);
    await page.fill('#reauthPin', '48273');
    await page.click('#reauthSubmitBtn');
    await page.waitFor("document.querySelector('#reauthModal').classList.contains('hidden')");
    await page.waitFor("/^\\d{3}\\s\\d{3}$/.test(document.querySelector('#accountList .account-card .account-code')?.textContent?.trim() || '')");

    await page.click('#maskToggleBtn');
    await page.waitForVisible('#reauthPin');
    await page.fill('#reauthPin', '48273');
    await page.click('#reauthSubmitBtn');
    await page.waitFor("document.querySelector('#reauthModal').classList.contains('hidden')");
    await page.waitFor("(document.querySelector('#accountList .account-card .account-code')?.textContent || '').includes('•')");

    // Replacing a secret key destroys the old one, so the PIN is not offered.
    await page.evaluate("document.querySelector('#accountList .account-card:first-child .mini-btn[title=\"Edit\"]').click()");
    await page.waitForVisible('#accountForm');
    await page.fill('#accSecret', 'GEZDGNBVGY3TQOJQ');
    await page.click('#saveAccountBtn');
    await page.waitForVisible('#reauthPassword');
    assert.equal(await page.isVisible('#reauthPin'), false);
    assert.equal(await page.isVisible('#reauthUsePinBtn'), false);
    await page.click('#reauthCancelBtn');
    await page.click('#accountModal .icon-btn[data-close-modal="accountModal"]');
    await page.waitFor("document.querySelector('#accountModal').classList.contains('hidden')");

    // The master password stays one click away on the lock screen.
    await page.fill('#searchInput', 'no such account');
    await page.click('#overflowMenuBtn');
    await page.waitForVisible('#overflowMenu');
    await page.click('#lockBtn');
    await page.waitForVisible('#pinLockForm');
    assert.equal(await fieldValue('searchInput'), '');
    assert.equal(await page.text('#siteFilterLabel'), '');
    await page.click('#useMasterPasswordBtn');
    await page.waitForVisible('#lockForm');
    assert.equal(await page.isVisible('#pinLockForm'), false);
    assert.equal(await page.isVisible('#usePinBtn'), true);
    await page.fill('#unlockPassword', masterPw2);
    await page.click('#unlockSubmitBtn');
    await page.waitForVisible('#mainView');
    assert.equal(await page.evaluate("document.querySelectorAll('#accountList .account-card').length"), 4);

    // Verify chrome.storage.local contains ONLY encrypted vault & zero plaintext secrets
    const localDump = await backupPage.evaluate(
      'new Promise(r => chrome.storage.local.get(null, r))'
    );
    assert.equal(localDump.vault.version, 2);
    assert.equal(localDump.vault.cipher.name, 'AES-GCM');
    assert.equal(localDump.vault.kdf.iterations, 600_000);
    assert.equal(JSON.stringify(localDump).includes('JBSWY3DPEHPK3PXP'), false);
    assert.equal(localDump.pinRecord.cipher.name, 'AES-GCM', 'the PIN record is encrypted under the vault key');
    assert.doesNotMatch(JSON.stringify(localDump), /"kty"|48273|authenticator-pin-unlock/, 'no key, PIN or PIN envelope on disk');

    // Zero console errors, uncaught exceptions, or external network requests
    assert.deepEqual(page.pageExceptions, [], `Popup exceptions: ${page.pageExceptions.join('; ')}`);
    assert.deepEqual(backupPage.pageExceptions, [], `Backup exceptions: ${backupPage.pageExceptions.join('; ')}`);
    assert.deepEqual(page.consoleErrors, [], `Popup console errors: ${page.consoleErrors.join('; ')}`);
    assert.deepEqual(backupPage.consoleErrors, [], `Backup console errors: ${backupPage.consoleErrors.join('; ')}`);
    assert.deepEqual(page.externalRequests, []);
    assert.deepEqual(backupPage.externalRequests, []);

    // 10. Full browser restart -> session cleared, must unlock with masterPw2 once, 4 accounts intact!
    await page.close();
    await backupPage.close();
    await browser.close();

    browser = await launchExtensionBrowser({
      extDir: EXT_DIR,
      userDataDir: profileDir,
      port: PORT + 1,
    });
    page = await browser.openPage('src/popup/popup.html', 360, 560);
    await page.waitForVisible('#lockView');
    // After a browser restart the PIN cannot unlock: the master password is needed once.
    assert.equal(await page.isVisible('#pinLockForm'), false);
    assert.equal(await page.isVisible('#usePinBtn'), false);
    assert.match(await page.text('#lockSubtitle'), /master password once/);
    await page.fill('#unlockPassword', masterPw2);
    await page.click('#unlockSubmitBtn');
    await page.waitForVisible('#mainView');
    assert.equal(await page.evaluate("document.querySelectorAll('#accountList .account-card').length"), 4);
    // After that the same PIN works again.
    await page.click('#overflowMenuBtn');
    await page.waitForVisible('#overflowMenu');
    await page.click('#lockBtn');
    await page.waitForVisible('#pinLockForm');
    await page.fill('#unlockPin', '48273');
    await page.click('#pinUnlockSubmitBtn');
    await page.waitForVisible('#mainView');

    // Disabling & re-enabling code masking uses PIN when PIN is active
    await page.click('#maskToggleBtn');
    await page.waitForVisible('#reauthPin');
    assert.equal(await page.isVisible('#reauthPassword'), false);
    assert.match(await page.text('#reauthMessage'), /Enter your PIN to disable code masking/);
    await page.fill('#reauthPin', '48273');
    await page.click('#reauthSubmitBtn');
    await page.waitFor("document.querySelector('#reauthModal').classList.contains('hidden')");
    await page.waitFor("/^\\d{3}\\s\\d{3}$/.test(document.querySelector('#accountList .account-card .account-code')?.textContent?.trim() || '')");

    await page.click('#maskToggleBtn');
    await page.waitForVisible('#reauthPin');
    await page.fill('#reauthPin', '48273');
    await page.click('#reauthSubmitBtn');
    await page.waitFor("document.querySelector('#reauthModal').classList.contains('hidden')");
    await page.waitFor("(document.querySelector('#accountList .account-card .account-code')?.textContent || '').includes('•')");

    // 5 wrong PINs require the master password, which re-arms the PIN.
    await page.click('#overflowMenuBtn');
    await page.waitForVisible('#overflowMenu');
    await page.click('#lockBtn');
    await page.waitForVisible('#pinLockForm');
    for (let i = 0; i < 5; i += 1) {
      await page.fill('#unlockPin', `9${i}817`);
      await page.click('#pinUnlockSubmitBtn');
      if (i < 4) {
        await page.waitForVisible('#pinUnlockError');
      } else {
        await page.waitForVisible('#lockForm');
      }
    }
    assert.match(await page.text('#unlockError'), /Too many wrong PINs/);
    await page.fill('#unlockPassword', masterPw2);
    await page.click('#unlockSubmitBtn');
    await page.waitForVisible('#mainView');

    // F-02: the Backup tab opens and clears the clipboard while a clear reminder is pending.
    await page.evaluate("new Promise((r) => chrome.runtime.sendMessage({ type: 'SET_CLIPBOARD_DEADLINE', deadline: Date.now() - 1000 }, r))");
    backupPage = await browser.openPage('backup.html', 1000, 800);
    await backupPage.waitForVisible('#backupWorkspace');
    await backupPage.waitFor("new Promise((r) => chrome.storage.session.get('clipboardClearDeadline', (v) => r(!v.clipboardClearDeadline)))");
    assert.equal(await backupPage.isVisible('#wizardAlert'), false, 'F-02: no error on the Backup tab');
    assert.deepEqual(backupPage.pageExceptions, []);
    await backupPage.close();
    backupPage = null;

    // F-08: resetting a locked vault needs RESET typed.
    await page.click('#overflowMenuBtn');
    await page.waitForVisible('#overflowMenu');
    await page.click('#lockBtn');
    await page.waitForVisible('#lockView');
    // The master password unlocked once since the restart, so the PIN works again.
    await page.waitForVisible('#pinLockForm');

    // Quick Access banner -> Recovery Key + Password Hint + Recover forgotten master password
    await page.fill('#unlockPin', '48273');
    await page.click('#pinUnlockSubmitBtn');
    await page.waitForVisible('#mainView');
    await page.waitForVisible('#quickRecoveryBtn');
    await page.click('#quickRecoveryBtn');
    await page.waitForVisible('#reauthModal');
    await page.fill('#reauthPassword', masterPw2);
    await page.click('#reauthSubmitBtn');
    await page.waitForVisible('#recoveryKeyModal');
    const firstKey = (await page.text('#recoveryKeyDisplay')).trim();
    assert.match(firstKey, /^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}(?:-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{4}){5}$/);
    // Chrome closes the popup when another window is used, for example a password manager.
    await page.close();
    page = await browser.openPage('src/popup/popup.html', 360, 560);
    await page.waitForVisible('#quickRecoveryBtn');
    assert.equal(await page.text('#quickRecoveryBtn'), 'Finish Recovery Key');
    await page.click('#quickRecoveryBtn');
    await page.waitForVisible('#recoveryConfirmInput');
    assert.match(await page.text('#recoveryStatusText'), /^Not finished/);
    await page.fill('#recoveryConfirmInput', 'AAAA-BBBB-CCCC-DDDD-EEEE-FFFF');
    await page.click('#recoveryConfirmBtn');
    await page.waitForVisible('#recoveryConfirmError');
    await page.fill('#recoveryConfirmInput', firstKey);
    await page.click('#recoveryConfirmBtn');
    await page.waitFor("document.querySelector('#recoveryStatusText').textContent.startsWith('On.')");
    assert.equal(await page.isVisible('#recoveryConfirmForm'), false);

    // Replacing it: a click beside the dialog does not close it, and copying starts the clipboard timer.
    await page.click('#setupRecoveryKeyBtn');
    await page.waitForVisible('#reauthModal');
    await page.fill('#reauthPassword', masterPw2);
    await page.click('#reauthSubmitBtn');
    await page.waitForVisible('#recoveryKeyModal');
    const recoveryKey = (await page.text('#recoveryKeyDisplay')).trim();
    assert.notEqual(recoveryKey, firstKey);
    await page.evaluate("document.querySelector('#recoveryKeyModal .modal-backdrop').click()");
    assert.equal(await page.isVisible('#recoveryKeyModal'), true);
    await page.click('#copyRecoveryKeyBtn');
    await page.waitFor("new Promise((r) => chrome.storage.session.get('clipboardClearDeadline', (v) => r(v.clipboardClearDeadline > Date.now())))");
    await page.click('#recoveryKeyDoneBtn');
    await page.waitFor("document.querySelector('#recoveryKeyModal').classList.contains('hidden')");
    assert.match(await page.text('#recoveryStatusText'), /^On\./);
    assert.equal(await page.text('#recoveryKeyDisplay'), '');

    // A new hint is compared with the master password, so the PIN is not offered.
    await page.fill('#settingsHintInput', 'Blue bike 2026');
    await page.click('#saveHintBtn');
    await page.waitForVisible('#reauthPassword');
    assert.equal(await page.isVisible('#reauthUsePinBtn'), false);
    await page.fill('#reauthPassword', masterPw2);
    await page.click('#reauthSubmitBtn');
    await page.waitFor("document.querySelector('#toastText')?.textContent.includes('Password hint saved')");
    await page.click('#settingsModal .icon-btn[data-close-modal="settingsModal"]');
    await page.waitFor("document.querySelector('#settingsModal').classList.contains('hidden')");

    await page.click('#overflowMenuBtn');
    await page.waitForVisible('#overflowMenu');
    await page.click('#lockBtn');
    await page.waitForVisible('#pinLockForm');
    await page.click('#useMasterPasswordBtn');
    await page.waitForVisible('#showHintBtn');
    await page.click('#showHintBtn');
    await page.waitForVisible('#lockHintBox');
    assert.equal(await page.text('#lockHintBox'), 'Hint: Blue bike 2026');

    await page.click('#openRecoveryBtn');
    await page.waitForVisible('#recoveryForm');
    assert.equal(await fieldValue('recoveryNewHint'), '', 'the hint for the forgotten password is not carried over');
    await page.click('#recoveryGenPassphraseBtn');
    const genPhrase = await fieldValue('recoveryNewPw');
    assert.equal(genPhrase.split('-').length, 8);
    assert.equal(await page.text('[data-passphrase-for="recoveryNewPw"] strong'), genPhrase, 'the whole phrase is shown');
    // The replaced key no longer works, and trying it does not lose the new password.
    await page.fill('#recoveryKeyInput', firstKey);
    await page.click('#recoverySubmitBtn');
    await page.waitForVisible('#recoveryError');
    assert.match(await page.text('#recoveryError'), /Incorrect recovery key/);
    assert.equal(await fieldValue('recoveryNewPw'), genPhrase);
    await page.fill('#recoveryKeyInput', recoveryKey);
    await page.click('#recoverySubmitBtn');
    await page.waitForVisible('#mainView');
    assert.equal(await page.evaluate("document.querySelectorAll('#accountList .account-card').length"), 4);
    assert.deepEqual(await page.evaluate("['recoveryKeyInput', 'recoveryNewPw', 'recoveryNewPwConfirm'].map((id) => document.getElementById(id).value)"), ['', '', '']);
    assert.equal(await page.text('[data-passphrase-for="recoveryNewPw"] strong'), '');

    await page.click('#overflowMenuBtn');
    await page.waitForVisible('#overflowMenu');
    await page.click('#lockBtn');
    await page.waitForVisible('#lockView');
    assert.equal(await page.isVisible('#showHintBtn'), false, 'the old hint is gone');

    await page.click('#forgotResetBtn');
    await page.waitForVisible('#confirmTypedInput');
    assert.equal(await page.evaluate("document.querySelector('#confirmOkBtn').disabled"), true);
    await page.fill('#confirmTypedInput', 'reset');
    assert.equal(await page.evaluate("document.querySelector('#confirmOkBtn').disabled"), true);
    await page.fill('#confirmTypedInput', 'RESET');
    assert.equal(await page.evaluate("document.querySelector('#confirmOkBtn').disabled"), false);
    await page.click('#confirmOkBtn');
    await page.waitForVisible('#setupView');
    await page.click('#setupGenPassphraseBtn');
    const setupPhrase = await page.evaluate("document.querySelector('#setupPassword').value");
    assert.equal(setupPhrase.split('-').length, 8);
    assert.equal(await page.text('[data-passphrase-for="setupPassword"] strong'), setupPhrase);
    const afterReset = await page.evaluate('new Promise(r => chrome.storage.local.get(null, r))');
    assert.equal('vault' in afterReset, false);
    assert.equal('pinRecord' in afterReset, false, 'resetting the vault removes the PIN');
    assert.equal('recoveryRecord' in afterReset || 'recoveryPending' in afterReset, false, 'resetting the vault removes the Recovery Key');
    assert.equal(await page.evaluate("new Promise(r => chrome.storage.session.get('pinUnlock', (o) => r('pinUnlock' in o)))"), false);
  } catch (err) {
    if (page) await page.screenshot(path.join(FAILURE_SHOT_DIR, 'popup-failure.png')).catch(() => {});
    if (backupPage) await backupPage.screenshot(path.join(FAILURE_SHOT_DIR, 'backup-failure.png')).catch(() => {});
    throw err;
  } finally {
    await page?.close().catch(() => {});
    await backupPage?.close().catch(() => {});
    await browser.close().catch(() => {});
    for (const dir of [profileDir, workTmp]) {
      try {
        fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 150 });
      } catch {
        // Ignore transient Windows file lock on temp profile cleanup
      }
    }
  }
});
