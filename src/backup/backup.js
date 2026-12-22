/**
 * Dedicated Top-Level Backup, Export, Restore & Import Controller (backup.html).
 *
 * Security & architecture guarantees:
 * - Strictly restricted to top-level chrome-extension://<id>/backup.html (enforced
 *   via assertBackupPage() at startup and inside every sensitive backup/migration module).
 * - Background service worker handles zero export/import/backup/restore messages.
 * - Encrypted backups & plaintext otpauth:// exports decrypt the vault locally only
 *   after fresh master-password entry through requireMasterPassword/runWithMasterPassword.
 * - Auto-lock / vault-lock immediately wipes all decrypted buffers, secrets, and previews
 *   and returns to the unlock gate.
 * - Zero innerHTML anywhere; imported issuer/name labels rendered strictly via textContent.
 */

import { accountDedupeKey, accountLabelKey } from '../accountUtils.js';
import { eraseClipboard } from '../clipboard.js';
import {
  constantTimeEqual,
  decryptWithPassword,
  normalizePassword,
  sha256Hex,
} from '../crypto.js';
import {
  bindPasswordToggles,
  cancelPendingReauth,
  createModalController,
  initReauthDialog,
  resetPasswordToggle,
  runWithMasterPassword,
} from '../popup/reauth.js';
import {
  createBackup,
  generateRecoveryPassphrase,
  inspectBackupFile,
  restoreBackup,
  runBackupSelfTest,
  setBackupDebugMode,
  validateBackupPassword,
} from './backupEngine.js';
import { assertBackupPage } from './guard.js';
import {
  MAX_IMPORT_ENTRIES,
  parseMigrationUri,
  parseOtpAuthUri,
  parseTextFileImport,
  readTextImportFile,
  splitImportUriLines,
  toOtpAuthUri,
} from './migration.js';
import { decodeQrFromImage } from './qr.js';

const EXPECTED_WORKER_VERSION = 3;
const BLOB_REVOKE_DELAY_MS = 10_000;
const BRUTE_FORCE_FREE_ATTEMPTS = 3;
const BRUTE_FORCE_MAX_DELAY_MS = 60_000;

const state = {
  step: 1,
  locked: true,
  initialized: false,
  settings: { autoLockMinutes: 5, clipboardClearSeconds: 30, theme: 'system' },
  accounts: [],
  pendingFile: null,
  fileMeta: null,
  previewItems: [],
  importSession: null,
  debug: false,
  undoExpiresAt: 0,
  undoTimerId: null,
  watchdogTimerId: null,
  clipboardClearTimerId: null,
  lastActivitySentAt: 0,
  lastInteractionAt: Date.now(),
  confirmResolve: null,
  // Goes up on every lock. Slow work started before a lock must not show its result after it.
  lockEpoch: 0,
};

const el = (id) => document.getElementById(id);
const setText = (id, text) => {
  const node = el(id);
  if (node) node.textContent = text;
};

function sendMsg(msg) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(msg, (res) => {
      if (chrome.runtime.lastError) {
        return reject(new Error(chrome.runtime.lastError.message));
      }
      resolve(res);
    });
  });
}

function applyTheme(theme) {
  const root = document.documentElement;
  root.classList.add('theme-switching');
  if (theme === 'light' || theme === 'dark') {
    root.dataset.theme = theme;
    try { localStorage.setItem('auth_theme', theme); } catch {}
  } else {
    delete root.dataset.theme;
    try { localStorage.removeItem('auth_theme'); } catch {}
  }
  void root.offsetHeight;
  root.classList.remove('theme-switching');
}

function triggerShake(node) {
  node.classList.remove('shake');
  void node.offsetWidth;
  node.classList.add('shake');
}

const modalCtrl = createModalController({
  onCloseCleanup(id) {
    if (id === 'confirmModal' && state.confirmResolve) {
      state.confirmResolve(false);
      state.confirmResolve = null;
    }
    if (id === 'reauthModal') {
      cancelPendingReauth();
    }
  },
});

function openModal(id) {
  modalCtrl.openModal(id);
}

function closeModal(id) {
  modalCtrl.closeModal(id);
}

function closeAllModals() {
  for (const id of ['confirmModal', 'reauthModal']) {
    closeModal(id);
  }
}

function createFreshImportSession() {
  return {
    batchId: null,
    batchSize: 1,
    scannedBatches: new Set(),
    items: [],
    seenKeyHashes: new Set(state.accounts.map((a) => a.dedupeHash).filter(Boolean)),
    seenLabels: new Set(state.accounts.map(accountLabelKey)),
  };
}

function wipeImportMemory() {
  if (state.importSession?.items) {
    for (const item of state.importSession.items) {
      item.secret = '';
    }
  }
  state.importSession = createFreshImportSession();
  if (el('pageImportUriInput')) el('pageImportUriInput').value = '';
  if (el('pageImportPreviewList')) el('pageImportPreviewList').textContent = '';
  el('pageImportPreviewSection')?.classList.add('hidden');
  el('pageBatchBanner')?.classList.add('hidden');
  el('pageImportAlert')?.classList.add('hidden');
  el('pageImportInfo')?.classList.add('hidden');
}

function wipeCreateBackupInputs() {
  for (const id of ['pageExportPw', 'pageExportPwConfirm']) {
    const inp = el(id);
    if (inp) {
      inp.value = '';
      if (inp.type === 'text') {
        resetPasswordToggle(inp, 'password');
      }
    }
  }
  if (el('pageGenPhraseText')) el('pageGenPhraseText').textContent = '';
  el('pageGenPhraseBox')?.classList.add('hidden');
}

function wipePlaintextExportOutputs() {
  if (el('pagePlaintextConfirm')) el('pagePlaintextConfirm').value = '';
  if (el('pageOtpAuthText')) el('pageOtpAuthText').value = '';
  el('pageOtpAuthBox')?.classList.add('hidden');
  el('pagePlaintextError')?.classList.add('hidden');
}

function wipeExportMemory() {
  wipeCreateBackupInputs();
  wipePlaintextExportOutputs();
}

function wipeDecryptedMemory() {
  for (const item of state.previewItems) {
    item.secret = '';
  }
  state.previewItems = [];
  if (el('pageRestorePw')) {
    el('pageRestorePw').value = '';
    resetPasswordToggle(el('pageRestorePw'), 'password');
  }
  if (el('replaceConfirmInput')) el('replaceConfirmInput').value = '';
  if (el('pagePreviewList')) el('pagePreviewList').textContent = '';
  wipeImportMemory();
  wipeExportMemory();
}

function cancelAndResetWizard() {
  for (const item of state.previewItems) item.secret = '';
  state.previewItems = [];
  if (el('pageRestorePw')) {
    el('pageRestorePw').value = '';
    resetPasswordToggle(el('pageRestorePw'), 'password');
  }
  if (el('replaceConfirmInput')) el('replaceConfirmInput').value = '';
  if (el('pagePreviewList')) el('pagePreviewList').textContent = '';
  state.pendingFile = null;
  state.fileMeta = null;
  el('fileRecognizedCard')?.classList.add('hidden');
  el('step1NextBtn')?.classList.add('hidden');
  clearBanners();
  setStep(1);
}

function askConfirm({ title, message, okLabel = 'Confirm', danger = true }) {
  el('confirmTitle').textContent = title;
  el('confirmMessage').textContent = message;
  const okBtn = el('confirmOkBtn');
  okBtn.textContent = okLabel;
  okBtn.className = danger ? 'btn btn-danger' : 'btn btn-primary';
  openModal('confirmModal');
  return new Promise((r) => {
    state.confirmResolve = r;
  });
}

function clearBanners() {
  el('wizardAlert')?.classList.add('hidden');
  setText('wizardAlert', '');
  el('wizardInfo')?.classList.add('hidden');
  setText('wizardInfo', '');
}

function showWizardAlert(msg) {
  el('wizardInfo')?.classList.add('hidden');
  setText('wizardAlert', msg);
  el('wizardAlert')?.classList.remove('hidden');
}

function showWizardInfo(msg) {
  el('wizardAlert')?.classList.add('hidden');
  setText('wizardInfo', msg);
  el('wizardInfo')?.classList.remove('hidden');
}

function setStep(stepNum) {
  state.step = stepNum;
  setText('wizardStepLabel', `Step ${stepNum} of 4`);
  for (let i = 1; i <= 4; i += 1) {
    const pane = el(`step${i}Pane`);
    const dot = el(`wizDot${i}`);
    const railStep = el(`railStep${i}`);
    pane?.classList.toggle('hidden', i !== stepNum);
    dot?.classList.toggle('active', i === stepNum);
    dot?.classList.toggle('done', i < stepNum);
    railStep?.classList.toggle('active', i === stepNum);
    railStep?.classList.toggle('done', i < stepNum);
  }
  if (stepNum === 1) setTimeout(() => el('chooseFileBtn')?.focus(), 20);
  if (stepNum === 2) setTimeout(() => el('pageRestorePw')?.focus(), 20);
  if (stepNum === 3) setTimeout(() => el('pageSelectAll')?.focus(), 20);
  if (stepNum === 4) setTimeout(() => el('step4OpenAccountsBtn')?.focus(), 20);
}

function switchTabMode(mode) {
  const modes = {
    export: ['tabModeExport', 'exportBackupPane'],
    restore: ['tabModeRestore', 'restoreWizardPane'],
    import: ['tabModeImport', 'importAccountsPane'],
    advanced: ['tabModeAdvanced', 'advancedExportPane'],
  };
  for (const [key, [tabId, paneId]] of Object.entries(modes)) {
    const active = key === mode;
    el(tabId)?.classList.toggle('active', active);
    el(tabId)?.setAttribute('aria-selected', String(active));
    el(paneId)?.classList.toggle('hidden', !active);
  }
  el('railRestoreSteps')?.classList.toggle('hidden', mode !== 'restore');
  if (mode !== 'export') {
    wipeCreateBackupInputs();
  }
  if (mode !== 'advanced') {
    wipePlaintextExportOutputs();
  }
  if (mode !== 'import') {
    wipeImportMemory();
  }
}

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  return `${(n / 1024).toFixed(1)} KB`;
}

function startUndoCountdown(expiresAt) {
  clearInterval(state.undoTimerId);
  state.undoExpiresAt = Number(expiresAt || 0);
  const update = () => {
    const remMs = state.undoExpiresAt - Date.now();
    if (!state.undoExpiresAt || remMs <= 0) {
      clearInterval(state.undoTimerId);
      state.undoTimerId = null;
      el('step4UndoBtn')?.classList.add('hidden');
      setText('step4UndoCountdown', 'Undo window expired.');
      el('step1UndoExistingBtn')?.classList.add('hidden');
      return;
    }
    const totalSec = Math.ceil(remMs / 1000);
    const min = Math.floor(totalSec / 60);
    const sec = String(totalSec % 60).padStart(2, '0');
    el('step4UndoBtn')?.classList.remove('hidden');
    setText('step4UndoCountdown', `Safety snapshot active for ${min}:${sec} (or until vault locks).`);
  };
  update();
  state.undoTimerId = setInterval(update, 1000);
}

async function clearCopiedText() {
  // When the browser refuses, the reminder stays and the next check tries again.
  if (await eraseClipboard()) {
    await sendMsg({ type: 'SET_CLIPBOARD_DEADLINE', deadline: null }).catch(() => {});
  }
}

function showLockedView() {
  state.lockEpoch += 1;
  wipeDecryptedMemory();
  closeAllModals();
  clearInterval(state.undoTimerId);
  clearInterval(state.watchdogTimerId);
  state.watchdogTimerId = null;
  state.undoTimerId = null;
  state.locked = true;
  state.accounts = [];
  state.pendingFile = null;
  state.fileMeta = null;

  const isInit = state.initialized;
  setText('lockedHeading', isInit ? 'Unlock Vault First' : 'Vault Not Initialized');
  setText(
    'lockedDesc',
    isInit
      ? 'Your vault is locked. Enter your master password to access backup, restore, or import.'
      : 'Open the Authenticator extension popup to create your master password first.'
  );
  el('pageUnlockForm')?.classList.toggle('hidden', !isInit);
  el('pageUnlockPassword').value = '';
  resetPasswordToggle(el('pageUnlockPassword'), 'password');
  el('pageUnlockError')?.classList.add('hidden');
  el('pageLockNowBtn')?.classList.add('hidden');
  el('lockedNoticeCard')?.classList.remove('hidden');
  el('backupWorkspace')?.classList.add('hidden');
}

function reportActivity() {
  if (state.locked || !state.initialized) return;
  const now = Date.now();
  state.lastInteractionAt = now;
  if (now - state.lastActivitySentAt < 5000) return;
  state.lastActivitySentAt = now;
  sendMsg({ type: 'TOUCH_ACTIVITY' }).then((r) => {
    if (r?.locked) showLockedView();
  }).catch(() => {});
}

function startLockWatchdog() {
  clearInterval(state.watchdogTimerId);
  state.lastInteractionAt = Date.now();
  state.watchdogTimerId = setInterval(async () => {
    if (state.locked) return;
    const autoLockMin = Number(state.settings.autoLockMinutes ?? 5);
    if (autoLockMin > 0 && Date.now() - state.lastInteractionAt >= autoLockMin * 60_000) {
      await sendMsg({ type: 'VAULT_LOCK' }).catch(() => {});
      showLockedView();
      return;
    }
    try {
      const st = await sendMsg({ type: 'VAULT_STATUS' });
      if (st?.clipboardNeedsClear) {
        await clearCopiedText();
      }
      if (!st?.initialized || st?.locked) {
        showLockedView();
      }
    } catch {
      // Ignore transient poll errors
    }
  }, 5000);
}

async function refreshWorkspace() {
  assertBackupPage();
  const status = await sendMsg({ type: 'VAULT_STATUS' });
  if (status?.workerVersion !== EXPECTED_WORKER_VERSION && typeof chrome?.runtime?.reload === 'function') {
    const lastReload = Number(sessionStorage.getItem('swReloadAt') || 0);
    if (Date.now() - lastReload > 5000) {
      sessionStorage.setItem('swReloadAt', String(Date.now()));
      chrome.runtime.reload();
      return;
    }
  }

  state.initialized = Boolean(status?.initialized);
  state.settings = { ...state.settings, ...(status?.settings || {}) };
  applyTheme(state.settings.theme || 'system');

  if (status?.clipboardNeedsClear) {
    await clearCopiedText();
  }

  if (!status?.initialized || status?.locked) {
    showLockedView();
    return;
  }

  const accRes = await sendMsg({ type: 'VAULT_GET_ACCOUNTS' });
  if (!accRes?.ok) {
    showLockedView();
    return;
  }

  state.locked = false;
  state.accounts = accRes.accounts || [];
  if (!state.importSession) {
    state.importSession = createFreshImportSession();
  } else {
    state.importSession.seenKeyHashes = new Set(state.accounts.map((a) => a.dedupeHash).filter(Boolean));
    state.importSession.seenLabels = new Set(state.accounts.map(accountLabelKey));
  }

  setText('pageAccountCount', String(state.accounts.length));
  setText('exportAccountCount', String(state.accounts.length));
  setText(
    'exportLastBackup',
    status?.settings?.lastBackupAt
      ? new Date(status.settings.lastBackupAt).toLocaleString()
      : 'Never'
  );

  const snapRes = await sendMsg({ type: 'VAULT_HAS_SNAPSHOT' }).catch(() => null);
  el('step1UndoExistingBtn')?.classList.toggle('hidden', !snapRes?.hasSnapshot);
  if (snapRes?.hasSnapshot && snapRes.expiresAt) {
    state.undoExpiresAt = snapRes.expiresAt;
  }

  el('pageLockNowBtn')?.classList.remove('hidden');
  el('lockedNoticeCard')?.classList.add('hidden');
  el('backupWorkspace')?.classList.remove('hidden');
  startLockWatchdog();
}

/* ---------------- Local Restore Throttle (memory + chrome.storage.session) ---------------- */

let memoryRestoreThrottle = { failedCount: 0, lockedUntil: 0 };
let restoreInFlight = false;

function mergeRestoreThrottle(sess) {
  return {
    failedCount: Math.max(memoryRestoreThrottle.failedCount, Number(sess?.failedCount || 0)),
    lockedUntil: Math.max(memoryRestoreThrottle.lockedUntil, Number(sess?.lockedUntil || 0)),
  };
}

async function checkRestoreThrottle() {
  let sess = null;
  if (chrome.storage?.session) {
    const res = await chrome.storage.session.get('restoreThrottle');
    sess = res?.restoreThrottle;
  }
  memoryRestoreThrottle = mergeRestoreThrottle(sess);
  const remainingMs = memoryRestoreThrottle.lockedUntil - Date.now();
  if (remainingMs > 0) {
    const secs = Math.ceil(remainingMs / 1000);
    return `Too many failed restore attempts. Try again in ${secs}s.`;
  }
  return null;
}

async function recordRestoreFailure() {
  let sess = null;
  if (chrome.storage?.session) {
    const res = await chrome.storage.session.get('restoreThrottle');
    sess = res?.restoreThrottle;
  }
  const prev = mergeRestoreThrottle(sess);
  const failedCount = prev.failedCount + 1;
  let lockedUntil = prev.lockedUntil;
  if (failedCount >= BRUTE_FORCE_FREE_ATTEMPTS) {
    const delayMs = Math.min(
      BRUTE_FORCE_MAX_DELAY_MS,
      2000 * 2 ** (failedCount - BRUTE_FORCE_FREE_ATTEMPTS)
    );
    lockedUntil = Math.max(lockedUntil, Date.now() + delayMs);
  }
  memoryRestoreThrottle = { failedCount, lockedUntil };
  if (chrome.storage?.session) {
    await chrome.storage.session.set({ restoreThrottle: memoryRestoreThrottle });
  }
  if (lockedUntil > Date.now()) {
    const secs = Math.ceil((lockedUntil - Date.now()) / 1000);
    return `Too many failed restore attempts. Try again in ${secs}s.`;
  }
  return null;
}

async function clearRestoreThrottle() {
  memoryRestoreThrottle = { failedCount: 0, lockedUntil: 0 };
  await chrome.storage?.session?.remove('restoreThrottle').catch(() => {});
}

/* ---------------- Restore Wizard Logic ---------------- */

async function handleSelectedBackupFile(file) {
  if (!file) return;
  assertBackupPage();
  clearBanners();
  for (const item of state.previewItems) item.secret = '';
  state.previewItems = [];
  state.pendingFile = null;
  state.fileMeta = null;
  el('fileRecognizedCard').classList.add('hidden');
  el('step1NextBtn').classList.add('hidden');

  try {
    const meta = await inspectBackupFile(file, { debug: state.debug });
    state.pendingFile = file;
    state.fileMeta = meta;
    el('recFileName').textContent = meta.fileName;
    el('recFileMeta').textContent = `${formatBytes(meta.sizeBytes)} · ${
      meta.isLegacyFormat ? `Legacy JSON v${meta.version}` : `.authbackup v${meta.version}`
    } · PBKDF2 ${meta.kdfIterations.toLocaleString()}`;
    el('recLegacyWarn').classList.toggle('hidden', !meta.isLegacyFormat);
    el('fileRecognizedCard').classList.remove('hidden');
    el('step1NextBtn').classList.remove('hidden');
    showWizardInfo('Backup file recognized. Click Continue to enter its password.');
    setTimeout(() => el('step1NextBtn').focus(), 20);
  } catch (err) {
    showWizardAlert(err?.message || 'Could not inspect this file.');
  }
}

function currentRestoreMode() {
  return el('modeReplaceRadio').checked ? 'replace' : 'merge';
}

function syncModeRowsAndSummary() {
  const isReplace = currentRestoreMode() === 'replace';
  el('replaceDangerBox').classList.toggle('hidden', !isReplace);
  if (!isReplace) {
    el('replaceConfirmInput').value = '';
  }

  for (const item of state.previewItems) {
    if (isReplace) {
      item.statusLabel = item.inVaultConflict
        ? 'conflict'
        : item.inVaultDuplicate
          ? 'duplicate'
          : 'new';
      item.disabled = false;
    } else {
      item.statusLabel = item.inVaultDuplicate
        ? 'duplicate'
        : item.inVaultConflict
          ? 'conflict'
          : 'new';
      item.disabled = item.inVaultDuplicate;
      if (item.disabled) item.selected = false;
    }
  }
}

function updateStep3Counts() {
  const isReplace = currentRestoreMode() === 'replace';
  const selectable = state.previewItems.filter((i) => !i.disabled);
  const selected = selectable.filter((i) => i.selected);
  const dupCount = state.previewItems.filter((i) => i.inVaultDuplicate).length;

  el('pagePreviewSummary').textContent = `${selected.length} of ${selectable.length} selected`;
  const sa = el('pageSelectAll');
  sa.disabled = selectable.length === 0;
  sa.checked = selectable.length > 0 && selected.length === selectable.length;
  sa.indeterminate = selected.length > 0 && selected.length < selectable.length;

  const replaceTyped = el('replaceConfirmInput').value.trim() === 'REPLACE';
  el('step3CommitBtn').disabled =
    selected.length === 0 || (isReplace && !replaceTyped);

  if (isReplace) {
    el('step3PlanSummary').textContent = `Will replace your ${state.accounts.length} current account(s) with ${selected.length} restored account(s).`;
  } else {
    el('step3PlanSummary').textContent = `Will add ${selected.length} account${
      selected.length === 1 ? '' : 's'
    }, skip ${dupCount} duplicate${dupCount === 1 ? '' : 's'}.`;
  }
}

function renderStep3Preview() {
  syncModeRowsAndSummary();
  const list = el('pagePreviewList');
  list.textContent = '';

  state.previewItems.forEach((item, idx) => {
    const li = document.createElement('li');
    li.className = 'preview-item';

    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.id = `wiz-item-${idx}`;
    cb.checked = item.selected;
    cb.disabled = item.disabled;
    cb.addEventListener('change', () => {
      item.selected = cb.checked;
      updateStep3Counts();
    });

    const info = document.createElement('label');
    info.className = 'preview-item-info';
    info.setAttribute('for', cb.id);

    const title = document.createElement('div');
    title.className = 'preview-item-title';
    title.textContent = item.issuer;
    title.title = item.issuer;

    const sub = document.createElement('div');
    sub.className = 'preview-item-sub';
    sub.textContent = item.name;
    sub.title = item.name;

    const badge = document.createElement('span');
    if (item.statusLabel === 'duplicate') {
      badge.className = 'badge badge-muted';
      badge.textContent = currentRestoreMode() === 'replace' ? 'In current vault' : 'Already exists (skipped)';
    } else if (item.statusLabel === 'conflict') {
      badge.className = 'badge badge-warn';
      badge.textContent = 'Conflict (different secret)';
    } else {
      badge.className = 'badge badge-ok';
      badge.textContent = 'New';
    }

    info.append(title, sub, badge);
    li.append(cb, info);
    list.appendChild(li);
  });

  updateStep3Counts();
}

async function runStep2Decrypt(testOnly) {
  assertBackupPage();
  if (restoreInFlight) return;
  restoreInFlight = true;
  clearBanners();
  const pwInput = el('pageRestorePw');
  const pw = pwInput.value;
  pwInput.value = '';
  if (!state.pendingFile || !pw) {
    restoreInFlight = false;
    showWizardAlert('Enter your backup password to continue.');
    pwInput.focus();
    return;
  }

  const throttleMsg = await checkRestoreThrottle();
  if (throttleMsg) {
    restoreInFlight = false;
    showWizardAlert(throttleMsg);
    return;
  }

  const unlockBtn = el('step2UnlockBtn');
  const testBtn = el('step2TestBtn');
  unlockBtn.disabled = true;
  testBtn.disabled = true;
  unlockBtn.textContent = 'Decrypting, this can take a few seconds...';
  const epoch = state.lockEpoch;

  try {
    const seenHashes = new Set(state.accounts.map((a) => a.dedupeHash).filter(Boolean));
    const seenLabels = new Set(state.accounts.map(accountLabelKey));
    const { accounts: decrypted, report } = await restoreBackup(state.pendingFile, pw, {
      debug: state.debug,
      existingDedupeHashes: seenHashes,
    });
    await clearRestoreThrottle();

    if (testOnly) {
      for (const a of decrypted) a.secret = '';
      showWizardInfo(
        `Backup is valid, ${report.total} account${report.total === 1 ? '' : 's'} verified (${report.kdfIterations.toLocaleString()} rounds).` +
          (report.warning ? ` ${report.warning}` : '')
      );
      return;
    }

    const items = [];
    for (const acc of decrypted) {
      const h = await sha256Hex(accountDedupeKey(acc));
      const lbl = accountLabelKey(acc);
      const inVaultDuplicate = seenHashes.has(h);
      const inVaultConflict = !inVaultDuplicate && seenLabels.has(lbl);
      items.push({
        ...acc,
        inVaultDuplicate,
        inVaultConflict,
        disabled: inVaultDuplicate,
        selected: !inVaultDuplicate && !inVaultConflict,
      });
    }

    if (epoch !== state.lockEpoch) {
      for (const item of [...decrypted, ...items]) item.secret = '';
      return;
    }
    state.previewItems = items;

    el('modeMergeRadio').checked = true;
    renderStep3Preview();
    if (report.warning) {
      showWizardInfo(report.warning);
    }
    setStep(3);
  } catch (err) {
    const throttleErr = await recordRestoreFailure().catch(() => null);
    showWizardAlert(throttleErr || err?.message || 'Wrong password or damaged file.');
    pwInput.focus();
  } finally {
    restoreInFlight = false;
    unlockBtn.disabled = false;
    testBtn.disabled = false;
    unlockBtn.textContent = 'Unlock backup';
  }
}

async function performUndo() {
  assertBackupPage();
  clearBanners();
  const undo = (discardChanges) => runWithMasterPassword(
    { reason: 'Verify your master password to undo the restore.', fresh: false },
    async (pw) =>
      sendMsg({
        type: 'VAULT_UNDO_SNAPSHOT',
        discardChanges,
        ...(pw ? { password: pw } : {}),
      })
  );
  let { verified, result } = await undo(false);
  if (verified && result?.vaultChanged) {
    const discard = await askConfirm({
      title: 'Discard Later Changes?',
      message: 'You added, edited or deleted accounts after this restore. Undo will discard those changes.',
      okLabel: 'Undo and Discard',
    });
    if (!discard) return;
    ({ verified, result } = await undo(true));
  }
  if (!verified) return;
  if (!result?.ok) {
    if (result?.locked) { showLockedView(); return; }
    showWizardAlert(result?.error || 'Could not undo restore.');
    return;
  }
  clearInterval(state.undoTimerId);
  el('step4UndoBtn').classList.add('hidden');
  setText('step4UndoCountdown', 'Previous vault restored cleanly.');
  setText('step4Heading', 'Previous vault restored');
  setText('step4Summary', `Your vault has ${result.accounts?.length || 0} account(s) again.`);
  await refreshWorkspace();
  if (state.step !== 4) {
    showWizardInfo('Previous vault restored cleanly.');
  }
}

/* ---------------- Google Auth / QR / Text Import Logic ---------------- */

function updateImportCounts() {
  const items = state.importSession?.items || [];
  const selectable = items.filter((i) => i.supported && !i.duplicate);
  const selected = selectable.filter((i) => i.selected).length;
  setText('pageImportPreviewSummary', `${selected} of ${selectable.length} selected`);
  const sa = el('pageImportSelectAll');
  sa.disabled = selectable.length === 0;
  sa.checked = selectable.length > 0 && selected === selectable.length;
  sa.indeterminate = selected > 0 && selected < selectable.length;
  const btn = el('pageConfirmImportBtn');
  btn.disabled = selected === 0;
  btn.textContent = `Import Selected (${selected})`;
}

function renderImportPreview() {
  const s = state.importSession;
  if (!s) return;
  const banner = el('pageBatchBanner');
  if (s.batchSize > 1) {
    banner.classList.remove('hidden');
    const missing = [];
    for (let i = 0; i < s.batchSize; i += 1) {
      if (!s.scannedBatches.has(i)) missing.push(`QR ${i + 1}`);
    }
    setText(
      'pageBatchBannerText',
      s.scannedBatches.size < s.batchSize
        ? `Scanned ${s.scannedBatches.size} of ${s.batchSize} — missing ${missing.join(', ')}. Scan or drop the next QR code.`
        : `All ${s.batchSize} of ${s.batchSize} export QR codes scanned!`
    );
    const pills = el('pageBatchPills');
    pills.textContent = '';
    for (let i = 0; i < s.batchSize; i += 1) {
      const p = document.createElement('span');
      const done = s.scannedBatches.has(i);
      p.className = `batch-pill${done ? ' done' : ''}`;
      p.textContent = done ? `QR ${i + 1} ✓` : `QR ${i + 1}`;
      pills.appendChild(p);
    }
  } else {
    banner.classList.add('hidden');
  }

  const sec = el('pageImportPreviewSection');
  const list = el('pageImportPreviewList');
  list.textContent = '';
  if (s.items.length === 0) {
    sec.classList.add('hidden');
    return;
  }
  sec.classList.remove('hidden');

  s.items.forEach((item, idx) => {
    const li = document.createElement('li');
    li.className = 'preview-item';
    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.id = `page-imp-${idx}`;
    cb.checked = item.selected;
    cb.disabled = !item.supported || item.duplicate;
    cb.addEventListener('change', () => {
      item.selected = cb.checked;
      updateImportCounts();
    });

    const info = document.createElement('label');
    info.className = 'preview-item-info';
    info.setAttribute('for', cb.id);
    const title = document.createElement('div');
    title.className = 'preview-item-title';
    title.textContent = item.issuer;
    const sub = document.createElement('div');
    sub.className = 'preview-item-sub';
    sub.textContent = `${item.name} · ${item.type} · ${item.algorithm} · ${item.digits}d`;
    info.append(title, sub);

    if (item.duplicate || !item.supported || item.conflict) {
      const b = document.createElement('span');
      b.className = `badge ${item.duplicate ? 'badge-muted' : 'badge-warn'}`;
      b.textContent = item.duplicate
        ? 'Duplicate (skipped)'
        : !item.supported
          ? item.warning || 'Unsupported'
          : 'Conflict: same name (unchecked)';
      info.appendChild(b);
    }
    li.append(cb, info);
    list.appendChild(li);
  });

  updateImportCounts();
}

// `s` is the session the import started with. A lock or Clear replaces it, so late results are dropped.
async function appendImportCandidates(s, entries) {
  for (const e of entries) {
    if (s.items.length >= MAX_IMPORT_ENTRIES) {
      throw new Error(`Import preview exceeds maximum limit (${MAX_IMPORT_ENTRIES} accounts).`);
    }
    const keyHash = e.secret ? await sha256Hex(accountDedupeKey(e)) : '';
    const lbl = accountLabelKey(e);
    const duplicate = Boolean(keyHash && s.seenKeyHashes.has(keyHash));
    const conflict = !duplicate && e.supported && s.seenLabels.has(lbl);
    if (!duplicate && e.supported) {
      if (keyHash) s.seenKeyHashes.add(keyHash);
      s.seenLabels.add(lbl);
    }
    s.items.push({
      ...e,
      duplicate,
      conflict,
      selected: Boolean(e.supported && !duplicate && !conflict),
    });
  }
}

async function applyMigrationPayload(session, payload) {
  if (payload.batchSize > 1) {
    if (session.batchId !== null && session.batchId !== payload.batchId) {
      session.scannedBatches = new Set();
    }
    session.batchId = payload.batchId;
    session.batchSize = payload.batchSize;
    if (session.scannedBatches.has(payload.batchIndex)) {
      setText('pageImportInfo', `QR ${payload.batchIndex + 1} of ${payload.batchSize} already scanned.`);
      el('pageImportInfo').classList.remove('hidden');
      return;
    }
    session.scannedBatches.add(payload.batchIndex);
  }
  await appendImportCandidates(session, payload.entries);
}

async function parseAndApplySingleUri(session, raw) {
  const u = String(raw || '').trim();
  if (!u) return;
  if (u.toLowerCase().startsWith('otpauth-migration://')) {
    await applyMigrationPayload(session, parseMigrationUri(u));
  } else if (u.toLowerCase().startsWith('otpauth://')) {
    await appendImportCandidates(session, [parseOtpAuthUri(u)]);
  } else {
    throw new Error('QR is not a Google Authenticator export. Expected an otpauth-migration:// or otpauth:// link.');
  }
}

async function handleImportUris(uris) {
  assertBackupPage();
  const errEl = el('pageImportAlert');
  const infoEl = el('pageImportInfo');
  errEl.classList.add('hidden');
  infoEl.classList.add('hidden');
  const s = state.importSession || (state.importSession = createFreshImportSession());
  const errors = [];
  try {
    for (const raw of uris) {
      try {
        await parseAndApplySingleUri(s, raw);
      } catch (err) {
        errors.push(err?.message || 'Could not parse URI.');
      }
    }
  } finally {
    renderImportPreview();
  }
  if (errors.length > 0) {
    errEl.textContent = errors[0];
    errEl.classList.remove('hidden');
  }
}

async function handleImportFiles(fileList) {
  assertBackupPage();
  const files = Array.from(fileList || []);
  if (!files.length) return;
  const errEl = el('pageImportAlert');
  const infoEl = el('pageImportInfo');
  errEl.classList.add('hidden');
  infoEl.classList.add('hidden');
  const s = state.importSession || (state.importSession = createFreshImportSession());
  const errors = [];
  let succeededCount = 0;

  try {
    for (let i = 0; i < files.length; i += 1) {
      const file = files[i];
      if (files.length > 1) {
        setText('pageImportInfo', `Scanning file ${i + 1} of ${files.length}...`);
        infoEl.classList.remove('hidden');
      }
      try {
        const lower = file.name.toLowerCase();
        if (lower.endsWith('.authbackup') || lower.endsWith('.json') || file.type === 'application/json') {
          throw new Error('Encrypted .authbackup / .json backups belong in the Restore Backup tab.');
        } else if (lower.endsWith('.txt') || lower.endsWith('.csv') || lower.endsWith('.text') || file.type.startsWith('text/')) {
          const { entries, migrationPayloads } = parseTextFileImport(await readTextImportFile(file));
          for (const p of migrationPayloads) await applyMigrationPayload(s, p);
          if (entries.length) await appendImportCandidates(s, entries);
        } else if (
          file.type.startsWith('image/') ||
          /\.(png|jpe?g|webp|gif|bmp)$/i.test(lower)
        ) {
          const decoded = await decodeQrFromImage(file);
          await parseAndApplySingleUri(s, decoded);
        } else {
          throw new Error('Unsupported file type. Choose a QR image (.png/.jpg) or URI/CSV (.txt/.csv) file.');
        }
        succeededCount += 1;
      } catch (err) {
        const msg = err?.message || 'Import file error.';
        errors.push(files.length > 1 ? `${file.name}: ${msg}` : msg);
      }
    }
  } finally {
    if (files.length > 1 && infoEl.textContent?.startsWith('Scanning file ')) {
      infoEl.classList.add('hidden');
      setText('pageImportInfo', '');
    }
    renderImportPreview();
  }

  if (errors.length > 0) {
    errEl.textContent = errors.length === 1
      ? errors[0]
      : `${errors.length} of ${files.length} file(s) failed (${succeededCount} ok). ${errors[0]}`;
    errEl.classList.remove('hidden');
  }
}

/* ---------------- Local Vault Decryption for Backup / Export Only ---------------- */

async function readAndDecryptVaultWithPassword(masterPassword) {
  assertBackupPage();
  const { vault } = await chrome.storage.local.get('vault');
  if (!vault) {
    throw new Error('Vault is not initialized.');
  }
  const { data } = await decryptWithPassword(vault, normalizePassword(masterPassword), {
    expectedKind: 'authenticator-vault',
  });
  return Array.isArray(data?.accounts) ? data.accounts : [];
}

function downloadBlob(filename, blob) {
  assertBackupPage();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), BLOB_REVOKE_DELAY_MS);
}

/* ---------------- Event Wiring & Boot ---------------- */

function wireEvents() {
  initReauthDialog({
    sendMessage: sendMsg,
    openModal,
    closeModal,
    triggerShake,
    onLocked: showLockedView,
  });

  window.addEventListener('unload', wipeDecryptedMemory);
  document.addEventListener('pointerdown', reportActivity, { passive: true });
  document.addEventListener('keydown', reportActivity, { passive: true });

  chrome.storage?.onChanged?.addListener((changes, areaName) => {
    if (areaName === 'session' && changes.sessionKeyJwk && !changes.sessionKeyJwk.newValue) {
      showLockedView();
    }
    if (areaName === 'local' && changes.settings?.newValue) {
      state.settings = { ...state.settings, ...changes.settings.newValue };
      applyTheme(state.settings.theme || 'system');
    }
  });

  document.addEventListener('keydown', (e) => {
    if (modalCtrl.handleTabKey(e)) return;
    if (e.key !== 'Escape') return;
    const openId = modalCtrl.getTopModalId();
    if (openId) {
      e.preventDefault();
      closeModal(openId);
      return;
    }
    if (!el('restoreWizardPane').classList.contains('hidden') && (state.step === 2 || state.step === 3)) {
      e.preventDefault();
      cancelAndResetWizard();
    }
  });

  document.querySelectorAll('[data-close-modal]').forEach((b) =>
    b.addEventListener('click', () => closeModal(b.getAttribute('data-close-modal')))
  );
  el('confirmCancelBtn').addEventListener('click', () => closeModal('confirmModal'));
  el('confirmOkBtn').addEventListener('click', () => {
    const r = state.confirmResolve;
    state.confirmResolve = null;
    closeModal('confirmModal');
    if (r) r(true);
  });

  bindPasswordToggles();

  el('tabModeRestore').addEventListener('click', () => switchTabMode('restore'));
  el('tabModeImport').addEventListener('click', () => switchTabMode('import'));
  el('tabModeExport').addEventListener('click', () => switchTabMode('export'));
  el('tabModeAdvanced').addEventListener('click', () => switchTabMode('advanced'));

  el('pageLockNowBtn').addEventListener('click', async () => {
    await sendMsg({ type: 'VAULT_LOCK' }).catch(() => {});
    showLockedView();
  });

  el('debugModeToggle').addEventListener('change', (e) => {
    state.debug = e.target.checked;
    setBackupDebugMode(state.debug);
    console.info('[AuthenticatorBackup] debugMode', { enabled: state.debug });
  });

  el('runSelfTestBtn').addEventListener('click', async () => {
    const btn = el('runSelfTestBtn');
    btn.disabled = true;
    btn.textContent = 'Testing...';
    try {
      const report = await runBackupSelfTest({ debug: state.debug });
      el('selfTestCard')?.classList.remove('hidden');
      setText('selfTestOutput', JSON.stringify(report, null, 2));
    } catch (err) {
      showWizardAlert(err?.message || 'Self-test failed.');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Self-Test';
    }
  });

  el('pageUnlockForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const inp = el('pageUnlockPassword');
    const pw = inp.value;
    inp.value = '';
    el('pageUnlockError')?.classList.add('hidden');
    try {
      const res = await sendMsg({ type: 'VAULT_UNLOCK', password: pw });
      if (!res?.ok) {
        setText('pageUnlockError', res?.error || 'Incorrect master password.');
        el('pageUnlockError')?.classList.remove('hidden');
        inp.focus();
        return;
      }
      await refreshWorkspace();
    } catch (err) {
      setText('pageUnlockError', err?.message || 'Unlock failed.');
      el('pageUnlockError')?.classList.remove('hidden');
    }
  });

  // Restore Wizard Step 1
  const dz = el('pageDropZone');
  dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('dragover'); });
  dz.addEventListener('dragleave', () => dz.classList.remove('dragover'));
  dz.addEventListener('drop', (e) => {
    e.preventDefault();
    dz.classList.remove('dragover');
    const f = e.dataTransfer?.files?.[0];
    if (f) handleSelectedBackupFile(f);
  });
  el('chooseFileBtn').addEventListener('click', () => el('pageRestoreFile').click());
  el('pageRestoreFile').addEventListener('change', (e) => {
    const f = e.target.files?.[0];
    e.target.value = '';
    if (f) handleSelectedBackupFile(f);
  });
  el('step1NextBtn').addEventListener('click', () => {
    if (!state.pendingFile) return;
    clearBanners();
    setStep(2);
  });
  el('step1UndoExistingBtn').addEventListener('click', performUndo);

  // Restore Wizard Step 2
  el('step2Form').addEventListener('submit', (e) => {
    e.preventDefault();
    runStep2Decrypt(false);
  });
  el('step2TestBtn').addEventListener('click', () => runStep2Decrypt(true));
  el('step2CancelBtn').addEventListener('click', cancelAndResetWizard);

  // Restore Wizard Step 3
  el('pageSelectAll').addEventListener('change', (e) => {
    const checked = Boolean(e.target.checked);
    for (const item of state.previewItems) {
      if (!item.disabled) item.selected = checked;
    }
    renderStep3Preview();
  });
  el('modeMergeRadio').addEventListener('change', renderStep3Preview);
  el('modeReplaceRadio').addEventListener('change', renderStep3Preview);
  el('replaceConfirmInput').addEventListener('input', updateStep3Counts);
  el('step3BackBtn').addEventListener('click', () => {
    for (const item of state.previewItems) item.secret = '';
    state.previewItems = [];
    if (el('pagePreviewList')) el('pagePreviewList').textContent = '';
    clearBanners();
    setStep(2);
  });
  el('step3CancelBtn').addEventListener('click', cancelAndResetWizard);

  el('step3CommitBtn').addEventListener('click', async () => {
    assertBackupPage();
    clearBanners();
    const isReplace = currentRestoreMode() === 'replace';
    const selected = state.previewItems.filter((i) => !i.disabled && i.selected);
    const skippedDuplicates = state.previewItems.filter((i) => i.inVaultDuplicate).length;
    if (!selected.length) return;

    const toCommit = selected.map((i) => ({
      id: crypto.randomUUID(),
      issuer: i.issuer,
      name: i.name,
      secret: i.secret,
      algorithm: i.algorithm,
      digits: i.digits,
      period: i.period || 30,
    }));

    const commitBtn = el('step3CommitBtn');
    commitBtn.disabled = true;

    try {
      let result;
      if (isReplace) {
        if (el('replaceConfirmInput').value.trim() !== 'REPLACE') {
          showWizardAlert('Type REPLACE to confirm replacing existing accounts.');
          return;
        }
        const out = await runWithMasterPassword(
          {
            reason: `Verify your master password to replace your ${state.accounts.length} existing account(s).`,
            fresh: true,
          },
          async (pw) =>
            sendMsg({
              type: 'VAULT_REPLACE_ACCOUNTS',
              accounts: toCommit,
              confirmText: 'REPLACE',
              password: pw,
            })
        );
        if (!out.verified) return;
        result = out.result;
      } else {
        result = await sendMsg({
          type: 'VAULT_ADD_ACCOUNTS',
          accounts: toCommit,
          saveSnapshot: true,
        });
      }

      if (!result?.ok) {
        if (result?.locked) { showLockedView(); return; }
        showWizardAlert(result?.error || 'Restore failed.');
        return;
      }

      for (const item of state.previewItems) item.secret = '';
      state.previewItems = [];
      for (const a of toCommit) a.secret = '';
      el('replaceConfirmInput').value = '';
      el('pagePreviewList').textContent = '';

      setText('step4Heading', isReplace ? 'Vault replaced' : 'Restore complete');
      setText(
        'step4Summary',
        isReplace
          ? `Restored ${toCommit.length} account${toCommit.length === 1 ? '' : 's'} into your vault.`
          : `Restored ${toCommit.length} account${toCommit.length === 1 ? '' : 's'}, skipped ${skippedDuplicates} duplicate${skippedDuplicates === 1 ? '' : 's'}.`
      );

      if (result.snapshotExpiresAt) {
        startUndoCountdown(result.snapshotExpiresAt);
      } else {
        el('step4UndoBtn').classList.add('hidden');
      }

      await refreshWorkspace();
      setStep(4);
    } catch (err) {
      showWizardAlert(err?.message || 'Failed to save restored accounts.');
    } finally {
      for (const a of toCommit) a.secret = '';
      commitBtn.disabled = false;
    }
  });

  // Restore Wizard Step 4
  el('step4UndoBtn').addEventListener('click', performUndo);
  el('step4OpenAccountsBtn').addEventListener('click', () => {
    wipeDecryptedMemory();
    window.close();
  });

  // Import Accounts Tab
  const importDz = el('importDropZone');
  importDz.addEventListener('dragover', (e) => { e.preventDefault(); importDz.classList.add('dragover'); });
  importDz.addEventListener('dragleave', () => importDz.classList.remove('dragover'));
  importDz.addEventListener('drop', (e) => {
    e.preventDefault();
    importDz.classList.remove('dragover');
    handleImportFiles(e.dataTransfer?.files);
  });
  el('importChooseFileBtn').addEventListener('click', () => el('importFileInput').click());
  el('importFileInput').addEventListener('change', (e) => {
    handleImportFiles(e.target.files);
    e.target.value = '';
  });
  el('pageParseUriBtn').addEventListener('click', async () => {
    const lines = splitImportUriLines(el('pageImportUriInput').value);
    if (!lines.length) {
      setText('pageImportAlert', 'Paste an otpauth-migration:// or otpauth:// URI first.');
      el('pageImportAlert').classList.remove('hidden');
      return;
    }
    await handleImportUris(lines);
  });
  el('pageImportSelectAll').addEventListener('change', (e) => {
    const checked = Boolean(e.target.checked);
    for (const item of state.importSession?.items || []) {
      if (item.supported && !item.duplicate) item.selected = checked;
    }
    renderImportPreview();
  });
  el('pageImportClearBtn').addEventListener('click', wipeImportMemory);
  el('pageConfirmImportBtn').addEventListener('click', async () => {
    assertBackupPage();
    const sel = (state.importSession?.items || []).filter((i) => i.selected && i.supported && !i.duplicate);
    if (!sel.length) return;
    const toAdd = sel.map((i) => ({
      id: crypto.randomUUID(),
      issuer: i.issuer,
      name: i.name,
      secret: i.secret,
      algorithm: i.algorithm,
      digits: i.digits,
      period: i.period || 30,
    }));
    const btn = el('pageConfirmImportBtn');
    btn.disabled = true;
    try {
      const res = await sendMsg({ type: 'VAULT_ADD_ACCOUNTS', accounts: toAdd });
      if (!res?.ok) {
        if (res?.locked) { showLockedView(); return; }
        setText('pageImportAlert', res?.error || 'Import failed.');
        el('pageImportAlert').classList.remove('hidden');
        return;
      }
      wipeImportMemory();
      await refreshWorkspace();
      setText('pageImportInfo', `Imported ${toAdd.length} account${toAdd.length === 1 ? '' : 's'} into your vault.`);
      el('pageImportInfo').classList.remove('hidden');
    } catch (err) {
      setText('pageImportAlert', err?.message || 'Import failed.');
      el('pageImportAlert').classList.remove('hidden');
    } finally {
      for (const a of toAdd) a.secret = '';
      btn.disabled = false;
    }
  });

  // Create Encrypted Backup Tab
  el('pageExportPw').addEventListener('input', (e) => {
    const check = validateBackupPassword(e.target.value);
    const fill = el('pageStrengthFill');
    fill.className = 'strength-fill';
    if (e.target.value.length > 0) fill.classList.add(check.score);
    el('pageStrengthLabel').textContent = check.reason;
  });

  el('pageGenPhraseBtn').addEventListener('click', () => {
    const phrase = generateRecoveryPassphrase();
    el('pageExportPw').value = phrase;
    el('pageExportPwConfirm').value = phrase;
    el('pageExportPw').dispatchEvent(new Event('input'));
    el('pageGenPhraseText').textContent = phrase;
    el('pageGenPhraseBox').classList.remove('hidden');
  });

  el('pageExportBtn').addEventListener('click', async () => {
    assertBackupPage();
    let pw = el('pageExportPw').value;
    let pw2 = el('pageExportPwConfirm').value;
    const box = el('pageExportStatus');
    box.className = 'inline-alert inline-alert-danger';
    box.classList.add('hidden');

    const check = validateBackupPassword(pw);
    if (!check.valid) { box.textContent = check.reason; box.classList.remove('hidden'); return; }
    if (pw !== pw2) { box.textContent = 'Backup passwords do not match.'; box.classList.remove('hidden'); return; }

    const btn = el('pageExportBtn');
    const prevLabel = btn.textContent;
    btn.disabled = true;
    btn.textContent = 'Verifying & Encrypting (600k PBKDF2)...';
    const epoch = state.lockEpoch;

    try {
      const { verified, result } = await runWithMasterPassword(
        { reason: 'Verify your master password to create an encrypted backup.', fresh: true },
        async (masterPw) => {
          if (constantTimeEqual(normalizePassword(pw), normalizePassword(masterPw))) {
            const allowReuse = await askConfirm({
              title: 'Master Password Reused',
              message:
                'You entered the same password as your master password. Using a separate backup password protects your vault if the backup file is stolen. Continue anyway?',
              okLabel: 'Continue Anyway',
              danger: true,
            });
            if (!allowReuse) return null;
          }
          const decryptedAccounts = await readAndDecryptVaultWithPassword(masterPw);
          try {
            const blob = await createBackup(pw, decryptedAccounts, { debug: state.debug });
            return { ok: true, blob };
          } finally {
            for (const a of decryptedAccounts) {
              if (a && typeof a === 'object') a.secret = '';
            }
          }
        }
      );

      if (!verified || result === null || epoch !== state.lockEpoch) return;

      const filename = `authenticator-backup-${new Date().toISOString().slice(0, 10)}.authbackup`;
      downloadBlob(filename, result.blob);

      const lastBackupAt = new Date().toISOString();
      await sendMsg({ type: 'SETTINGS_UPDATE', lastBackupAt }).catch(() => {});

      wipeExportMemory();
      box.className = 'inline-alert inline-alert-ok';
      box.textContent = `Downloaded ${filename} (${result.blob.size} bytes).`;
      box.classList.remove('hidden');
      await refreshWorkspace();
    } catch (err) {
      box.textContent = err?.message || 'Backup failed.';
      box.classList.remove('hidden');
    } finally {
      pw = '';
      pw2 = '';
      wipeCreateBackupInputs();
      btn.disabled = false;
      btn.textContent = prevLabel;
    }
  });

  // Advanced Plaintext Export (only inside backup.html, behind warnings + fresh auth)
  el('pageExportOtpAuthBtn').addEventListener('click', async () => {
    assertBackupPage();
    const errEl = el('pagePlaintextError');
    errEl.classList.add('hidden');
    if (el('pagePlaintextConfirm').value.trim() !== 'EXPORT') {
      errEl.textContent = 'Type EXPORT in the confirmation box to proceed.';
      errEl.classList.remove('hidden');
      return;
    }

    const epoch = state.lockEpoch;
    try {
      const { verified, result } = await runWithMasterPassword(
        { reason: 'Verify your master password to reveal plaintext otpauth:// URIs.', fresh: true },
        async (masterPw) => {
          const decryptedAccounts = await readAndDecryptVaultWithPassword(masterPw);
          try {
            const uris = decryptedAccounts.map((acc) => toOtpAuthUri(acc));
            return { ok: true, uris };
          } finally {
            for (const a of decryptedAccounts) {
              if (a && typeof a === 'object') a.secret = '';
            }
          }
        }
      );
      el('pagePlaintextConfirm').value = '';
      if (!verified || epoch !== state.lockEpoch) return;
      el('pageOtpAuthText').value = (result.uris || []).join('\n');
      el('pageOtpAuthBox').classList.remove('hidden');
    } catch (err) {
      errEl.textContent = err?.message || 'Plaintext export failed.';
      errEl.classList.remove('hidden');
    }
  });

  el('pageCopyOtpAuthBtn').addEventListener('click', async () => {
    const val = el('pageOtpAuthText').value;
    if (!val) return;
    try {
      await navigator.clipboard.writeText(val);
      const secs = Math.max(0, Number(state.settings.clipboardClearSeconds ?? 30));
      clearTimeout(state.clipboardClearTimerId);
      if (secs > 0) {
        await sendMsg({
          type: 'SET_CLIPBOARD_DEADLINE',
          deadline: Date.now() + secs * 1000,
        }).catch(() => {});
        state.clipboardClearTimerId = setTimeout(async () => {
          await clearCopiedText();
        }, secs * 1000);
      }
      setText('pagePlaintextError', '');
      el('pagePlaintextError').classList.add('hidden');
      el('pageCopyOtpAuthBtn').textContent = secs > 0 ? `Copied (clears in ${secs}s if this tab stays open)` : 'Copied';
      setTimeout(() => { el('pageCopyOtpAuthBtn').textContent = 'Copy'; }, 2000);
    } catch {
      el('pagePlaintextError').textContent = 'Clipboard write failed.';
      el('pagePlaintextError').classList.remove('hidden');
    }
  });

  el('pageDownloadOtpAuthBtn').addEventListener('click', () => {
    assertBackupPage();
    const val = el('pageOtpAuthText').value;
    if (!val) return;
    downloadBlob(
      `authenticator-otpauth-${new Date().toISOString().slice(0, 10)}.txt`,
      new Blob([val], { type: 'text/plain' })
    );
  });
}

function boot() {
  try {
    assertBackupPage();
  } catch (err) {
    el('lockedNoticeCard')?.classList.add('hidden');
    el('backupWorkspace')?.classList.add('hidden');
    setText('guardErrorText', err?.message || 'Blocked: must run as top-level backup.html.');
    el('guardErrorCard')?.classList.remove('hidden');
    return;
  }

  wireEvents();
  switchTabMode('restore');
  setStep(1);
  refreshWorkspace().catch((err) => showWizardAlert(err?.message || 'Initialization failed.'));
}

boot();
