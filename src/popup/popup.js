import { hasMixedScripts } from '../accountUtils.js';
import { searchAccounts } from './accountSearch.js';
import { eraseClipboard } from '../clipboard.js';
import { MIN_MASTER_PASSWORD_LEN, newMasterPasswordError, passwordHintError, pinError } from '../passwordPolicy.js';
import { generatePassphrase } from '../passphrase.js';
import { isValidBase32, normalizeBase32 } from '../base32.js';
import { isCurrentCode, getTotpWindow, normalizeAlgorithm } from '../totp.js';
import { scanSingleTotpFromTabImage } from '../totpQrScan.js';
import { clientToImagePoint, cropRect, normalizeSelection } from '../snipSelection.js';
import { accountMatchesTabHost, accountTabMatchKind, parseTabHost } from '../urlMatch.js';
import {
  bindPasswordToggles,
  cancelPendingReauth,
  createModalController,
  initReauthDialog,
  resetPasswordToggle,
  runWithMasterPassword,
  setEyeButtonState,
} from './reauth.js';

const RING_R = 11;
const RING_C = 2 * Math.PI * RING_R;
const AUTO_MASK_MS = 3_000;
const EXPECTED_WORKER_VERSION = 7;
const QUICK_BANNER_DISMISS_KEY = 'tick2fa_hide_quick_banner';

const DEFAULT_SETTINGS = {
  autoLockMinutes: 5,
  theme: 'system',
  uiScale: 100,
  clipboardClearSeconds: 30,
  timeOffsetSeconds: 0,
  groupCodes: true,
  maskCodes: true,
  autoMaskAfterCopy: true,
  filterByCurrentUrl: true,
  language: 'en',
  passwordHint: '',
  lastBackupAt: null,
  lastAccountChangeAt: null,
};

const I18N = {
  en: { app: 'Tick2FA', search: 'Search issuer or account...', lock: 'Vault Locked', unlock: 'Unlock', opts: 'Settings' },
  es: { app: 'Tick2FA · Autenticador', search: 'Buscar emisor o cuenta...', lock: 'Bóveda bloqueada', unlock: 'Desbloquear', opts: 'Ajustes' },
  fr: { app: 'Tick2FA · Authentificateur', search: 'Rechercher émetteur ou compte...', lock: 'Coffre verrouillé', unlock: 'Déverrouiller', opts: 'Paramètres' },
  de: { app: 'Tick2FA', search: 'Anbieter oder Konto suchen...', lock: 'Tresor gesperrt', unlock: 'Entsperren', opts: 'Einstellungen' },
};

const OPTION_TITLES = {
  advisor: 'Advisor',
  permissions: 'Permissions',
  security: 'Security',
  clock: 'Clock Offset',
  preferences: 'Preferences',
  feedback: 'Feedback',
  translate: 'Translate',
  source: 'Source Code',
  about: 'About',
};

const state = {
  initialized: false,
  locked: true,
  pin: { set: false, ready: false, attemptsLeft: 0 },
  recovery: { set: false, pending: false },
  generatedRecoveryKey: '',
  settings: { ...DEFAULT_SETTINGS },
  accounts: [],
  searchQuery: '',
  activeTabHost: null,
  showAllOverride: false,
  renderedCards: new Map(),
  currentCodes: new Map(),
  revealedIds: new Set(),
  autoMaskedIds: new Set(),
  revealTimers: new Map(),
  lastRenderKeys: new Map(),
  fetchingCodes: false,
  tickTimerId: null,
  clockTimerId: null,
  activeOptionPanel: null,
  toastTimerId: null,
  clipboardTimerId: null,
  clipboardCountdownId: null,
  clipboardOurs: false,
  lastActivitySentAt: 0,
  lastInteractionAt: Date.now(),
  confirmResolve: null,
  confirmTyped: null,
};

const el = (id) => document.getElementById(id);

function sendMsg(msg) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(msg, (res) => {
      if (chrome.runtime.lastError) return reject(new Error(chrome.runtime.lastError.message));
      resolve(res);
    });
  });
}

function showToast(text) {
  const txt = el('toastText');
  const toast = el('toast');
  if (!txt || !toast) return;
  txt.textContent = text;
  toast.classList.remove('hidden');
  clearTimeout(state.toastTimerId);
  state.toastTimerId = setTimeout(() => toast.classList.add('hidden'), Math.max(2200, text.length * 60));
}

function showInlineError(id, text) {
  el(id).textContent = text;
  el(id).classList.toggle('hidden', !text);
}

function triggerShake(node) {
  node.classList.remove('shake');
  void node.offsetWidth;
  node.classList.add('shake');
}

function updateClockPreview() {
  const n = Date.now();
  const off = Number(state.settings.timeOffsetSeconds || 0);
  if (el('clockSystemUtc')) el('clockSystemUtc').textContent = new Date(n).toISOString().slice(11, 19);
  if (el('clockOffsetLabel')) el('clockOffsetLabel').textContent = `${off >= 0 ? '+' : ''}${off}s`;
  if (el('clockAdjustedUtc')) el('clockAdjustedUtc').textContent = new Date(n + off * 1000).toISOString().slice(11, 19);
}

function getEffectiveTheme(theme = state.settings.theme) {
  if (theme === 'light' || theme === 'dark') return theme;
  return window.matchMedia?.('(prefers-color-scheme: dark)')?.matches ? 'dark' : 'light';
}

function updateThemeToggleIcon(theme = state.settings.theme) {
  const effective = getEffectiveTheme(theme);
  const sun = el('themeIconSun');
  const moon = el('themeIconMoon');
  const btn = el('themeToggleBtn');
  if (sun && moon) {
    sun.classList.toggle('hidden', effective === 'dark');
    moon.classList.toggle('hidden', effective !== 'dark');
  }
  if (btn) {
    const label = effective === 'dark' ? 'Switch to light theme' : 'Switch to dark theme';
    btn.title = label;
    btn.setAttribute('aria-label', label);
  }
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
  updateThemeToggleIcon(theme);
}

function applyScale(scale) {
  const allowed = new Set([85, 100, 115, 125]);
  const num = Number(scale);
  const valid = allowed.has(num) ? String(num) : '100';
  document.documentElement.dataset.scale = valid;
  try { localStorage.setItem('auth_scale', valid); } catch {}
}

function applyLanguage(lang) {
  const t = I18N[lang] || I18N.en;
  const brand = document.querySelector('.brand-title');
  if (brand) brand.textContent = t.app;
  if (el('searchInput')) el('searchInput').placeholder = t.search;
  if (el('lockHeading')) el('lockHeading').textContent = t.lock;
  if (el('unlockSubmitBtn')) el('unlockSubmitBtn').textContent = t.unlock;
  if (!state.activeOptionPanel && el('settingsModalTitle')) el('settingsModalTitle').textContent = t.opts;
}

function formatCode(code, digits = 6, masked = false) {
  if (masked) return digits === 8 ? '•••• ••••' : '••• •••';
  if (state.settings.groupCodes === false) return code;
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}

function avatarIndex(issuer) {
  let hash = 0;
  for (let i = 0; i < issuer.length; i += 1) hash = (hash * 31 + issuer.charCodeAt(i)) >>> 0;
  return hash % 8;
}

function updateMaskToggleIcon() {
  const masked = state.settings.maskCodes !== false;
  el('maskEyeSlash').classList.toggle('hidden', !masked);
  const btn = el('maskToggleBtn');
  btn.title = masked ? 'Codes hidden until clicked (click to show)' : 'Showing codes (click to hide)';
  btn.setAttribute('aria-label', btn.title);
}

function isAccountMasked(id) {
  if (state.revealedIds.has(id)) return false;
  return state.settings.maskCodes !== false || state.autoMaskedIds.has(id);
}

function clearAllRevealTimers() {
  for (const tid of state.revealTimers.values()) clearTimeout(tid);
  state.revealTimers.clear();
}

function closeOverflowMenu() {
  el('overflowMenu').classList.add('hidden');
  el('overflowMenuBtn').setAttribute('aria-expanded', 'false');
}

function showView(name) {
  el('setupView').classList.toggle('hidden', name !== 'setup');
  el('lockView').classList.toggle('hidden', name !== 'lock');
  el('mainView').classList.toggle('hidden', name !== 'main');
  const isMain = name === 'main';
  for (const id of ['maskToggleBtn', 'openAddBtn', 'overflowMenuBtn']) {
    el(id).classList.toggle('hidden', !isMain);
  }
  closeOverflowMenu();
  hidePassphrases();
  if (name === 'setup') {
    el('setupPassword').value = '';
    el('setupPasswordConfirm').value = '';
    el('setupHint').value = '';
    el('setupError').classList.add('hidden');
    el('setupStrengthFill').className = 'strength-fill';
    el('setupStrengthLabel').textContent = `Enter at least ${MIN_MASTER_PASSWORD_LEN} characters`;
    resetPasswordToggle(el('setupPassword'), 'password');
    resetPasswordToggle(el('setupPasswordConfirm'), 'password');
  }
  if (!isMain) {
    clearAllRevealTimers();
    state.renderedCards.clear();
    state.currentCodes.clear();
    state.revealedIds.clear();
    state.autoMaskedIds.clear();
    state.lastRenderKeys.clear();
    el('accountList').textContent = '';
    state.searchQuery = '';
    state.showAllOverride = false;
    state.activeTabHost = null;
    el('searchInput').value = '';
    el('siteFilterLabel').textContent = '';
    el('toggleSiteFilterBtn').textContent = '';
    el('siteFilterBanner').classList.add('hidden');
    el('emptyTitle').textContent = '';
    el('emptyAddForSiteBtn').textContent = '';
    el('emptyShowAllBtn').textContent = '';
    stopTotpTicker();
    closeAllModals();
  }
}

function clearSensitiveFields(id) {
  if (id === 'accountModal') {
    endSnip();
    el('accSecret').value = '';
    resetPasswordToggle(el('accSecret'), 'secret');
  } else if (id === 'settingsModal') {
    for (const field of ['newMasterPw', 'newMasterPwConfirm', 'newMasterHint', 'newPin', 'newPinConfirm', 'recoveryConfirmInput']) {
      el(field).value = '';
    }
    for (const error of ['pinSetupError', 'hintError', 'recoveryConfirmError', 'changePasswordError']) showInlineError(error, '');
    resetPasswordToggle(el('newMasterPw'), 'password');
    resetPasswordToggle(el('newMasterPwConfirm'), 'password');
    hidePassphrases();
  } else if (id === 'recoveryKeyModal') {
    // Closed before confirming: go to the field that finishes it, because the key is not shown again.
    const unfinished = Boolean(state.generatedRecoveryKey) && state.recovery?.pending && !state.locked;
    state.generatedRecoveryKey = '';
    el('recoveryKeyDisplay').textContent = '';
    showInlineError('recoveryKeyError', '');
    if (unfinished) setTimeout(() => el('recoveryConfirmInput').focus(), 20);
  } else if (id === 'reauthModal') {
    el('reauthPassword').value = '';
    el('reauthPin').value = '';
    resetPasswordToggle(el('reauthPassword'), 'password');
    el('reauthError').classList.add('hidden');
  }
}

const modalCtrl = createModalController({
  onCloseCleanup(id) {
    clearSensitiveFields(id);
    if (id === 'settingsModal') {
      clearInterval(state.clockTimerId);
      state.clockTimerId = null;
      state.activeOptionPanel = null;
    }
    if (id === 'confirmModal' && state.confirmResolve) {
      state.confirmResolve(false);
      state.confirmResolve = null;
    }
    if (id === 'reauthModal') {
      cancelPendingReauth();
    }
  },
});

const openModal = (id) => modalCtrl.openModal(id);
const closeModal = (id) => modalCtrl.closeModal(id);

function closeAllModals() {
  for (const id of ['accountModal', 'settingsModal', 'confirmModal', 'reauthModal', 'recoveryKeyModal']) {
    closeModal(id);
  }
}

/**
 * @param {{ title: string, message: string, okLabel?: string, danger?: boolean, typed?: string | null }} options
 *   typed: a word the user must type before the confirm button works.
 */
function askConfirm({ title, message, okLabel = 'Confirm', danger = true, typed = null }) {
  el('confirmTitle').textContent = title;
  el('confirmMessage').textContent = message;
  const okBtn = el('confirmOkBtn');
  okBtn.textContent = okLabel;
  okBtn.className = danger ? 'btn btn-danger' : 'btn btn-primary';
  const typedField = el('confirmTypedField');
  const typedInput = el('confirmTypedInput');
  state.confirmTyped = typed;
  typedInput.value = '';
  typedField.classList.toggle('hidden', !typed);
  okBtn.disabled = Boolean(typed);
  if (typed) el('confirmTypedLabel').textContent = `Type ${typed} to confirm`;
  openModal('confirmModal');
  if (typed) setTimeout(() => typedInput.focus(), 20);
  return new Promise((r) => { state.confirmResolve = r; });
}

/**
 * Open top-level backup.html in its own tab (focusing any existing backup tab)
 * and immediately close the popup.
 */
async function openBackupPage() {
  const backupUrl = chrome.runtime.getURL('backup.html');
  try {
    if (chrome.tabs?.query) {
      const existing = await chrome.tabs.query({ url: backupUrl });
      const tab = existing?.[0];
      if (tab && typeof tab.id === 'number') {
        if (typeof tab.windowId === 'number' && chrome.windows?.update) {
          await chrome.windows.update(tab.windowId, { focused: true }).catch(() => {});
        }
        await chrome.tabs.update(tab.id, { active: true });
        window.close();
        return;
      }
    }
    if (chrome.tabs?.create) {
      await chrome.tabs.create({ url: backupUrl });
    } else {
      window.open(backupUrl, '_blank', 'noopener');
    }
  } finally {
    window.close();
  }
}

/* ---------------- Clipboard Auto-Clear ---------------- */

async function clearClipboardNow({ userClicked = false, pending = false } = {}) {
  clearTimeout(state.clipboardTimerId);
  clearInterval(state.clipboardCountdownId);
  state.clipboardTimerId = null;
  state.clipboardCountdownId = null;
  el('clipboardBanner').classList.add('hidden');

  const ours = state.clipboardOurs;
  state.clipboardOurs = false;
  // Nothing of ours is waiting, so leave the clipboard alone.
  if (!userClicked && !pending && !ours) return;

  if (await eraseClipboard()) {
    await sendMsg({ type: 'SET_CLIPBOARD_DEADLINE', deadline: null }).catch(() => {});
  } else if (userClicked) {
    // The reminder stays, so the next open popup or Backup tab tries again.
    showToast('Could not clear the clipboard');
  }
}

function startClipboardCountdown(deadline) {
  clearTimeout(state.clipboardTimerId);
  clearInterval(state.clipboardCountdownId);
  state.clipboardOurs = true;
  const banner = el('clipboardBanner');
  const countEl = el('clipboardCountdown');
  const update = () => {
    const left = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
    countEl.textContent = String(left);
    if (left <= 0) clearClipboardNow();
  };
  banner.classList.remove('hidden');
  update();
  state.clipboardTimerId = setTimeout(
    () => clearClipboardNow(),
    Math.max(0, deadline - Date.now())
  );
  state.clipboardCountdownId = setInterval(update, 500);
}

/** Copy a code or key, and clear it later as set in Security. */
async function copySecretToClipboard(text, doneText = 'Copied') {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    showToast('Clipboard write failed');
    return false;
  }
  showToast(doneText);
  const secs = Number(state.settings.clipboardClearSeconds ?? 30);
  if (secs > 0) {
    const deadline = Date.now() + secs * 1000;
    await sendMsg({ type: 'SET_CLIPBOARD_DEADLINE', deadline }).catch(() => {});
    startClipboardCountdown(deadline);
  }
  return true;
}

/* ---------------- Activity & Locking ---------------- */

function reportActivity() {
  if (state.locked || !state.initialized) return;
  const now = Date.now();
  state.lastInteractionAt = now;
  if (now - state.lastActivitySentAt < 5000) return;
  state.lastActivitySentAt = now;
  sendMsg({ type: 'TOUCH_ACTIVITY' }).then((r) => { if (r?.locked) lockLocally(); }).catch(() => {});
}

function lockLocally() {
  clearClipboardNow({ userClicked: false }).catch(() => {});
  endSnip();
  state.locked = true;
  state.accounts = [];
  showLockView();
  // The PIN may have been removed or used up meanwhile, so ask the worker which form to show.
  sendMsg({ type: 'VAULT_STATUS' })
    .then((status) => {
      if (!state.locked) return;
      const pinChanged = Boolean(status?.pin?.ready) !== Boolean(state.pin?.ready);
      const couldRecover = canRecover();
      if (status?.pin) state.pin = status.pin;
      if (status?.recovery) state.recovery = status.recovery;
      const recChanged = canRecover() !== couldRecover;
      if (status?.settings) state.settings = { ...DEFAULT_SETTINGS, ...status.settings };
      // Re-render only when the form must change, so typed digits and open dialogs are kept.
      if (pinChanged) showLockView();
      else if (recChanged) {
        el('openRecoveryBtn').classList.toggle('hidden', !canRecover() || !el('recoveryForm').classList.contains('hidden'));
      }
    })
    .catch(() => {});
}

/** A new key that was saved but not confirmed yet also opens the vault. */
function canRecover() {
  return Boolean(state.recovery?.set || state.recovery?.pending);
}

/** Show the lock screen with the PIN form when a PIN can unlock now, else master password or recovery. */
function showLockView({ preferPassword = false, mode = 'auto' } = {}) {
  const effectiveMode = preferPassword ? 'password' : mode;
  const showRecovery = effectiveMode === 'recovery' && canRecover();
  const usePin = !showRecovery && effectiveMode !== 'password' && Boolean(state.pin?.ready);
  const showPassword = !showRecovery && !usePin;

  el('unlockPassword').value = '';
  el('unlockPin').value = '';
  el('recoveryKeyInput').value = '';
  el('recoveryNewPw').value = '';
  el('recoveryNewPwConfirm').value = '';
  el('recoveryNewHint').value = '';
  resetPasswordToggle(el('unlockPassword'), 'password');
  resetPasswordToggle(el('recoveryNewPw'), 'password');
  resetPasswordToggle(el('recoveryNewPwConfirm'), 'password');

  el('unlockError').classList.add('hidden');
  el('pinUnlockError').classList.add('hidden');
  el('recoveryError').classList.add('hidden');
  el('lockHintBox').classList.add('hidden');
  el('lockHintBox').textContent = '';

  const hasHint = Boolean(state.settings.passwordHint);
  el('showHintBtn').classList.toggle('hidden', !hasHint);
  el('showHintBtn').textContent = 'Show hint';

  el('pinLockForm').classList.toggle('hidden', !usePin);
  el('lockForm').classList.toggle('hidden', !showPassword);
  el('recoveryForm').classList.toggle('hidden', !showRecovery);
  el('usePinBtn').classList.toggle('hidden', !showPassword || !state.pin?.ready);
  el('openRecoveryBtn').classList.toggle('hidden', showRecovery || !canRecover());

  if (showRecovery) {
    el('lockSubtitle').textContent = 'Enter your Recovery Key to set a new master password.';
  } else if (usePin) {
    el('lockSubtitle').textContent = 'Enter your PIN to view your 2FA codes.';
  } else if (state.pin?.set && !state.pin?.ready) {
    // Chrome restarted, the extension updated, or five wrong PINs were entered.
    el('lockSubtitle').textContent = 'Enter your master password once. After that, your PIN works again.';
  } else {
    el('lockSubtitle').textContent = 'Enter your master password to view your 2FA codes.';
  }

  showView('lock');
  const focusId = showRecovery ? 'recoveryKeyInput' : usePin ? 'unlockPin' : 'unlockPassword';
  setTimeout(() => el(focusId).focus(), 20);
}

function updateQuickAccessBanner() {
  const banner = el('quickAccessBanner');
  if (!banner) return;
  let dismissed = false;
  try {
    dismissed = localStorage.getItem(QUICK_BANNER_DISMISS_KEY) === '1';
  } catch {
    dismissed = false;
  }
  const needsPin = !state.pin?.set;
  const unfinishedKey = Boolean(state.recovery?.pending);
  const needsRecovery = unfinishedKey || !state.recovery?.set;
  const show = state.initialized && !state.locked && !dismissed && (needsPin || needsRecovery);
  banner.classList.toggle('hidden', !show);
  el('quickRecoveryBtn').classList.toggle('hidden', !needsRecovery);
  el('quickRecoveryBtn').textContent = unfinishedKey ? 'Finish Recovery Key' : 'Save Recovery Key';
  el('quickPinBtn').classList.toggle('hidden', !needsPin);
}

/** Fill both fields and show the whole phrase below them, because it is longer than the field. */
function fillGeneratedPassphrase(pwInputId, confirmInputId) {
  const phrase = generatePassphrase();
  el(pwInputId).value = phrase;
  el(confirmInputId).value = phrase;
  const box = document.querySelector(`[data-passphrase-for="${pwInputId}"]`);
  box.querySelector('strong').textContent = phrase;
  box.classList.remove('hidden');
  box.scrollIntoView({ block: 'nearest' });
}

function hidePassphrases() {
  for (const box of document.querySelectorAll('[data-passphrase-for]')) {
    box.classList.add('hidden');
    box.querySelector('strong').textContent = '';
  }
}

/**
 * Check the hint before sending a form, so that a bad hint does not discard the password just typed.
 * @returns {boolean} False when the hint gives the password away. The error is shown and the hint is selected.
 */
function checkNewHint(hintInputId, errorId, password) {
  const problem = passwordHintError(el(hintInputId).value, password);
  if (!problem) return true;
  showInlineError(errorId, problem);
  el(hintInputId).focus();
  el(hintInputId).select();
  return false;
}

function renderRecoverySettings() {
  const { set = false, pending = false } = state.recovery || {};
  let text = 'Off. Without a Recovery Key or backup, a forgotten master password cannot be recovered.';
  if (pending) text = `Not finished. Enter your new Recovery Key to confirm that you saved it.${set ? ' Your old key works until then.' : ''}`;
  else if (set) text = 'On. Your saved Recovery Key can reset a forgotten master password.';
  let button = 'Set up Recovery Key';
  if (pending) button = 'Lost it? Make Another';
  else if (set) button = 'Generate New Recovery Key';
  el('recoveryStatusText').textContent = text;
  el('setupRecoveryKeyBtn').textContent = button;
  el('recoveryConfirmForm').classList.toggle('hidden', !pending);
  el('removeRecoveryKeyBtn').classList.toggle('hidden', !set && !pending);
}

function setRecoveryState(recovery) {
  state.recovery = { set: false, pending: false, ...recovery };
  renderRecoverySettings();
  updateQuickAccessBanner();
  updateAdvisorBadge();
}

function openRecoveryKeyModal(keyText) {
  state.generatedRecoveryKey = keyText;
  el('recoveryKeyDisplay').textContent = keyText;
  el('recoveryKeyNote').textContent = state.recovery?.set
    ? 'Your old key keeps working until you press the button below.'
    : 'Press the button below after you save the key.';
  openModal('recoveryKeyModal');
}

/**
 * Turn on a new Recovery Key once the user has saved it.
 * @returns {Promise<string>} Why it was not turned on, or '' when it was (or when the vault locked).
 */
async function confirmRecoveryKey(recoveryKey, button) {
  button.disabled = true;
  try {
    const res = await sendMsg({ type: 'VAULT_CONFIRM_RECOVERY_KEY', recoveryKey });
    if (res?.locked) { lockLocally(); return ''; }
    if (res?.recovery) setRecoveryState(res.recovery);
    if (!res?.ok) return res?.error || 'Could not turn on the Recovery Key.';
    showToast('Recovery Key is on');
    return '';
  } catch (err) {
    return err?.message || 'Could not turn on the Recovery Key.';
  } finally {
    button.disabled = false;
  }
}

async function startRecoveryKeySetup() {
  const { verified, result } = await runWithMasterPassword(
    { reason: 'Verify your master password to create a Recovery Key.', fresh: true },
    async (pw) => sendMsg({ type: 'VAULT_CREATE_RECOVERY_KEY', password: pw })
  );
  if (!verified) return;
  if (!result?.ok) {
    if (result?.locked) { lockLocally(); return; }
    showToast(result?.error || 'Could not create Recovery Key');
    return;
  }
  setRecoveryState(result.recovery);
  openRecoveryKeyModal(result.recoveryKey);
}

function renderPinSettings() {
  const pin = state.pin || {};
  let text = 'Off. You unlock with your master password only.';
  if (pin.set && pin.ready) text = 'On. Use your PIN to unlock until Chrome closes.';
  else if (pin.set) text = 'On, but your next unlock needs the master password. The PIN works again after that.';
  el('pinStatusText').textContent = text;
  el('pinSetupSummary').textContent = pin.set ? 'Change PIN' : 'Set up PIN';
  el('removePinBtn').classList.toggle('hidden', !pin.set);
  el('newPin').value = '';
  el('newPinConfirm').value = '';
  el('pinSetupError').classList.add('hidden');
}

/* ---------------- URL Filter & Account List ---------------- */

async function refreshActiveTabHost() {
  if (!chrome.tabs?.query) {
    state.activeTabHost = null;
    return;
  }
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    state.activeTabHost = parseTabHost(tabs?.[0]?.url || '');
  } catch {
    state.activeTabHost = null;
  }
}

function isUrlFilterActive() {
  return Boolean(state.settings.filterByCurrentUrl !== false && state.activeTabHost && !state.showAllOverride && !state.searchQuery.trim());
}

function getFilteredAccounts() {
  if (isUrlFilterActive()) return state.accounts.filter((a) => accountMatchesTabHost(a, state.activeTabHost));
  return searchAccounts(state.accounts, state.searchQuery);
}

function clearSearch() {
  state.searchQuery = '';
  el('searchInput').value = '';
  renderAccountList();
  el('searchInput').focus();
}

function updateSiteFilterBanner(matchCount) {
  const banner = el('siteFilterBanner');
  const label = el('siteFilterLabel');
  const btn = el('toggleSiteFilterBtn');
  const searching = Boolean(state.searchQuery.trim());
  const siteAvailable = state.settings.filterByCurrentUrl !== false && state.activeTabHost && state.accounts.length > 0;
  banner.classList.toggle('hidden', !searching && !siteAvailable);
  btn.classList.toggle('hidden', searching);
  el('clearSearchBtn').classList.toggle('hidden', !searching);
  if (searching) {
    label.textContent = `All sites · ${matchCount} of ${state.accounts.length} ${state.accounts.length === 1 ? 'account' : 'accounts'}`;
    return;
  }
  if (!siteAvailable) {
    label.textContent = '';
    return;
  }
  if (state.showAllOverride) {
    label.textContent = `Showing all (${state.accounts.length})`;
    btn.textContent = `Only ${state.activeTabHost.baseDomain}`;
  } else {
    const kinds = state.accounts.map((a) => accountTabMatchKind(a, state.activeTabHost)).filter(Boolean);
    const byName = kinds.filter((kind) => kind === 'name').length;
    label.textContent = `${kinds.length} matching ${state.activeTabHost.hostname}${byName ? ` (${byName} by name only, check the address)` : ''}`;
    btn.textContent = `Show all (${state.accounts.length})`;
  }
}

function wedgePath(fraction) {
  const clamped = Math.max(0, Math.min(0.999, fraction));
  if (clamped <= 0.002) return '';
  const cx = 14;
  const cy = 14;
  const r = 9.5;
  const angle = clamped * Math.PI * 2;
  const x = cx + r * Math.cos(angle);
  const y = cy + r * Math.sin(angle);
  const large = clamped > 0.5 ? 1 : 0;
  return `M ${cx} ${cy} L ${cx + r} ${cy} A ${r} ${r} 0 ${large} 1 ${x.toFixed(2)} ${y.toFixed(2)} Z`;
}

function createRingSvg() {
  const ns = 'http://www.w3.org/2000/svg';
  const wrap = document.createElement('div');
  wrap.className = 'ring-wrap';
  wrap.setAttribute('aria-label', '30 seconds remaining');
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('class', 'ring-svg');
  svg.setAttribute('width', '30');
  svg.setAttribute('height', '30');
  svg.setAttribute('viewBox', '0 0 28 28');
  svg.setAttribute('aria-hidden', 'true');
  const wedge = document.createElementNS(ns, 'path');
  wedge.setAttribute('class', 'ring-wedge');
  wedge.setAttribute('d', wedgePath(1));
  const track = document.createElementNS(ns, 'circle');
  track.setAttribute('class', 'ring-track');
  track.setAttribute('cx', '14'); track.setAttribute('cy', '14'); track.setAttribute('r', String(RING_R));
  const progress = document.createElementNS(ns, 'circle');
  progress.setAttribute('class', 'ring-progress');
  progress.setAttribute('cx', '14'); progress.setAttribute('cy', '14'); progress.setAttribute('r', String(RING_R));
  progress.setAttribute('stroke-dasharray', String(RING_C));
  progress.setAttribute('stroke-dashoffset', '0');
  svg.append(wedge, track, progress);
  const label = document.createElement('span');
  label.className = 'ring-label';
  label.setAttribute('aria-hidden', 'true');
  label.textContent = '30';
  wrap.append(svg, label);
  return { wrap, wedge, progress, label };
}

function makeMiniSvg(kind) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('width', '12');
  svg.setAttribute('height', '12');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2.2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  const add = (tag, attrs) => {
    const n = document.createElementNS(ns, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    svg.appendChild(n);
  };
  if (kind === 'up') {
    add('polyline', { points: '18 15 12 9 6 15' });
  } else if (kind === 'down') {
    add('polyline', { points: '6 9 12 15 18 9' });
  } else if (kind === 'copy') {
    add('rect', { x: '9', y: '9', width: '13', height: '13', rx: '2' });
    add('path', { d: 'M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1' });
  } else if (kind === 'edit') {
    add('path', { d: 'M12 20h9' });
    add('path', { d: 'M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z' });
  } else if (kind === 'delete') {
    add('polyline', { points: '3 6 5 6 21 6' });
    add('path', { d: 'M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2' });
  } else if (kind === 'more') {
    add('circle', { cx: '12', cy: '5', r: '1.8', fill: 'currentColor', stroke: 'none' });
    add('circle', { cx: '12', cy: '12', r: '1.8', fill: 'currentColor', stroke: 'none' });
    add('circle', { cx: '12', cy: '19', r: '1.8', fill: 'currentColor', stroke: 'none' });
  }
  return svg;
}

function closeAllCardMenus({ restoreFocus = false } = {}) {
  let focusTarget = null;
  document.querySelectorAll('#accountList .account-card.menu-open').forEach((card) => {
    card.classList.remove('menu-open');
    const menu = card.querySelector('.account-actions');
    const btn = card.querySelector('.card-more-btn');
    if (menu) {
      menu.classList.add('hidden');
      menu.classList.remove('open-up');
    }
    if (btn) {
      btn.setAttribute('aria-expanded', 'false');
      if (restoreFocus && !focusTarget) focusTarget = btn;
    }
  });
  if (focusTarget) focusTarget.focus();
}

async function reorderAccounts(orderedIds) {
  const res = await sendMsg({ type: 'VAULT_REORDER_ACCOUNTS', orderedIds });
  if (!res?.ok) {
    if (res?.locked) { lockLocally(); return; }
    showToast(res?.error || 'Could not reorder');
    return;
  }
  state.accounts = res.accounts || [];
  renderAccountList();
}

async function moveAccount(idx, delta) {
  const target = idx + delta;
  if (target < 0 || target >= state.accounts.length) return;
  const ids = state.accounts.map((a) => a.id);
  const [item] = ids.splice(idx, 1);
  ids.splice(target, 0, item);
  await reorderAccounts(ids);
}

async function reorderByIds(srcId, dstId) {
  if (srcId === dstId) return;
  const ids = state.accounts.map((a) => a.id);
  const from = ids.indexOf(srcId);
  const to = ids.indexOf(dstId);
  if (from === -1 || to === -1) return;
  const [moved] = ids.splice(from, 1);
  ids.splice(to, 0, moved);
  await reorderAccounts(ids);
}

function renderAccountList() {
  const listEl = el('accountList');
  const emptyEl = el('emptyState');
  const filtered = getFilteredAccounts();
  const isSearching = state.searchQuery.trim().length > 0;
  const urlFiltered = isUrlFilterActive();

  updateSiteFilterBanner(filtered.length);
  listEl.textContent = '';
  state.renderedCards.clear();
  state.lastRenderKeys.clear();

  if (filtered.length === 0) {
    listEl.classList.add('hidden');
    emptyEl.classList.remove('hidden');
    if (isSearching) {
      el('emptyTitle').textContent = 'No matching accounts';
      el('emptyDesc').textContent = 'Try another issuer or account name.';
      el('emptyActions').classList.add('hidden');
      el('emptySiteActions').classList.add('hidden');
    } else if (urlFiltered && state.accounts.length > 0) {
      el('emptyTitle').textContent = `No OTPs for ${state.activeTabHost.hostname}`;
      el('emptyDesc').textContent = 'No saved accounts match this site URL.';
      el('emptyActions').classList.add('hidden');
      el('emptySiteActions').classList.remove('hidden');
      el('emptyShowAllBtn').textContent = `Show all (${state.accounts.length})`;
      el('emptyAddForSiteBtn').textContent = `+ Add for ${state.activeTabHost.baseDomain}`;
    } else {
      el('emptyTitle').textContent = 'No accounts yet';
      el('emptyDesc').textContent = 'Secure your logins with 2FA codes stored encrypted on this device.';
      el('emptyActions').classList.remove('hidden');
      el('emptySiteActions').classList.add('hidden');
    }
    return;
  }

  emptyEl.classList.add('hidden');
  listEl.classList.remove('hidden');
  const canReorder = !isSearching && !urlFiltered;

  // Reordering is available only when this index is also the saved account index.
  filtered.forEach((acc, globalIdx) => {
    const li = document.createElement('li');
    li.className = 'account-card';
    li.dataset.id = acc.id;

    if (canReorder) {
      li.draggable = true;
      li.addEventListener('dragstart', (e) => { li.classList.add('dragging'); e.dataTransfer.setData('text/plain', acc.id); });
      li.addEventListener('dragend', () => li.classList.remove('dragging'));
      li.addEventListener('dragover', (e) => e.preventDefault());
      li.addEventListener('drop', (e) => { e.preventDefault(); const s = e.dataTransfer.getData('text/plain'); if (s) reorderByIds(s, acc.id); });
    }

    const issuerLabel = String(acc.issuer || '');
    const nameLabel = String(acc.name || '');

    const copyBtn = document.createElement('button');
    copyBtn.type = 'button';
    copyBtn.className = 'account-copy-btn';
    copyBtn.setAttribute('aria-label', `Copy code for ${issuerLabel} (${nameLabel})`);

    const topRow = document.createElement('div');
    topRow.className = 'account-top-row';

    const avatar = document.createElement('span');
    avatar.className = `issuer-avatar av-${avatarIndex(issuerLabel)}`;
    avatar.setAttribute('aria-hidden', 'true');
    const firstGlyph = Array.from(issuerLabel.trim())[0] || '?';
    avatar.textContent = firstGlyph.toUpperCase();

    const meta = document.createElement('div');
    meta.className = 'account-meta';
    const issuerEl = document.createElement('div');
    issuerEl.className = 'account-issuer';
    issuerEl.setAttribute('dir', 'auto');
    issuerEl.textContent = issuerLabel;
    issuerEl.setAttribute('title', issuerLabel);
    const nameEl = document.createElement('div');
    nameEl.className = 'account-name';
    nameEl.setAttribute('dir', 'auto');
    nameEl.textContent = nameLabel;
    nameEl.setAttribute('title', nameLabel);
    meta.append(issuerEl, nameEl);
    if (hasMixedScripts(issuerLabel) || hasMixedScripts(nameLabel)) {
      const warnEl = document.createElement('div');
      warnEl.className = 'account-lookalike';
      warnEl.textContent = 'Mixes letters from different alphabets. Check the name.';
      meta.append(warnEl);
    }
    topRow.append(avatar, meta);

    const codeWrap = document.createElement('div');
    codeWrap.className = 'account-code-wrap';
    const codeStack = document.createElement('div');
    codeStack.className = 'code-stack';
    const codeEl = document.createElement('span');
    codeEl.className = 'account-code';
    codeEl.textContent = acc.digits === 8 ? '•••• ••••' : '••• •••';
    const nextEl = document.createElement('span');
    nextEl.className = 'next-code-hint hidden';
    codeStack.append(codeEl, nextEl);
    const ring = createRingSvg();
    codeWrap.append(codeStack, ring.wrap);
    copyBtn.append(topRow, codeWrap);

    const resolveAccountCode = async () => {
      let entry = state.currentCodes.get(acc.id);
      const current = () => isCurrentCode(entry, acc.period || 30,
        Date.now() + Number(state.settings.timeOffsetSeconds || 0) * 1000);
      if (!current()) {
        const res = await sendMsg({ type: 'VAULT_GET_CODES', ids: [acc.id] }).catch(() => null);
        if (res?.locked) { lockLocally(); return null; }
        if (res?.ok && res.codes?.[acc.id]) {
          entry = res.codes[acc.id];
          state.currentCodes.set(acc.id, entry);
        }
      }
      if (!current()) {
        showToast('Code unavailable. Try again.');
        return null;
      }
      return entry;
    };

    const revealTemporarily = (entry) => {
      state.autoMaskedIds.delete(acc.id);
      state.revealedIds.add(acc.id);
      codeEl.textContent = formatCode(entry.code, acc.digits || 6, false);
      if (state.settings.autoMaskAfterCopy !== false) {
        clearTimeout(state.revealTimers.get(acc.id));
        const tid = setTimeout(() => {
          state.revealTimers.delete(acc.id);
          state.revealedIds.delete(acc.id);
          if (state.settings.maskCodes === false) state.autoMaskedIds.add(acc.id);
          state.lastRenderKeys.delete(acc.id);
          const latest = state.currentCodes.get(acc.id);
          const refs = state.renderedCards.get(acc.id);
          if (latest?.code && refs) {
            refs.codeEl.textContent = formatCode(latest.code, acc.digits || 6, isAccountMasked(acc.id));
            refs.nextEl.classList.add('hidden');
          }
        }, AUTO_MASK_MS);
        state.revealTimers.set(acc.id, tid);
      }
    };

    const triggerCopy = async () => {
      const entry = await resolveAccountCode();
      if (!entry) return;
      revealTemporarily(entry);
      if (await copySecretToClipboard(entry.code)) {
        li.classList.add('copied');
        setTimeout(() => li.classList.remove('copied'), 450);
      }
    };

    copyBtn.addEventListener('click', () => {
      triggerCopy();
    });

    const rail = document.createElement('div');
    rail.className = 'account-rail';

    const moreBtn = document.createElement('button');
    moreBtn.type = 'button';
    moreBtn.className = 'card-more-btn';
    moreBtn.setAttribute('title', 'More actions');
    moreBtn.setAttribute('aria-label', `More actions for ${issuerLabel} (${nameLabel})`);
    moreBtn.setAttribute('aria-haspopup', 'menu');
    moreBtn.setAttribute('aria-expanded', 'false');
    moreBtn.appendChild(makeMiniSvg('more'));

    const actions = document.createElement('div');
    actions.className = 'account-actions hidden';
    actions.setAttribute('role', 'menu');
    actions.setAttribute('aria-label', `Actions for ${issuerLabel} (${nameLabel})`);

    const mkBtn = (iconKind, title, label, disabled, cls, fn, { textLabel = '', role = null } = {}) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = `mini-btn ${cls || ''}`.trim();
      b.appendChild(makeMiniSvg(iconKind));
      if (textLabel) {
        const span = document.createElement('span');
        span.textContent = textLabel;
        b.appendChild(span);
      }
      b.setAttribute('title', title);
      b.setAttribute('aria-label', label);
      if (role) b.setAttribute('role', role);
      b.disabled = disabled;
      b.addEventListener('click', (e) => {
        e.stopPropagation();
        if (role === 'menuitem') closeAllCardMenus();
        fn();
      });
      return b;
    };

    const copyMiniBtn = mkBtn(
      'copy',
      'Copy code',
      `Copy TOTP code for ${issuerLabel}`,
      false,
      '',
      triggerCopy
    );

    actions.append(
      mkBtn('up', canReorder ? 'Move up' : 'Show all to reorder', `Move ${issuerLabel} up`, !canReorder || globalIdx <= 0, '', () => moveAccount(globalIdx, -1), { textLabel: 'Move up', role: 'menuitem' }),
      mkBtn('down', canReorder ? 'Move down' : 'Show all to reorder', `Move ${issuerLabel} down`, !canReorder || globalIdx >= state.accounts.length - 1, '', () => moveAccount(globalIdx, 1), { textLabel: 'Move down', role: 'menuitem' }),
      mkBtn('edit', 'Edit', `Edit ${issuerLabel} (${nameLabel})`, false, '', () => openEditAccountModal(acc), { textLabel: 'Edit', role: 'menuitem' }),
      mkBtn('delete', 'Delete', `Delete ${issuerLabel} (${nameLabel})`, false, 'delete', () => confirmDeleteAccount(acc), { textLabel: 'Delete', role: 'menuitem' })
    );

    actions.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        const items = Array.from(actions.querySelectorAll('button:not(:disabled)'));
        const idx = items.indexOf(document.activeElement);
        if (idx !== -1 && items.length > 0) {
          e.preventDefault();
          e.stopPropagation();
          items[(idx + (e.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length].focus();
        }
      }
    });

    moreBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      const willOpen = actions.classList.contains('hidden');
      closeAllCardMenus();
      if (!willOpen) return;
      const scroller = listEl.closest('.main-scroll');
      const cardRect = li.getBoundingClientRect();
      const scrollRect = scroller ? scroller.getBoundingClientRect() : { bottom: window.innerHeight };
      actions.classList.toggle('open-up', scrollRect.bottom - cardRect.top < 168);
      li.classList.add('menu-open');
      actions.classList.remove('hidden');
      moreBtn.setAttribute('aria-expanded', 'true');
      actions.querySelector('button:not(:disabled)')?.focus();
    });

    rail.append(moreBtn, copyMiniBtn);
    li.append(copyBtn, rail, actions);
    listEl.appendChild(li);

    state.renderedCards.set(acc.id, { acc, copyBtn, codeEl, nextEl, ringWrap: ring.wrap, ringWedge: ring.wedge, ringProgress: ring.progress, ringLabel: ring.label });
  });

  updateTotpTick();
}

async function updateTotpTick() {
  const autoLockMin = Number(state.settings.autoLockMinutes ?? 5);
  if (autoLockMin > 0 && Date.now() - state.lastInteractionAt >= autoLockMin * 60_000) {
    await sendMsg({ type: 'VAULT_LOCK' }).catch(() => {});
    lockLocally();
    return;
  }

  const now = Date.now() + Number(state.settings.timeOffsetSeconds || 0) * 1000;
  // Use the rendered set rather than matching every label again four times per second.
  const visible = Array.from(state.renderedCards.values(), (card) => card.acc);
  if (visible.length === 0) return;

  const staleIds = [];

  for (const acc of visible) {
    const refs = state.renderedCards.get(acc.id);
    if (!refs) continue;
    const period = acc.period || 30;
    const win = getTotpWindow(period, now);
    refs.ringProgress.setAttribute('stroke-dashoffset', (RING_C * (1 - win.progress)).toFixed(2));
    refs.ringLabel.textContent = String(win.remainingSeconds);
    refs.ringWrap.setAttribute('aria-label', `${win.remainingSeconds} seconds remaining`);

    const isDanger = win.remainingSeconds <= 5;
    const isWarn = !isDanger && win.remainingSeconds <= 10;
    refs.ringProgress.classList.toggle('danger', isDanger);
    refs.ringProgress.classList.toggle('warn', isWarn);
    if (refs.ringWedge) {
      refs.ringWedge.setAttribute('d', wedgePath(win.progress));
      refs.ringWedge.classList.toggle('danger', isDanger);
      refs.ringWedge.classList.toggle('warn', isWarn);
    }
    refs.codeEl.classList.toggle('expiring', isDanger);

    const masked = isAccountMasked(acc.id);
    const cached = state.currentCodes.get(acc.id);
    if (!cached || String(cached.counter) !== String(win.counter) || (isDanger && !masked && !cached.nextCode)) {
      staleIds.push(acc.id);
    }
  }

  if (staleIds.length > 0 && !state.fetchingCodes) {
    state.fetchingCodes = true;
    try {
      const res = await sendMsg({ type: 'VAULT_GET_CODES', ids: staleIds });
      if (state.locked) return;
      if (res?.locked) {
        lockLocally();
        return;
      }
      if (res?.ok && res.codes) {
        for (const [id, codeObj] of Object.entries(res.codes)) {
          state.currentCodes.set(id, codeObj);
        }
      }
    } catch {
      // Retry on next tick
    } finally {
      state.fetchingCodes = false;
    }
  }

  for (const acc of visible) {
    const refs = state.renderedCards.get(acc.id);
    if (!refs) continue;
    const period = acc.period || 30;
    const win = getTotpWindow(period, now);
    const isDanger = win.remainingSeconds <= 5;
    const masked = isAccountMasked(acc.id);
    const entry = state.currentCodes.get(acc.id);
    const renderKey = `${win.counter}:${entry?.code || ''}:${entry?.nextCode || ''}:${masked}:${isDanger}:${state.settings.groupCodes !== false}`;
    if (state.lastRenderKeys.get(acc.id) === renderKey) continue;

    if (!entry?.code) {
      refs.codeEl.textContent = formatCode('', acc.digits || 6, true);
      refs.nextEl.classList.add('hidden');
      continue;
    }

    refs.codeEl.textContent = formatCode(entry.code, acc.digits || 6, masked);
    if (isDanger && !masked && entry.nextCode) {
      refs.nextEl.textContent = `Next ${formatCode(entry.nextCode, acc.digits || 6, false)}`;
      refs.nextEl.classList.remove('hidden');
    } else {
      refs.nextEl.classList.add('hidden');
    }
    state.lastRenderKeys.set(acc.id, renderKey);
  }
}

function startTotpTicker() {
  stopTotpTicker();
  state.lastInteractionAt = Date.now();
  updateTotpTick();
  state.tickTimerId = setInterval(updateTotpTick, 250);
}

function stopTotpTicker() {
  clearInterval(state.tickTimerId);
  state.tickTimerId = null;
}

/* ---------------- Manual Add / Edit Account Sheet ---------------- */

function resetAccountForm() {
  el('editAccountId').value = '';
  el('accIssuer').value = '';
  el('accName').value = '';
  el('accSecret').value = '';
  resetPasswordToggle(el('accSecret'), 'secret');
  el('accSecret').required = true;
  el('accSecret').placeholder = 'JBSWY3DPEHPK3PXP';
  el('accAlgorithm').value = 'SHA1';
  el('accDigits').value = '6';
  el('accPeriod').value = '30';
}

/* ---------------- Scan QR: a selected area or the whole visible tab ---------------- */

// The tab screenshot lives here only while the user selects an area. endSnip() wipes it.
// epoch changes on every wipe (sheet closed, tab switched, lock), so a capture or scan that finishes
// later is dropped; scanSeq drops a selection scan replaced by a newer box.
const snip = { image: null, start: null, selection: null, pointerId: null, epoch: 0, scanSeq: 0 };

function hideSheetMessages() {
  el('sheetError').classList.add('hidden');
  el('sheetStatus').classList.add('hidden');
  el('snipError').classList.add('hidden');
  el('snipHint').classList.remove('hidden');
}

function showSheetError(message) {
  // While selecting, the message replaces the hint above the screenshot, where it always fits on screen.
  if (isSnipping()) {
    el('snipError').textContent = message;
    el('snipError').classList.remove('hidden');
    el('snipHint').classList.add('hidden');
    return;
  }
  el('sheetError').textContent = message;
  el('sheetError').classList.remove('hidden');
}

async function captureActiveTabPng() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  const activeTab = tabs?.[0];
  const tabUrl = activeTab?.url || '';
  if (
    /^(chrome|chrome-extension|edge|about|devtools):/i.test(tabUrl) ||
    tabUrl.startsWith('https://chromewebstore.google.com/') ||
    tabUrl.startsWith('https://chrome.google.com/webstore')
  ) {
    throw new Error('Browser system pages cannot be captured. Open a webpage with a 2FA QR code first.');
  }
  try {
    return typeof activeTab?.windowId === 'number'
      ? await chrome.tabs.captureVisibleTab(activeTab.windowId, { format: 'png' })
      : await chrome.tabs.captureVisibleTab({ format: 'png' });
  } catch (capErr) {
    const msg = capErr?.message || '';
    if (/activeTab|permission/i.test(msg)) {
      throw new Error('Tab capture permission unavailable. Click the extension icon while viewing the webpage with the QR code.');
    }
    throw new Error(msg ? `Unable to capture tab: ${msg}` : 'Cannot capture this page.');
  }
}

function fillFormFromScan(parsed) {
  switchAddTab('manual');
  el('accIssuer').value = parsed.issuer;
  el('accName').value = parsed.name;
  el('accSecret').value = parsed.secret;
  resetPasswordToggle(el('accSecret'), 'secret');
  el('accAlgorithm').value = parsed.algorithm;
  el('accDigits').value = String(parsed.digits);
  el('accPeriod').value = String(parsed.period);
  el('sheetStatus').textContent = 'QR code found — review details and click Save Account.';
  el('sheetStatus').classList.remove('hidden');
  el('saveAccountBtn').focus();
}

function isSnipping() {
  return !el('snipPanel').classList.contains('hidden');
}

function loadSnipImage(dataUrl) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error('Could not show the captured tab.'));
    img.src = dataUrl;
  });
}

function drawSnip() {
  const canvas = el('snipCanvas');
  const ctx = canvas.getContext('2d');
  if (!snip.image || !ctx || canvas.width === 0) return;
  ctx.drawImage(snip.image, 0, 0);
  const sel = snip.selection;
  if (!sel || sel.width < 1 || sel.height < 1) return;
  ctx.fillStyle = 'rgba(15, 23, 42, 0.55)';
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.drawImage(snip.image, sel.x, sel.y, sel.width, sel.height, sel.x, sel.y, sel.width, sel.height);
  ctx.lineWidth = Math.max(2, Math.round(canvas.width / 400));
  ctx.strokeStyle = '#3b82f6';
  ctx.strokeRect(sel.x, sel.y, sel.width, sel.height);
}

function snipCrop() {
  const canvas = el('snipCanvas');
  return cropRect(snip.selection, canvas.width, canvas.height);
}

function snipPointFromEvent(e) {
  const canvas = el('snipCanvas');
  return clientToImagePoint(e.clientX, e.clientY, canvas.getBoundingClientRect(), canvas.width, canvas.height);
}

function endSnip() {
  snip.epoch += 1;
  snip.scanSeq += 1;
  if (snip.image) snip.image.removeAttribute('src');
  snip.image = null;
  snip.start = null;
  snip.selection = null;
  snip.pointerId = null;
  const canvas = el('snipCanvas');
  // Resizing a canvas discards its pixels, so the screenshot does not stay in the popup.
  canvas.width = 0;
  canvas.height = 0;
  document.documentElement.classList.remove('is-snipping');
  el('snipPanel').classList.add('hidden');
  el('snipError').classList.add('hidden');
  el('snipHint').classList.remove('hidden');
  el('scanChoice').classList.remove('hidden');
  el('snipScanBtn').disabled = true;
  el('snipScanBtn').textContent = 'Scan Selection';
}

async function startSnip() {
  const btn = el('snipQrBtn');
  const label = btn.querySelector('span');
  const prevText = label?.textContent || 'Select QR Area';
  hideSheetMessages();
  endSnip();
  const epoch = snip.epoch;
  btn.disabled = true;
  if (label) label.textContent = 'Capturing tab...';
  try {
    const png = await captureActiveTabPng();
    const img = await loadSnipImage(png);
    // Locking, switching tabs or closing the sheet during the capture drops the screenshot.
    if (epoch !== snip.epoch || state.locked) {
      img.removeAttribute('src');
      return;
    }
    snip.image = img;
    const canvas = el('snipCanvas');
    canvas.width = img.naturalWidth;
    canvas.height = img.naturalHeight;
    document.documentElement.classList.add('is-snipping');
    el('scanChoice').classList.add('hidden');
    el('snipPanel').classList.remove('hidden');
    drawSnip();
  } catch (err) {
    if (epoch === snip.epoch) showSheetError(err?.message || 'Could not capture the tab.');
  } finally {
    btn.disabled = false;
    if (label) label.textContent = prevText;
  }
}

async function scanSnipSelection() {
  const crop = snipCrop();
  if (!snip.image || !crop) {
    showSheetError('Drag a box around the QR code first.');
    return;
  }
  const epoch = snip.epoch;
  const seq = ++snip.scanSeq;
  // Decode only the selected area, cut from the original screenshot rather than the dimmed preview.
  const piece = document.createElement('canvas');
  piece.width = crop.sw;
  piece.height = crop.sh;
  piece.getContext('2d').drawImage(snip.image, crop.sx, crop.sy, crop.sw, crop.sh, 0, 0, crop.sw, crop.sh);
  const dataUrl = piece.toDataURL('image/png');
  piece.width = 0;
  piece.height = 0;

  const btn = el('snipScanBtn');
  btn.disabled = true;
  btn.textContent = 'Scanning...';
  hideSheetMessages();
  try {
    const parsed = await scanSingleTotpFromTabImage(dataUrl, { context: 'selection' });
    if (epoch !== snip.epoch || seq !== snip.scanSeq || state.locked) return;
    endSnip();
    fillFormFromScan(parsed);
  } catch (err) {
    if (epoch === snip.epoch && seq === snip.scanSeq) {
      showSheetError(err?.message || 'Could not scan the selected area.');
    }
  } finally {
    if (epoch === snip.epoch && seq === snip.scanSeq) {
      btn.textContent = 'Scan Selection';
      btn.disabled = !snipCrop();
    }
  }
}

function wireSnipCanvas() {
  const canvas = el('snipCanvas');
  canvas.addEventListener('pointerdown', (e) => {
    if (!snip.image || e.button !== 0) return;
    const point = snipPointFromEvent(e);
    if (!point) return;
    e.preventDefault();
    snip.scanSeq += 1;
    snip.start = point;
    snip.selection = null;
    snip.pointerId = e.pointerId;
    canvas.setPointerCapture?.(e.pointerId);
    // Messages stay until the scan starts: hiding one now would move the canvas under the pointer.
    el('snipScanBtn').disabled = true;
    el('snipScanBtn').textContent = 'Scan Selection';
    drawSnip();
  });
  canvas.addEventListener('pointermove', (e) => {
    if (!snip.start || e.pointerId !== snip.pointerId) return;
    const point = snipPointFromEvent(e);
    if (!point) return;
    snip.selection = normalizeSelection(snip.start, point);
    drawSnip();
  });
  const finishDrag = (e) => {
    if (!snip.start || e.pointerId !== snip.pointerId) return;
    if (e.type === 'pointerup') {
      const point = snipPointFromEvent(e);
      if (point) snip.selection = normalizeSelection(snip.start, point);
    } else {
      // The browser took the pointer away (for example a touch turned into a scroll): drop the box.
      snip.selection = null;
    }
    snip.start = null;
    snip.pointerId = null;
    if (canvas.hasPointerCapture?.(e.pointerId)) canvas.releasePointerCapture(e.pointerId);
    // A click or a tiny drag is not a selection.
    if (!snipCrop()) snip.selection = null;
    drawSnip();
    el('snipScanBtn').disabled = !snipCrop();
    // Like a snipping tool, releasing the mouse scans the box right away.
    if (snip.selection) scanSnipSelection();
  };
  canvas.addEventListener('pointerup', finishDrag);
  canvas.addEventListener('pointercancel', finishDrag);
}

function switchAddTab(tab) {
  endSnip();
  const isScan = tab === 'scan';
  el('tabManualAdd').classList.toggle('active', !isScan);
  el('tabManualAdd').setAttribute('aria-selected', String(!isScan));
  el('tabScanQr').classList.toggle('active', isScan);
  el('tabScanQr').setAttribute('aria-selected', String(isScan));
  el('accountForm').classList.toggle('hidden', isScan);
  el('scanTabSection').classList.toggle('hidden', !isScan);
  el('sheetError').classList.add('hidden');
  el('sheetStatus').classList.add('hidden');
}

function openAddAccountSheet(prefillSite = false) {
  resetAccountForm();
  el('accountModalTitle').textContent = 'Add Account';
  el('accountAddTabs').classList.remove('hidden');
  switchAddTab('manual');
  if (prefillSite && state.activeTabHost) {
    el('accIssuer').value = state.activeTabHost.sld;
  }
  openModal('accountModal');
}

function openEditAccountModal(acc) {
  openAddAccountSheet(false);
  el('accountModalTitle').textContent = 'Edit Account';
  el('accountAddTabs').classList.add('hidden');
  el('scanTabSection').classList.add('hidden');
  el('accountForm').classList.remove('hidden');
  el('editAccountId').value = acc.id;
  el('accIssuer').value = acc.issuer;
  el('accName').value = acc.name;
  el('accSecret').required = false;
  el('accSecret').placeholder = 'Leave blank to keep existing secret';
  el('accAlgorithm').value = acc.algorithm || 'SHA1';
  el('accDigits').value = String(acc.digits || 6);
  el('accPeriod').value = String(acc.period || 30);
}

async function confirmDeleteAccount(acc) {
  const ok = await askConfirm({
    title: 'Delete Account',
    message: `Remove "${acc.issuer}" (${acc.name})? Make sure you have a backup or disabled 2FA on that service first.`,
    okLabel: 'Delete',
    danger: true,
  });
  if (!ok) return;

  const { verified, result } = await runWithMasterPassword(
    { reason: `Verify your master password to delete "${acc.issuer}".`, fresh: true },
    async (pw) => sendMsg({
      type: 'VAULT_DELETE_ACCOUNT',
      accountId: acc.id,
      password: pw,
    })
  );
  if (!verified) return;
  if (!result?.ok) {
    if (result?.locked) { lockLocally(); return; }
    showToast(result?.error || 'Could not delete account');
    return;
  }
  state.accounts = result.accounts || [];
  state.currentCodes.delete(acc.id);
  renderAccountList();
  showToast('Account deleted');
}

/* ---------------- Options Panels ---------------- */

function computeAdvisorChecks() {
  const checks = [];
  if (state.accounts.length === 0) {
    checks.push({ lvl: 'muted', badge: 'Info', title: 'No accounts saved', detail: 'Add an account manually or open Backup & Restore to migrate from Google Authenticator.' });
  } else {
    const short = state.accounts.filter((a) => Boolean(a.weakSecret));
    checks.push(short.length
      ? { lvl: 'warn', badge: 'Warning', title: `${short.length} short secret(s) (<80 bits)`, detail: short.map((a) => a.issuer).join(', ') }
      : { lvl: 'ok', badge: 'Pass', title: 'All secrets >= 80 bits', detail: `${state.accounts.length} account(s) checked.` });
  }
  checks.push(Number(state.settings.autoLockMinutes ?? 5) === 0
    ? { lvl: 'warn', badge: 'Warning', title: 'Idle auto-lock disabled', detail: 'Enable 1–30 min timeout in Security.' }
    : { lvl: 'ok', badge: 'Pass', title: `Idle auto-lock (${state.settings.autoLockMinutes} min)`, detail: 'Session key stays in memory only.' });
  if (state.recovery?.pending) {
    checks.push({ lvl: 'warn', badge: 'Warning', title: 'Recovery Key not finished', detail: 'Enter your new Recovery Key in Security to confirm that you saved it.' });
  } else {
    checks.push(!state.recovery?.set
      ? { lvl: 'warn', badge: 'Tip', title: 'No Recovery Key set', detail: 'Create one in Security so a forgotten master password will not lock you out.' }
      : { lvl: 'ok', badge: 'Pass', title: 'Recovery Key active', detail: 'Can reset a forgotten master password offline.' });
  }
  checks.push(!state.settings.lastBackupAt && state.accounts.length
    ? { lvl: 'warn', badge: 'Tip', title: 'No encrypted backup yet', detail: 'Use Menu → Backup & Restore to save an encrypted .authbackup.' }
    : { lvl: 'ok', badge: 'Pass', title: state.settings.lastBackupAt ? 'Encrypted backup recorded' : 'Backup ready', detail: state.settings.lastBackupAt ? new Date(state.settings.lastBackupAt).toLocaleString() : 'Vault initialized.' });
  return checks;
}

function updateAdvisorBadge() {
  const warns = computeAdvisorChecks().filter((c) => c.lvl === 'warn').length;
  const b = el('advisorCountBadge');
  b.textContent = String(warns);
  b.classList.toggle('hidden', warns === 0);
}

function showOptionsMenu() {
  clearSensitiveFields('settingsModal');
  clearInterval(state.clockTimerId);
  state.clockTimerId = null;
  state.activeOptionPanel = null;
  el('optionsBackBtn').classList.add('hidden');
  el('settingsModalTitle').textContent = (I18N[state.settings.language] || I18N.en).opts;
  el('optionsMenuPane').classList.remove('hidden');
  el('optionsSubPane').classList.add('hidden');
  el('settingsStatus').classList.add('hidden');
  updateAdvisorBadge();
}

async function openOptionPanel(key) {
  state.activeOptionPanel = key;
  el('optionsMenuPane').classList.add('hidden');
  el('optionsSubPane').classList.remove('hidden');
  el('optionsBackBtn').classList.remove('hidden');
  el('settingsStatus').classList.add('hidden');
  el('settingsModalTitle').textContent = OPTION_TITLES[key] || 'Options';
  document.querySelectorAll('.option-panel').forEach((p) => p.classList.toggle('hidden', p.id !== `panel-${key}`));
  clearInterval(state.clockTimerId);

  if (key === 'advisor') {
    const ul = el('advisorList'); ul.textContent = '';
    for (const c of computeAdvisorChecks()) {
      const li = document.createElement('li'); li.className = 'info-item';
      const row = document.createElement('div'); row.className = 'info-item-row';
      const t = document.createElement('strong'); t.textContent = c.title;
      const b = document.createElement('span'); b.className = `badge badge-${c.lvl === 'ok' ? 'ok' : c.lvl === 'warn' ? 'warn' : 'muted'}`; b.textContent = c.badge;
      const d = document.createElement('span'); d.textContent = c.detail;
      row.append(t, b); li.append(row, d); ul.appendChild(li);
    }
  } else if (key === 'permissions') {
    const ul = el('permissionsList'); ul.textContent = '';
    const desc = { storage: 'Encrypted local vault & memory-only session key.', activeTab: 'Reads active tab URL for Smart Filter & scans a TOTP QR on click only.', clipboardWrite: 'Copies codes & clears clipboard after timeout.', alarms: 'Wakes suspended worker to clear idle session keys on time.' };
    let perms = { permissions: ['storage', 'activeTab', 'clipboardWrite', 'alarms'], origins: [] };
    try { if (chrome.permissions?.getAll) perms = await chrome.permissions.getAll(); } catch { /* fallback */ }
    for (const p of perms.permissions || []) {
      const li = document.createElement('li'); li.className = 'info-item';
      const row = document.createElement('div'); row.className = 'info-item-row';
      const n = document.createElement('strong'); n.textContent = p;
      const b = document.createElement('span'); b.className = 'badge badge-ok'; b.textContent = 'Granted';
      const d = document.createElement('span'); d.textContent = desc[p] || 'Manifest permission.';
      row.append(n, b); li.append(row, d); ul.appendChild(li);
    }
    const h = document.createElement('li'); h.className = 'info-item';
    const ht = document.createElement('strong'); ht.textContent = 'Host Access';
    const hd = document.createElement('span'); hd.textContent = (perms.origins || []).length ? perms.origins.join(', ') : 'None (0 websites).';
    h.append(ht, hd); ul.appendChild(h);
  } else if (key === 'security') {
    el('autoLockSelect').value = String(state.settings.autoLockMinutes ?? 5);
    el('clipboardClearSelect').value = String(state.settings.clipboardClearSeconds ?? 30);
    el('settingsHintInput').value = state.settings.passwordHint || '';
    el('newMasterPw').value = '';
    el('newMasterPwConfirm').value = '';
    renderRecoverySettings();
    renderPinSettings();
    sendMsg({ type: 'VAULT_STATUS' })
      .then((status) => {
        if (state.activeOptionPanel !== 'security') return;
        if (status?.pin) { state.pin = status.pin; renderPinSettings(); }
        if (status?.recovery) { state.recovery = status.recovery; renderRecoverySettings(); }
        if (status?.settings) {
          state.settings = { ...DEFAULT_SETTINGS, ...status.settings };
          el('settingsHintInput').value = state.settings.passwordHint || '';
        }
      })
      .catch(() => {});
  } else if (key === 'clock') {
    updateClockPreview();
    state.clockTimerId = setInterval(updateClockPreview, 500);
  } else if (key === 'preferences') {
    el('themeSelect').value = state.settings.theme || 'system';
    el('scaleSelect').value = String(state.settings.uiScale || 100);
    el('groupCodesCheckbox').checked = state.settings.groupCodes !== false;
    el('filterByUrlCheckbox').checked = state.settings.filterByCurrentUrl !== false;
    el('maskCodesCheckbox').checked = state.settings.maskCodes !== false;
    el('autoMaskAfterCopyCheckbox').checked = state.settings.autoMaskAfterCopy !== false;
  } else if (key === 'feedback') {
    const m = chrome.runtime?.getManifest ? chrome.runtime.getManifest() : { name: 'Tick2FA', version: '1.0.0', manifest_version: 3 };
    el('feedbackDiagnosticsText').value = JSON.stringify({ app: m.name, version: m.version, mv: m.manifest_version, accounts: state.accounts.length, autoLockMin: state.settings.autoLockMinutes, maskCodes: state.settings.maskCodes, csp: "connect-src 'none'" }, null, 2);
  } else if (key === 'translate') {
    el('languageSelect').value = state.settings.language || 'en';
  } else if (key === 'about') {
    const m = chrome.runtime?.getManifest ? chrome.runtime.getManifest() : null;
    if (m) {
      el('aboutName').textContent = m.name || 'Tick2FA';
      el('aboutVersion').textContent = m.version || '1.0.0';
      if (el('aboutAuthor') && m.author) el('aboutAuthor').textContent = m.author;
    }
  }
}

/* ---------------- Event Wiring & Init ---------------- */

function wireEvents() {
  initReauthDialog({
    sendMessage: sendMsg,
    openModal,
    closeModal,
    triggerShake,
    onLocked: lockLocally,
  });

  document.addEventListener('pointerdown', reportActivity, { passive: true });
  document.addEventListener('keydown', reportActivity, { passive: true });

  bindPasswordToggles();
  setEyeButtonState(el('toggleSecretVisBtn'), false, 'secret');

  el('setupPassword').addEventListener('input', (e) => {
    const v = e.target.value;
    const fill = el('setupStrengthFill');
    const lbl = el('setupStrengthLabel');
    fill.className = 'strength-fill';
    if (v.length < MIN_MASTER_PASSWORD_LEN) { lbl.textContent = `Enter at least ${MIN_MASTER_PASSWORD_LEN} characters`; return; }
    const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^a-zA-Z0-9]/].filter((r) => r.test(v)).length;
    const problem = newMasterPasswordError(v);
    if (problem) { fill.classList.add('weak'); lbl.textContent = problem; }
    else if (classes >= 3) { fill.classList.add('strong'); lbl.textContent = 'Strong passphrase'; }
    else if (classes >= 2) { fill.classList.add('fair'); lbl.textContent = 'Fair — add length or symbols'; }
    else { fill.classList.add('weak'); lbl.textContent = 'Weak — use 12+ chars with mixed types'; }
  });

  document.addEventListener('keydown', (e) => {
    if (modalCtrl.handleTabKey(e)) return;
    if (e.isComposing || e.defaultPrevented) return;
    if (e.key === 'Escape') {
      if (isSnipping()) {
        e.preventDefault();
        endSnip();
        el('snipQrBtn').focus();
        return;
      }
      if (document.querySelector('#accountList .account-card.menu-open')) {
        e.preventDefault();
        closeAllCardMenus({ restoreFocus: true });
        return;
      }
      if (!el('overflowMenu').classList.contains('hidden')) {
        closeOverflowMenu();
        el('overflowMenuBtn').focus();
        return;
      }
      const topId = modalCtrl.getTopModalId();
      if (topId) {
        e.preventDefault();
        if (topId === 'settingsModal' && state.activeOptionPanel) { showOptionsMenu(); return; }
        closeModal(topId);
      } else if (!state.locked && state.searchQuery) {
        e.preventDefault();
        clearSearch();
      }
      return;
    }
    if (state.locked || !state.initialized || modalCtrl.getTopModalId() ||
        e.altKey || e.ctrlKey || e.metaKey || !el('overflowMenu').classList.contains('hidden') ||
        document.querySelector('#accountList .account-card.menu-open')) return;
    if (e.key === '/' && !['INPUT', 'TEXTAREA'].includes(document.activeElement?.tagName)) {
      e.preventDefault(); el('searchInput').focus();
    }
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      const btns = Array.from(el('accountList').querySelectorAll('.account-copy-btn'));
      if (document.activeElement === el('searchInput') && btns.length && !e.shiftKey) {
        e.preventDefault();
        btns.at(e.key === 'ArrowDown' ? 0 : -1).focus();
        return;
      }
      const i = btns.indexOf(document.activeElement);
      if (i !== -1) {
        e.preventDefault();
        btns[(i + (e.key === 'ArrowDown' ? 1 : -1) + btns.length) % btns.length]?.focus();
      }
    }
  });

  document.addEventListener('click', (e) => {
    if (!e.target.closest('.menu-anchor')) closeOverflowMenu();
    if (!e.target.closest('.account-actions') && !e.target.closest('.card-more-btn')) closeAllCardMenus();
  });

  document.querySelectorAll('[data-close-modal]').forEach((b) => b.addEventListener('click', () => closeModal(b.getAttribute('data-close-modal'))));
  el('confirmCancelBtn').addEventListener('click', () => closeModal('confirmModal'));
  el('confirmTypedInput').addEventListener('input', (e) => {
    el('confirmOkBtn').disabled = Boolean(state.confirmTyped) && e.target.value.trim() !== state.confirmTyped;
  });
  el('confirmOkBtn').addEventListener('click', () => {
    if (state.confirmTyped && el('confirmTypedInput').value.trim() !== state.confirmTyped) return;
    const r = state.confirmResolve; state.confirmResolve = null; closeModal('confirmModal'); if (r) r(true);
  });

  el('overflowMenuBtn').addEventListener('click', (e) => {
    e.stopPropagation();
    const open = el('overflowMenu').classList.toggle('hidden');
    el('overflowMenuBtn').setAttribute('aria-expanded', String(!open));
  });
  el('menuAddBtn').addEventListener('click', () => {
    closeOverflowMenu();
    openAddAccountSheet(false);
  });
  el('menuBackupBtn').addEventListener('click', () => {
    closeOverflowMenu();
    openBackupPage();
  });
  el('settingsBtn').addEventListener('click', () => { closeOverflowMenu(); showOptionsMenu(); openModal('settingsModal'); });
  el('lockBtn').addEventListener('click', async () => { await sendMsg({ type: 'VAULT_LOCK' }); lockLocally(); });
  el('openAddBtn').addEventListener('click', () => openAddAccountSheet(false));
  el('emptyAddBtn').addEventListener('click', () => openAddAccountSheet(false));

  el('themeToggleBtn').addEventListener('click', () => {
    const next = getEffectiveTheme() === 'dark' ? 'light' : 'dark';
    state.settings.theme = next;
    if (el('themeSelect')) el('themeSelect').value = next;
    applyTheme(next);
    sendMsg({ type: 'SETTINGS_UPDATE', theme: next }).catch(() => {});
  });

  el('maskToggleBtn').addEventListener('click', async () => {
    try {
      const nextMask = !(state.settings.maskCodes !== false);
      const reason = nextMask
        ? 'Verify your master password to enable code masking.'
        : 'Verify your master password to disable code masking.';
      const pinReason = nextMask
        ? 'Enter your PIN to enable code masking.'
        : 'Enter your PIN to disable code masking.';
      const { verified, result } = await runWithMasterPassword(
        { reason, pinReason, fresh: !nextMask, allowPin: true },
        async (pw, auth) => sendMsg({
          type: 'SETTINGS_UPDATE',
          maskCodes: nextMask,
          ...(auth || (pw ? { password: pw } : {})),
        })
      );
      if (!verified) return;
      if (!result?.ok) {
        if (result?.locked) { lockLocally(); return; }
        showToast(result?.error || 'Could not update masking setting');
        return;
      }
      state.settings.maskCodes = nextMask;
      clearAllRevealTimers(); state.revealedIds.clear(); state.autoMaskedIds.clear();
      updateMaskToggleIcon();
      state.lastRenderKeys.clear(); updateTotpTick();
    } catch (err) {
      showToast(err?.message || 'Could not toggle code masking');
    }
  });

  el('setupGenPassphraseBtn').addEventListener('click', () => {
    fillGeneratedPassphrase('setupPassword', 'setupPasswordConfirm');
    el('setupStrengthFill').className = 'strength-fill strong';
    el('setupStrengthLabel').textContent = 'Strong passphrase';
  });
  el('changeGenPassphraseBtn').addEventListener('click', () => fillGeneratedPassphrase('newMasterPw', 'newMasterPwConfirm'));
  el('recoveryGenPassphraseBtn').addEventListener('click', () => fillGeneratedPassphrase('recoveryNewPw', 'recoveryNewPwConfirm'));
  // Typing something else means the shown phrase is no longer the password.
  for (const id of ['setupPassword', 'newMasterPw', 'recoveryNewPw']) el(id).addEventListener('input', hidePassphrases);

  el('setupForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const pw = el('setupPassword').value;
    const cf = el('setupPasswordConfirm').value;
    const hint = el('setupHint').value.trim();
    const err = el('setupError');
    err.classList.add('hidden');
    const problem = newMasterPasswordError(pw) || (pw !== cf ? 'Passwords do not match.' : null);
    if (!problem && !checkNewHint('setupHint', 'setupError', pw)) return;
    el('setupPassword').value = '';
    el('setupPasswordConfirm').value = '';
    resetPasswordToggle(el('setupPassword'), 'password');
    resetPasswordToggle(el('setupPasswordConfirm'), 'password');
    hidePassphrases();
    if (problem) {
      err.textContent = problem;
      err.classList.remove('hidden'); triggerShake(el('setupForm')); return;
    }
    el('setupHint').value = '';
    try {
      const res = await sendMsg({ type: 'VAULT_SETUP', password: pw, passwordHint: hint });
      if (!res?.ok) { err.textContent = res?.error || 'Setup failed.'; err.classList.remove('hidden'); return; }
      state.initialized = true; state.locked = false; state.accounts = [];
      state.pin = { set: false, ready: false, attemptsLeft: 0 };
      state.recovery = { set: false, pending: false };
      if (res.settings) state.settings = { ...DEFAULT_SETTINGS, ...res.settings };
      await refreshActiveTabHost(); showView('main'); updateQuickAccessBanner(); renderAccountList(); startTotpTicker();
    } catch (e2) {
      err.textContent = e2?.message || 'Setup failed.';
      err.classList.remove('hidden');
    }
  });

  el('lockForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const pwInput = el('unlockPassword');
    const pw = pwInput.value;
    pwInput.value = '';
    const err = el('unlockError');
    const btn = el('unlockSubmitBtn');
    err.classList.add('hidden'); btn.disabled = true; btn.textContent = 'Unlocking...';
    el('loadingSkeleton').classList.remove('hidden');
    try {
      const res = await sendMsg({ type: 'VAULT_UNLOCK', password: pw });
      if (!res?.ok) {
        err.textContent = res?.error || 'Incorrect master password.';
        err.classList.remove('hidden'); triggerShake(el('lockForm')); pwInput.focus(); return;
      }
      if (res.pin) state.pin = res.pin;
      else if (state.pin?.set) state.pin = { ...state.pin, ready: true, attemptsLeft: 5 };
      if (res.recovery) state.recovery = res.recovery;
      state.locked = false; state.accounts = res.accounts || [];
      state.currentCodes.clear();
      await refreshActiveTabHost(); showView('main'); updateQuickAccessBanner(); renderAccountList(); startTotpTicker();
    } catch (e2) {
      err.textContent = e2?.message || 'Unlock failed.';
      err.classList.remove('hidden');
    } finally {
      el('loadingSkeleton').classList.add('hidden');
      btn.disabled = false; btn.textContent = (I18N[state.settings.language] || I18N.en).unlock;
    }
  });

  el('pinLockForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const pinInput = el('unlockPin');
    const pin = pinInput.value;
    pinInput.value = '';
    const err = el('pinUnlockError');
    const btn = el('pinUnlockSubmitBtn');
    err.classList.add('hidden'); btn.disabled = true;
    el('loadingSkeleton').classList.remove('hidden');
    try {
      const res = await sendMsg({ type: 'VAULT_PIN_UNLOCK', pin });
      if (!res?.ok) {
        if (res?.pinUnavailable) {
          state.pin = { ...state.pin, ready: false, attemptsLeft: 0 };
          showLockView();
          el('unlockError').textContent = res.error || 'Unlock with your master password.';
          el('unlockError').classList.remove('hidden');
          return;
        }
        state.pin = { ...state.pin, attemptsLeft: res?.pinAttemptsLeft ?? state.pin.attemptsLeft };
        err.textContent = res?.error || 'Wrong PIN.';
        err.classList.remove('hidden'); triggerShake(el('pinLockForm')); pinInput.focus(); return;
      }
      state.locked = false; state.accounts = res.accounts || [];
      state.currentCodes.clear();
      await refreshActiveTabHost(); showView('main'); updateQuickAccessBanner(); renderAccountList(); startTotpTicker();
    } catch (e2) {
      err.textContent = e2?.message || 'Unlock failed.';
      err.classList.remove('hidden');
    } finally {
      el('loadingSkeleton').classList.add('hidden');
      btn.disabled = false;
    }
  });
  el('useMasterPasswordBtn').addEventListener('click', () => showLockView({ preferPassword: true }));
  el('usePinBtn').addEventListener('click', () => showLockView());

  el('showHintBtn').addEventListener('click', () => {
    const box = el('lockHintBox');
    const showing = !box.classList.contains('hidden');
    if (showing) {
      box.classList.add('hidden');
      box.textContent = '';
      el('showHintBtn').textContent = 'Show hint';
    } else {
      box.textContent = `Hint: ${state.settings.passwordHint || ''}`;
      box.classList.remove('hidden');
      el('showHintBtn').textContent = 'Hide hint';
    }
  });

  el('openRecoveryBtn').addEventListener('click', () => showLockView({ mode: 'recovery' }));
  el('recoveryBackBtn').addEventListener('click', () => showLockView({ mode: 'password' }));

  el('recoveryForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const keyVal = el('recoveryKeyInput').value;
    const newPw = el('recoveryNewPw').value;
    const cf = el('recoveryNewPwConfirm').value;
    const hint = el('recoveryNewHint').value.trim();
    const err = el('recoveryError');
    const btn = el('recoverySubmitBtn');
    err.classList.add('hidden');

    const problem = newMasterPasswordError(newPw) || (newPw !== cf ? 'New master passwords do not match.' : null);
    if (problem) {
      err.textContent = problem;
      err.classList.remove('hidden');
      triggerShake(el('recoveryForm'));
      return;
    }
    if (!checkNewHint('recoveryNewHint', 'recoveryError', newPw)) return;

    // What was typed stays until this works or the form closes: a 24-character key is easy to mistype.
    btn.disabled = true;
    btn.textContent = 'Recovering...';
    try {
      const res = await sendMsg({
        type: 'VAULT_RECOVER_WITH_KEY',
        recoveryKey: keyVal,
        newPassword: newPw,
        passwordHint: hint,
      });
      if (!res?.ok) {
        err.textContent = res?.error || 'Could not recover vault.';
        err.classList.remove('hidden');
        triggerShake(el('recoveryForm'));
        return;
      }
      for (const id of ['recoveryKeyInput', 'recoveryNewPw', 'recoveryNewPwConfirm', 'recoveryNewHint']) el(id).value = '';
      state.locked = false;
      state.accounts = res.accounts || [];
      state.pin = res.pin || { set: false, ready: false, attemptsLeft: 0 };
      state.recovery = res.recovery || { set: true, pending: false };
      if (res.settings) state.settings = { ...DEFAULT_SETTINGS, ...res.settings };
      state.currentCodes.clear();
      await refreshActiveTabHost();
      showView('main');
      updateQuickAccessBanner();
      renderAccountList();
      startTotpTicker();
      showToast(res.newerKeyDropped
        ? 'Master password reset. Keep the Recovery Key you just used: the newer one you had not finished no longer works.'
        : 'Master password reset — vault unlocked');
    } catch (e2) {
      err.textContent = e2?.message || 'Recovery failed.';
      err.classList.remove('hidden');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Reset Master Password & Unlock';
    }
  });

  el('dismissQuickBannerBtn').addEventListener('click', () => {
    try { localStorage.setItem(QUICK_BANNER_DISMISS_KEY, '1'); } catch {}
    updateQuickAccessBanner();
  });
  el('quickRecoveryBtn').addEventListener('click', async () => {
    openModal('settingsModal');
    await openOptionPanel('security');
    if (state.recovery?.pending) setTimeout(() => el('recoveryConfirmInput').focus(), 20);
    else await startRecoveryKeySetup();
  });
  el('quickPinBtn').addEventListener('click', async () => {
    openModal('settingsModal');
    await openOptionPanel('security');
    el('pinSetupDetails').open = true;
    setTimeout(() => el('newPin').focus(), 20);
  });

  el('setupRecoveryKeyBtn').addEventListener('click', () => startRecoveryKeySetup());
  el('recoveryConfirmForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    showInlineError('recoveryConfirmError', '');
    const problem = await confirmRecoveryKey(el('recoveryConfirmInput').value, el('recoveryConfirmBtn'));
    if (problem) showInlineError('recoveryConfirmError', problem);
    else el('recoveryConfirmInput').value = '';
  });
  el('removeRecoveryKeyBtn').addEventListener('click', async () => {
    if (!(await askConfirm({
      title: 'Remove Recovery Key?',
      message: 'Without a Recovery Key or backup, a forgotten master password cannot be recovered.',
      okLabel: 'Remove Key',
    }))) return;
    const { verified, result } = await runWithMasterPassword(
      { reason: 'Verify your master password to remove the Recovery Key.', fresh: true },
      async (pw) => sendMsg({ type: 'VAULT_REMOVE_RECOVERY_KEY', password: pw })
    );
    if (!verified) return;
    if (!result?.ok) {
      if (result?.locked) { lockLocally(); return; }
      showToast(result?.error || 'Could not remove Recovery Key');
      return;
    }
    setRecoveryState(result.recovery);
    showToast('Recovery Key removed');
  });

  el('copyRecoveryKeyBtn').addEventListener('click', async () => {
    if (!state.generatedRecoveryKey) return;
    // The countdown banner is behind this dialog, so say here how long the key stays on the clipboard.
    const secs = Number(state.settings.clipboardClearSeconds ?? 30);
    await copySecretToClipboard(state.generatedRecoveryKey, secs > 0 ? `Copied for ${secs} seconds` : 'Copied. Clear the clipboard after saving it.');
  });
  el('downloadRecoveryKeyBtn').addEventListener('click', () => {
    if (!state.generatedRecoveryKey) return;
    const body = [
      'Tick2FA Offline Recovery Key',
      '===========================',
      '',
      `Recovery Key: ${state.generatedRecoveryKey}`,
      `Created: ${new Date().toISOString()}`,
      '',
      'Keep this file somewhere safe and private (for example a password manager or printed copy).',
      'Anyone with this key can reset your Tick2FA master password.',
      'It stops working when you turn on a newer Recovery Key or change your master password.',
      'To use it: open Tick2FA -> Forgot password? Use Recovery Key.',
      '',
    ].join('\n');
    const blob = new Blob([body], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `tick2fa-recovery-key-${new Date().toISOString().slice(0, 10)}.txt`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
    showToast('Recovery key file downloaded');
  });
  el('recoveryKeyDoneBtn').addEventListener('click', async () => {
    showInlineError('recoveryKeyError', '');
    const problem = await confirmRecoveryKey(state.generatedRecoveryKey, el('recoveryKeyDoneBtn'));
    if (problem) showInlineError('recoveryKeyError', problem);
    else closeModal('recoveryKeyModal');
  });

  el('settingsHintInput').addEventListener('input', () => showInlineError('hintError', ''));
  el('saveHintBtn').addEventListener('click', async () => {
    showInlineError('hintError', '');
    const nextHint = el('settingsHintInput').value.trim();
    // A new hint is compared with the master password, so that must be typed. Clearing the hint is a normal setting.
    const { verified, result } = await runWithMasterPassword(
      nextHint
        ? { reason: 'Enter your master password so the new hint can be checked against it.', fresh: true }
        : {
            reason: 'Verify your master password to clear your password hint.',
            pinReason: 'Enter your PIN to clear your password hint.',
            fresh: false,
            allowPin: true,
          },
      async (pw, auth) => sendMsg({
        type: 'SETTINGS_UPDATE',
        passwordHint: nextHint,
        ...(auth || (pw ? { password: pw } : {})),
      })
    );
    if (!verified) return;
    if (!result?.ok) {
      if (result?.locked) { lockLocally(); return; }
      showInlineError('hintError', result?.error || 'Could not save hint');
      return;
    }
    state.settings.passwordHint = result.settings?.passwordHint ?? nextHint;
    el('settingsHintInput').value = state.settings.passwordHint;
    showToast(state.settings.passwordHint ? 'Password hint saved' : 'Password hint cleared');
  });

  el('pinSetupForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const err = el('pinSetupError');
    err.classList.add('hidden');
    const pin = el('newPin').value;
    const confirmPin = el('newPinConfirm').value;
    const showErr = (msg) => { err.textContent = msg; err.classList.remove('hidden'); };
    if (pin !== confirmPin) { showErr('The PINs do not match.'); return; }
    const invalid = pinError(pin);
    if (invalid) { showErr(invalid); return; }
    try {
      const { verified, result } = await runWithMasterPassword(
        { reason: 'Verify your master password to turn on PIN unlock.', fresh: true },
        async (pw) => sendMsg({ type: 'VAULT_SET_PIN', pin, password: pw })
      );
      if (!verified) return;
      if (!result?.ok) {
        if (result?.locked) { lockLocally(); return; }
        showErr(result?.error || 'Could not save the PIN.'); return;
      }
      state.pin = result.pin || { set: true, ready: true, attemptsLeft: 5 };
      renderPinSettings();
      updateQuickAccessBanner();
      updateAdvisorBadge();
      el('pinSetupDetails').open = false;
      showToast('PIN saved. Keep your master password safe: you still need it.');
    } catch (e2) {
      showErr(e2?.message || 'Could not save the PIN.');
    } finally {
      el('newPin').value = '';
      el('newPinConfirm').value = '';
    }
  });

  el('removePinBtn').addEventListener('click', async () => {
    try {
      if (!(await askConfirm({ title: 'Remove PIN?', message: 'You will unlock with your master password only.', okLabel: 'Remove PIN' }))) return;
      const res = await sendMsg({ type: 'VAULT_REMOVE_PIN' });
      if (!res?.ok) { showToast(res?.error || 'Could not remove the PIN'); return; }
      state.pin = res.pin || { set: false, ready: false, attemptsLeft: 0 };
      renderPinSettings();
      updateQuickAccessBanner();
      updateAdvisorBadge();
      showToast('PIN removed');
    } catch (e2) {
      showToast(e2?.message || 'Could not remove the PIN');
    }
  });

  el('forgotResetBtn').addEventListener('click', async () => {
    try {
      if (!(await askConfirm({ title: 'Reset Entire Vault?', message: 'This permanently erases all saved accounts and your master password.', okLabel: 'Erase Vault', typed: 'RESET' }))) return;
      const res = await sendMsg({ type: 'VAULT_RESET', confirm: true, confirmText: 'RESET' });
      if (!res?.ok) { showToast(res?.error || 'Reset failed'); return; }
      state.initialized = false; state.locked = true; state.accounts = [];
      state.pin = { set: false, ready: false, attemptsLeft: 0 };
      state.recovery = { set: false, pending: false };
      state.settings = { ...DEFAULT_SETTINGS };
      state.currentCodes.clear();
      try { localStorage.removeItem(QUICK_BANNER_DISMISS_KEY); } catch {}
      showView('setup'); showToast('Vault reset');
    } catch (e2) {
      showToast(e2?.message || 'Reset failed');
    }
  });

  el('searchInput').addEventListener('input', (e) => {
    state.searchQuery = e.target.value;
    renderAccountList();
    el('accountList').closest('.main-scroll').scrollTop = 0;
  });
  el('clearSearchBtn').addEventListener('click', clearSearch);
  el('clearClipboardNowBtn').addEventListener('click', () => clearClipboardNow({ userClicked: true }));
  el('toggleSiteFilterBtn').addEventListener('click', () => { state.showAllOverride = !state.showAllOverride; renderAccountList(); });
  el('emptyShowAllBtn').addEventListener('click', () => { state.showAllOverride = true; renderAccountList(); });
  el('emptyAddForSiteBtn').addEventListener('click', () => openAddAccountSheet(true));
  el('tabManualAdd').addEventListener('click', () => switchAddTab('manual'));
  el('tabScanQr').addEventListener('click', () => switchAddTab('scan'));

  el('scanTabQrBtn').addEventListener('click', async () => {
    const btn = el('scanTabQrBtn');
    const label = btn.querySelector('span');
    const prevText = label?.textContent || 'Scan Whole Tab';
    hideSheetMessages();
    // Closing the sheet, switching tabs or locking during the scan changes the epoch: drop the result
    // so a late secret never lands in a form opened since (for example Edit on another account).
    const epoch = snip.epoch;
    btn.disabled = true;
    if (label) label.textContent = 'Scanning tab...';
    try {
      const png = await captureActiveTabPng();
      const parsed = await scanSingleTotpFromTabImage(png);
      if (epoch !== snip.epoch || state.locked) return;
      fillFormFromScan(parsed);
    } catch (err) {
      if (epoch !== snip.epoch || state.locked) return;
      showSheetError(err?.message || 'Could not scan QR code from tab.');
    } finally {
      btn.disabled = false;
      if (label) label.textContent = prevText;
    }
  });

  el('snipQrBtn').addEventListener('click', () => startSnip());
  el('snipScanBtn').addEventListener('click', () => scanSnipSelection());
  el('snipCancelBtn').addEventListener('click', () => {
    endSnip();
    hideSheetMessages();
    el('snipQrBtn').focus();
  });
  wireSnipCanvas();

  el('toggleSecretVisBtn').addEventListener('click', async (e) => {
    e.preventDefault();
    const btn = el('toggleSecretVisBtn');
    const inp = el('accSecret');
    const hidden = inp.type === 'password';
    const editId = el('editAccountId').value;
    try {
      if (hidden && editId && !inp.value) {
        const { verified, result } = await runWithMasterPassword(
          { reason: 'Verify your master password to reveal this secret key.', fresh: true },
          async (pw) => sendMsg({ type: 'VAULT_REVEAL_SECRET', accountId: editId, password: pw })
        );
        if (!verified) return;
        if (!result?.ok) {
          if (result?.locked) { lockLocally(); return; }
          el('sheetError').textContent = result?.error || 'Could not reveal secret.';
          el('sheetError').classList.remove('hidden');
          return;
        }
        inp.value = result.secret || '';
      }
      inp.type = hidden ? 'text' : 'password';
      setEyeButtonState(btn, hidden, 'secret');
      inp.focus();
    } catch (err) {
      el('sheetError').textContent = err?.message || 'Could not reveal secret.';
      el('sheetError').classList.remove('hidden');
    }
  });

  el('accountForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const err = el('sheetError'); err.classList.add('hidden');
    const id = el('editAccountId').value;
    const issuer = el('accIssuer').value.trim();
    const name = el('accName').value.trim();
    const rawSec = el('accSecret').value;
    const algorithm = normalizeAlgorithm(el('accAlgorithm').value);
    const digits = Number(el('accDigits').value) === 8 ? 8 : 6;
    const period = Math.max(5, Math.min(300, Math.round(Number(el('accPeriod').value) || 30)));
    if (!issuer || !name) { err.textContent = 'Issuer and Account Name are required.'; err.classList.remove('hidden'); return; }
    if (id) {
      let secret;
      if (rawSec.trim()) {
        if (!isValidBase32(rawSec)) { err.textContent = 'Secret must be valid Base32 (A–Z, 2–7).'; err.classList.remove('hidden'); return; }
        secret = normalizeBase32(rawSec);
      }

      let res;
      if (secret) {
        const out = await runWithMasterPassword(
          { reason: 'Verify your master password to update the secret key.', fresh: false },
          async (pw, auth) => sendMsg({
            type: 'VAULT_UPDATE_ACCOUNT',
            account: { id, issuer, name, secret, algorithm, digits, period },
            ...(auth || (pw ? { password: pw } : {})),
          })
        );
        if (!out.verified) return;
        res = out.result;
      } else {
        res = await sendMsg({
          type: 'VAULT_UPDATE_ACCOUNT',
          account: { id, issuer, name, algorithm, digits, period },
        });
      }

      if (!res?.ok) {
        if (res?.locked) { lockLocally(); return; }
        err.textContent = res?.error || 'Could not update account.';
        err.classList.remove('hidden');
        return;
      }
      state.accounts = res.accounts || [];
      state.currentCodes.delete(id);
      renderAccountList();
      closeModal('accountModal');
      showToast('Account updated');
      return;
    }

    if (!isValidBase32(rawSec)) { err.textContent = 'Secret must be valid Base32 (A–Z, 2–7).'; err.classList.remove('hidden'); return; }
    const secret = normalizeBase32(rawSec);
    const newAcc = { id: crypto.randomUUID(), issuer, name, secret, algorithm, digits, period };
    const res = await sendMsg({ type: 'VAULT_ADD_ACCOUNTS', accounts: [newAcc] });
    if (!res?.ok) {
      if (res?.locked) { lockLocally(); return; }
      err.textContent = res?.error || 'Could not add account.';
      err.classList.remove('hidden');
      return;
    }
    state.accounts = res.accounts || [];
    state.currentCodes.clear();
    renderAccountList();
    closeModal('accountModal');
    showToast('Account added');
  });

  document.querySelectorAll('[data-option-panel]').forEach((b) => b.addEventListener('click', () => openOptionPanel(b.getAttribute('data-option-panel'))));
  el('optionsBackBtn').addEventListener('click', showOptionsMenu);

  const guardedSetting = (elId, key, reason, pinReason, transform = (v) => v) => {
    el(elId).addEventListener('change', async (e) => {
      const prev = state.settings[key];
      const next = transform(e.target.type === 'checkbox' ? e.target.checked : e.target.value);
      const revert = () => {
        if (e.target.type === 'checkbox') e.target.checked = Boolean(prev);
        else e.target.value = String(prev);
      };

      const needsFresh =
        (key === 'autoLockMinutes' && next === 0) ||
        (key === 'clipboardClearSeconds' && next === 0) ||
        (key === 'maskCodes' && next === false);

      const { verified, result } = await runWithMasterPassword(
        { reason, pinReason, fresh: needsFresh, allowPin: true },
        async (pw, auth) => sendMsg({
          type: 'SETTINGS_UPDATE',
          [key]: next,
          ...(auth || (pw ? { password: pw } : {})),
        })
      );
      if (!verified) { revert(); return; }
      if (!result?.ok) {
        revert();
        if (result?.locked) { lockLocally(); return; }
        showToast(result?.error || 'Could not update setting');
        return;
      }
      state.settings[key] = result.settings?.[key] ?? next;
      if (key === 'maskCodes') { clearAllRevealTimers(); state.revealedIds.clear(); state.autoMaskedIds.clear(); updateMaskToggleIcon(); }
      state.lastRenderKeys.clear();
      updateTotpTick();
      showToast('Setting saved');
    });
  };

  guardedSetting('autoLockSelect', 'autoLockMinutes', 'Verify master password to change idle auto-lock.', 'Enter your PIN to change idle auto-lock.', Number);
  guardedSetting('clipboardClearSelect', 'clipboardClearSeconds', 'Verify master password to change clipboard clear delay.', 'Enter your PIN to change clipboard clear delay.', Number);
  guardedSetting('maskCodesCheckbox', 'maskCodes', 'Verify master password to change code masking.', 'Enter your PIN to change code masking.', Boolean);
  guardedSetting('autoMaskAfterCopyCheckbox', 'autoMaskAfterCopy', 'Verify master password to change auto-masking.', 'Enter your PIN to change auto-masking.', Boolean);

  el('settingsLockNowBtn').addEventListener('click', async () => { await sendMsg({ type: 'VAULT_LOCK' }); lockLocally(); });
  el('themeSelect').addEventListener('change', (e) => {
    const next = e.target.value;
    state.settings.theme = next;
    applyTheme(next);
    sendMsg({ type: 'SETTINGS_UPDATE', theme: next }).catch(() => {});
  });
  el('scaleSelect').addEventListener('change', (e) => {
    const next = Number(e.target.value);
    state.settings.uiScale = next;
    applyScale(next);
    sendMsg({ type: 'SETTINGS_UPDATE', uiScale: next }).catch(() => {});
  });
  el('groupCodesCheckbox').addEventListener('change', async (e) => { state.settings.groupCodes = e.target.checked; await sendMsg({ type: 'SETTINGS_UPDATE', groupCodes: e.target.checked }); state.lastRenderKeys.clear(); updateTotpTick(); });
  el('filterByUrlCheckbox').addEventListener('change', async (e) => { state.settings.filterByCurrentUrl = e.target.checked; state.showAllOverride = false; await sendMsg({ type: 'SETTINGS_UPDATE', filterByCurrentUrl: e.target.checked }); renderAccountList(); });
  el('languageSelect').addEventListener('change', async (e) => { state.settings.language = e.target.value; applyLanguage(e.target.value); await sendMsg({ type: 'SETTINGS_UPDATE', language: e.target.value }); showToast('Language updated'); });

  const applyClockOffsetWithAuth = async (nextOffset) => {
    if (nextOffset === (state.settings.timeOffsetSeconds || 0)) return true;
    const { verified, result } = await runWithMasterPassword(
      {
        reason: 'Verify your master password to change the TOTP clock offset.',
        pinReason: 'Enter your PIN to change the TOTP clock offset.',
        fresh: true,
        allowPin: true,
      },
      async (pw, auth) => sendMsg({
        type: 'SETTINGS_UPDATE',
        timeOffsetSeconds: nextOffset,
        ...(auth || (pw ? { password: pw } : {})),
      })
    );
    if (!verified) return false;
    if (!result?.ok) {
      if (result?.locked) { lockLocally(); return false; }
      showToast(result?.error || 'Could not update clock offset');
      return false;
    }
    state.settings.timeOffsetSeconds = result.settings?.timeOffsetSeconds ?? nextOffset;
    updateClockPreview();
    state.currentCodes.clear(); state.lastRenderKeys.clear(); updateTotpTick();
    return true;
  };

  document.querySelectorAll('[data-clock-delta]').forEach((b) => b.addEventListener('click', async () => {
    const next = Math.max(-300, Math.min(300, (state.settings.timeOffsetSeconds || 0) + Number(b.getAttribute('data-clock-delta'))));
    await applyClockOffsetWithAuth(next);
  }));
  el('clockResetBtn').addEventListener('click', async () => {
    if (await applyClockOffsetWithAuth(0)) showToast('Clock reset');
  });
  el('clockCalibrateBtn').addEventListener('click', async () => {
    const m = /^(\d{1,2}):(\d{2}):(\d{2})$/.exec(el('clockRefTimeInput').value.trim());
    const st = el('settingsStatus');
    st.className = 'inline-alert inline-alert-danger';
    if (!m || Number(m[1]) > 23 || Number(m[2]) > 59 || Number(m[3]) > 59) { st.textContent = 'Enter UTC as HH:MM:SS.'; st.classList.remove('hidden'); return; }
    const now = new Date();
    let diff = Math.round((Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), Number(m[1]), Number(m[2]), Number(m[3])) - now.getTime()) / 1000);
    if (diff > 43200) diff -= 86400; else if (diff < -43200) diff += 86400;
    const clamped = Math.max(-300, Math.min(300, diff));
    if (await applyClockOffsetWithAuth(clamped)) {
      st.className = 'inline-alert inline-alert-ok';
      st.textContent = `Offset set to ${state.settings.timeOffsetSeconds >= 0 ? '+' : ''}${state.settings.timeOffsetSeconds}s.`;
      st.classList.remove('hidden');
    }
  });

  el('copyDiagnosticsBtn').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(el('feedbackDiagnosticsText').value);
      showToast('Diagnostics copied');
    } catch {
      showToast('Clipboard write failed');
    }
  });

  el('changePasswordForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const newPw = el('newMasterPw').value;
    const newPwConfirm = el('newMasterPwConfirm').value;
    const passwordHint = el('newMasterHint').value.trim();
    const clearPasswords = () => {
      el('newMasterPw').value = '';
      el('newMasterPwConfirm').value = '';
      hidePassphrases();
    };
    showInlineError('changePasswordError', '');

    const problem = newMasterPasswordError(newPw) || (newPw !== newPwConfirm ? 'New master passwords do not match.' : null);
    if (problem) {
      clearPasswords();
      showInlineError('changePasswordError', problem);
      return;
    }
    if (!checkNewHint('newMasterHint', 'changePasswordError', newPw)) return;

    try {
      const { verified, result } = await runWithMasterPassword(
        { reason: 'Verify your current master password to change your master password.', fresh: true },
        async (currentPassword) => sendMsg({
          type: 'VAULT_CHANGE_PASSWORD',
          currentPassword,
          newPassword: newPw,
          passwordHint,
        })
      );
      if (!verified) return;

      if (!result?.ok) {
        if (result?.locked) { lockLocally(); return; }
        showInlineError('changePasswordError', result?.error || 'Password update failed.');
        return;
      }

      // Update these first, so that the lock screen does not offer the old hint, PIN or Recovery Key.
      state.pin = result.pin;
      state.recovery = result.recovery;
      state.settings = { ...DEFAULT_SETTINGS, ...result.settings };
      if (result.hadRecoveryKey) {
        try { localStorage.removeItem(QUICK_BANNER_DISMISS_KEY); } catch {}
      }
      lockLocally();
      showToast(
        result.hadRecoveryKey
          ? 'Master password updated — unlock and create a new Recovery Key in Security'
          : 'Master password updated — unlock with your new password'
      );
    } catch (err) {
      showInlineError('changePasswordError', err?.message || 'Password update failed.');
    } finally {
      clearPasswords();
    }
  });

  el('settingsResetVaultBtn').addEventListener('click', async () => {
    if (!(await askConfirm({ title: 'Reset Entire Vault?', message: 'All saved accounts and settings will be permanently deleted.', okLabel: 'Reset Vault', typed: 'RESET' }))) return;
    const { verified, result } = await runWithMasterPassword(
      { reason: 'Verify master password to permanently delete all accounts.', fresh: true },
      async (pw) => sendMsg({
        type: 'VAULT_RESET',
        confirm: true,
        confirmText: 'RESET',
        password: pw,
      })
    );
    if (!verified) return;
    if (!result?.ok) { showToast(result?.error || 'Reset failed'); return; }
    state.initialized = false; state.locked = true; state.accounts = [];
    state.pin = { set: false, ready: false, attemptsLeft: 0 };
    state.recovery = { set: false, pending: false };
    state.currentCodes.clear();
    state.settings = { ...DEFAULT_SETTINGS };
    try { localStorage.removeItem(QUICK_BANNER_DISMISS_KEY); } catch {}
    applyTheme(state.settings.theme); applyScale(state.settings.uiScale); applyLanguage(state.settings.language);
    updateMaskToggleIcon();
    closeAllModals(); showView('setup'); showToast('Vault reset');
  });
}

async function init() {
  wireEvents();
  const status = await sendMsg({ type: 'VAULT_STATUS' });
  if (status?.workerVersion !== EXPECTED_WORKER_VERSION && typeof chrome?.runtime?.reload === 'function') {
    const lastReload = Number(sessionStorage.getItem('swReloadAt') || 0);
    if (Date.now() - lastReload > 5000) {
      sessionStorage.setItem('swReloadAt', String(Date.now()));
      chrome.runtime.reload();
      return;
    }
  }
  state.initialized = Boolean(status.initialized);
  state.locked = Boolean(status.locked);
  state.pin = { set: false, ready: false, attemptsLeft: 0, ...(status.pin || {}) };
  state.recovery = { set: false, pending: false, ...(status.recovery || {}) };
  state.settings = { ...DEFAULT_SETTINGS, ...(status.settings || {}) };
  applyTheme(state.settings.theme);
  applyScale(state.settings.uiScale);
  applyLanguage(state.settings.language);
  updateMaskToggleIcon();

  if (status.clipboardNeedsClear) {
    await clearClipboardNow({ pending: true });
  } else if (status.clipboardClearDeadline) {
    startClipboardCountdown(status.clipboardClearDeadline);
  }

  if (!state.initialized) { showView('setup'); setTimeout(() => el('setupPassword').focus(), 20); return; }
  if (state.locked) { showLockView(); return; }

  el('loadingSkeleton').classList.remove('hidden');
  const accRes = await sendMsg({ type: 'VAULT_GET_ACCOUNTS' });
  el('loadingSkeleton').classList.add('hidden');
  if (!accRes?.ok) { lockLocally(); return; }

  state.accounts = accRes.accounts || [];
  await refreshActiveTabHost();
  showView('main');
  updateQuickAccessBanner();
  renderAccountList();
  startTotpTicker();
}

if (typeof window === 'undefined' || window.top === window) {
  init().catch((err) => showToast(err?.message || 'Initialization error'));
}
