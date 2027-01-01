/**
 * Manifest V3 Background Service Worker.
 * Manages encrypted vault persistence in chrome.storage.local and keeps the
 * unlocked AES-GCM key strictly in memory (service worker + chrome.storage.session).
 *
 * Security guarantees:
 * - Zero backup, export, import, or restore handlers or modules loaded in the worker.
 * - Any message matching export/backup/import/restore is silently ignored with no reply.
 * - Replace and snapshot/undo messages accept top-level backup.html sender only.
 * - Single shared verifyMasterPassword(password) path using NFKC normalization +
 *   PBKDF2-SHA256 + AES-GCM decryption of the vault envelope.
 * - Redacted account metadata only in VAULT_UNLOCK / VAULT_GET_ACCOUNTS (secrets
 *   never leave background.js except via fresh-reauth VAULT_REVEAL_SECRET).
 * - Atomic write-verify-replace on master password change, followed by session invalidation.
 */

import { MAX_ISSUER_LEN, MAX_NAME_LEN, accountDedupeKey, sanitizeLabel } from './accountUtils.js';
import { isValidBase32, normalizeBase32 } from './base32.js';
import {
  DEFAULT_KDF_ITERATIONS,
  SALT_BYTES,
  bytesToBase64,
  decryptWithKey,
  decryptWithPassword,
  deriveMasterKey,
  encryptWithKey,
  encryptWithPassword,
  exportSessionKey,
  importSessionKey,
  normalizePassword,
  sha256Hex,
  stripDangerousKeys,
  zeroBytes,
} from './crypto.js';
import { MAX_MASTER_PASSWORD_LEN, newMasterPasswordError, passwordHintError, pinError } from './passwordPolicy.js';
import { generateRecoveryKey, normalizeRecoveryKey } from './recoveryKey.js';
import { generateTOTP, getTotpWindow, normalizeAlgorithm } from './totp.js';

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

const ALLOWED_THEMES = new Set(['system', 'light', 'dark']);
const ALLOWED_SCALES = new Set([85, 100, 115, 125]);
const ALLOWED_LANGUAGES = new Set(['en', 'es', 'fr', 'de']);

const MAX_ACCOUNTS = 1000;
const MIN_PERIOD_SECONDS = 5;
const MAX_PERIOD_SECONDS = 300;
const BRUTE_FORCE_FREE_ATTEMPTS = 3;
const BRUTE_FORCE_MAX_DELAY_MS = 60_000;
const RECENT_VERIFY_WINDOW_MS = 60_000;
const VAULT_KIND = 'authenticator-vault';
const SNAPSHOT_KIND = 'authenticator-snapshot';
const AUTO_LOCK_ALARM = 'vaultAutoLock';
const CLIPBOARD_CLEAR_ALARM = 'clipboardAutoClear';
const SNAPSHOT_EXPIRY_ALARM = 'undoSnapshotExpiry';
const SNAPSHOT_TTL_MS = 10 * 60_000;
// PIN unlock (see "PIN unlock" below). pinRecord in local storage is encrypted under the vault key, so it is
// useless without the master password. pinUnlock in session storage (memory only) holds the session key encrypted
// under the PIN and disappears when Chrome closes, after PIN_ATTEMPTS wrong PINs, or on password change.
// Never write pinUnlock to disk: a copied file has no attempt limit, and all 5 to 8 digit PINs can be tried.
const PIN_KIND = 'authenticator-pin';
const PIN_UNLOCK_KIND = 'authenticator-pin-unlock';
const PIN_ATTEMPTS = 5;
// Recovery Key: recoveryRecord holds the vault key encrypted under the saved Recovery Key. A newly created key
// waits in recoveryPending until the user confirms it is saved, so an unsaved one never replaces a working one.
const RECOVERY_KIND = 'authenticator-recovery';
const MAX_PASSWORD_HINT_LEN = 80;
const WORKER_API_VERSION = 7;

let cachedKey = null;
let cachedKdfMeta = null;
let recentVerifiedAt = 0; // In-memory only: cleared on lock, password change, or SW restart.
let idleTimerId = null;
let vaultMutex = Promise.resolve();

function withVaultLock(task) {
  const next = vaultMutex.then(task, task);
  vaultMutex = next.catch(() => {});
  return next;
}

async function ensureTrustedSessionAccess() {
  if (chrome.storage?.session?.setAccessLevel) {
    try {
      await chrome.storage.session.setAccessLevel({
        accessLevel: 'TRUSTED_CONTEXTS',
      });
    } catch {
      // Ignore if not supported in test/older environments.
    }
  }
}

async function markPendingClipboardClearIfDue({ force = false } = {}) {
  const { clipboardClearDeadline } = await chrome.storage.session.get('clipboardClearDeadline');
  if (!clipboardClearDeadline) return false;
  if (force || (clipboardClearDeadline && Date.now() >= Number(clipboardClearDeadline))) {
    await chrome.storage.session.set({ clipboardClearPending: true });
    return true;
  }
  return false;
}

if (typeof chrome !== 'undefined' && chrome.runtime) {
  chrome.runtime.onInstalled?.addListener(() => {
    ensureTrustedSessionAccess();
    withVaultLock(restoreSessionKeyIfValid).catch(() => {});
    // Settings saved by versions that had autofill keep keys nothing reads any more.
    withVaultLock(dropRetiredSettings).catch(() => {});
    withVaultLock(loadPinRecord).catch(() => {});
  });

  chrome.runtime.onStartup?.addListener(() => {
    ensureTrustedSessionAccess();
    markPendingClipboardClearIfDue().catch(() => {});
    // Without a session this deletes an undo snapshot left behind by closing the browser.
    withVaultLock(restoreSessionKeyIfValid).catch(() => {});
  });

  chrome.alarms?.onAlarm?.addListener((alarm) => {
    if (alarm?.name === AUTO_LOCK_ALARM) {
      withVaultLock(() => clearSessionKey());
    } else if (alarm?.name === CLIPBOARD_CLEAR_ALARM) {
      withVaultLock(() => markPendingClipboardClearIfDue({ force: true }));
    } else if (alarm?.name === SNAPSHOT_EXPIRY_ALARM) {
      withVaultLock(() => chrome.storage.local.remove('preRestoreSnapshot'));
    }
  });
}

function sanitizeAccountRecord(raw) {
  if (!raw || typeof raw !== 'object') {
    throw new Error('Invalid account record.');
  }
  const clean = stripDangerousKeys(raw);
  const secret = normalizeBase32(String(clean.secret || ''));
  if (!isValidBase32(secret) || secret.length > 256) {
    throw new Error('Account contains an invalid Base32 secret.');
  }
  const algorithm = normalizeAlgorithm(clean.algorithm || 'SHA1');
  const digits = Number(clean.digits) === 8 ? 8 : 6;
  const periodNum = Number(clean.period || 30);
  const period =
    Number.isFinite(periodNum) && periodNum >= MIN_PERIOD_SECONDS && periodNum <= MAX_PERIOD_SECONDS
      ? Math.round(periodNum)
      : 30;

  return {
    id: sanitizeLabel(clean.id || crypto.randomUUID(), 64) || crypto.randomUUID(),
    issuer: sanitizeLabel(clean.issuer || 'Account', MAX_ISSUER_LEN) || 'Account',
    name: sanitizeLabel(clean.name || 'Unnamed', MAX_NAME_LEN) || 'Unnamed',
    secret,
    algorithm,
    digits,
    period,
  };
}

async function toPublicAccount(acc) {
  return {
    id: acc.id,
    issuer: acc.issuer,
    name: acc.name,
    algorithm: acc.algorithm || 'SHA1',
    digits: acc.digits === 8 ? 8 : 6,
    period: acc.period || 30,
    weakSecret: normalizeBase32(acc.secret).length < 16,
    dedupeHash: await sha256Hex(accountDedupeKey(acc)),
  };
}

async function toPublicAccounts(accounts) {
  return Promise.all((accounts || []).map(toPublicAccount));
}

async function getSettings() {
  const { settings } = await chrome.storage.local.get('settings');
  const clean = settings && typeof settings === 'object' ? stripDangerousKeys(settings) : {};
  const known = {};
  for (const key of Object.keys(DEFAULT_SETTINGS)) {
    if (key in clean) known[key] = clean[key];
  }
  return { ...DEFAULT_SETTINGS, ...known };
}

async function dropRetiredSettings() {
  const { settings } = await chrome.storage.local.get('settings');
  if (!settings || typeof settings !== 'object') return;
  if (Object.keys(settings).some((key) => !(key in DEFAULT_SETTINGS))) {
    await chrome.storage.local.set({ settings: await getSettings() });
  }
}

/**
 * Check an account sent by a page before it is saved. Values out of range are refused, not
 * silently changed, so a code never starts to differ from the service's.
 * @returns {string | null} Why the account is refused.
 */
function incomingAccountError(raw) {
  if (!raw || typeof raw !== 'object') return 'Invalid account record.';
  if (raw.digits !== undefined && Number(raw.digits) !== 6 && Number(raw.digits) !== 8) {
    return 'Digits must be 6 or 8.';
  }
  if (raw.period !== undefined) {
    const p = Number(raw.period);
    if (!Number.isInteger(p) || p < MIN_PERIOD_SECONDS || p > MAX_PERIOD_SECONDS) {
      return `Period must be a whole number from ${MIN_PERIOD_SECONDS} to ${MAX_PERIOD_SECONDS} seconds.`;
    }
  }
  return null;
}

async function getVaultEnvelope() {
  const { vault } = await chrome.storage.local.get('vault');
  return vault || null;
}

const memoryThrottle = new Map();

function mergeThrottleStates(memState, sessState) {
  const mCount = Number(memState?.failedCount || 0);
  const sCount = Number(sessState?.failedCount || 0);
  const mUntil = Number(memState?.lockedUntil || 0);
  const sUntil = Number(sessState?.lockedUntil || 0);
  return {
    failedCount: Math.max(mCount, sCount),
    lockedUntil: Math.max(mUntil, sUntil),
  };
}

async function checkThrottleLockout(storeKey = 'authThrottle') {
  const res = await chrome.storage.session.get(storeKey);
  const state = mergeThrottleStates(memoryThrottle.get(storeKey), res?.[storeKey]);
  memoryThrottle.set(storeKey, state);
  const remainingMs = state.lockedUntil - Date.now();
  if (remainingMs > 0) {
    const secs = Math.ceil(remainingMs / 1000);
    return `Too many failed attempts. Try again in ${secs}s.`;
  }
  return null;
}

async function recordAuthFailure(storeKey = 'authThrottle') {
  const res = await chrome.storage.session.get(storeKey);
  const prev = mergeThrottleStates(memoryThrottle.get(storeKey), res?.[storeKey]);
  const failedCount = prev.failedCount + 1;
  let lockedUntil = prev.lockedUntil;
  if (failedCount >= BRUTE_FORCE_FREE_ATTEMPTS) {
    const delayMs = Math.min(
      BRUTE_FORCE_MAX_DELAY_MS,
      2000 * 2 ** (failedCount - BRUTE_FORCE_FREE_ATTEMPTS)
    );
    lockedUntil = Math.max(lockedUntil, Date.now() + delayMs);
  }
  const next = { failedCount, lockedUntil };
  memoryThrottle.set(storeKey, next);
  await chrome.storage.session.set({
    [storeKey]: next,
  });
  return lockedUntil;
}

async function clearAuthFailures(storeKey = 'authThrottle') {
  memoryThrottle.delete(storeKey);
  await chrome.storage.session.remove(storeKey);
}

/**
 * Shared internal master-password verification engine.
 * Always reads salt, iterations, and version from the stored vault header,
 * applies NFKC normalization + PBKDF2-SHA256, and verifies via AES-GCM decrypt.
 * Participates in the shared authThrottle exponential backoff counter.
 *
 * @param {string} password
 * @param {{ extractable?: boolean }} [options]
 */
async function verifyMasterPasswordCore(password, { extractable = false } = {}) {
  const throttleMsg = await checkThrottleLockout('authThrottle');
  if (throttleMsg) {
    return { ok: false, throttled: true, error: throttleMsg };
  }

  const vault = await getVaultEnvelope();
  if (!vault) {
    return { ok: false, error: 'Incorrect master password.' };
  }

  const normalized = normalizePassword(password);
  if (!normalized || normalized.length > MAX_MASTER_PASSWORD_LEN) {
    const lockedUntil = await recordAuthFailure('authThrottle');
    if (lockedUntil > Date.now()) {
      const secs = Math.ceil((lockedUntil - Date.now()) / 1000);
      return {
        ok: false,
        throttled: true,
        error: `Incorrect master password. Try again in ${secs}s.`,
      };
    }
    return { ok: false, error: 'Incorrect master password.' };
  }

  try {
    const result = await decryptWithPassword(vault, normalized, {
      extractable,
      expectedKind: VAULT_KIND,
    });
    await clearAuthFailures('authThrottle');
    recentVerifiedAt = Date.now();
    return { ok: true, vault, ...result };
  } catch {
    const lockedUntil = await recordAuthFailure('authThrottle');
    if (lockedUntil > Date.now()) {
      const secs = Math.ceil((lockedUntil - Date.now()) / 1000);
      return {
        ok: false,
        throttled: true,
        error: `Incorrect master password. Try again in ${secs}s.`,
      };
    }
    return { ok: false, error: 'Incorrect master password.' };
  }
}

/**
 * Canonical single shared verification API used across the extension.
 * Returns true strictly when the password decrypts the stored vault;
 * returns false for every failure mode without leaking specifics.
 * @param {string} password
 * @returns {Promise<boolean>}
 */
export async function verifyMasterPassword(password) {
  const res = await verifyMasterPasswordCore(password, { extractable: false });
  return Boolean(res.ok);
}

function isRecentlyVerified() {
  return (
    recentVerifiedAt > 0 &&
    Date.now() - recentVerifiedAt < RECENT_VERIFY_WINDOW_MS
  );
}

async function verifyPinCore(vault, pin, { unlockSession = false } = {}) {
  const pinRecord = await loadPinRecord();
  const { pinUnlock } = await chrome.storage.session.get('pinUnlock');
  if (!pinRecord || !pinUnlock?.envelope || !(Number(pinUnlock.attemptsLeft) > 0)) {
    // Normal after Chrome restarts, so say nothing about wrong PINs here.
    await chrome.storage.session.remove('pinUnlock');
    return {
      ok: false,
      pinUnavailable: true,
      error: unlockSession ? 'Unlock with your master password.' : 'Verify with your master password.',
    };
  }
  // Count the attempt before checking it, so stopping the worker mid-check gives no free tries.
  const attemptsLeft = Number(pinUnlock.attemptsLeft) - 1;
  if (attemptsLeft > 0) {
    await chrome.storage.session.set({ pinUnlock: { envelope: pinUnlock.envelope, attemptsLeft } });
  } else {
    await chrome.storage.session.remove('pinUnlock');
  }
  const candidate = typeof pin === 'string' ? pin : '';
  let opened = null;
  try {
    if (!/^\d{5,8}$/.test(candidate)) throw new Error('bad PIN');
    opened = await decryptWithPassword(pinUnlock.envelope, candidate, { expectedKind: PIN_UNLOCK_KIND });
    const key = await importSessionKey(opened.data.jwk);
    // The key must open this vault, not just decrypt.
    const data = await decryptWithKey(vault, key, { expectedKind: VAULT_KIND });
    if (unlockSession) {
      await setSessionKeyFromJwk(opened.data.jwk, opened.data.kdfMeta);
    }
    // A PIN check never counts as a master-password check (recentVerifiedAt stays unset).
    await chrome.storage.session.set({ pinUnlock: { envelope: pinUnlock.envelope, attemptsLeft: PIN_ATTEMPTS } });
    return { ok: true, data };
  } catch {
    if (attemptsLeft > 0) {
      return {
        ok: false,
        pinAttemptsLeft: attemptsLeft,
        error: `Wrong PIN. ${attemptsLeft} ${attemptsLeft === 1 ? 'try' : 'tries'} left before the master password is needed.`,
      };
    }
    return {
      ok: false,
      pinUnavailable: true,
      error: unlockSession
        ? 'Too many wrong PINs. Unlock with your master password.'
        : 'Too many wrong PINs. Verify with your master password.',
    };
  } finally {
    if (opened?.data?.jwk && typeof opened.data.jwk === 'object') opened.data.jwk.k = '';
  }
}

async function verifyPinReauth(pin) {
  const vault = await getVaultEnvelope();
  if (!vault) {
    return { ok: false, reauthRequired: true, error: 'Vault is not initialized.' };
  }
  const res = await verifyPinCore(vault, pin, { unlockSession: false });
  if (!res.ok) {
    return {
      ok: false,
      reauthRequired: true,
      error: res.error,
      pinAttemptsLeft: res.pinAttemptsLeft,
      pinUnavailable: res.pinUnavailable,
    };
  }
  return { ok: true, result: res };
}

async function verifyLowRiskReauth(message, { allowPin = false } = {}) {
  if (allowPin && typeof message?.pin === 'string' && message.pin.length > 0) {
    return verifyPinReauth(message.pin);
  }
  if (typeof message?.password === 'string' && message.password.length > 0) {
    const res = await verifyMasterPasswordCore(message.password, {
      extractable: false,
    });
    if (!res.ok) {
      return { ok: false, reauthRequired: true, error: res.error };
    }
    return { ok: true, result: res };
  }
  if (isRecentlyVerified()) {
    return { ok: true, result: null };
  }
  return {
    ok: false,
    reauthRequired: true,
    error: 'Master password verification required.',
  };
}

async function verifyFreshReauth(message, passwordField = 'password', { allowPin = false } = {}) {
  if (allowPin && typeof message?.pin === 'string' && message.pin.length > 0) {
    return verifyPinReauth(message.pin);
  }
  const candidate = message?.[passwordField];
  const res = await verifyMasterPasswordCore(candidate, { extractable: false });
  if (!res.ok) {
    return { ok: false, reauthRequired: true, error: res.error };
  }
  return { ok: true, result: res };
}

async function forgetPin() {
  await chrome.storage.session.remove('pinUnlock');
  await chrome.storage.local.remove('pinRecord');
}

async function forgetRecoveryKey() {
  await chrome.storage.local.remove(['recoveryRecord', 'recoveryPending']);
}

function sanitizePasswordHint(raw) {
  if (typeof raw !== 'string') return '';
  return sanitizeLabel(raw, MAX_PASSWORD_HINT_LEN);
}

/**
 * Lock the vault. A PIN set up earlier keeps working for the rest of this browser session
 * unless forgetPin is true (master password changed or vault reset).
 */
async function clearSessionKey({ forgetPin: dropPin = false } = {}) {
  if (dropPin) await forgetPin();
  cachedKey = null;
  cachedKdfMeta = null;
  recentVerifiedAt = 0;
  if (idleTimerId !== null) {
    clearTimeout(idleTimerId);
    idleTimerId = null;
  }
  try {
    chrome.alarms?.clear?.(AUTO_LOCK_ALARM);
  } catch {
    // Ignore if alarms API is unavailable.
  }
  await markPendingClipboardClearIfDue({ force: true }).catch(() => {});
  await chrome.storage.session.remove([
    'sessionKeyJwk',
    'kdfMeta',
    'lastActivityAt',
    'restoredVaultIv',
  ]);
  await chrome.storage.local.remove('preRestoreSnapshot');
}

function scheduleIdleTimer(autoLockMinutes, lastActivityAt = Date.now()) {
  if (idleTimerId !== null) {
    clearTimeout(idleTimerId);
    idleTimerId = null;
  }
  try {
    chrome.alarms?.clear?.(AUTO_LOCK_ALARM);
  } catch {
    // Ignore if alarms API is unavailable.
  }
  if (!autoLockMinutes || autoLockMinutes <= 0) {
    return;
  }
  const lockAt = Number(lastActivityAt) + autoLockMinutes * 60_000;
  try {
    chrome.alarms?.create?.(AUTO_LOCK_ALARM, { when: lockAt });
  } catch {
    // Fallback to setTimeout when alarms API is unavailable.
  }
  const delayMs = Math.max(0, Math.min(lockAt - Date.now(), 2_147_483_647));
  idleTimerId = setTimeout(() => {
    withVaultLock(() => clearSessionKey());
  }, delayMs);
  if (typeof idleTimerId?.unref === 'function') {
    idleTimerId.unref();
  }
}

async function restoreSessionKeyIfValid() {
  const settings = await getSettings();
  const session = await chrome.storage.session.get([
    'sessionKeyJwk',
    'kdfMeta',
    'lastActivityAt',
  ]);

  if (!session.sessionKeyJwk || !session.kdfMeta) {
    cachedKey = null;
    cachedKdfMeta = null;
    recentVerifiedAt = 0;
    await chrome.storage.local.remove('preRestoreSnapshot');
    return false;
  }

  const autoLockMinutes = Number(
    settings.autoLockMinutes ?? DEFAULT_SETTINGS.autoLockMinutes
  );
  if (autoLockMinutes > 0 && session.lastActivityAt) {
    const elapsedMs = Date.now() - Number(session.lastActivityAt);
    if (elapsedMs >= autoLockMinutes * 60_000) {
      await clearSessionKey();
      return false;
    }
  }

  if (!cachedKey) {
    cachedKey = await importSessionKey(session.sessionKeyJwk);
    cachedKdfMeta = session.kdfMeta;
  }
  // Status polling reaches this line too, so count from the last real activity.
  scheduleIdleTimer(autoLockMinutes, session.lastActivityAt || Date.now());
  return true;
}

async function setSessionKey(extractableKey, kdfMeta) {
  return setSessionKeyFromJwk(await exportSessionKey(extractableKey), kdfMeta);
}

async function setSessionKeyFromJwk(sessionJwk, kdfMeta) {
  let jwk = sessionJwk;
  try {
    // Re-import immediately as non-extractable for in-worker use.
    cachedKey = await importSessionKey(jwk);
    cachedKdfMeta = kdfMeta;

    const settings = await getSettings();
    await ensureTrustedSessionAccess();
    await chrome.storage.session.set({
      sessionKeyJwk: jwk,
      kdfMeta,
      lastActivityAt: Date.now(),
    });
    scheduleIdleTimer(settings.autoLockMinutes);
  } finally {
    if (jwk && typeof jwk === 'object') {
      jwk.k = '';
    }
    jwk = null;
  }
}

async function touchActivity() {
  const valid = await restoreSessionKeyIfValid();
  if (!valid) return false;
  const settings = await getSettings();
  await chrome.storage.session.set({ lastActivityAt: Date.now() });
  scheduleIdleTimer(settings.autoLockMinutes);
  return true;
}

async function writePreRestoreSnapshot(accounts) {
  if (!cachedKey || !cachedKdfMeta) {
    throw new Error('Vault is locked.');
  }
  const savedAt = Date.now();
  const expiresAt = savedAt + SNAPSHOT_TTL_MS;
  const snapshotEnvelope = await encryptWithKey(
    {
      savedAt: new Date(savedAt).toISOString(),
      expiresAt,
      accounts: Array.isArray(accounts) ? accounts : [],
    },
    cachedKey,
    { ...cachedKdfMeta, kind: SNAPSHOT_KIND }
  );
  await chrome.storage.local.set({ preRestoreSnapshot: snapshotEnvelope });
  try {
    chrome.alarms?.create?.(SNAPSHOT_EXPIRY_ALARM, { when: expiresAt });
  } catch {
    // The expiry time is also checked when the snapshot is read.
  }
  return expiresAt;
}

// Remember which vault the restore produced, so undo can tell if it was edited afterwards.
async function rememberRestoredVault() {
  const vault = await getVaultEnvelope();
  await chrome.storage.session.set({ restoredVaultIv: vault?.cipher?.iv || null });
}

async function saveEncryptedAccounts(accounts) {
  if (!cachedKey || !cachedKdfMeta) {
    throw new Error('Vault is locked.');
  }
  const sanitized = accounts.map(sanitizeAccountRecord);
  // Accounts sharing an ID would be edited and deleted together, so a repeated ID gets a new one.
  const seenIds = new Set();
  for (const acc of sanitized) {
    if (seenIds.has(acc.id)) acc.id = crypto.randomUUID();
    seenIds.add(acc.id);
  }
  const nextEnvelope = await encryptWithKey(
    { accounts: sanitized },
    cachedKey,
    cachedKdfMeta
  );
  // Pre-commit decrypt verification
  const preCheck = await decryptWithKey(nextEnvelope, cachedKey, {
    expectedKind: VAULT_KIND,
  });
  if (!Array.isArray(preCheck?.accounts) || preCheck.accounts.length !== sanitized.length) {
    throw new Error('Pre-write vault integrity check failed.');
  }
  if (!cachedKey) {
    throw new Error('Vault was locked.');
  }

  // Atomic staged write: stage vaultNext -> readback verify -> commit vault -> remove vaultNext
  try {
    await chrome.storage.local.set({ vaultNext: nextEnvelope });
    const { vaultNext } = await chrome.storage.local.get('vaultNext');
    const readCheck = await decryptWithKey(vaultNext, cachedKey, {
      expectedKind: VAULT_KIND,
    });
    if (!Array.isArray(readCheck?.accounts) || readCheck.accounts.length !== sanitized.length) {
      throw new Error('Atomic staged write verification failed.');
    }
    await chrome.storage.local.set({ vault: nextEnvelope });
  } finally {
    await chrome.storage.local.remove('vaultNext').catch(() => {});
  }

  const curSettings = await getSettings();
  await chrome.storage.local.set({
    settings: { ...curSettings, lastAccountChangeAt: new Date().toISOString() },
  });
  return sanitized;
}

/* ---------------- PIN unlock ---------------- */

/**
 * Read the saved PIN record. An earlier development build kept { envelope, backup, attemptsLeft }, where the PIN
 * alone opens envelope. Replace that on disk with backup, the part encrypted under the vault key.
 */
async function loadPinRecord() {
  const { pinRecord } = await chrome.storage.local.get('pinRecord');
  if (!pinRecord || typeof pinRecord !== 'object') return null;
  if (!('envelope' in pinRecord) && !('backup' in pinRecord)) return pinRecord;
  if (!pinRecord.backup) {
    await chrome.storage.local.remove('pinRecord');
    return null;
  }
  await chrome.storage.local.set({ pinRecord: pinRecord.backup });
  return pinRecord.backup;
}

async function pinStatus() {
  const pinRecord = await loadPinRecord();
  const { pinUnlock } = await chrome.storage.session.get('pinUnlock');
  const attemptsLeft = Number(pinUnlock?.attemptsLeft || 0);
  const ready = Boolean(pinRecord && pinUnlock?.envelope && attemptsLeft > 0);
  return { set: Boolean(pinRecord), ready, attemptsLeft: ready ? attemptsLeft : 0 };
}

/**
 * After a master-password unlock (or PIN setup), encrypt the session key under the PIN-derived key so the
 * PIN can reopen the vault until Chrome closes. A pinRecord that no longer opens with this vault key is dropped.
 */
async function refreshPinUnlock() {
  const pinRecord = await loadPinRecord();
  if (!pinRecord) {
    await chrome.storage.session.remove('pinUnlock');
    return;
  }
  const { sessionKeyJwk } = await chrome.storage.session.get('sessionKeyJwk');
  if (!cachedKey || !cachedKdfMeta || !sessionKeyJwk) return;
  let record = null;
  try {
    record = await decryptWithKey(pinRecord, cachedKey, { expectedKind: PIN_KIND });
    const pinKey = await importSessionKey(record.pinKeyJwk);
    const envelope = await encryptWithKey(
      { jwk: sessionKeyJwk, kdfMeta: cachedKdfMeta },
      pinKey,
      { saltBase64: record.saltBase64, iterations: record.iterations, kind: PIN_UNLOCK_KIND }
    );
    await chrome.storage.session.set({ pinUnlock: { envelope, attemptsLeft: PIN_ATTEMPTS } });
  } catch {
    await forgetPin();
  } finally {
    if (record?.pinKeyJwk && typeof record.pinKeyJwk === 'object') record.pinKeyJwk.k = '';
    if (sessionKeyJwk && typeof sessionKeyJwk === 'object') sessionKeyJwk.k = '';
  }
}

/* ---------------- Recovery Key ---------------- */

/** set: a confirmed key works. pending: a new key was made but not yet confirmed as saved. */
async function recoveryStatus() {
  const { recoveryRecord, recoveryPending } = await chrome.storage.local.get(['recoveryRecord', 'recoveryPending']);
  return { set: Boolean(recoveryRecord), pending: Boolean(recoveryPending) };
}

/**
 * Open the vault with a Recovery Key.
 * @returns {Promise<Array | null>} The saved accounts, or null when this record and key do not open the vault.
 */
async function openVaultWithRecoveryKey(vault, record, normalizedKey) {
  if (!record || !normalizedKey) return null;
  let opened = null;
  try {
    opened = await decryptWithPassword(record, normalizedKey, { expectedKind: RECOVERY_KIND });
    const vaultKey = await importSessionKey(opened.data.jwk);
    const data = await decryptWithKey(vault, vaultKey, { expectedKind: VAULT_KIND });
    return Array.isArray(data?.accounts) ? data.accounts : null;
  } catch {
    return null;
  } finally {
    if (opened?.data?.jwk && typeof opened.data.jwk === 'object') opened.data.jwk.k = '';
  }
}

function isTrustedSender(sender) {
  if (!sender || sender.id !== chrome.runtime.id) {
    return false;
  }
  const extOrigin = chrome.runtime.getURL('');
  // Require strict chrome-extension://<id>/ URL so popup AND extension tabs (backup.html,
  // where sender.tab is set) are trusted while web content scripts / web tabs are rejected.
  if (typeof sender.url !== 'string' || !sender.url.startsWith(extOrigin)) {
    return false;
  }
  const originNoSlash = extOrigin.replace(/\/$/, '');
  if (typeof sender.origin === 'string' && sender.origin !== originNoSlash) {
    return false;
  }
  if (sender.tab && typeof sender.frameId === 'number' && sender.frameId !== 0) {
    return false;
  }
  return true;
}

function isBackupPageSender(sender) {
  if (!isTrustedSender(sender)) {
    return false;
  }
  return sender.url === chrome.runtime.getURL('backup.html');
}

function isBlockedExportImportMessage(message) {
  const type = typeof message?.type === 'string' ? message.type.trim() : '';
  return /(?:^|_)(?:BACKUP|EXPORT|IMPORT|RESTORE)(?:_|$)/i.test(type);
}

async function handleMessage(rawMessage, sender = null) {
  if (!rawMessage || typeof rawMessage !== 'object' || Array.isArray(rawMessage)) {
    return { ok: false, error: 'Malformed message.' };
  }
  const message = stripDangerousKeys(rawMessage);
  const type = typeof message.type === 'string' ? message.type : '';
  if (isBlockedExportImportMessage(message)) {
    return undefined;
  }

  switch (type) {
    case 'VAULT_STATUS': {
      const vault = await getVaultEnvelope();
      const settings = await getSettings();
      const unlocked = vault ? await restoreSessionKeyIfValid() : false;
      await markPendingClipboardClearIfDue().catch(() => {});
      const { clipboardClearDeadline, clipboardClearPending } = await chrome.storage.session.get([
        'clipboardClearDeadline',
        'clipboardClearPending',
      ]);
      const clipboardNeedsClear = Boolean(
        clipboardClearPending ||
          (clipboardClearDeadline && Date.now() >= Number(clipboardClearDeadline))
      );
      return {
        ok: true,
        workerVersion: WORKER_API_VERSION,
        initialized: Boolean(vault),
        locked: Boolean(vault) && !unlocked,
        settings,
        pin: await pinStatus(),
        recovery: await recoveryStatus(),
        clipboardClearDeadline: clipboardClearDeadline || null,
        clipboardNeedsClear,
      };
    }

    case 'VAULT_SETUP': {
      const existing = await getVaultEnvelope();
      if (existing) {
        return { ok: false, error: 'Vault is already initialized.' };
      }
      const password = normalizePassword(message.password);
      const passwordError = newMasterPasswordError(password);
      if (passwordError) return { ok: false, error: passwordError };
      const passwordHint = sanitizePasswordHint(message.passwordHint);
      const hintError = passwordHintError(passwordHint, password);
      if (hintError) return { ok: false, error: hintError };
      const initialPayload = { accounts: [] };
      let { envelope, key, kdfMeta } = await encryptWithPassword(
        initialPayload,
        password,
        {
          iterations: DEFAULT_KDF_ITERATIONS,
          kind: VAULT_KIND,
          extractable: true,
        }
      );
      await chrome.storage.local.set({
        vault: envelope,
        settings: { ...(await getSettings()), passwordHint },
      });
      await clearAuthFailures('authThrottle');
      recentVerifiedAt = Date.now();
      await setSessionKey(key, kdfMeta);
      key = null;
      return { ok: true, accounts: [], settings: await getSettings() };
    }

    case 'VAULT_UNLOCK': {
      const vault = await getVaultEnvelope();
      if (!vault) {
        return { ok: false, error: 'Vault is not initialized.' };
      }
      const verified = await verifyMasterPasswordCore(message.password, {
        extractable: true,
      });
      if (!verified.ok) {
        return { ok: false, error: verified.error };
      }
      await setSessionKey(verified.key, verified.kdfMeta);
      verified.key = null;
      await refreshPinUnlock();
      const rawAccounts = Array.isArray(verified.data?.accounts)
        ? verified.data.accounts
        : [];
      const accounts = rawAccounts.map(sanitizeAccountRecord);
      // Rewrite legacy v1 vaults (without AAD) as v2, and drop websites saved by older versions.
      const hasRetiredFields = rawAccounts.some((a) => a && typeof a === 'object' && 'domain' in a);
      if ((vault.version !== 2 || hasRetiredFields) && cachedKey && cachedKdfMeta) {
        const upgraded = await encryptWithKey({ accounts }, cachedKey, cachedKdfMeta);
        await chrome.storage.local.set({ vault: upgraded });
      }
      return {
        ok: true,
        accounts: await toPublicAccounts(accounts),
        pin: await pinStatus(),
        recovery: await recoveryStatus(),
      };
    }

    case 'VAULT_SET_PIN': {
      const vault = await getVaultEnvelope();
      if (!vault) return { ok: false, error: 'Vault is not initialized.' };
      const valid = await touchActivity();
      if (!valid || !cachedKey || !cachedKdfMeta) {
        return { ok: false, locked: true, error: 'Vault is locked.' };
      }
      const pin = typeof message.pin === 'string' ? message.pin : '';
      const invalid = pinError(pin);
      if (invalid) return { ok: false, error: invalid };
      // Turning on a shortcut to the vault always needs the master password.
      const auth = await verifyFreshReauth(message, 'password');
      if (!auth.ok) return auth;

      const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
      let pinKeyJwk = null;
      try {
        const pinKey = await deriveMasterKey(pin, salt, DEFAULT_KDF_ITERATIONS, true);
        pinKeyJwk = await exportSessionKey(pinKey);
        const pinRecord = await encryptWithKey(
          { pinKeyJwk, saltBase64: bytesToBase64(salt), iterations: DEFAULT_KDF_ITERATIONS },
          cachedKey,
          { ...cachedKdfMeta, kind: PIN_KIND }
        );
        await chrome.storage.local.set({ pinRecord });
      } finally {
        zeroBytes(salt);
        if (pinKeyJwk) pinKeyJwk.k = '';
      }
      await refreshPinUnlock();
      return { ok: true, pin: await pinStatus() };
    }

    case 'VAULT_REMOVE_PIN': {
      // Removing the PIN only takes a shortcut away, so it needs no password.
      await forgetPin();
      return { ok: true, pin: await pinStatus() };
    }

    case 'VAULT_CREATE_RECOVERY_KEY': {
      const vault = await getVaultEnvelope();
      if (!vault) return { ok: false, error: 'Vault is not initialized.' };
      const valid = await touchActivity();
      if (!valid || !cachedKey || !cachedKdfMeta) {
        return { ok: false, locked: true, error: 'Vault is locked.' };
      }
      const auth = await verifyFreshReauth(message, 'password');
      if (!auth.ok) return auth;

      const { sessionKeyJwk } = await chrome.storage.session.get('sessionKeyJwk');
      if (!sessionKeyJwk) {
        return { ok: false, locked: true, error: 'Vault is locked.' };
      }
      const formattedKey = generateRecoveryKey();
      const normalizedKey = normalizeRecoveryKey(formattedKey);
      try {
        const rec = await encryptWithPassword(
          { jwk: sessionKeyJwk, kdfMeta: cachedKdfMeta },
          normalizedKey,
          { iterations: DEFAULT_KDF_ITERATIONS, kind: RECOVERY_KIND, extractable: false }
        );
        await chrome.storage.local.set({ recoveryPending: rec.envelope });
      } finally {
        if (sessionKeyJwk && typeof sessionKeyJwk === 'object') sessionKeyJwk.k = '';
      }
      return { ok: true, recoveryKey: formattedKey, recovery: await recoveryStatus() };
    }

    case 'VAULT_CONFIRM_RECOVERY_KEY': {
      const vault = await getVaultEnvelope();
      if (!vault) return { ok: false, error: 'Vault is not initialized.' };
      const valid = await touchActivity();
      if (!valid) {
        return { ok: false, locked: true, error: 'Vault is locked.' };
      }
      const { recoveryPending } = await chrome.storage.local.get('recoveryPending');
      if (!recoveryPending) {
        return { ok: false, error: 'No new Recovery Key is waiting. Generate one first.', recovery: await recoveryStatus() };
      }
      // Creating the key already needed the master password. The vault is open and the key cannot be guessed,
      // so a wrong one is a typing mistake and does not count as a failed unlock.
      const accounts = await openVaultWithRecoveryKey(vault, recoveryPending, normalizeRecoveryKey(message.recoveryKey));
      if (!accounts) {
        return { ok: false, error: 'This is not your new Recovery Key. Check it and try again.' };
      }
      await chrome.storage.local.set({ recoveryRecord: recoveryPending });
      await chrome.storage.local.remove('recoveryPending');
      return { ok: true, recovery: await recoveryStatus() };
    }

    case 'VAULT_REMOVE_RECOVERY_KEY': {
      const vault = await getVaultEnvelope();
      if (!vault) return { ok: false, error: 'Vault is not initialized.' };
      const valid = await touchActivity();
      if (!valid) {
        return { ok: false, locked: true, error: 'Vault is locked.' };
      }
      const auth = await verifyFreshReauth(message, 'password');
      if (!auth.ok) return auth;
      await forgetRecoveryKey();
      return { ok: true, recovery: await recoveryStatus() };
    }

    case 'VAULT_RECOVER_WITH_KEY': {
      const vault = await getVaultEnvelope();
      if (!vault) {
        return { ok: false, error: 'Vault is not initialized.' };
      }
      const { recoveryRecord, recoveryPending } = await chrome.storage.local.get(['recoveryRecord', 'recoveryPending']);
      if (!recoveryRecord && !recoveryPending) {
        return { ok: false, error: 'No recovery key is set for this vault.' };
      }
      const throttleMsg = await checkThrottleLockout('authThrottle');
      if (throttleMsg) {
        return { ok: false, throttled: true, error: throttleMsg };
      }

      const newPassword = normalizePassword(message.newPassword);
      const passwordError = newMasterPasswordError(newPassword);
      if (passwordError) {
        return { ok: false, error: passwordError };
      }
      const passwordHint = sanitizePasswordHint(message.passwordHint);
      const hintError = passwordHintError(passwordHint, newPassword);
      if (hintError) return { ok: false, error: hintError };

      const normalizedKey = normalizeRecoveryKey(message.recoveryKey);
      if (!normalizedKey) {
        const lockedUntil = await recordAuthFailure('authThrottle');
        if (lockedUntil > Date.now()) {
          const secs = Math.ceil((lockedUntil - Date.now()) / 1000);
          return { ok: false, throttled: true, error: `Invalid recovery key. Try again in ${secs}s.` };
        }
        return { ok: false, error: 'Invalid recovery key.' };
      }

      // A new key works even if the user saved it but closed the popup before confirming it.
      let rawAccounts = await openVaultWithRecoveryKey(vault, recoveryRecord, normalizedKey);
      const usedOlderKey = Boolean(rawAccounts && recoveryPending);
      rawAccounts ??= await openVaultWithRecoveryKey(vault, recoveryPending, normalizedKey);
      if (!rawAccounts) {
        const lockedUntil = await recordAuthFailure('authThrottle');
        if (lockedUntil > Date.now()) {
          const secs = Math.ceil((lockedUntil - Date.now()) / 1000);
          return { ok: false, throttled: true, error: `Incorrect recovery key. Try again in ${secs}s.` };
        }
        return { ok: false, error: 'Incorrect recovery key.' };
      }

      const sanitizedAccounts = rawAccounts.map(sanitizeAccountRecord);
      let { envelope, key: newKey, kdfMeta: newKdfMeta } = await encryptWithPassword(
        { accounts: sanitizedAccounts },
        newPassword,
        {
          iterations: DEFAULT_KDF_ITERATIONS,
          kind: VAULT_KIND,
          extractable: true,
        }
      );

      const preCheck = await decryptWithKey(envelope, newKey, {
        expectedKind: VAULT_KIND,
      });
      if (
        !Array.isArray(preCheck?.accounts) ||
        preCheck.accounts.length !== sanitizedAccounts.length
      ) {
        return { ok: false, error: 'Verification of re-encrypted vault failed.' };
      }

      await chrome.storage.local.set({ vaultNext: envelope });
      const { vaultNext } = await chrome.storage.local.get('vaultNext');
      const persistedCheck = await decryptWithKey(vaultNext, newKey, {
        expectedKind: VAULT_KIND,
      });
      if (
        !Array.isArray(persistedCheck?.accounts) ||
        persistedCheck.accounts.length !== sanitizedAccounts.length
      ) {
        await chrome.storage.local.remove('vaultNext');
        return { ok: false, error: 'Atomic vault write verification failed.' };
      }

      let newJwk = null;
      try {
        newJwk = await exportSessionKey(newKey);
        const nextRecovery = await encryptWithPassword(
          { jwk: newJwk, kdfMeta: newKdfMeta },
          normalizedKey,
          { iterations: DEFAULT_KDF_ITERATIONS, kind: RECOVERY_KIND, extractable: false }
        );
        // The old hint described the forgotten password, so it is always replaced.
        await chrome.storage.local.set({
          vault: envelope,
          recoveryRecord: nextRecovery.envelope,
          settings: { ...(await getSettings()), passwordHint },
        });
      } finally {
        if (newJwk && typeof newJwk === 'object') newJwk.k = '';
        await chrome.storage.local.remove('vaultNext').catch(() => {});
      }

      await forgetPin();
      // An unconfirmed key was made for the old vault key, so it cannot open the vault any more.
      await chrome.storage.local.remove(['preRestoreSnapshot', 'recoveryPending']);
      await clearAuthFailures('authThrottle');

      recentVerifiedAt = Date.now();
      await setSessionKey(newKey, newKdfMeta);
      newKey = null;

      return {
        ok: true,
        accounts: await toPublicAccounts(sanitizedAccounts),
        recovery: await recoveryStatus(),
        newerKeyDropped: usedOlderKey,
        pin: await pinStatus(),
        settings: await getSettings(),
      };
    }

    case 'VAULT_PIN_UNLOCK': {
      const vault = await getVaultEnvelope();
      if (!vault) return { ok: false, error: 'Vault is not initialized.' };
      const res = await verifyPinCore(vault, message.pin, { unlockSession: true });
      if (!res.ok) return res;
      const rawAccounts = Array.isArray(res.data?.accounts) ? res.data.accounts : [];
      return { ok: true, accounts: await toPublicAccounts(rawAccounts.map(sanitizeAccountRecord)) };
    }

    case 'VAULT_CHECK_REAUTH': {
      const vault = await getVaultEnvelope();
      if (!vault) {
        return { ok: false, error: 'Vault is not initialized.' };
      }
      const valid = await touchActivity();
      if (!valid) {
        return { ok: false, locked: true, error: 'Vault is locked.' };
      }
      const recentlyVerified = isRecentlyVerified();
      return {
        ok: true,
        recentlyVerified,
        remainingMs: recentlyVerified
          ? Math.max(0, RECENT_VERIFY_WINDOW_MS - (Date.now() - recentVerifiedAt))
          : 0,
        pin: await pinStatus(),
      };
    }

    case 'VAULT_VERIFY_PASSWORD': {
      const vault = await getVaultEnvelope();
      if (!vault) {
        return { ok: false, error: 'Vault is not initialized.' };
      }
      const valid = await touchActivity();
      if (!valid) {
        return { ok: false, locked: true, error: 'Vault is locked.' };
      }
      const verified = await verifyMasterPasswordCore(message.password, {
        extractable: false,
      });
      if (!verified.ok) {
        return { ok: false, error: verified.error };
      }
      return { ok: true };
    }

    case 'VAULT_VERIFY_PIN': {
      const vault = await getVaultEnvelope();
      if (!vault) {
        return { ok: false, error: 'Vault is not initialized.' };
      }
      const valid = await touchActivity();
      if (!valid) {
        return { ok: false, locked: true, error: 'Vault is locked.' };
      }
      const verified = await verifyPinCore(vault, message.pin, { unlockSession: false });
      if (!verified.ok) {
        return verified;
      }
      return { ok: true };
    }

    case 'VAULT_LOCK': {
      await clearSessionKey();
      return { ok: true };
    }

    case 'VAULT_GET_ACCOUNTS': {
      const vault = await getVaultEnvelope();
      if (!vault) {
        return { ok: false, initialized: false, error: 'Vault not initialized.' };
      }
      const valid = await touchActivity();
      if (!valid || !cachedKey) {
        return { ok: false, locked: true, error: 'Vault is locked.' };
      }
      const data = await decryptWithKey(vault, cachedKey, {
        expectedKind: VAULT_KIND,
      });
      const accounts = Array.isArray(data?.accounts) ? data.accounts : [];
      return {
        ok: true,
        accounts: await toPublicAccounts(accounts),
        pin: await pinStatus(),
        recovery: await recoveryStatus(),
      };
    }

    case 'VAULT_GET_CODES': {
      const vault = await getVaultEnvelope();
      if (!vault) {
        return { ok: false, error: 'Vault not initialized.' };
      }
      // An open popup asks for new codes on its own every period, so this is not activity.
      const valid = await restoreSessionKeyIfValid();
      if (!valid || !cachedKey) {
        return { ok: false, locked: true, error: 'Vault is locked.' };
      }
      const settings = await getSettings();
      const data = await decryptWithKey(vault, cachedKey, {
        expectedKind: VAULT_KIND,
      });
      const accounts = Array.isArray(data?.accounts) ? data.accounts : [];
      const wantedIds = Array.isArray(message.ids)
        ? new Set(
            message.ids
              .filter((id) => typeof id === 'string' && id.length > 0 && id.length <= 64)
              .slice(0, MAX_ACCOUNTS)
          )
        : null;
      const now = Date.now() + Number(settings.timeOffsetSeconds || 0) * 1000;
      const codes = {};

      for (const acc of accounts) {
        if (wantedIds && !wantedIds.has(acc.id)) continue;
        const period = acc.period || 30;
        const win = getTotpWindow(period, now);
        const cur = await generateTOTP({
          secret: acc.secret,
          algorithm: acc.algorithm || 'SHA1',
          digits: acc.digits || 6,
          period,
          timestampMs: now,
        });
        let nextCode = null;
        if (win.remainingSeconds <= 6) {
          const nxt = await generateTOTP({
            secret: acc.secret,
            algorithm: acc.algorithm || 'SHA1',
            digits: acc.digits || 6,
            period,
            timestampMs: now + period * 1000,
          });
          nextCode = nxt.code;
        }
        codes[acc.id] = {
          code: cur.code,
          nextCode,
          counter: String(win.counter),
        };
      }
      return { ok: true, codes };
    }

    case 'VAULT_ADD_ACCOUNTS': {
      const vault = await getVaultEnvelope();
      if (!vault) return { ok: false, error: 'Vault not initialized.' };
      const valid = await touchActivity();
      if (!valid || !cachedKey || !cachedKdfMeta) {
        return { ok: false, locked: true, error: 'Vault is locked.' };
      }
      if (!Array.isArray(message.accounts) || message.accounts.length === 0) {
        return { ok: false, error: 'No accounts provided.' };
      }
      if (message.accounts.length > 1 && !isBackupPageSender(sender)) {
        return { ok: false, error: 'Batch account additions are restricted to top-level backup.html.' };
      }
      if (message.accounts.length > MAX_ACCOUNTS) {
        return { ok: false, error: `Cannot exceed ${MAX_ACCOUNTS} accounts.` };
      }
      const current = await decryptWithKey(vault, cachedKey, { expectedKind: VAULT_KIND });
      const existing = Array.isArray(current?.accounts) ? current.accounts : [];
      if (existing.length + message.accounts.length > MAX_ACCOUNTS) {
        return { ok: false, error: `Cannot exceed ${MAX_ACCOUNTS} accounts.` };
      }
      for (const a of message.accounts) {
        const err = incomingAccountError(a);
        if (err) return { ok: false, error: err };
      }
      const incoming = message.accounts.map((a) => sanitizeAccountRecord(a));
      let snapshotExpiresAt = null;
      if (message.saveSnapshot === true && isBackupPageSender(sender)) {
        snapshotExpiresAt = await writePreRestoreSnapshot(existing);
      }
      const next = await saveEncryptedAccounts([...existing, ...incoming]);
      if (snapshotExpiresAt) await rememberRestoredVault();
      return {
        ok: true,
        accounts: await toPublicAccounts(next),
        snapshotExpiresAt,
      };
    }

    case 'VAULT_UPDATE_ACCOUNT': {
      const vault = await getVaultEnvelope();
      if (!vault) return { ok: false, error: 'Vault not initialized.' };
      const valid = await touchActivity();
      if (!valid || !cachedKey || !cachedKdfMeta) {
        return { ok: false, locked: true, error: 'Vault is locked.' };
      }
      const patch = message.account && typeof message.account === 'object'
        ? stripDangerousKeys(message.account)
        : null;
      if (!patch || typeof patch.id !== 'string' || !patch.id) {
        return { ok: false, error: 'Invalid account update.' };
      }
      const current = await decryptWithKey(vault, cachedKey, { expectedKind: VAULT_KIND });
      const existing = Array.isArray(current?.accounts) ? current.accounts : [];
      const idx = existing.findIndex((a) => a.id === patch.id);
      if (idx === -1) {
        return { ok: false, error: 'Account not found.' };
      }
      const prev = existing[idx];
      const newSecretRaw = typeof patch.secret === 'string' && patch.secret.trim()
        ? normalizeBase32(patch.secret)
        : prev.secret;
      const patchError = incomingAccountError(patch);
      if (patchError) return { ok: false, error: patchError };
      if (newSecretRaw !== prev.secret) {
        // Overwriting a secret destroys it, like deleting the account, so a PIN is not enough.
        const auth = await verifyLowRiskReauth(message);
        if (!auth.ok) return auth;
      }
      const updated = sanitizeAccountRecord({
        ...prev,
        issuer: patch.issuer,
        name: patch.name,
        secret: newSecretRaw,
        algorithm: patch.algorithm || prev.algorithm,
        digits: patch.digits ?? prev.digits,
        period: patch.period ?? prev.period,
        id: prev.id,
      });
      const nextList = existing.map((a, i) => (i === idx ? updated : a));
      const saved = await saveEncryptedAccounts(nextList);
      return { ok: true, accounts: await toPublicAccounts(saved) };
    }

    case 'VAULT_REORDER_ACCOUNTS': {
      const vault = await getVaultEnvelope();
      if (!vault) return { ok: false, error: 'Vault not initialized.' };
      const valid = await touchActivity();
      if (!valid || !cachedKey || !cachedKdfMeta) {
        return { ok: false, locked: true, error: 'Vault is locked.' };
      }
      if (!Array.isArray(message.orderedIds)) {
        return { ok: false, error: 'Invalid order list.' };
      }
      const current = await decryptWithKey(vault, cachedKey, { expectedKind: VAULT_KIND });
      const existing = Array.isArray(current?.accounts) ? current.accounts : [];
      if (message.orderedIds.length !== existing.length) {
        return { ok: false, error: 'Account count mismatch during reorder.' };
      }
      const byId = new Map(existing.map((a) => [a.id, a]));
      const reordered = [];
      const seen = new Set();
      for (const id of message.orderedIds) {
        if (typeof id !== 'string' || seen.has(id) || !byId.has(id)) {
          return { ok: false, error: 'Invalid account IDs during reorder.' };
        }
        seen.add(id);
        reordered.push(byId.get(id));
      }
      const saved = await saveEncryptedAccounts(reordered);
      return { ok: true, accounts: await toPublicAccounts(saved) };
    }

    case 'VAULT_DELETE_ACCOUNT': {
      if (typeof message.accountId !== 'string' || !message.accountId || message.accountId.length > 64) {
        return { ok: false, error: 'Invalid account ID.' };
      }
      const vault = await getVaultEnvelope();
      if (!vault) return { ok: false, error: 'Vault not initialized.' };
      const valid = await touchActivity();
      if (!valid || !cachedKey || !cachedKdfMeta) {
        return { ok: false, locked: true, error: 'Vault is locked.' };
      }
      const auth = await verifyFreshReauth(message, 'password');
      if (!auth.ok) return auth;

      const current = await decryptWithKey(vault, cachedKey, { expectedKind: VAULT_KIND });
      const existing = Array.isArray(current?.accounts) ? current.accounts : [];
      const nextList = existing.filter((a) => a.id !== message.accountId);
      if (nextList.length === existing.length) {
        return { ok: false, error: 'Account not found.' };
      }
      const saved = await saveEncryptedAccounts(nextList);
      return { ok: true, accounts: await toPublicAccounts(saved) };
    }

    case 'VAULT_REPLACE_ACCOUNTS': {
      if (!isBackupPageSender(sender)) {
        return { ok: false, error: 'This operation is restricted to top-level backup.html.' };
      }
      const vault = await getVaultEnvelope();
      if (!vault) return { ok: false, error: 'Vault not initialized.' };
      const valid = await touchActivity();
      if (!valid || !cachedKey || !cachedKdfMeta) {
        return { ok: false, locked: true, error: 'Vault is locked.' };
      }
      if (String(message.confirmText || '').trim() !== 'REPLACE') {
        return { ok: false, error: 'Type REPLACE to confirm replacing all accounts.' };
      }
      // Replace deletes existing accounts not in backup: require fresh master password entry.
      const auth = await verifyFreshReauth(message, 'password');
      if (!auth.ok) return auth;

      if (!Array.isArray(message.accounts) || message.accounts.length > MAX_ACCOUNTS) {
        return { ok: false, error: 'Invalid or oversized accounts list.' };
      }
      const current = await decryptWithKey(vault, cachedKey, { expectedKind: VAULT_KIND });
      const snapshotExpiresAt = await writePreRestoreSnapshot(
        Array.isArray(current?.accounts) ? current.accounts : []
      );
      const saved = await saveEncryptedAccounts(message.accounts);
      await rememberRestoredVault();
      return {
        ok: true,
        accounts: await toPublicAccounts(saved),
        snapshotExpiresAt,
      };
    }

    case 'VAULT_HAS_SNAPSHOT': {
      if (!isBackupPageSender(sender)) {
        return { ok: false, error: 'This operation is restricted to top-level backup.html.' };
      }
      const vault = await getVaultEnvelope();
      const valid = vault ? await restoreSessionKeyIfValid() : false;
      const { preRestoreSnapshot } = await chrome.storage.local.get('preRestoreSnapshot');
      if (!valid || !cachedKey || !preRestoreSnapshot) {
        return { ok: true, hasSnapshot: false, expiresAt: null };
      }
      try {
        const snap = await decryptWithKey(preRestoreSnapshot, cachedKey, {
          expectedKind: SNAPSHOT_KIND,
        });
        const expiresAt = Number(snap?.expiresAt || 0);
        if (expiresAt > 0 && Date.now() > expiresAt) {
          await chrome.storage.local.remove('preRestoreSnapshot');
          return { ok: true, hasSnapshot: false, expiresAt: null };
        }
        return { ok: true, hasSnapshot: true, expiresAt: expiresAt || null };
      } catch {
        return { ok: true, hasSnapshot: false, expiresAt: null };
      }
    }

    case 'VAULT_UNDO_SNAPSHOT': {
      if (!isBackupPageSender(sender)) {
        return { ok: false, error: 'This operation is restricted to top-level backup.html.' };
      }
      const vault = await getVaultEnvelope();
      const { preRestoreSnapshot } = await chrome.storage.local.get('preRestoreSnapshot');
      if (!vault || !preRestoreSnapshot) {
        return { ok: false, error: 'No undo snapshot available.' };
      }
      const valid = await touchActivity();
      if (!valid || !cachedKey || !cachedKdfMeta) {
        return { ok: false, locked: true, error: 'Vault is locked.' };
      }
      const auth = await verifyLowRiskReauth(message);
      if (!auth.ok) return auth;

      const snap = await decryptWithKey(preRestoreSnapshot, cachedKey, {
        expectedKind: SNAPSHOT_KIND,
      });
      const expiresAt = Number(snap?.expiresAt || 0);
      if (expiresAt > 0 && Date.now() > expiresAt) {
        await chrome.storage.local.remove('preRestoreSnapshot');
        return { ok: false, error: 'Undo restore window (10 minutes) has expired.' };
      }
      const { restoredVaultIv } = await chrome.storage.session.get('restoredVaultIv');
      if (vault.cipher?.iv !== restoredVaultIv && message.discardChanges !== true) {
        return {
          ok: false,
          vaultChanged: true,
          error: 'Your vault changed after the restore. Undo would discard those changes.',
        };
      }
      const restoredAccounts = Array.isArray(snap?.accounts)
        ? snap.accounts.map(sanitizeAccountRecord)
        : [];
      const saved = await saveEncryptedAccounts(restoredAccounts);
      await chrome.storage.local.remove('preRestoreSnapshot');
      return { ok: true, accounts: await toPublicAccounts(saved) };
    }

    case 'VAULT_REVEAL_SECRET': {
      const vault = await getVaultEnvelope();
      if (!vault) return { ok: false, error: 'Vault is not initialized.' };
      const valid = await touchActivity();
      if (!valid) {
        return { ok: false, locked: true, error: 'Vault is locked.' };
      }
      // High-risk action: ALWAYS require fresh master password and PBKDF2 re-derivation.
      const auth = await verifyFreshReauth(message, 'password');
      if (!auth.ok) return auth;

      const rawAccounts = Array.isArray(auth.result.data?.accounts)
        ? auth.result.data.accounts
        : [];
      const acc = rawAccounts.find((a) => a.id === message.accountId);
      if (!acc) {
        return { ok: false, error: 'Account not found.' };
      }
      return { ok: true, secret: normalizeBase32(acc.secret) };
    }

    case 'VAULT_CHANGE_PASSWORD': {
      const vault = await getVaultEnvelope();
      if (!vault) {
        return { ok: false, error: 'Vault is not initialized.' };
      }
      const valid = await touchActivity();
      if (!valid) {
        return { ok: false, locked: true, error: 'Vault is locked.' };
      }
      const newPassword = normalizePassword(message.newPassword);
      const passwordError = newMasterPasswordError(newPassword);
      if (passwordError) return { ok: false, error: passwordError };
      const passwordHint = sanitizePasswordHint(message.passwordHint);
      const hintError = passwordHintError(passwordHint, newPassword);
      if (hintError) return { ok: false, error: hintError };

      // High-risk action: ALWAYS verify current password via fresh PBKDF2 derivation.
      const auth = await verifyFreshReauth(message, 'currentPassword');
      if (!auth.ok) return auth;

      const rawAccounts = Array.isArray(auth.result.data?.accounts)
        ? auth.result.data.accounts
        : [];
      const sanitizedAccounts = rawAccounts.map(sanitizeAccountRecord);

      // Derive new key with a fresh random salt and encrypt with a fresh random IV.
      const { envelope } = await encryptWithPassword(
        { accounts: sanitizedAccounts },
        newPassword,
        {
          iterations: DEFAULT_KDF_ITERATIONS,
          kind: VAULT_KIND,
          extractable: false,
        }
      );

      // Verify decryption of the newly created envelope before touching storage.
      const preCheck = await decryptWithPassword(envelope, newPassword, {
        expectedKind: VAULT_KIND,
      });
      if (
        !Array.isArray(preCheck?.data?.accounts) ||
        preCheck.data.accounts.length !== sanitizedAccounts.length
      ) {
        return { ok: false, error: 'Verification of re-encrypted vault failed.' };
      }

      // Atomic staged write-verify-replace sequence: stage vaultNext, read back & verify, then commit.
      await chrome.storage.local.set({ vaultNext: envelope });
      const { vaultNext } = await chrome.storage.local.get('vaultNext');
      const persistedCheck = await decryptWithPassword(vaultNext, newPassword, {
        expectedKind: VAULT_KIND,
      });
      if (
        !Array.isArray(persistedCheck?.data?.accounts) ||
        persistedCheck.data.accounts.length !== sanitizedAccounts.length
      ) {
        await chrome.storage.local.remove('vaultNext');
        return { ok: false, error: 'Atomic vault write verification failed.' };
      }

      // The old hint described the old password, so it is always replaced.
      await chrome.storage.local.set({
        vault: envelope,
        settings: { ...(await getSettings()), passwordHint },
      });
      await chrome.storage.local.remove('vaultNext');

      const { set, pending } = await recoveryStatus();
      const hadRecoveryKey = set || pending;

      // Invalidate session immediately on password change so new password is required.
      // This also removes any undo snapshot, which was encrypted under the old password,
      // the PIN record, and any recovery key wrapped under the old vault key.
      await forgetRecoveryKey();
      await clearSessionKey({ forgetPin: true });
      await clearAuthFailures('authThrottle');
      return {
        ok: true,
        locked: true,
        hadRecoveryKey,
        recovery: await recoveryStatus(),
        pin: await pinStatus(),
        settings: await getSettings(),
      };
    }

    case 'VAULT_RESET': {
      // Typed confirmation is required even when locked, where no password can be asked for.
      if (message.confirm !== true || String(message.confirmText || '').trim() !== 'RESET') {
        return { ok: false, error: 'Type RESET to confirm deleting the vault.' };
      }
      const vault = await getVaultEnvelope();
      const unlocked = vault ? await restoreSessionKeyIfValid() : false;
      // When unlocked, ALWAYS require fresh master password verification before wiping the vault.
      if (vault && unlocked) {
        const auth = await verifyFreshReauth(message, 'password');
        if (!auth.ok) return auth;
      }
      await clearSessionKey({ forgetPin: true });
      await clearAuthFailures('authThrottle');
      await chrome.storage.local.remove([
        'vault',
        'vaultNext',
        'preRestoreSnapshot',
        'pinRecord',
        'recoveryRecord',
        'recoveryPending',
      ]);
      await chrome.storage.local.set({ settings: { ...DEFAULT_SETTINGS } });
      return { ok: true };
    }

    case 'SETTINGS_UPDATE': {
      const current = await getSettings();
      const hasVault = Boolean(await getVaultEnvelope());
      const valid = await touchActivity();
      if (!valid && hasVault) {
        return { ok: false, locked: true, error: 'Vault is locked.' };
      }

      const nextAutoLock =
        message.autoLockMinutes !== undefined
          ? Math.max(0, Math.min(120, Math.round(Number(message.autoLockMinutes) || 0)))
          : current.autoLockMinutes;
      const nextClipboard =
        message.clipboardClearSeconds !== undefined
          ? Math.max(
              0,
              Math.min(300, Math.round(Number(message.clipboardClearSeconds) || 0))
            )
          : current.clipboardClearSeconds;
      const nextMaskCodes =
        message.maskCodes !== undefined ? Boolean(message.maskCodes) : current.maskCodes;
      const nextAutoMask =
        message.autoMaskAfterCopy !== undefined
          ? Boolean(message.autoMaskAfterCopy)
          : current.autoMaskAfterCopy;
      const nextTimeOffset =
        message.timeOffsetSeconds !== undefined
          ? Math.max(
              -300,
              Math.min(300, Math.round(Number(message.timeOffsetSeconds) || 0))
            )
          : current.timeOffsetSeconds;
      const nextPasswordHint =
        message.passwordHint !== undefined
          ? sanitizePasswordHint(message.passwordHint)
          : current.passwordHint;

      const securityChanged =
        (message.autoLockMinutes !== undefined &&
          nextAutoLock !== current.autoLockMinutes) ||
        (message.clipboardClearSeconds !== undefined &&
          nextClipboard !== current.clipboardClearSeconds) ||
        (message.maskCodes !== undefined && nextMaskCodes !== current.maskCodes) ||
        (message.autoMaskAfterCopy !== undefined &&
          nextAutoMask !== current.autoMaskAfterCopy) ||
        nextPasswordHint !== current.passwordHint;

      const requiresFreshReauth =
        (message.autoLockMinutes !== undefined &&
          nextAutoLock === 0 &&
          nextAutoLock !== current.autoLockMinutes) ||
        (message.clipboardClearSeconds !== undefined &&
          nextClipboard === 0 &&
          nextClipboard !== current.clipboardClearSeconds) ||
        (message.maskCodes !== undefined &&
          nextMaskCodes === false &&
          nextMaskCodes !== current.maskCodes) ||
        (message.timeOffsetSeconds !== undefined &&
          nextTimeOffset !== current.timeOffsetSeconds);

      if (hasVault && nextPasswordHint && nextPasswordHint !== current.passwordHint) {
        // The new hint is compared with the password, so the password itself must be typed.
        if (typeof message.password !== 'string' || !message.password) {
          return { ok: false, reauthRequired: true, error: 'Enter your master password to save a new hint.' };
        }
        const auth = await verifyFreshReauth(message, 'password');
        if (!auth.ok) return auth;
        const hintError = passwordHintError(nextPasswordHint, message.password);
        if (hintError) return { ok: false, error: hintError };
      } else if (hasVault && requiresFreshReauth) {
        const auth = await verifyFreshReauth(message, 'password', { allowPin: true });
        if (!auth.ok) return auth;
      } else if (hasVault && securityChanged) {
        const auth = await verifyLowRiskReauth(message, { allowPin: true });
        if (!auth.ok) return auth;
      }

      const next = {
        ...current,
        autoLockMinutes: nextAutoLock,
        theme:
          typeof message.theme === 'string' && ALLOWED_THEMES.has(message.theme)
            ? message.theme
            : current.theme,
        uiScale:
          message.uiScale !== undefined && ALLOWED_SCALES.has(Number(message.uiScale))
            ? Number(message.uiScale)
            : current.uiScale,
        clipboardClearSeconds: nextClipboard,
        timeOffsetSeconds: nextTimeOffset,
        groupCodes:
          message.groupCodes !== undefined
            ? Boolean(message.groupCodes)
            : current.groupCodes,
        maskCodes: nextMaskCodes,
        autoMaskAfterCopy: nextAutoMask,
        filterByCurrentUrl:
          message.filterByCurrentUrl !== undefined
            ? Boolean(message.filterByCurrentUrl)
            : current.filterByCurrentUrl,
        language:
          typeof message.language === 'string' && ALLOWED_LANGUAGES.has(message.language)
            ? message.language
            : current.language,
        passwordHint: nextPasswordHint,
        lastBackupAt:
          typeof message.lastBackupAt === 'string' &&
          isBackupPageSender(sender) &&
          Number.isFinite(Date.parse(message.lastBackupAt))
            ? message.lastBackupAt
            : current.lastBackupAt,
      };
      await chrome.storage.local.set({ settings: next });
      if (hasVault && nextAutoLock !== current.autoLockMinutes) {
        scheduleIdleTimer(next.autoLockMinutes);
      }
      return { ok: true, settings: next };
    }

    case 'TOUCH_ACTIVITY': {
      const active = await touchActivity();
      return { ok: true, locked: !active };
    }

    case 'SET_CLIPBOARD_DEADLINE': {
      const deadline =
        typeof message.deadline === 'number' && Number.isFinite(message.deadline)
          ? message.deadline
          : null;
      if (deadline) {
        await chrome.storage.session.set({
          clipboardClearDeadline: deadline,
          clipboardClearPending: false,
        });
        try {
          chrome.alarms?.clear?.(CLIPBOARD_CLEAR_ALARM);
          chrome.alarms?.create?.(CLIPBOARD_CLEAR_ALARM, {
            when: Math.max(Date.now() + 1000, deadline),
          });
        } catch {
          // Ignore if alarms API is unavailable.
        }
      } else {
        await chrome.storage.session.remove(['clipboardClearDeadline', 'clipboardClearPending']);
        try {
          chrome.alarms?.clear?.(CLIPBOARD_CLEAR_ALARM);
        } catch {
          // Ignore if alarms API is unavailable.
        }
      }
      return { ok: true };
    }

    default:
      return { ok: false, error: 'Unknown message type.' };
  }
}

export async function dispatchRuntimeMessage(message, sender) {
  if (isBlockedExportImportMessage(message)) {
    return undefined;
  }
  if (!isTrustedSender(sender)) {
    return { ok: false, error: 'Unauthorized message sender.' };
  }
  try {
    return await withVaultLock(() => handleMessage(message, sender));
  } catch (err) {
    return { ok: false, error: err?.message || 'Internal error' };
  }
}

if (typeof chrome !== 'undefined' && chrome.runtime?.onMessage) {
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (isBlockedExportImportMessage(message)) {
      return false;
    }
    dispatchRuntimeMessage(message, sender)
      .then((res) => sendResponse(res))
      .catch((err) =>
        sendResponse({ ok: false, error: err?.message || 'Internal error' })
      );
    return true;
  });
}
