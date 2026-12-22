/**
 * Unified Hardened Backup & Restore Module (.authbackup v1).
 * Isolated exclusively for top-level backup.html (never imported by popup or background).
 *
 * Security invariants:
 * - Every backup/restore/passphrase/validation function invokes assertBackupPage().
 * - Web Crypto PBKDF2-HMAC-SHA256 (>= 600,000 iterations) + AES-256-GCM.
 * - Consistent NFKC password normalization via normalizePassword().
 * - Fresh 16-byte random salt and 12-byte random IV per encryption.
 * - Deterministic canonical AES-GCM AAD binding format, version, KDF, and cipher.
 * - Inner SHA-256 checksum + strict schema validation + prototype-pollution stripping.
 * - Debug mode logs only non-secret diagnostics (never passwords, keys, or plaintext).
 */

import { MAX_ISSUER_LEN, MAX_NAME_LEN, accountDedupeKey, sanitizeLabel } from '../accountUtils.js';
import { isValidBase32, normalizeBase32 } from '../base32.js';
import {
  DANGEROUS_KEYS,
  DEFAULT_KDF_ITERATIONS,
  IV_BYTES,
  MAX_KDF_ITERATIONS,
  MIN_KDF_ITERATIONS,
  SALT_BYTES,
  base64ToBytes,
  bytesToBase64,
  constantTimeEqual,
  decryptWithPassword,
  deriveMasterKey,
  encryptWithPassword,
  normalizePassword,
  sha256Hex,
  stripDangerousKeys,
  zeroBytes,
} from '../crypto.js';
import { normalizeAlgorithm } from '../totp.js';
import { assertBackupPage } from './guard.js';
import { commonPasswordReason, passwordLength } from '../passwordPolicy.js';
import { PASSPHRASE_WORDS } from './wordlist.js';

export const BACKUP_FORMAT = 'authbackup';
export const BACKUP_VERSION = 1;
export const MAX_BACKUP_FILE_BYTES = 2 * 1024 * 1024; // 2 MB
// Same limits as the vault, so every vault can be backed up and restored.
const MAX_BACKUP_ACCOUNTS = 1000;
const MIN_BACKUP_PASSWORD_LENGTH = 12;
const MAX_BACKUP_PASSWORD_LENGTH = 256;
const MIN_PERIOD_SECONDS = 5;
const MAX_PERIOD_SECONDS = 300;

const textEncoder = new TextEncoder();
const utf8FatalDecoder = new TextDecoder('utf-8', { fatal: true });

let globalDebugMode = false;

/**
 * Toggle verbose non-secret debug logging for backup & restore operations.
 * @param {boolean} enabled
 */
export function setBackupDebugMode(enabled) {
  assertBackupPage();
  globalDebugMode = Boolean(enabled);
}

function debugLog(enabled, step, meta = {}) {
  if (!enabled && !globalDebugMode) return;
  console.info('[AuthenticatorBackup]', step, meta);
}

function cleanJsonText(rawText) {
  return rawText.replace(/^\uFEFF/, '').trim();
}

async function readBackupInputAsText(input) {
  if (typeof input === 'string') {
    const byteLen = textEncoder.encode(input).length;
    if (byteLen > MAX_BACKUP_FILE_BYTES || input.length > MAX_BACKUP_FILE_BYTES) {
      throw new Error('File too large: backup exceeds maximum allowed size (2 MB).');
    }
    return cleanJsonText(input);
  }

  let bytes;
  if (input instanceof Uint8Array) {
    bytes = input;
  } else if (input instanceof ArrayBuffer) {
    bytes = new Uint8Array(input);
  } else if (input && typeof input.arrayBuffer === 'function') {
    if (typeof input.size === 'number' && input.size > MAX_BACKUP_FILE_BYTES) {
      throw new Error('File too large: backup exceeds maximum allowed size (2 MB).');
    }
    const buf = await input.arrayBuffer();
    bytes = new Uint8Array(buf);
  } else if (input && typeof input.text === 'function') {
    const txt = await input.text();
    if (txt.length > MAX_BACKUP_FILE_BYTES) {
      throw new Error('File too large: backup exceeds maximum allowed size (2 MB).');
    }
    return cleanJsonText(txt);
  } else {
    throw new Error('Not a backup file: expected a File, Blob, or JSON text.');
  }

  if (bytes.byteLength > MAX_BACKUP_FILE_BYTES) {
    throw new Error('File too large: backup exceeds maximum allowed size (2 MB).');
  }
  try {
    return cleanJsonText(utf8FatalDecoder.decode(bytes));
  } catch {
    throw new Error('Not a backup file: invalid UTF-8 encoding.');
  }
}

export function safeJsonParse(rawText) {
  assertBackupPage();
  if (typeof rawText !== 'string') {
    throw new Error('Backup content must be text.');
  }
  const cleaned = cleanJsonText(rawText);
  if (cleaned.length > MAX_BACKUP_FILE_BYTES) {
    throw new Error('Backup file exceeds maximum allowed size (2 MB).');
  }
  const parsed = JSON.parse(cleaned, (key, value) => {
    if (DANGEROUS_KEYS.has(key)) {
      return undefined;
    }
    return value;
  });
  return stripDangerousKeys(parsed);
}

export function generateRecoveryPassphrase(wordCount = 10) {
  assertBackupPage();
  const n = PASSPHRASE_WORDS.length;
  const maxValid = Math.floor(0x1_0000_0000 / n) * n;
  const buf = new Uint32Array(1);
  const words = [];

  try {
    while (words.length < wordCount) {
      crypto.getRandomValues(buf);
      if (buf[0] < maxValid) {
        words.push(PASSPHRASE_WORDS[buf[0] % n]);
      }
    }
    return words.join('-');
  } finally {
    buf.fill(0);
  }
}

export function validateBackupPassword(password) {
  assertBackupPage();
  const normalizedPw = normalizePassword(password);
  if (!normalizedPw) {
    return { valid: false, score: 'weak', reason: 'Backup password is required.' };
  }
  if (passwordLength(normalizedPw) < MIN_BACKUP_PASSWORD_LENGTH) {
    return {
      valid: false,
      score: 'weak',
      reason: `Backup password must be at least ${MIN_BACKUP_PASSWORD_LENGTH} characters.`,
    };
  }
  if (normalizedPw.length > MAX_BACKUP_PASSWORD_LENGTH) {
    return {
      valid: false,
      score: 'weak',
      reason: `Backup password cannot exceed ${MAX_BACKUP_PASSWORD_LENGTH} characters.`,
    };
  }

  // Same rules as a new master password, so a backup is never easier to guess than the vault.
  const commonReason = commonPasswordReason(normalizedPw);
  if (commonReason) {
    return { valid: false, score: 'weak', reason: `${commonReason} Or generate a passphrase.` };
  }

  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^a-zA-Z0-9]/].filter((r) =>
    r.test(normalizedPw)
  ).length;
  const hasMultipleWords = normalizedPw.split(/[-_\s]+/).filter((w) => w.length >= 3).length >= 4;

  if ((normalizedPw.length >= 16 && classes >= 3) || (hasMultipleWords && normalizedPw.length >= 24)) {
    return { valid: true, score: 'strong', reason: 'Strong backup passphrase.' };
  }
  if (normalizedPw.length >= 14 && classes >= 2) {
    return { valid: true, score: 'strong', reason: 'Strong backup password.' };
  }
  return {
    valid: true,
    score: 'fair',
    reason: 'Acceptable — longer passphrases provide even stronger offline protection.',
  };
}

export function validateBackupAccountSchema(raw, index = 0) {
  assertBackupPage();
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`Invalid account entry at index ${index}.`);
  }
  const clean = stripDangerousKeys(raw);

  const issuer = sanitizeLabel(clean.issuer || '', MAX_ISSUER_LEN);
  const name = sanitizeLabel(clean.name || '', MAX_NAME_LEN);
  if (!issuer || !name) {
    throw new Error(`Account at index ${index} is missing issuer or name.`);
  }

  // Older backups can carry a "domain" (website) field. It is read only for the checksum.
  const secretRaw = typeof clean.secret === 'string' ? clean.secret : '';
  const secret = normalizeBase32(secretRaw);
  if (!secret || !isValidBase32(secret) || secret.length > 256) {
    throw new Error(`Account "${issuer}" has an invalid Base32 secret.`);
  }

  const algorithm = normalizeAlgorithm(clean.algorithm || 'SHA1');
  const digits = Number(clean.digits);
  if (digits !== 6 && digits !== 8) {
    throw new Error(`Account "${issuer}" has invalid digit count (${clean.digits}).`);
  }

  const period = Number(clean.period ?? 30);
  if (
    !Number.isInteger(period) ||
    period < MIN_PERIOD_SECONDS ||
    period > MAX_PERIOD_SECONDS
  ) {
    throw new Error(
      `Account "${issuer}" has invalid period (${clean.period}; expected ${MIN_PERIOD_SECONDS}-${MAX_PERIOD_SECONDS}s).`
    );
  }

  return {
    issuer,
    name,
    secret,
    algorithm,
    digits,
    period,
    weakSecret: secret.length < 16,
  };
}

async function computeAccountsChecksum(accounts) {
  const canonical = accounts.map((a) => ({
    issuer: a.issuer,
    name: a.name,
    // Websites were removed, but backups made before then include them in their checksum.
    domain: a.domain || '',
    secret: a.secret,
    algorithm: a.algorithm,
    digits: a.digits,
    period: a.period,
  }));
  return sha256Hex(JSON.stringify(canonical));
}

function buildAuthBackupAad({ format, v, kdf, cipherName }) {
  return textEncoder.encode(
    JSON.stringify({
      format: String(format),
      v: Number(v),
      kdf: {
        name: String(kdf.name),
        hash: String(kdf.hash),
        iter: Number(kdf.iter),
        salt: String(kdf.salt),
      },
      cipher: { name: String(cipherName) },
    })
  );
}

export async function createEncryptedBackup(
  rawAccounts,
  password,
  { iterations = DEFAULT_KDF_ITERATIONS, debug = false } = {}
) {
  assertBackupPage();
  debugLog(debug, 'encrypt:start', {
    accountCount: Array.isArray(rawAccounts) ? rawAccounts.length : -1,
    iterations: Number(iterations),
  });

  const normalizedPw = normalizePassword(password);
  const pwCheck = validateBackupPassword(normalizedPw);
  if (!pwCheck.valid) {
    throw new Error(pwCheck.reason);
  }
  if (!Array.isArray(rawAccounts)) {
    throw new Error('Accounts must be an array.');
  }
  if (rawAccounts.length > MAX_BACKUP_ACCOUNTS) {
    throw new Error(`Cannot back up more than ${MAX_BACKUP_ACCOUNTS} accounts.`);
  }

  const iter = Number(iterations);
  if (!Number.isSafeInteger(iter) || iter < MIN_KDF_ITERATIONS || iter > MAX_KDF_ITERATIONS) {
    throw new Error(`Invalid KDF iterations (expected ${MIN_KDF_ITERATIONS}-${MAX_KDF_ITERATIONS}).`);
  }

  const accounts = rawAccounts.map((acc, idx) => {
    const valid = validateBackupAccountSchema(acc, idx);
    return {
      issuer: valid.issuer,
      name: valid.name,
      secret: valid.secret,
      algorithm: valid.algorithm,
      digits: valid.digits,
      period: valid.period,
    };
  });

  const checksum = await computeAccountsChecksum(accounts);
  const innerPayload = {
    schema: 'authbackup-payload',
    v: 1,
    exportedAt: new Date().toISOString(),
    count: accounts.length,
    checksum,
    accounts,
  };

  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const saltB64 = bytesToBase64(salt);
  const kdf = {
    name: 'PBKDF2',
    hash: 'SHA-256',
    iter,
    salt: saltB64,
  };
  const aad = buildAuthBackupAad({
    format: BACKUP_FORMAT,
    v: BACKUP_VERSION,
    kdf,
    cipherName: 'AES-256-GCM',
  });
  const plaintext = textEncoder.encode(JSON.stringify(innerPayload));

  debugLog(debug, 'encrypt:params-ready', {
    saltBytes: salt.byteLength,
    ivBytes: iv.byteLength,
    aadBytes: aad.byteLength,
    plaintextBytes: plaintext.byteLength,
  });

  try {
    const key = await deriveMasterKey(normalizedPw, salt, iter, false);
    debugLog(debug, 'encrypt:kdf-derived', { iter });

    const ctBuf = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      key,
      plaintext
    );
    const ctBytes = new Uint8Array(ctBuf);
    debugLog(debug, 'encrypt:aes-gcm-done', { ciphertextBytes: ctBytes.byteLength });

    return {
      format: BACKUP_FORMAT,
      v: BACKUP_VERSION,
      kdf,
      cipher: {
        name: 'AES-256-GCM',
        iv: bytesToBase64(iv),
      },
      ct: bytesToBase64(ctBytes),
    };
  } catch (err) {
    debugLog(debug, 'encrypt:error', { errorName: err?.name || 'Error' });
    throw err;
  } finally {
    zeroBytes(salt);
    zeroBytes(iv);
    zeroBytes(aad);
    zeroBytes(plaintext);
  }
}

export async function createBackup(password, vaultData, options = {}) {
  assertBackupPage();
  const accounts = Array.isArray(vaultData)
    ? vaultData
    : Array.isArray(vaultData?.accounts)
      ? vaultData.accounts
      : null;
  if (!accounts) {
    throw new Error('vaultData must be an accounts array or contain an accounts array.');
  }
  const envelope = await createEncryptedBackup(accounts, password, options);
  const jsonText = JSON.stringify(envelope, null, 2);
  const blob = new Blob([jsonText], { type: 'application/json' });
  debugLog(options?.debug, 'createBackup:blob-ready', { blobBytes: blob.size });
  return blob;
}

function parseAndValidateEnvelopeHeader(rawText, debug = false) {
  let env;
  try {
    env = safeJsonParse(rawText);
  } catch (err) {
    debugLog(debug, 'decrypt:json-error', { errorName: err?.name || 'Error' });
    if (err.message.includes('2 MB')) throw err;
    throw new Error('This is not a backup file: Invalid backup JSON.');
  }

  if (!env || typeof env !== 'object' || Array.isArray(env)) {
    throw new Error('This is not a backup file: missing backup header.');
  }

  if (env.kind === 'authenticator-backup') {
    const vNum = Number(env.version);
    if (vNum > 2) {
      throw new Error(
        'This backup was made by a newer version, please update the extension (Unsupported or corrupted backup format).'
      );
    }
    if (vNum !== 1 && vNum !== 2) {
      throw new Error('Unsupported or corrupted backup format.');
    }
    const iter = Number(env.kdf?.iterations);
    if (!Number.isSafeInteger(iter) || iter < MIN_KDF_ITERATIONS) {
      throw new Error(`Rejected backup: KDF iterations below minimum floor (${MIN_KDF_ITERATIONS}).`);
    }
    if (iter > MAX_KDF_ITERATIONS) {
      throw new Error(`Rejected backup: KDF iterations exceed safety ceiling (${MAX_KDF_ITERATIONS}).`);
    }
    return { env, isLegacy: true, iter };
  }

  if (env.format === undefined && env.kind === undefined) {
    debugLog(debug, 'decrypt:missing-header');
    throw new Error('This is not a backup file: missing authbackup header.');
  }
  if (env.format !== BACKUP_FORMAT) {
    debugLog(debug, 'decrypt:wrong-format', { format: String(env.format || '') });
    throw new Error('This is not a backup file: Unsupported or corrupted backup format.');
  }
  const versionNum = Number(env.v);
  if (Number.isFinite(versionNum) && versionNum > BACKUP_VERSION) {
    debugLog(debug, 'decrypt:newer-version', { v: env.v });
    throw new Error(
      `This backup was made by a newer version, please update the extension (Unsupported or corrupted backup format, v${String(env.v)}).`
    );
  }
  if (env.v !== BACKUP_VERSION) {
    debugLog(debug, 'decrypt:unsupported-version', { v: env.v });
    throw new Error(`Unsupported version: Unsupported or corrupted backup format (v${String(env.v)}).`);
  }

  if (
    env.kdf?.name !== 'PBKDF2' ||
    env.kdf?.hash !== 'SHA-256' ||
    typeof env.kdf?.salt !== 'string' ||
    env.cipher?.name !== 'AES-256-GCM' ||
    typeof env.cipher?.iv !== 'string' ||
    typeof env.ct !== 'string'
  ) {
    debugLog(debug, 'decrypt:invalid-header');
    throw new Error('Unsupported or corrupted backup format.');
  }

  const iter = Number(env.kdf.iter);
  if (!Number.isSafeInteger(iter) || iter < MIN_KDF_ITERATIONS) {
    throw new Error(`Rejected backup: KDF iterations below minimum floor (${MIN_KDF_ITERATIONS}).`);
  }
  if (iter > MAX_KDF_ITERATIONS) {
    throw new Error(`Rejected backup: KDF iterations exceed safety ceiling (${MAX_KDF_ITERATIONS}).`);
  }

  const salt = base64ToBytes(env.kdf.salt, 256);
  const iv = base64ToBytes(env.cipher.iv, 64);
  const validLengths = salt.length >= SALT_BYTES && salt.length <= 64 && iv.length === IV_BYTES;
  zeroBytes(salt);
  zeroBytes(iv);
  if (!validLengths) {
    throw new Error('Invalid backup cryptographic parameters.');
  }

  return { env, isLegacy: false, iter };
}

export async function inspectBackupFile(input, { debug = false } = {}) {
  assertBackupPage();
  const rawText = await readBackupInputAsText(input);
  const { env, isLegacy, iter } = parseAndValidateEnvelopeHeader(rawText, debug);
  const rawName = input && typeof input.name === 'string' ? input.name : 'backup.authbackup';
  const fileName = sanitizeLabel(rawName, 120) || 'backup.authbackup';
  const sizeBytes =
    input && typeof input.size === 'number'
      ? input.size
      : textEncoder.encode(rawText).byteLength;

  return {
    valid: true,
    fileName,
    sizeBytes,
    format: isLegacy ? 'legacy-json' : BACKUP_FORMAT,
    version: isLegacy ? env.version : env.v,
    isLegacyFormat: isLegacy,
    kdfIterations: iter,
  };
}

export async function parseAndDecryptBackup(
  input,
  password,
  { debug = false } = {}
) {
  assertBackupPage();
  const normalizedPw = normalizePassword(password);
  if (!normalizedPw || normalizedPw.length > MAX_BACKUP_PASSWORD_LENGTH) {
    debugLog(debug, 'decrypt:invalid-password-shape');
    throw new Error('Wrong password or damaged file.');
  }

  const rawText = await readBackupInputAsText(input);
  debugLog(debug, 'decrypt:input-read', { textLength: rawText.length });

  const { env, isLegacy, iter } = parseAndValidateEnvelopeHeader(rawText, debug);

  if (isLegacy) {
    debugLog(debug, 'decrypt:legacy-detected', { version: env.version });
    let legacy;
    try {
      legacy = await decryptWithPassword(env, normalizedPw, {
        expectedKind: 'authenticator-backup',
      });
    } catch (err) {
      debugLog(debug, 'decrypt:legacy-error', { errorName: err?.name || 'Error' });
      if (err.message.includes('KDF iteration')) throw err;
      throw new Error('Wrong password or damaged file.');
    }
    const rawList = legacy?.data?.accounts;
    if (!Array.isArray(rawList)) {
      throw new Error('Wrong password or damaged file.');
    }
    if (rawList.length > MAX_BACKUP_ACCOUNTS) {
      throw new Error(
        `Too many accounts: backup contains ${rawList.length} accounts (maximum ${MAX_BACKUP_ACCOUNTS}).`
      );
    }
    const accounts = rawList.map((a, i) => validateBackupAccountSchema(a, i));
    return {
      accounts,
      exportedAt: legacy.data.exportedAt || null,
      isLegacyFormat: true,
      kdfIterations: legacy.kdfMeta.iterations,
    };
  }

  const salt = base64ToBytes(env.kdf.salt, 256);
  const iv = base64ToBytes(env.cipher.iv, 64);
  const ctBytes = base64ToBytes(env.ct, MAX_BACKUP_FILE_BYTES);
  const aad = buildAuthBackupAad({
    format: env.format,
    v: env.v,
    kdf: env.kdf,
    cipherName: env.cipher.name,
  });

  debugLog(debug, 'decrypt:params-ready', {
    iter,
    saltBytes: salt.byteLength,
    ivBytes: iv.byteLength,
    aadBytes: aad.byteLength,
    ciphertextBytes: ctBytes.byteLength,
  });

  let plaintextBytes = null;
  try {
    const key = await deriveMasterKey(normalizedPw, salt, iter, false);
    debugLog(debug, 'decrypt:kdf-derived', { iter });

    let ptBuf;
    try {
      ptBuf = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv, additionalData: aad },
        key,
        ctBytes
      );
    } catch (err) {
      debugLog(debug, 'decrypt:aes-gcm-failed', { errorName: err?.name || 'Error' });
      throw new Error('Wrong password or damaged file.');
    }

    plaintextBytes = new Uint8Array(ptBuf);
    debugLog(debug, 'decrypt:aes-gcm-ok', { plaintextBytes: plaintextBytes.byteLength });

    let inner;
    try {
      inner = safeJsonParse(utf8FatalDecoder.decode(plaintextBytes));
    } catch {
      throw new Error('Wrong password or damaged file.');
    }

    if (Array.isArray(inner?.accounts) && inner.accounts.length > MAX_BACKUP_ACCOUNTS) {
      debugLog(debug, 'decrypt:too-many-accounts', { count: inner.accounts.length });
      throw new Error(
        `Too many accounts: backup contains ${inner.accounts.length} accounts (maximum ${MAX_BACKUP_ACCOUNTS}).`
      );
    }

    if (
      !inner ||
      inner.schema !== 'authbackup-payload' ||
      inner.v !== 1 ||
      !Array.isArray(inner.accounts) ||
      inner.count !== inner.accounts.length ||
      typeof inner.checksum !== 'string'
    ) {
      debugLog(debug, 'decrypt:payload-schema-failed');
      throw new Error('Wrong password or damaged file.');
    }

    const accounts = inner.accounts.map((a, i) => validateBackupAccountSchema(a, i));
    // Compare the labels as stored first: label cleaning can get stricter after a backup is made.
    const checksums = [
      await computeAccountsChecksum(inner.accounts),
      await computeAccountsChecksum(accounts),
    ];
    if (!checksums.some((sum) => constantTimeEqual(inner.checksum, sum))) {
      debugLog(debug, 'decrypt:checksum-mismatch');
      throw new Error('Wrong password or damaged file.');
    }

    debugLog(debug, 'decrypt:success', { accountCount: accounts.length });
    return {
      accounts,
      exportedAt: typeof inner.exportedAt === 'string' ? inner.exportedAt : null,
      isLegacyFormat: false,
      kdfIterations: iter,
    };
  } finally {
    zeroBytes(salt);
    zeroBytes(iv);
    zeroBytes(aad);
    zeroBytes(ctBytes);
    zeroBytes(plaintextBytes);
  }
}

export async function restoreBackup(file, password, options = {}) {
  assertBackupPage();
  const res = await parseAndDecryptBackup(file, password, options);
  const existingHashes = options?.existingDedupeHashes instanceof Set
    ? options.existingDedupeHashes
    : new Set();
  let duplicateCount = 0;
  for (const acc of res.accounts) {
    const h = await sha256Hex(accountDedupeKey(acc));
    if (existingHashes.has(h)) {
      duplicateCount += 1;
    }
  }
  const report = {
    total: res.accounts.length,
    newCount: res.accounts.length - duplicateCount,
    duplicateCount,
    isLegacyFormat: res.isLegacyFormat,
    exportedAt: res.exportedAt,
    kdfIterations: res.kdfIterations,
    warning: res.isLegacyFormat
      ? 'Legacy backup format detected. Re-export in the new .authbackup format after restoring.'
      : null,
  };
  return { accounts: res.accounts, report };
}

export async function runBackupSelfTest({ debug = false } = {}) {
  assertBackupPage();
  const testPw = 'SelfTest-Backup-Pass-2026!';
  const sampleVault = [
    {
      issuer: 'SelfTestIssuer',
      name: 'selftest@example.com',
      secret: 'JBSWY3DPEHPK3PXP',
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
    },
  ];
  const checks = [];

  const blob = await createBackup(testPw, sampleVault, { debug });
  const { accounts: restored, report } = await restoreBackup(blob, testPw, { debug });
  const roundTripOk =
    restored.length === 1 &&
    restored[0].issuer === 'SelfTestIssuer' &&
    restored[0].secret === 'JBSWY3DPEHPK3PXP' &&
    report.total === 1;
  checks.push({
    name: 'roundtrip-right-password',
    ok: roundTripOk,
    detail: `blobBytes=${blob.size}, count=${restored.length}`,
  });

  let wrongRejected = false;
  try {
    await restoreBackup(blob, 'Wrong-SelfTest-Pass-2026!', { debug });
  } catch {
    wrongRejected = true;
  }
  checks.push({
    name: 'wrong-password-rejected',
    ok: wrongRejected,
    detail: wrongRejected ? 'rejected cleanly' : 'unexpectedly succeeded',
  });

  const flipB64 = (b64) => {
    const b = base64ToBytes(b64, MAX_BACKUP_FILE_BYTES);
    b[0] ^= 0x01;
    const out = bytesToBase64(b);
    zeroBytes(b);
    return out;
  };
  const baseEnv = safeJsonParse(await blob.text());

  const tamperCases = [
    ['bit-flip-header-rejected', (e) => { e.v = 2; }],
    ['bit-flip-salt-rejected', (e) => { e.kdf.salt = flipB64(e.kdf.salt); }],
    ['bit-flip-iv-rejected', (e) => { e.cipher.iv = flipB64(e.cipher.iv); }],
    ['bit-flip-ct-rejected', (e) => { e.ct = flipB64(e.ct); }],
  ];

  for (const [name, mutate] of tamperCases) {
    const mutated = structuredClone(baseEnv);
    mutate(mutated);
    const badBlob = new Blob([JSON.stringify(mutated)], { type: 'application/json' });
    let caught = false;
    try {
      await restoreBackup(badBlob, testPw, { debug });
    } catch {
      caught = true;
    }
    checks.push({
      name,
      ok: caught,
      detail: caught ? 'tamper caught' : 'tamper undetected',
    });
  }

  const { envelope: legacyEnv } = await encryptWithPassword(
    { kind: 'authenticator-backup', exportedAt: '2026-01-01T00:00:00.000Z', accounts: sampleVault },
    testPw,
    { kind: 'authenticator-backup' }
  );
  const legacyRes = await restoreBackup(JSON.stringify(legacyEnv), testPw, { debug });
  const legacyOk =
    legacyRes.accounts.length === 1 &&
    legacyRes.report.isLegacyFormat === true &&
    /re-export/i.test(legacyRes.report.warning || '');
  checks.push({
    name: 'legacy-format-restores-with-warning',
    ok: legacyOk,
    detail: legacyRes.report.warning || 'missing warning',
  });

  const passed = checks.every((c) => c.ok);
  console.info('[AuthenticatorBackup] self-test', { passed, checks });
  return { passed, checks };
}
