/**
 * Web Crypto helpers for vault and backup encryption at rest.
 * Uses PBKDF2-HMAC-SHA256 (>= 600,000 iterations) + AES-GCM (256-bit, 12-byte random IV)
 * with Additional Authenticated Data (AAD) binding envelope metadata.
 */

export const DEFAULT_KDF_ITERATIONS = 600_000;
export const MIN_KDF_ITERATIONS = 600_000;
export const MAX_KDF_ITERATIONS = 5_000_000;
export const SALT_BYTES = 16;
export const IV_BYTES = 12;

export const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

/**
 * Normalize passwords consistently with NFKC across setup, unlock, verify, and backup.
 * @param {string} password
 * @returns {string}
 */
export function normalizePassword(password) {
  if (typeof password !== 'string') {
    return '';
  }
  return password.normalize('NFKC');
}

/**
 * Compute lowercase SHA-256 hex digest of a UTF-8 string.
 * @param {string} text
 * @returns {Promise<string>}
 */
export async function sha256Hex(text) {
  const bytes = textEncoder.encode(String(text || ''));
  try {
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return [...new Uint8Array(digest)]
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  } finally {
    zeroBytes(bytes);
  }
}

/**
 * Overwrite a TypedArray buffer with zeros after use.
 * @param {Uint8Array | null | undefined} buf
 */
export function zeroBytes(buf) {
  if (buf instanceof Uint8Array) {
    buf.fill(0);
  }
}

/**
 * Constant-time equality comparison for two strings (encoded as UTF-8 bytes).
 * Avoids early exit on mismatch.
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
export function constantTimeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') {
    return false;
  }
  const bytesA = textEncoder.encode(a);
  const bytesB = textEncoder.encode(b);
  const maxLen = Math.max(bytesA.length, bytesB.length);
  let diff = bytesA.length ^ bytesB.length;
  for (let i = 0; i < maxLen; i += 1) {
    const va = i < bytesA.length ? bytesA[i] : 0;
    const vb = i < bytesB.length ? bytesB[i] : 0;
    diff |= va ^ vb;
  }
  zeroBytes(bytesA);
  zeroBytes(bytesB);
  return diff === 0;
}

/**
 * Recursively strip prototype-pollution keys from parsed JSON values.
 * @param {unknown} value
 * @returns {any}
 */
export function stripDangerousKeys(value) {
  if (Array.isArray(value)) {
    return value.map((item) => stripDangerousKeys(item));
  }
  if (value && typeof value === 'object') {
    const clean = Object.create(null);
    for (const [k, v] of Object.entries(value)) {
      if (!DANGEROUS_KEYS.has(k)) {
        clean[k] = stripDangerousKeys(v);
      }
    }
    return { ...clean };
  }
  return value;
}

/**
 * Convert Uint8Array to standard Base64 string.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToBase64(bytes) {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

/**
 * Convert Base64 (standard or URL-safe, padded or unpadded) to Uint8Array.
 * @param {string} base64
 * @param {number} [maxDecodedBytes]
 * @returns {Uint8Array}
 */
export function base64ToBytes(base64, maxDecodedBytes = 1024 * 1024) {
  if (typeof base64 !== 'string') {
    throw new Error('Base64 input must be a string.');
  }
  const normalized = base64
    .trim()
    .replace(/\s+/g, '')
    .replace(/-/g, '+')
    .replace(/_/g, '/');

  if (!normalized || !/^[A-Za-z0-9+/]*={0,2}$/.test(normalized)) {
    throw new Error('Invalid Base64 characters.');
  }
  const estimatedBytes = Math.ceil((normalized.length * 3) / 4);
  if (estimatedBytes > maxDecodedBytes) {
    throw new Error('Base64 payload exceeds maximum allowed size.');
  }

  const padLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + '='.repeat(padLen);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function validateIterations(iterations) {
  const num = Number(iterations);
  if (
    !Number.isSafeInteger(num) ||
    num < MIN_KDF_ITERATIONS ||
    num > MAX_KDF_ITERATIONS
  ) {
    throw new Error(
      `Invalid KDF iteration count (must be between ${MIN_KDF_ITERATIONS} and ${MAX_KDF_ITERATIONS}).`
    );
  }
  return num;
}

/**
 * Build deterministic AES-GCM Additional Authenticated Data (AAD) binding
 * envelope version, kind, and KDF parameters to the ciphertext.
 */
function buildEnvelopeAad({ version, kind, iterations, saltBase64 }) {
  return textEncoder.encode(
    JSON.stringify({
      version,
      kind,
      kdf: {
        name: 'PBKDF2',
        hash: 'SHA-256',
        iterations,
        salt: saltBase64,
      },
    })
  );
}

/**
 * Derive an AES-256-GCM CryptoKey from a master password and salt via PBKDF2.
 * @param {string} password
 * @param {Uint8Array} salt
 * @param {number} [iterations]
 * @param {boolean} [extractable]
 * @returns {Promise<CryptoKey>}
 */
export async function deriveMasterKey(
  password,
  salt,
  iterations = DEFAULT_KDF_ITERATIONS,
  extractable = false
) {
  const normalizedPassword = normalizePassword(password);
  if (!normalizedPassword) {
    throw new Error('Password cannot be empty.');
  }
  if (!(salt instanceof Uint8Array) || salt.length < SALT_BYTES) {
    throw new Error(`Salt must be at least ${SALT_BYTES} bytes.`);
  }
  const validIterations = validateIterations(iterations);
  const passwordBytes = textEncoder.encode(normalizedPassword);

  try {
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      passwordBytes,
      'PBKDF2',
      false,
      ['deriveKey']
    );

    return await crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt,
        iterations: validIterations,
        hash: 'SHA-256',
      },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      extractable,
      ['encrypt', 'decrypt']
    );
  } finally {
    zeroBytes(passwordBytes);
  }
}

/**
 * Export an extractable AES-GCM CryptoKey to JWK for in-memory session storage.
 * @param {CryptoKey} key
 * @returns {Promise<JsonWebKey>}
 */
export async function exportSessionKey(key) {
  return crypto.subtle.exportKey('jwk', key);
}

/**
 * Re-import a JWK AES-GCM key from in-memory session storage.
 * @param {JsonWebKey} jwk
 * @returns {Promise<CryptoKey>}
 */
export async function importSessionKey(jwk) {
  return crypto.subtle.importKey(
    'jwk',
    jwk,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Encrypt a JSON-serializable payload with an existing AES-GCM key and AAD.
 * @param {unknown} payload
 * @param {CryptoKey} key
 * @param {{ saltBase64: string, iterations: number, kind?: string }} kdfMeta
 * @returns {Promise<object>}
 */
export async function encryptWithKey(payload, key, kdfMeta) {
  const validIterations = validateIterations(kdfMeta?.iterations);
  const kind = kdfMeta?.kind || 'authenticator-vault';
  const saltBase64 = String(kdfMeta?.saltBase64 || '');
  if (!saltBase64) {
    throw new Error(`Invalid KDF salt length (expected at least ${SALT_BYTES} bytes).`);
  }
  const saltCheck = base64ToBytes(saltBase64, 256);
  const validSaltLen = saltCheck.length >= SALT_BYTES;
  zeroBytes(saltCheck);
  if (!validSaltLen) {
    throw new Error(`Invalid KDF salt length (expected at least ${SALT_BYTES} bytes).`);
  }
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const plaintext = textEncoder.encode(JSON.stringify(payload));
  const version = 2;
  const aad = buildEnvelopeAad({
    version,
    kind,
    iterations: validIterations,
    saltBase64,
  });

  try {
    const ciphertextBuffer = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      key,
      plaintext
    );

    return {
      version,
      kind,
      kdf: {
        name: 'PBKDF2',
        hash: 'SHA-256',
        iterations: validIterations,
        salt: saltBase64,
      },
      cipher: {
        name: 'AES-GCM',
        iv: bytesToBase64(iv),
      },
      ciphertext: bytesToBase64(new Uint8Array(ciphertextBuffer)),
    };
  } finally {
    zeroBytes(plaintext);
    zeroBytes(iv);
    zeroBytes(aad);
  }
}

/**
 * Decrypt an encrypted envelope using an AES-GCM CryptoKey and verify AAD.
 * @param {object} envelope
 * @param {CryptoKey} key
 * @param {{ expectedKind?: string }} [options]
 * @returns {Promise<any>}
 */
export async function decryptWithKey(envelope, key, { expectedKind } = {}) {
  if (
    !envelope ||
    typeof envelope !== 'object' ||
    (envelope.version !== 1 && envelope.version !== 2) ||
    typeof envelope.kind !== 'string' ||
    envelope.kdf?.name !== 'PBKDF2' ||
    envelope.kdf?.hash !== 'SHA-256' ||
    typeof envelope.kdf?.salt !== 'string' ||
    envelope.cipher?.name !== 'AES-GCM' ||
    typeof envelope.cipher?.iv !== 'string' ||
    typeof envelope.ciphertext !== 'string'
  ) {
    throw new Error('Invalid encrypted vault format.');
  }

  if (expectedKind && envelope.kind !== expectedKind) {
    throw new Error('Unexpected encrypted envelope kind.');
  }

  const validIterations = validateIterations(envelope.kdf.iterations);
  const iv = base64ToBytes(envelope.cipher.iv, 64);
  if (iv.length !== IV_BYTES) {
    zeroBytes(iv);
    throw new Error('Invalid AES-GCM IV length.');
  }

  const ciphertext = base64ToBytes(envelope.ciphertext, 4 * 1024 * 1024);
  const aad = buildEnvelopeAad({
    version: envelope.version,
    kind: envelope.kind,
    iterations: validIterations,
    saltBase64: envelope.kdf.salt,
  });

  let plaintextBytes = null;
  try {
    let plaintextBuffer;
    try {
      plaintextBuffer = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv, additionalData: aad },
        key,
        ciphertext
      );
    } catch (err) {
      // Legacy v1 vaults/backups created prior to AAD binding still decrypt once and auto-upgrade to v2.
      if (envelope.version === 1) {
        plaintextBuffer = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv },
          key,
          ciphertext
        );
      } else {
        throw err;
      }
    }
    plaintextBytes = new Uint8Array(plaintextBuffer);
    const parsed = JSON.parse(textDecoder.decode(plaintextBytes));
    return stripDangerousKeys(parsed);
  } finally {
    zeroBytes(iv);
    zeroBytes(ciphertext);
    zeroBytes(aad);
    zeroBytes(plaintextBytes);
  }
}

/**
 * Encrypt a payload directly with a password (generates fresh salt & IV).
 * @param {unknown} payload
 * @param {string} password
 * @param {{ iterations?: number, kind?: string, extractable?: boolean }} [options]
 * @returns {Promise<{ envelope: object, key: CryptoKey, kdfMeta: { saltBase64: string, iterations: number, kind: string } }>}
 */
export async function encryptWithPassword(
  payload,
  password,
  {
    iterations = DEFAULT_KDF_ITERATIONS,
    kind = 'authenticator-vault',
    extractable = false,
  } = {}
) {
  const validIterations = validateIterations(iterations);
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  try {
    const key = await deriveMasterKey(password, salt, validIterations, extractable);
    const kdfMeta = {
      saltBase64: bytesToBase64(salt),
      iterations: validIterations,
      kind,
    };
    const envelope = await encryptWithKey(payload, key, kdfMeta);
    return { envelope, key, kdfMeta };
  } finally {
    zeroBytes(salt);
  }
}

/**
 * Decrypt an encrypted envelope using a password.
 * Enforces algorithm, salt length, minimum PBKDF2 iteration floor, and AAD.
 * @param {object} envelope
 * @param {string} password
 * @param {{ extractable?: boolean, expectedKind?: string }} [options]
 * @returns {Promise<{ data: any, key: CryptoKey, kdfMeta: { saltBase64: string, iterations: number, kind: string } }>}
 */
export async function decryptWithPassword(
  envelope,
  password,
  { extractable = false, expectedKind } = {}
) {
  if (
    !envelope ||
    typeof envelope !== 'object' ||
    (envelope.version !== 1 && envelope.version !== 2) ||
    typeof envelope.kind !== 'string' ||
    envelope.kdf?.name !== 'PBKDF2' ||
    envelope.kdf?.hash !== 'SHA-256' ||
    typeof envelope.kdf?.salt !== 'string'
  ) {
    throw new Error('Unsupported or corrupted encrypted file.');
  }

  if (expectedKind && envelope.kind !== expectedKind) {
    throw new Error('Unexpected encrypted envelope kind.');
  }

  const salt = base64ToBytes(envelope.kdf.salt, 256);
  try {
    const iterations = validateIterations(envelope.kdf.iterations);
    const key = await deriveMasterKey(password, salt, iterations, extractable);
    const data = await decryptWithKey(envelope, key, { expectedKind });
    return {
      data,
      key,
      kdfMeta: {
        saltBase64: envelope.kdf.salt,
        iterations,
        kind: envelope.kind,
      },
    };
  } finally {
    zeroBytes(salt);
  }
}
