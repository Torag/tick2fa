/**
 * RFC 6238 (TOTP) and RFC 4226 (HOTP) implementation using Web Crypto API.
 */

import { decodeBase32 } from './base32.js';
import { zeroBytes } from './crypto.js';

const HASH_ALGORITHMS = {
  SHA1: 'SHA-1',
  'SHA-1': 'SHA-1',
  SHA256: 'SHA-256',
  'SHA-256': 'SHA-256',
  SHA512: 'SHA-512',
  'SHA-512': 'SHA-512',
};

/**
 * Normalize algorithm name to canonical form ('SHA1' | 'SHA256' | 'SHA512').
 * @param {string} [algorithm]
 * @returns {'SHA1' | 'SHA256' | 'SHA512'}
 */
export function normalizeAlgorithm(algorithm = 'SHA1') {
  const upper = String(algorithm).trim().toUpperCase();
  if (upper === 'SHA-1' || upper === 'SHA1') return 'SHA1';
  if (upper === 'SHA-256' || upper === 'SHA256') return 'SHA256';
  if (upper === 'SHA-512' || upper === 'SHA512') return 'SHA512';
  throw new Error(`Unsupported HMAC algorithm: ${algorithm}`);
}

/**
 * Read a TOTP period as whole seconds from 5 to 300, the range the vault accepts.
 * Fractions (30.4) and other spellings (0x1E, 3e1) are refused instead of rounded.
 * @param {string | number} raw
 * @returns {number | null} null when the period is not allowed.
 */
export function parsePeriodSeconds(raw) {
  const text = String(raw).trim();
  if (!/^\d{1,3}$/.test(text)) return null;
  const seconds = Number(text);
  return seconds >= 5 && seconds <= 300 ? seconds : null;
}

/**
 * Encode an integer counter as an 8-byte big-endian buffer.
 * @param {number | bigint} counter
 * @returns {Uint8Array}
 */
function counterToBytes(counter) {
  let value = BigInt(counter);
  if (value < 0n) {
    throw new Error('Counter must be non-negative.');
  }
  const buf = new Uint8Array(8);
  for (let i = 7; i >= 0; i -= 1) {
    buf[i] = Number(value & 0xffn);
    value >>= 8n;
  }
  return buf;
}

/**
 * Generate an HOTP code for a given secret and counter (RFC 4226).
 * @param {{
 *   secret: string | Uint8Array,
 *   counter: number | bigint,
 *   algorithm?: string,
 *   digits?: number
 * }} params
 * @returns {Promise<string>}
 */
async function generateHOTP({
  secret,
  counter,
  algorithm = 'SHA1',
  digits = 6,
}) {
  const canonicalAlgo = normalizeAlgorithm(algorithm);
  const webCryptoHash = HASH_ALGORITHMS[canonicalAlgo];
  const digitCount = Number(digits);
  if (digitCount !== 6 && digitCount !== 8) {
    throw new Error(`Unsupported digit count: ${digits}. Expected 6 or 8.`);
  }

  const isRawBytes = secret instanceof Uint8Array;
  const keyBytes = isRawBytes ? secret : decodeBase32(String(secret));
  if (keyBytes.length === 0) {
    throw new Error('Secret key cannot be empty.');
  }

  let counterBytes = null;
  let hmac = null;

  try {
    const cryptoKey = await crypto.subtle.importKey(
      'raw',
      keyBytes,
      { name: 'HMAC', hash: { name: webCryptoHash } },
      false,
      ['sign']
    );

    counterBytes = counterToBytes(counter);
    const signature = await crypto.subtle.sign('HMAC', cryptoKey, counterBytes);
    hmac = new Uint8Array(signature);

    if (hmac.length < 20) {
      throw new Error('Unexpected HMAC digest length.');
    }

    const offset = hmac[hmac.length - 1] & 0x0f;
    const binary =
      ((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff);

    const mod = 10 ** digitCount;
    return String(binary % mod).padStart(digitCount, '0');
  } finally {
    if (!isRawBytes) {
      zeroBytes(keyBytes);
    }
    zeroBytes(counterBytes);
    zeroBytes(hmac);
  }
}

/**
 * Compute remaining seconds and progress fraction for a TOTP period.
 * @param {number} [period=30]
 * @param {number} [timestampMs=Date.now()]
 * @returns {{ counter: bigint, remainingSeconds: number, remainingMs: number, progress: number }}
 */
export function getTotpWindow(period = 30, timestampMs = Date.now()) {
  const periodNum = Number(period);
  if (!Number.isFinite(periodNum) || periodNum < 5 || periodNum > 300) {
    throw new Error(`Invalid TOTP period: ${period}`);
  }
  const periodMs = periodNum * 1000;
  const unixSeconds = Math.floor(timestampMs / 1000);
  const counter = BigInt(Math.floor(unixSeconds / periodNum));
  const elapsedInWindowMs = ((timestampMs % periodMs) + periodMs) % periodMs;
  const remainingMs = periodMs - elapsedInWindowMs;
  const remainingSeconds = Math.max(1, Math.ceil(remainingMs / 1000));
  const progress = remainingMs / periodMs;

  return { counter, remainingSeconds, remainingMs, progress };
}

/**
 * Generate a TOTP code per RFC 6238.
 * @param {{
 *   secret: string | Uint8Array,
 *   algorithm?: string,
 *   digits?: number,
 *   period?: number,
 *   timestampMs?: number
 * }} params
 * @returns {Promise<{ code: string, remainingSeconds: number, progress: number, counter: bigint }>}
 */
export async function generateTOTP({
  secret,
  algorithm = 'SHA1',
  digits = 6,
  period = 30,
  timestampMs = Date.now(),
}) {
  const { counter, remainingSeconds, progress } = getTotpWindow(
    period,
    timestampMs
  );
  const code = await generateHOTP({
    secret,
    counter,
    algorithm,
    digits,
  });
  return { code, remainingSeconds, progress, counter };
}

export function isCurrentCode(entry, period, timestampMs) {
  return Boolean(entry?.code) && String(entry.counter) === String(getTotpWindow(period, timestampMs).counter);
}
