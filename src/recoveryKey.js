/**
 * Unambiguous 24-character offline Recovery Key generator and normalizer.
 * Uses 31 unambiguous characters (omits 0, O, 1, I, L) for ~119 bits of entropy.
 */

import { normalizePassword } from './crypto.js';

export const RECOVERY_ALPHABET = '23456789ABCDEFGHJKMNPQRSTUVWXYZ';
export const RECOVERY_KEY_LEN = 24;
const RECOVERY_REGEX = /^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{24}$/;

/**
 * Format a normalized 24-char recovery key into 6 groups of 4 separated by hyphens.
 * @param {string} raw
 * @returns {string}
 */
export function formatRecoveryKey(raw) {
  const clean = normalizeRecoveryKey(raw);
  if (!clean) return '';
  return clean.match(/.{1,4}/g).join('-');
}

/**
 * Normalize user-entered recovery key (NFKC, uppercase, strip spaces and hyphens).
 * Returns empty string if the key does not match the 24-character alphabet.
 * @param {string} raw
 * @returns {string}
 */
export function normalizeRecoveryKey(raw) {
  if (typeof raw !== 'string') return '';
  const cleaned = normalizePassword(raw)
    .trim()
    .toUpperCase()
    .replace(/[\s-]+/g, '');
  return RECOVERY_REGEX.test(cleaned) ? cleaned : '';
}

/**
 * Generate a formatted 24-character recovery key using unbiased CSPRNG sampling.
 * @returns {string}
 */
export function generateRecoveryKey() {
  const n = RECOVERY_ALPHABET.length;
  const maxValid = Math.floor(0x1_0000_0000 / n) * n;
  const buf = new Uint32Array(1);
  let out = '';

  try {
    while (out.length < RECOVERY_KEY_LEN) {
      crypto.getRandomValues(buf);
      if (buf[0] < maxValid) {
        out += RECOVERY_ALPHABET[buf[0] % n];
      }
    }
    return formatRecoveryKey(out);
  } finally {
    buf.fill(0);
  }
}
