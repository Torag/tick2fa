/**
 * Rules for NEW master passwords and backup passwords. Unlocking never applies them, so vaults
 * created with a shorter password still open.
 */

import { normalizePassword } from './crypto.js';

export const MIN_MASTER_PASSWORD_LEN = 12;
export const MAX_MASTER_PASSWORD_LEN = 256;
const HINT_PIECE_LEN = 4;

const COMMON_PASSWORDS = new Set([
  '123456789012', '1234567890123', '12345678901234', '000000000000',
  '111111111111', 'password1234', 'password12345', 'password123456',
  'qwertyuiop12', 'qwerty123456', 'abcdefghijkl', 'letmein12345',
  'admin1234567', 'administrator', 'authenticator', 'changeme1234',
  'welcome12345', 'iloveyou1234', 'trustno12345', 'sunshine1234',
  'princess1234', 'football1234', 'monkey123456', 'dragon123456',
  'master123456', 'passw0rd1234', 'p@ssword1234', 'backup123456',
  'secret123456', 'totp12345678', 'google123456', 'chrome123456',
  'qwertyuiopas', 'zxcvbnm12345', 'asdfghjkl123', '1qaz2wsx3edc',
  '1q2w3e4r5t6y', 'a1b2c3d4e5f6', 'correcthorse', 'battery12345',
  'correcthorsebatterystaple', 'iloveyouforever', 'passwordpassword',
]);

// Words people pad with digits and symbols ("Password1234!", "iloveyou2026").
const COMMON_BASES = new Set([
  'password', 'passwort', 'contrasena', 'motdepasse', 'pass', 'passwd', 'passphrase', 'mypassword',
  'iloveyou', 'loveyou', 'letmein', 'welcome', 'hello', 'admin', 'administrator', 'root', 'user',
  'login', 'master', 'secret', 'changeme', 'default', 'guest', 'test', 'demo', 'temp',
  'qwerty', 'azerty', 'qwertz', 'monkey', 'dragon', 'shadow', 'sunshine', 'princess', 'football',
  'baseball', 'soccer', 'hockey', 'superman', 'batman', 'spiderman', 'starwars', 'pokemon',
  'trustno', 'freedom', 'whatever', 'michael', 'jennifer', 'jessica', 'charlie', 'computer',
  'internet', 'google', 'chrome', 'facebook', 'instagram', 'microsoft', 'apple', 'samsung',
  'authenticator', 'tick2fa', 'totp', 'backup', 'vault', 'mastervault', 'correcthorse',
]);

const SEQUENCES = [
  'abcdefghijklmnopqrstuvwxyz',
  '01234567890123456789',
  'qwertyuiopasdfghjklzxcvbnm',
  'qazwsxedcrfvtgbyhnujmikolp',
  'azertyuiopqsdfghjklmwxcvbn',
  'qwertzuiopasdfghjklyxcvbnm',
  '1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p',
];

const LEET = { 0: 'o', 1: 'i', 3: 'e', 4: 'a', 5: 's', 7: 't', '@': 'a', $: 's', '!': 'i' };

const graphemes = typeof Intl !== 'undefined' && Intl.Segmenter ? new Intl.Segmenter(undefined, { granularity: 'grapheme' }) : null;

/** Number of characters as a person counts them (an emoji, even a family or flag, is one). */
export function passwordLength(password) {
  const pw = normalizePassword(password);
  return graphemes ? [...graphemes.segment(pw)].length : Array.from(pw).length;
}

/**
 * @param {string} password
 * @returns {string | null} Why a password is too guessable, or null.
 */
export function commonPasswordReason(password) {
  const pw = normalizePassword(password);
  const lower = pw.trim().toLowerCase();
  const compact = lower.replace(/[\s_-]+/g, '');
  const chars = Array.from(compact);
  if (COMMON_PASSWORDS.has(lower) || COMMON_PASSWORDS.has(compact)) {
    return 'This password is too common. Choose a unique one.';
  }
  if (new Set(chars).size < 4) {
    return 'Password has too few unique characters.';
  }
  // The same short piece repeated: "qwertyqwerty", "abcdabcdabcd", "ab12ab12ab12".
  for (let unit = 1; unit <= chars.length / 2; unit += 1) {
    if (chars.length % unit !== 0) continue;
    const piece = chars.slice(0, unit).join('');
    if (piece.repeat(chars.length / unit) === compact) {
      return 'Password repeats the same few characters. Choose a unique one.';
    }
  }
  // A run along the alphabet, the digits, or a keyboard row, in either direction.
  const alnum = compact.replace(/[^a-z0-9]/g, '');
  if (alnum.length >= 6 && alnum.length >= chars.length - 2) {
    for (const seq of SEQUENCES) {
      const both = seq + [...seq].reverse().join('');
      if (both.includes(alnum)) return 'Password is a keyboard or alphabet sequence. Choose a unique one.';
    }
  }
  // A common word padded with digits and symbols, also in leetspeak ("P@ssw0rd2026!").
  // Unicode-aware, so letters from any alphabet count as letters, not symbols.
  const core = lower.replace(/^[\p{N}\p{P}\p{S}\s_]+|[\p{N}\p{P}\p{S}\s_]+$/gu, '');
  const plain = [...core].map((c) => LEET[c] || c).join('').replace(/[\s_-]+/g, '');
  if (core && (Array.from(core).length < 4 || COMMON_BASES.has(plain))) {
    return 'This password is a common word with numbers or symbols added. Choose a unique one.';
  }
  return null;
}

/**
 * @param {string} password
 * @returns {string | null} Why the password is refused, or null when it is accepted.
 */
export function newMasterPasswordError(password) {
  const pw = normalizePassword(password);
  const length = passwordLength(pw);
  if (length < MIN_MASTER_PASSWORD_LEN || pw.length > MAX_MASTER_PASSWORD_LEN || !/\S/.test(pw)) {
    return `Master password must be at least ${MIN_MASTER_PASSWORD_LEN} characters (up to ${MAX_MASTER_PASSWORD_LEN}) and not blank.`;
  }
  return commonPasswordReason(pw);
}

/**
 * The hint is saved unencrypted and shown on the lock screen, so it must not give the password away.
 * It is refused when pieces of four or more characters taken from the hint, in any order, make up more
 * than half of the password. Case, spaces and symbols are ignored in a second comparison.
 * @param {string} hint
 * @param {string} password
 * @returns {string | null} Why the hint is refused, or null when it is accepted.
 */
export function passwordHintError(hint, password) {
  const asTyped = (text) => normalizePassword(text).toLowerCase();
  const lettersAndDigits = (text) => asTyped(text).replace(/[^\p{L}\p{M}\p{N}]+/gu, '');
  for (const view of [asTyped, lettersAndDigits]) {
    const secret = view(password);
    const shown = view(hint);
    const revealed = new Set();
    for (let i = 0; i + HINT_PIECE_LEN <= secret.length; i += 1) {
      if (!shown.includes(secret.slice(i, i + HINT_PIECE_LEN))) continue;
      for (let k = i; k < i + HINT_PIECE_LEN; k += 1) revealed.add(k);
    }
    if (revealed.size > secret.length / 2) {
      return 'This hint gives away too much of your password. Anyone using this computer can read the hint.';
    }
  }
  return null;
}

/** A PIN for quick unlocking: 5 to 8 digits. It never replaces the master password. */
export const MIN_PIN_LEN = 5;
export const MAX_PIN_LEN = 8;

/**
 * @param {string} pin
 * @returns {string | null} Why the PIN is refused, or null when it is accepted.
 */
export function pinError(pin) {
  if (typeof pin !== 'string' || !/^\d+$/.test(pin) || pin.length < MIN_PIN_LEN || pin.length > MAX_PIN_LEN) {
    return `PIN must be ${MIN_PIN_LEN} to ${MAX_PIN_LEN} digits.`;
  }
  const d = [...pin].map(Number);
  // 11111, 12121 and 123123: a pattern of one to three digits repeated.
  for (let period = 1; period <= 3; period += 1) {
    if (pin.length > period && d.every((digit, i) => i < period || digit === d[i - period])) {
      return 'PIN is too easy to guess: avoid repeated digits or patterns.';
    }
  }
  // 12345, 54321, 89012: each digit one up or one down from the last.
  for (const step of [1, 9]) {
    if (d.every((digit, i) => i === 0 || digit === (d[i - 1] + step) % 10)) {
      return 'PIN is too easy to guess: avoid counting up or down.';
    }
  }
  return null;
}
