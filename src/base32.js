/**
 * RFC 4648 Base32 encoding/decoding helpers.
 */

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const BASE32_LOOKUP = new Map(
  [...BASE32_ALPHABET].map((ch, idx) => [ch, idx])
);

/**
 * Normalize a Base32 string by removing whitespace/hyphens, stripping padding,
 * and converting to uppercase.
 * @param {string} input
 * @returns {string}
 */
export function normalizeBase32(input) {
  if (typeof input !== 'string') {
    throw new Error('Base32 secret must be a string.');
  }
  return input.replace(/[\s-]+/g, '').replace(/=+$/, '').toUpperCase();
}

/**
 * Validate whether a string is a valid non-empty Base32 secret.
 * @param {string} input
 * @returns {boolean}
 */
export function isValidBase32(input) {
  try {
    const bytes = decodeBase32(input);
    return bytes.length > 0;
  } catch {
    return false;
  }
}

/**
 * Decode an RFC 4648 Base32 string into raw bytes.
 * @param {string} input
 * @returns {Uint8Array}
 */
export function decodeBase32(input) {
  const cleaned = normalizeBase32(input);
  if (cleaned.length === 0) {
    throw new Error('Secret cannot be empty.');
  }

  let buffer = 0;
  let bitsLeft = 0;
  const output = [];

  for (let i = 0; i < cleaned.length; i += 1) {
    const ch = cleaned[i];
    const val = BASE32_LOOKUP.get(ch);
    if (val === undefined) {
      throw new Error(`Invalid Base32 character: "${ch}"`);
    }
    buffer = (buffer << 5) | val;
    bitsLeft += 5;

    if (bitsLeft >= 8) {
      bitsLeft -= 8;
      output.push((buffer >>> bitsLeft) & 0xff);
    }
  }

  return new Uint8Array(output);
}

/**
 * Encode raw bytes into an unpadded RFC 4648 Base32 string.
 * @param {Uint8Array} bytes
 * @param {{ padding?: boolean }} [options]
 * @returns {string}
 */
export function encodeBase32(bytes, { padding = false } = {}) {
  if (!(bytes instanceof Uint8Array)) {
    throw new Error('Input must be a Uint8Array.');
  }
  if (bytes.length === 0) {
    return '';
  }

  let buffer = 0;
  let bitsLeft = 0;
  let result = '';

  for (let i = 0; i < bytes.length; i += 1) {
    buffer = (buffer << 8) | bytes[i];
    bitsLeft += 8;

    while (bitsLeft >= 5) {
      bitsLeft -= 5;
      result += BASE32_ALPHABET[(buffer >>> bitsLeft) & 0x1f];
    }
  }

  if (bitsLeft > 0) {
    result += BASE32_ALPHABET[(buffer << (5 - bitsLeft)) & 0x1f];
  }

  if (padding) {
    while (result.length % 8 !== 0) {
      result += '=';
    }
  }

  return result;
}
