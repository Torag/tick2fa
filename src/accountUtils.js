/**
 * Neutral account label sanitization and key derivation helpers shared across
 * background service worker, popup UI, and the isolated backup.html page.
 * Contains zero backup, export, import, or migration logic.
 */

import { normalizeBase32 } from './base32.js';

export const MAX_ISSUER_LEN = 80;
export const MAX_NAME_LEN = 120;

// Control characters, bidi overrides and isolates, and characters that draw nothing.
const INVISIBLE_RE =
  /[\u0000-\u001F\u007F-\u009F\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B\u200E\u200F\u202A-\u202E\u2060-\u206F\u2800\u3164\uFEFF\uFFA0\uFFF9-\uFFFB\u{1BCA0}-\u{1BCA3}\u{1D173}-\u{1D17A}\u{E0000}-\u{E0FFF}]/gu;

const graphemeSegmenter =
  typeof Intl !== 'undefined' && typeof Intl.Segmenter === 'function'
    ? new Intl.Segmenter(undefined, { granularity: 'grapheme' })
    : null;

/**
 * Cut to at most maxLen UTF-16 units without splitting a character, an accent from its letter,
 * or an emoji sequence.
 * @param {string} text
 * @param {number} maxLen
 */
function cutWholeCharacters(text, maxLen) {
  if (text.length <= maxLen) return text;
  const parts = graphemeSegmenter
    ? Array.from(graphemeSegmenter.segment(text), (s) => s.segment)
    : Array.from(text);
  let out = '';
  for (const part of parts) {
    if (out.length + part.length > maxLen) break;
    out += part;
  }
  return out;
}

/**
 * Strip control characters, Unicode bidi overrides, and invisible characters (joiners are kept
 * because emoji and some scripts need them; comparison keys drop those too),
 * normalize whitespace, and enforce maximum length on whole characters.
 * @param {string} value
 * @param {number} maxLen
 * @returns {string}
 */
export function sanitizeLabel(value, maxLen) {
  const clean = String(value || '')
    .replace(INVISIBLE_RE, '')
    .replace(/\s+/g, ' ')
    .trim();
  return cutWholeCharacters(clean, maxLen).trim();
}

/**
 * True when a label mixes Latin with Cyrillic or Greek letters, a common way to imitate a name.
 * @param {string} value
 */
export function hasMixedScripts(value) {
  const text = String(value || '');
  const latin = /\p{Script=Latin}/u.test(text);
  return latin && /[\p{Script=Cyrillic}\p{Script=Greek}]/u.test(text);
}

/**
 * Normalize and sanitize issuer and account name.
 * @param {string} rawIssuer
 * @param {string} rawName
 * @returns {{ issuer: string, name: string }}
 */
export function normalizeIssuerAndName(rawIssuer, rawName) {
  let issuer = sanitizeLabel(rawIssuer, MAX_ISSUER_LEN);
  let name = sanitizeLabel(rawName, MAX_NAME_LEN);

  if (!issuer && name.includes(':')) {
    const colonIdx = name.indexOf(':');
    const prefix = sanitizeLabel(name.slice(0, colonIdx), MAX_ISSUER_LEN);
    const rest = sanitizeLabel(name.slice(colonIdx + 1), MAX_NAME_LEN);
    if (prefix && rest) {
      issuer = prefix;
      name = rest;
    }
  } else if (issuer && name.toLowerCase().startsWith(`${issuer.toLowerCase()}:`)) {
    name = sanitizeLabel(name.slice(issuer.length + 1), MAX_NAME_LEN);
  }

  return {
    issuer: issuer || 'Account',
    name: name || 'Unnamed',
  };
}

function comparisonLabel(value, maxLen) {
  return sanitizeLabel(String(value || '').normalize('NFKC'), maxLen)
    .replace(/[\u200C\u200D\uFE00-\uFE0F]/g, '')
    .toLowerCase();
}

/**
 * Compute a stable deduplication key (issuer + name + secret).
 * @param {{ issuer?: string, name?: string, secret: string }} account
 * @returns {string}
 */
export function accountDedupeKey(account) {
  const issuer = comparisonLabel(account.issuer, MAX_ISSUER_LEN);
  const name = comparisonLabel(account.name, MAX_NAME_LEN);
  const secret = normalizeBase32(account.secret || '');
  return `${issuer}\u0000${name}\u0000${secret}`;
}

/**
 * Compute a normalized label key (issuer + name) to detect conflicting secrets.
 * @param {{ issuer?: string, name?: string }} account
 * @returns {string}
 */
export function accountLabelKey(account) {
  const issuer = comparisonLabel(account.issuer, MAX_ISSUER_LEN);
  const name = comparisonLabel(account.name, MAX_NAME_LEN);
  return `${issuer}\u0000${name}`;
}
