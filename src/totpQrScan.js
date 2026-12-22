/**
 * Single-TOTP QR parser for the popup's "Select QR Area" and "Scan Whole Tab".
 * Strictly accepts ONE otpauth://totp/... URI and blocks Google Authenticator
 * migration payloads, batch/file imports, and HOTP entries (those stay isolated
 * inside top-level backup.html).
 */

import { normalizeIssuerAndName } from './accountUtils.js';
import { isValidBase32, normalizeBase32 } from './base32.js';
import { decodeQrFromSource } from './qrCore.js';
import { normalizeAlgorithm, parsePeriodSeconds } from './totp.js';

const MAX_SINGLE_TOTP_URI_LEN = 2048;

/**
 * Validate and parse a single otpauth://totp/... URI into manual form fields.
 * Rejects migration URIs, HOTP, invalid secrets, or unsupported parameters.
 * @param {string} rawText
 * @returns {{ issuer: string, name: string, secret: string, algorithm: string, digits: number, period: number }}
 */
export function parseSingleTotpQrUri(rawText) {
  if (typeof rawText !== 'string' || !rawText.trim()) {
    throw new Error('QR code did not contain any text.');
  }
  const trimmed = rawText.trim();
  if (trimmed.length > MAX_SINGLE_TOTP_URI_LEN) {
    throw new Error('Scanned QR URI exceeds maximum allowed length.');
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Scanned QR code is not a valid otpauth://totp/ URI.');
  }

  if (parsed.protocol === 'otpauth-migration:') {
    throw new Error(
      'Google Authenticator migration QRs must be imported in Menu → Backup & Restore.'
    );
  }
  if (parsed.protocol !== 'otpauth:') {
    throw new Error('Expected an otpauth://totp/ 2FA QR code.');
  }
  if (parsed.username || parsed.password || parsed.port) {
    throw new Error('Malformed otpauth:// URI authority.');
  }

  const otpType = parsed.hostname.toUpperCase();
  if (otpType !== 'TOTP') {
    throw new Error('Only time-based (TOTP) QR codes can be added here.');
  }

  let rawPath = parsed.pathname;
  let rawQuery = parsed.search.replace(/^\?/, '');
  if (!rawQuery && trimmed.includes('?')) {
    const afterScheme = trimmed.slice('otpauth://'.length);
    const slashIdx = afterScheme.indexOf('/');
    const qIdx = afterScheme.indexOf('?');
    if (qIdx !== -1 && (slashIdx === -1 || qIdx > slashIdx)) {
      rawPath = slashIdx === -1 ? '' : afterScheme.slice(slashIdx, qIdx);
      rawQuery = afterScheme.slice(qIdx + 1);
    }
  }
  rawQuery = rawQuery.replace(/&amp;/gi, '&');

  const queryParams = new Map();
  if (rawQuery) {
    for (const [k, v] of new URLSearchParams(rawQuery)) {
      const lowerKey = k.toLowerCase();
      if (!queryParams.has(lowerKey)) {
        queryParams.set(lowerKey, v);
      }
    }
  }

  let rawLabel;
  try {
    rawLabel = decodeURIComponent(rawPath.replace(/^\/+/, ''));
  } catch {
    throw new Error('Malformed label encoding in QR code.');
  }
  const { issuer, name } = normalizeIssuerAndName(queryParams.get('issuer') || '', rawLabel);

  const secretParam = queryParams.get('secret') || '';
  if (!secretParam.trim()) {
    throw new Error('QR code is missing the Base32 secret parameter.');
  }
  const secret = normalizeBase32(secretParam);
  if (!secret || !isValidBase32(secret) || secret.length > 256) {
    throw new Error('QR code contains an invalid Base32 secret.');
  }

  const algorithm = normalizeAlgorithm(queryParams.get('algorithm') || 'SHA1');
  const digitsRaw = queryParams.has('digits') ? Number(queryParams.get('digits')) : 6;
  if (digitsRaw !== 6 && digitsRaw !== 8) {
    throw new Error(`Unsupported digit count (${queryParams.get('digits')}); expected 6 or 8.`);
  }
  const period = queryParams.has('period') ? parsePeriodSeconds(queryParams.get('period')) : 30;
  if (period === null) {
    throw new Error('Unsupported TOTP period; expected a whole number from 5 to 300 seconds.');
  }

  return {
    issuer,
    name,
    secret,
    algorithm,
    digits: digitsRaw,
    period,
  };
}

/**
 * Decode a single TOTP QR code from a captured active tab PNG data URL,
 * or from an area of it that the user selected.
 * @param {string} dataUrl
 * @param {{ context?: 'tab' | 'selection' }} [options]
 */
export async function scanSingleTotpFromTabImage(dataUrl, { context = 'tab' } = {}) {
  if (typeof dataUrl !== 'string' || !dataUrl.startsWith('data:image/')) {
    throw new Error('Tab capture returned an invalid image.');
  }
  const rawQr = await decodeQrFromSource(dataUrl, { context: context === 'selection' ? 'selection' : 'tab' });
  return parseSingleTotpQrUri(rawQr);
}
