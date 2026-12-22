/**
 * Google Authenticator Migration (otpauth-migration://) protobuf decoder,
 * standard otpauth:// URI parser/exporter, and text/CSV file import parser.
 * Isolated exclusively for top-level backup.html (never imported by popup or background).
 *
 * Security invariants:
 * - Every decode/parse/export function enforces assertBackupPage().
 * - Bounds-checked protobuf lengths, field counts, and label lengths.
 */

import {
  MAX_ISSUER_LEN,
  MAX_NAME_LEN,
  normalizeIssuerAndName,
  sanitizeLabel,
} from '../accountUtils.js';
import { encodeBase32, isValidBase32, normalizeBase32 } from '../base32.js';
import { base64ToBytes, bytesToBase64, zeroBytes } from '../crypto.js';
import { normalizeAlgorithm } from '../totp.js';
import { assertBackupPage } from './guard.js';

export const MAX_MIGRATION_URI_LENGTH = 32_768;
export const MAX_MIGRATION_BYTES = 16_384;
export const MAX_MIGRATION_ENTRIES = 100;
const MAX_ENTRY_BYTES = 2_048;
const MAX_SECRET_BYTES = 128;
const MAX_OTPAUTH_URI_LENGTH = 2_048;
const MAX_TEXT_IMPORT_BYTES = 2 * 1024 * 1024;
// Same as the vault, so a full plaintext export can be imported again.
export const MAX_IMPORT_ENTRIES = 1000;
const MAX_TEXT_IMPORT_LINES = 2_000;

const textDecoder = new TextDecoder('utf-8', { fatal: false });
const textEncoder = new TextEncoder();

const ALGORITHM_MAP = {
  0: 'SHA1',
  1: 'SHA1',
  2: 'SHA256',
  3: 'SHA512',
  4: 'MD5',
};

const DIGIT_COUNT_MAP = {
  0: 6,
  1: 6,
  2: 8,
};

const OTP_TYPE_MAP = {
  0: 'TOTP',
  1: 'HOTP',
  2: 'TOTP',
};

function readVarint(bytes, offset) {
  let result = 0n;
  let shift = 0n;
  let pos = offset;

  while (pos < bytes.length) {
    const byte = bytes[pos];
    pos += 1;
    result |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return { value: result, nextOffset: pos };
    }
    shift += 7n;
    if (shift > 63n) {
      throw new Error('Protobuf varint exceeds 64 bits.');
    }
  }

  throw new Error('Link is incomplete: Unexpected end of protobuf buffer while reading varint.');
}

function readLengthDelimited(bytes, offset, maxLen = MAX_ENTRY_BYTES) {
  const { value: lenBig, nextOffset } = readVarint(bytes, offset);
  const len = Number(lenBig);
  if (
    !Number.isSafeInteger(len) ||
    len < 0 ||
    len > maxLen ||
    nextOffset + len > bytes.length
  ) {
    throw new Error('Link is incomplete: Invalid or oversized protobuf length-delimited field.');
  }
  return {
    slice: bytes.subarray(nextOffset, nextOffset + len),
    nextOffset: nextOffset + len,
  };
}

function skipField(bytes, offset, wireType) {
  switch (wireType) {
    case 0:
      return readVarint(bytes, offset).nextOffset;
    case 1:
      if (offset + 8 > bytes.length) {
        throw new Error('Truncated 64-bit protobuf field.');
      }
      return offset + 8;
    case 2:
      return readLengthDelimited(bytes, offset, MAX_ENTRY_BYTES).nextOffset;
    case 5:
      if (offset + 4 > bytes.length) {
        throw new Error('Truncated 32-bit protobuf field.');
      }
      return offset + 4;
    default:
      throw new Error(`Unsupported protobuf wire type: ${wireType}`);
  }
}

function decodeOtpParameters(bytes) {
  if (bytes.length > MAX_ENTRY_BYTES) {
    throw new Error('OtpParameters entry exceeds maximum allowed length.');
  }

  const raw = {
    secretBytes: new Uint8Array(0),
    name: '',
    issuer: '',
    algorithmCode: 0,
    digitsCode: 0,
    typeCode: 0,
    counter: 0n,
  };

  let pos = 0;
  while (pos < bytes.length) {
    const tagInfo = readVarint(bytes, pos);
    const tag = Number(tagInfo.value);
    pos = tagInfo.nextOffset;

    if (tag <= 0) {
      throw new Error('Invalid protobuf field tag.');
    }

    const fieldNumber = tag >>> 3;
    const wireType = tag & 0x07;

    switch (fieldNumber) {
      case 1: {
        if (wireType !== 2) throw new Error('Expected bytes for OtpParameters.secret');
        const { slice, nextOffset } = readLengthDelimited(bytes, pos, MAX_SECRET_BYTES);
        raw.secretBytes = slice;
        pos = nextOffset;
        break;
      }
      case 2: {
        if (wireType !== 2) throw new Error('Expected string for OtpParameters.name');
        const { slice, nextOffset } = readLengthDelimited(bytes, pos, 512);
        raw.name = textDecoder.decode(slice);
        pos = nextOffset;
        break;
      }
      case 3: {
        if (wireType !== 2) throw new Error('Expected string for OtpParameters.issuer');
        const { slice, nextOffset } = readLengthDelimited(bytes, pos, 512);
        raw.issuer = textDecoder.decode(slice);
        pos = nextOffset;
        break;
      }
      case 4: {
        if (wireType !== 0) throw new Error('Expected varint for OtpParameters.algorithm');
        const { value, nextOffset } = readVarint(bytes, pos);
        raw.algorithmCode = Number(BigInt.asIntN(32, value));
        pos = nextOffset;
        break;
      }
      case 5: {
        if (wireType !== 0) throw new Error('Expected varint for OtpParameters.digits');
        const { value, nextOffset } = readVarint(bytes, pos);
        raw.digitsCode = Number(BigInt.asIntN(32, value));
        pos = nextOffset;
        break;
      }
      case 6: {
        if (wireType !== 0) throw new Error('Expected varint for OtpParameters.type');
        const { value, nextOffset } = readVarint(bytes, pos);
        raw.typeCode = Number(BigInt.asIntN(32, value));
        pos = nextOffset;
        break;
      }
      case 7: {
        if (wireType !== 0) throw new Error('Expected varint for OtpParameters.counter');
        const { value, nextOffset } = readVarint(bytes, pos);
        raw.counter = BigInt.asIntN(64, value);
        pos = nextOffset;
        break;
      }
      default:
        pos = skipField(bytes, pos, wireType);
        break;
    }
  }

  const { issuer, name } = normalizeIssuerAndName(raw.issuer, raw.name);
  const algorithm = ALGORITHM_MAP[raw.algorithmCode] || 'UNKNOWN';
  const digits = DIGIT_COUNT_MAP[raw.digitsCode] || 'UNKNOWN';
  const type = OTP_TYPE_MAP[raw.typeCode] || 'UNKNOWN';
  const secret = encodeBase32(raw.secretBytes);

  const warnings = [];
  let supported = true;

  if (type === 'HOTP') {
    supported = false;
    warnings.push('HOTP (counter-based) accounts are not supported.');
  } else if (type === 'UNKNOWN') {
    supported = false;
    warnings.push('Unknown OTP type.');
  }

  if (algorithm === 'MD5' || algorithm === 'UNKNOWN') {
    supported = false;
    warnings.push(`Unsupported algorithm (${algorithm}).`);
  }

  if (digits === 'UNKNOWN') {
    supported = false;
    warnings.push('Unsupported digit count.');
  }

  if (!secret) {
    supported = false;
    warnings.push('Missing secret key.');
  }

  const safeCounter =
    raw.counter >= 0n && raw.counter <= BigInt(Number.MAX_SAFE_INTEGER)
      ? Number(raw.counter)
      : 0;

  return {
    issuer,
    name,
    secret,
    algorithm: algorithm === 'MD5' || algorithm === 'UNKNOWN' ? 'SHA1' : algorithm,
    digits: digits === 'UNKNOWN' ? 6 : digits,
    period: 30,
    type,
    counter: safeCounter,
    supported,
    warning: warnings.join(' '),
  };
}

export function decodeMigrationPayload(bytes) {
  assertBackupPage();
  if (!(bytes instanceof Uint8Array) || bytes.length === 0) {
    throw new Error('Migration payload is empty.');
  }
  if (bytes.length > MAX_MIGRATION_BYTES) {
    throw new Error('Migration payload exceeds maximum allowed size.');
  }

  const payload = {
    version: 1,
    batchSize: 1,
    batchIndex: 0,
    batchId: 0,
    entries: [],
  };

  let pos = 0;
  while (pos < bytes.length) {
    const tagInfo = readVarint(bytes, pos);
    const tag = Number(tagInfo.value);
    pos = tagInfo.nextOffset;

    if (tag <= 0) {
      throw new Error('Invalid protobuf field tag.');
    }

    const fieldNumber = tag >>> 3;
    const wireType = tag & 0x07;

    switch (fieldNumber) {
      case 1: {
        if (wireType !== 2) throw new Error('Expected embedded message for otp_parameters');
        if (payload.entries.length >= MAX_MIGRATION_ENTRIES) {
          throw new Error(`Migration payload exceeds ${MAX_MIGRATION_ENTRIES} entries.`);
        }
        const { slice, nextOffset } = readLengthDelimited(bytes, pos, MAX_ENTRY_BYTES);
        payload.entries.push(decodeOtpParameters(slice));
        pos = nextOffset;
        break;
      }
      case 2: {
        if (wireType !== 0) throw new Error('Expected varint for version');
        const { value, nextOffset } = readVarint(bytes, pos);
        payload.version = Number(BigInt.asIntN(32, value));
        pos = nextOffset;
        break;
      }
      case 3: {
        if (wireType !== 0) throw new Error('Expected varint for batch_size');
        const { value, nextOffset } = readVarint(bytes, pos);
        const batchSize = Number(BigInt.asIntN(32, value));
        if (batchSize < 1 || batchSize > 50) {
          throw new Error('Invalid migration batch_size.');
        }
        payload.batchSize = batchSize;
        pos = nextOffset;
        break;
      }
      case 4: {
        if (wireType !== 0) throw new Error('Expected varint for batch_index');
        const { value, nextOffset } = readVarint(bytes, pos);
        const batchIndex = Number(BigInt.asIntN(32, value));
        if (batchIndex < 0 || batchIndex >= 50) {
          throw new Error('Invalid migration batch_index.');
        }
        payload.batchIndex = batchIndex;
        pos = nextOffset;
        break;
      }
      case 5: {
        if (wireType !== 0) throw new Error('Expected varint for batch_id');
        const { value, nextOffset } = readVarint(bytes, pos);
        payload.batchId = Number(BigInt.asIntN(32, value));
        pos = nextOffset;
        break;
      }
      default:
        pos = skipField(bytes, pos, wireType);
        break;
    }
  }

  if (payload.batchIndex >= payload.batchSize) {
    throw new Error('Migration batch_index exceeds batch_size.');
  }

  return payload;
}

export function splitImportUriLines(rawText) {
  assertBackupPage();
  if (typeof rawText !== 'string') return [];
  const rawLines = rawText.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  const out = [];
  for (const line of rawLines) {
    const lower = line.toLowerCase();
    if (lower.startsWith('otpauth-migration://') || lower.startsWith('otpauth://') || out.length === 0) {
      out.push(line);
    } else if (out[out.length - 1].toLowerCase().startsWith('otpauth-migration://')) {
      out[out.length - 1] += line;
    } else {
      out.push(line);
    }
  }
  return out;
}

export function parseMigrationUri(uri) {
  assertBackupPage();
  if (typeof uri !== 'string') {
    throw new Error('Migration URI must be a string.');
  }
  const trimmed = uri.trim();
  if (trimmed.length > MAX_MIGRATION_URI_LENGTH) {
    throw new Error('Migration URI exceeds maximum allowed length.');
  }
  const lower = trimmed.toLowerCase();
  if (
    !lower.startsWith('otpauth-migration://offline?') &&
    !lower.startsWith('otpauth-migration://offline/?')
  ) {
    throw new Error('QR is not a Google Authenticator export (URI must start with otpauth-migration://offline?).');
  }

  const queryStart = trimmed.indexOf('?');
  if (queryStart === -1) {
    throw new Error('Link is incomplete: Missing query string in otpauth-migration URI.');
  }

  const hashIdx = trimmed.indexOf('#', queryStart + 1);
  const query = trimmed.slice(queryStart + 1, hashIdx === -1 ? trimmed.length : hashIdx);
  let rawData = null;
  for (const part of query.split('&')) {
    const eqIdx = part.indexOf('=');
    const key = (eqIdx === -1 ? part : part.slice(0, eqIdx)).toLowerCase();
    if (key === 'data') {
      rawData = eqIdx === -1 ? '' : part.slice(eqIdx + 1);
      break;
    }
  }

  if (!rawData || !rawData.trim()) {
    throw new Error('Link is incomplete: Missing "data" parameter in otpauth-migration URI.');
  }

  let decodedParam;
  try {
    decodedParam = decodeURIComponent(rawData);
  } catch {
    throw new Error('Link is incomplete: Malformed percent-encoding in otpauth-migration URI.');
  }
  decodedParam = decodedParam.replace(/ /g, '+');

  let protoBytes;
  try {
    protoBytes = base64ToBytes(decodedParam, MAX_MIGRATION_BYTES);
  } catch (err) {
    const msg = err?.message || '';
    if (/maximum allowed size/i.test(msg)) {
      throw err;
    }
    throw new Error(`Link is incomplete or corrupted: ${msg || 'invalid Base64 data.'}`);
  }
  try {
    return decodeMigrationPayload(protoBytes);
  } finally {
    zeroBytes(protoBytes);
  }
}

/**
 * Read a period as whole seconds from 5 to 300, the range the vault accepts.
 * Fractions (30.4) and other spellings (0x1E, 3e1) are refused instead of rounded.
 * @param {string} raw
 * @returns {number | null} null when the period is not allowed.
 */
function parsePeriodSeconds(raw) {
  const text = String(raw).trim();
  if (!/^\d{1,3}$/.test(text)) return null;
  const seconds = Number(text);
  return seconds >= 5 && seconds <= 300 ? seconds : null;
}

export function parseOtpAuthUri(uri) {
  assertBackupPage();
  if (typeof uri !== 'string') {
    throw new Error('URI must be a string.');
  }
  const trimmed = uri.trim();
  if (trimmed.length > MAX_OTPAUTH_URI_LENGTH) {
    throw new Error('otpauth:// URI exceeds maximum allowed length.');
  }
  if (!trimmed.toLowerCase().startsWith('otpauth://')) {
    throw new Error('URI must start with otpauth://');
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Malformed otpauth:// URI.');
  }

  if (parsed.username || parsed.password || parsed.port) {
    throw new Error('Malformed otpauth:// URI authority.');
  }

  const otpType = parsed.hostname.toUpperCase();
  if (otpType !== 'TOTP' && otpType !== 'HOTP') {
    throw new Error(`Unsupported otpauth type: ${parsed.hostname}`);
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
    throw new Error('Malformed label encoding in otpauth:// URI.');
  }
  const rawIssuer = queryParams.get('issuer') || '';
  const { issuer, name } = normalizeIssuerAndName(rawIssuer, rawLabel);

  const secretParam = queryParams.get('secret') || '';
  if (!secretParam.trim()) {
    throw new Error('otpauth:// URI is missing the "secret" parameter.');
  }
  const secret = normalizeBase32(secretParam);
  if (!secret || !isValidBase32(secret) || secret.length > 256) {
    throw new Error('otpauth:// URI has an invalid Base32 secret.');
  }

  const algoParam = queryParams.get('algorithm') || 'SHA1';
  let algorithm = 'SHA1';
  let supported = otpType === 'TOTP';
  let warning = otpType === 'HOTP' ? 'HOTP (counter-based) accounts are not supported.' : '';

  try {
    algorithm = normalizeAlgorithm(algoParam);
  } catch (err) {
    supported = false;
    warning = err.message;
  }

  const digitsParam = queryParams.has('digits') ? queryParams.get('digits') : null;
  let digits = 6;
  if (digitsParam !== null) {
    const parsedDigits = Number(digitsParam);
    if (parsedDigits !== 6 && parsedDigits !== 8) {
      supported = false;
      warning = warning || `Unsupported digit count: ${digitsParam}`;
    } else {
      digits = parsedDigits;
    }
  }

  const periodParam = queryParams.has('period') ? queryParams.get('period') : null;
  let period = 30;
  if (periodParam !== null) {
    const parsedPeriod = parsePeriodSeconds(periodParam);
    if (parsedPeriod === null) {
      supported = false;
      warning = warning || `Unsupported period: ${periodParam}`;
    } else {
      period = parsedPeriod;
    }
  }

  return {
    issuer,
    name,
    secret,
    algorithm,
    digits,
    period,
    type: otpType,
    supported,
    warning,
  };
}

export function toOtpAuthUri(account) {
  assertBackupPage();
  const issuer = sanitizeLabel(account.issuer || 'Account', MAX_ISSUER_LEN) || 'Account';
  const name = sanitizeLabel(account.name || 'Unnamed', MAX_NAME_LEN) || 'Unnamed';
  const label = issuer ? `${issuer}:${name}` : name;
  const params = new URLSearchParams({
    secret: normalizeBase32(account.secret),
    issuer,
    algorithm: normalizeAlgorithm(account.algorithm || 'SHA1'),
    digits: String(account.digits === 8 ? 8 : 6),
    period: String(account.period || 30),
  });
  return `otpauth://totp/${encodeURIComponent(label.toWellFormed())}?${params.toString()}`;
}

function parseDelimitedLine(line, lineNumber) {
  const delimiter = line.includes('\t') ? '\t' : line.includes('|') ? '|' : ',';
  if (!line.includes(delimiter)) {
    throw new Error(`Line ${lineNumber}: unrecognized format (expected otpauth:// URI or delimited fields).`);
  }

  const cols = line.split(delimiter).map((part) => part.trim().replace(/^"(.*)"$/, '$1'));
  if (cols.length < 2 || cols.length > 8) {
    throw new Error(`Line ${lineNumber}: invalid column count.`);
  }

  const lowered = cols.map((c) => c.toLowerCase());
  if (lowered.includes('secret') && (lowered.includes('issuer') || lowered.includes('name') || lowered.includes('account'))) {
    return null;
  }

  let issuerRaw = '';
  let nameRaw = '';
  let secretRaw = '';
  let algoRaw = 'SHA1';
  let digitsRaw = '6';
  let periodRaw = '30';

  if (cols.length === 2) {
    [nameRaw, secretRaw] = cols;
  } else {
    [issuerRaw, nameRaw, secretRaw, algoRaw = 'SHA1', digitsRaw = '6', periodRaw = '30'] = cols;
  }

  const secret = normalizeBase32(secretRaw || '');
  if (!secret || !isValidBase32(secret) || secret.length > 256) {
    throw new Error(`Line ${lineNumber}: invalid Base32 secret.`);
  }

  const { issuer, name } = normalizeIssuerAndName(issuerRaw, nameRaw);
  const algorithm = normalizeAlgorithm(algoRaw || 'SHA1');
  const digitsNum = Number(digitsRaw || '6');
  if (digitsNum !== 6 && digitsNum !== 8) {
    throw new Error(`Line ${lineNumber}: digits must be 6 or 8.`);
  }
  const periodNum = parsePeriodSeconds(periodRaw || '30');
  if (periodNum === null) {
    throw new Error(`Line ${lineNumber}: period must be a whole number from 5 to 300 seconds.`);
  }

  return {
    issuer,
    name,
    secret,
    algorithm,
    digits: digitsNum,
    period: periodNum,
    type: 'TOTP',
    supported: true,
    warning: '',
  };
}

/**
 * Read an import file, checking its size before loading it into memory.
 * @param {{ size: number, text: () => Promise<string> }} file
 * @returns {Promise<string>}
 */
export async function readTextImportFile(file) {
  assertBackupPage();
  if (!(file.size <= MAX_TEXT_IMPORT_BYTES)) {
    throw new Error('Text file exceeds maximum allowed size (2 MB).');
  }
  return file.text();
}

export function parseTextFileImport(text) {
  assertBackupPage();
  if (typeof text !== 'string') {
    throw new Error('Text file content must be a string.');
  }
  if (text.length > MAX_TEXT_IMPORT_BYTES) {
    throw new Error('Text file exceeds maximum allowed size (2 MB).');
  }

  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/);
  if (lines.length > MAX_TEXT_IMPORT_LINES) {
    throw new Error(`Text file exceeds maximum allowed line count (${MAX_TEXT_IMPORT_LINES}).`);
  }

  const entries = [];
  const migrationPayloads = [];
  const maxTotalEntries = MAX_IMPORT_ENTRIES;
  let totalEntries = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (!line || line.startsWith('#')) continue;

    const lower = line.toLowerCase();
    if (lower.startsWith('otpauth-migration://')) {
      const payload = parseMigrationUri(line);
      totalEntries += payload.entries.length;
      if (totalEntries > maxTotalEntries) {
        throw new Error('Too many entries in import file.');
      }
      migrationPayloads.push(payload);
    } else if (lower.startsWith('otpauth://')) {
      totalEntries += 1;
      if (totalEntries > maxTotalEntries) {
        throw new Error('Too many entries in import file.');
      }
      entries.push(parseOtpAuthUri(line));
    } else {
      const parsed = parseDelimitedLine(line, i + 1);
      if (parsed) {
        totalEntries += 1;
        if (totalEntries > maxTotalEntries) {
          throw new Error('Too many entries in import file.');
        }
        entries.push(parsed);
      }
    }
  }

  if (entries.length === 0 && migrationPayloads.length === 0) {
    throw new Error('No valid accounts or otpauth URIs found in the text file.');
  }

  return { entries, migrationPayloads };
}

export function encodeMigrationUri(payload) {
  assertBackupPage();
  function encodeVarint(val) {
    let v = BigInt.asUintN(64, BigInt(val));
    const out = [];
    while (v >= 0x80n) {
      out.push(Number((v & 0x7fn) | 0x80n));
      v >>= 7n;
    }
    out.push(Number(v));
    return out;
  }

  function encodeFieldBytes(fieldNum, bytes) {
    return [
      ...encodeVarint((fieldNum << 3) | 2),
      ...encodeVarint(bytes.length),
      ...bytes,
    ];
  }

  function encodeFieldVarint(fieldNum, val) {
    return [...encodeVarint((fieldNum << 3) | 0), ...encodeVarint(val)];
  }

  const out = [];
  for (const entry of payload.entries || []) {
    const sub = [];
    sub.push(...encodeFieldBytes(1, entry.secretBytes));
    if (entry.name) sub.push(...encodeFieldBytes(2, textEncoder.encode(entry.name)));
    if (entry.issuer) sub.push(...encodeFieldBytes(3, textEncoder.encode(entry.issuer)));
    if (entry.algorithm !== undefined) sub.push(...encodeFieldVarint(4, entry.algorithm));
    if (entry.digits !== undefined) sub.push(...encodeFieldVarint(5, entry.digits));
    if (entry.type !== undefined) sub.push(...encodeFieldVarint(6, entry.type));
    if (entry.counter !== undefined) sub.push(...encodeFieldVarint(7, entry.counter));
    out.push(...encodeFieldBytes(1, new Uint8Array(sub)));
  }

  out.push(...encodeFieldVarint(2, payload.version ?? 1));
  out.push(...encodeFieldVarint(3, payload.batchSize ?? 1));
  out.push(...encodeFieldVarint(4, payload.batchIndex ?? 0));
  out.push(...encodeFieldVarint(5, payload.batchId ?? 0));

  const b64 = bytesToBase64(new Uint8Array(out));
  return `otpauth-migration://offline?data=${encodeURIComponent(b64)}`;
}
