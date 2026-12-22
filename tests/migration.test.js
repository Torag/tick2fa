import test from 'node:test';
import assert from 'node:assert/strict';
import { sanitizeLabel } from '../src/accountUtils.js';

import { installBackupPageGlobals } from './helpers/backupTestEnv.mjs';
installBackupPageGlobals();

import { encodeBase32 } from '../src/base32.js';
import { accountDedupeKey } from '../src/accountUtils.js';
import {
  encodeMigrationUri,
  parseMigrationUri,
  parseOtpAuthUri,
  parseTextFileImport,
  toOtpAuthUri,
} from '../src/backup/migration.js';
import { generateTOTP } from '../src/totp.js';

// Known sample Google Authenticator migration URI:
// Contains 2 accounts:
// 1) "Example:alice@google.com", issuer "Example", secret "Hello!" (10 bytes -> JBSWY3DPEHPK3PXP)
//    Wait: 10 bytes "Hello!\xde\xad\xbe\xef" -> let's test both a hand-crafted base64 protobuf AND encodeMigrationUri roundtrips.
// Below is a standard real-world format sample:
// otp_parameters #1: secret="12345678901234567890" (SHA1, 6 digits, TOTP), name="GitHub:octocat", issuer="GitHub"
// otp_parameters #2: secret=10 bytes, name="HotpEntry", issuer="Legacy", type=HOTP (1), counter=42
test('Decode real protobuf MigrationPayload from otpauth-migration URI', async () => {
  const secret1 = new TextEncoder().encode('12345678901234567890');
  const secret2 = new Uint8Array([0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21, 0xde, 0xad, 0xbe, 0xef]);

  const uri = encodeMigrationUri({
    version: 1,
    batchSize: 3,
    batchIndex: 1,
    batchId: -123456789, // exercises negative signed int32 varint
    entries: [
      {
        secretBytes: secret1,
        name: 'GitHub:octocat',
        issuer: 'GitHub',
        algorithm: 1, // SHA1
        digits: 1, // SIX
        type: 2, // TOTP
      },
      {
        secretBytes: secret2,
        name: 'backup-token',
        issuer: 'LegacyBank',
        algorithm: 2, // SHA256
        digits: 2, // EIGHT
        type: 1, // HOTP
        counter: 42,
      },
    ],
  });

  assert.ok(uri.startsWith('otpauth-migration://offline?data='));

  const decoded = parseMigrationUri(uri);
  assert.equal(decoded.version, 1);
  assert.equal(decoded.batchSize, 3);
  assert.equal(decoded.batchIndex, 1);
  assert.equal(decoded.batchId, -123456789);
  assert.equal(decoded.entries.length, 2);

  const first = decoded.entries[0];
  assert.equal(first.issuer, 'GitHub');
  assert.equal(first.name, 'octocat'); // redundant "GitHub:" prefix stripped cleanly
  assert.equal(first.secret, encodeBase32(secret1));
  assert.equal(first.algorithm, 'SHA1');
  assert.equal(first.digits, 6);
  assert.equal(first.type, 'TOTP');
  assert.equal(first.supported, true);

  // Verify TOTP generated from decoded Base32 secret matches RFC 6238 vector (6-digit truncation of 94287082 -> 287082)
  const totp = await generateTOTP({
    secret: first.secret,
    algorithm: first.algorithm,
    digits: first.digits,
    period: 30,
    timestampMs: 59_000,
  });
  assert.equal(totp.code, '287082');

  const second = decoded.entries[1];
  assert.equal(second.issuer, 'LegacyBank');
  assert.equal(second.name, 'backup-token');
  assert.equal(second.algorithm, 'SHA256');
  assert.equal(second.digits, 8);
  assert.equal(second.type, 'HOTP');
  assert.equal(second.counter, 42);
  assert.equal(second.supported, false);
  assert.match(second.warning, /HOTP/i);
});

test('Decode literal static Google Authenticator sample URI', () => {
  const staticUri =
    'otpauth-migration://offline?data=CiYKBTEyMzQ1EhFhbGljZUBleGFtcGxlLmNvbRoEQWNtZSABKAEwAhABGAEgAChN';

  const parsed = parseMigrationUri(staticUri);
  assert.equal(parsed.version, 1);
  assert.equal(parsed.batchSize, 1);
  assert.equal(parsed.batchIndex, 0);
  assert.equal(parsed.batchId, 77);
  assert.equal(parsed.entries.length, 1);
  assert.equal(parsed.entries[0].issuer, 'Acme');
  assert.equal(parsed.entries[0].name, 'alice@example.com');
  assert.equal(parsed.entries[0].secret, 'GEZDGNBV');
  assert.equal(parsed.entries[0].algorithm, 'SHA1');
  assert.equal(parsed.entries[0].digits, 6);
  assert.equal(parsed.entries[0].type, 'TOTP');
});

test('Standard otpauth:// URI parse, export, and duplicate key helpers', () => {
  const uri =
    'otpauth://totp/Cloudflare%3Adev%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Cloudflare&algorithm=SHA256&digits=8&period=30';
  const entry = parseOtpAuthUri(uri);
  assert.equal(entry.issuer, 'Cloudflare');
  assert.equal(entry.name, 'dev@example.com');
  assert.equal(entry.secret, 'JBSWY3DPEHPK3PXP');
  assert.equal(entry.algorithm, 'SHA256');
  assert.equal(entry.digits, 8);
  assert.equal(entry.period, 30);
  assert.equal(entry.supported, true);

  const exported = toOtpAuthUri(entry);
  const reparsed = parseOtpAuthUri(exported);
  assert.equal(accountDedupeKey(entry), accountDedupeKey(reparsed));

  // Case/whitespace differences still match as duplicate
  assert.equal(
    accountDedupeKey({ issuer: ' cloudflare ', name: 'DEV@EXAMPLE.COM', secret: 'jbsw y3dp ehpk 3pxp' }),
    accountDedupeKey(entry)
  );
});

test('Parse text/CSV file import with otpauth://, otpauth-migration://, and CSV lines', () => {
  const sampleText = [
    '# Exported 2FA list',
    'issuer,name,secret,algorithm,digits,period',
    'otpauth://totp/GitHub%3Aocto?secret=JBSWY3DPEHPK3PXP&issuer=GitHub',
    'otpauth-migration://offline?data=CiYKBTEyMzQ1EhFhbGljZUBleGFtcGxlLmNvbRoEQWNtZSABKAEwAhABGAEgAChN',
    'AWS,admin@corp.com,GEZDGNBVGY3TQOJQ,SHA256,8,30',
    '',
  ].join('\n');

  const result = parseTextFileImport(sampleText);
  assert.equal(result.entries.length, 2);
  assert.equal(result.migrationPayloads.length, 1);

  assert.equal(result.entries[0].issuer, 'GitHub');
  assert.equal(result.entries[0].name, 'octo');
  assert.equal(result.entries[1].issuer, 'AWS');
  assert.equal(result.entries[1].algorithm, 'SHA256');
  assert.equal(result.entries[1].digits, 8);
  assert.equal(result.migrationPayloads[0].entries[0].issuer, 'Acme');

  assert.throws(() => parseTextFileImport('# only comments\n\n'), /No valid accounts/);
  assert.throws(() => parseTextFileImport('GitHub,octo,NOT_BASE32!'), /Line 1/);
});

test('parseOtpAuthUri handles real-world QR quirks (mixed-case params, &amp;, and # in label)', () => {
  const upperParam = parseOtpAuthUri('otpauth://totp/Acme:alice?Secret=JBSWY3DPEHPK3PXP&Issuer=Acme');
  assert.equal(upperParam.issuer, 'Acme');
  assert.equal(upperParam.secret, 'JBSWY3DPEHPK3PXP');

  const htmlAmp = parseOtpAuthUri('otpauth://totp/Acme:bob?issuer=Acme&amp;secret=JBSWY3DPEHPK3PXP');
  assert.equal(htmlAmp.issuer, 'Acme');
  assert.equal(htmlAmp.secret, 'JBSWY3DPEHPK3PXP');

  const hashLabel = parseOtpAuthUri('otpauth://totp/Acme:user#1?secret=JBSWY3DPEHPK3PXP&issuer=Acme');
  assert.equal(hashLabel.issuer, 'Acme');
  assert.equal(hashLabel.name, 'user#1');
  assert.equal(hashLabel.secret, 'JBSWY3DPEHPK3PXP');

  assert.throws(() => parseOtpAuthUri('otpauth://totp/Acme:alice?issuer=Acme'), /missing the "secret" parameter/);
  assert.throws(() => parseOtpAuthUri('otpauth://totp/Acme:alice?secret=INVALID0189'), /invalid Base32 secret/);
});

test('F17: an emoji at the label length limit does not break plaintext export', () => {
  const issuer = sanitizeLabel(`${'x'.repeat(79)}😀`, 80);
  assert.equal(issuer, 'x'.repeat(79));
  // Vaults saved before the fix can already hold half an emoji.
  for (const stored of [issuer, `${'x'.repeat(79)}\uD83D`]) {
    assert.match(toOtpAuthUri({ issuer: stored, name: 'a', secret: 'GEZDGNBVGY3TQOJQ' }), /^otpauth:\/\/totp\//);
  }
});

test('F21: oversized import files are refused before they are read', async () => {
  const { readTextImportFile } = await import('../src/backup/migration.js');
  let reads = 0;
  const file = (size) => ({ size, text: async () => { reads += 1; return 'x'; } });
  await assert.rejects(() => readTextImportFile(file(2 * 1024 * 1024 + 1)), /maximum allowed size/);
  assert.equal(reads, 0);
  assert.equal(await readTextImportFile(file(10)), 'x');
});

test('F21: QR decoding gives up after a time limit', async (t) => {
  const { decodeQrFromSource } = await import('../src/qrCore.js');
  const saved = ['document', 'jsQR', 'createImageBitmap'].map((k) => [k, Object.getOwnPropertyDescriptor(globalThis, k)]);
  const realNow = Date.now;
  t.after(() => {
    Date.now = realNow;
    for (const [k, d] of saved) {
      if (d) Object.defineProperty(globalThis, k, d);
      else delete globalThis[k];
    }
  });
  let now = 0;
  let calls = 0;
  Date.now = () => now;
  const ctx = new Proxy({}, {
    get: (_t, k) => (k === 'getImageData' ? () => ({ data: new Uint8ClampedArray(64) }) : () => {}),
    set: () => true,
  });
  globalThis.document = { createElement: () => ({ getContext: () => ctx }) };
  globalThis.createImageBitmap = async () => ({ width: 1000, height: 1000, close() {} });
  globalThis.jsQR = () => { calls += 1; now += 4000; return null; };
  await assert.rejects(() => decodeQrFromSource(new Blob([pngHeader(1000, 1000)]), { context: 'file' }), /No QR code found/);
  assert.equal(calls, 3);
});

function pngHeader(width, height) {
  const b = new Uint8Array(33);
  b.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52]);
  new DataView(b.buffer).setUint32(16, width);
  new DataView(b.buffer).setUint32(20, height);
  return b;
}

test('F-06: image size is read from the file header and huge images are refused before decoding', async (t) => {
  const { decodeQrFromSource, readImageDimensions } = await import('../src/qrCore.js');
  const saved = Object.getOwnPropertyDescriptor(globalThis, 'createImageBitmap');
  t.after(() => {
    if (saved) Object.defineProperty(globalThis, 'createImageBitmap', saved);
    else delete globalThis.createImageBitmap;
  });
  let decoded = 0;
  globalThis.createImageBitmap = async () => { decoded += 1; throw new Error('must not decode'); };

  for (const [w, h] of [[100_000, 100_000], [10_001, 10], [9_000, 9_000]]) {
    await assert.rejects(() => decodeQrFromSource(new Blob([pngHeader(w, h)]), { context: 'file' }), /Image too large/);
  }
  await assert.rejects(() => decodeQrFromSource(new Blob(['not an image']), { context: 'file' }), /Unsupported image/);
  await assert.rejects(() => decodeQrFromSource(new Blob([pngHeader(0, 50)]), { context: 'file' }), /zero dimensions/);
  assert.equal(decoded, 0, 'nothing was decoded');

  const bytes = (arr) => Uint8Array.from(arr);
  const le16 = (n) => [n & 0xff, n >> 8];
  const le32 = (n) => [n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >>> 24) & 0xff];
  const ascii = (str) => [...str].map((c) => c.charCodeAt(0));
  assert.deepEqual(readImageDimensions(pngHeader(640, 480)), { width: 640, height: 480 });
  assert.deepEqual(readImageDimensions(bytes([...ascii('GIF89a'), ...le16(320), ...le16(200), 0, 0])), { width: 320, height: 200 });
  assert.deepEqual(readImageDimensions(bytes([...ascii('BM'), ...new Array(12).fill(0), ...le32(40), ...le32(800), ...le32(-600), 0, 0])), { width: 800, height: 600 });
  const vp8x = [...ascii('RIFF'), 0, 0, 0, 0, ...ascii('WEBP'), ...ascii('VP8X'), 10, 0, 0, 0, 0, 0, 0, 0, 0x7f, 0x07, 0, 0x37, 0x04, 0, 0, 0];
  assert.deepEqual(readImageDimensions(bytes(vp8x)), { width: 1920, height: 1080 });
  // JPEG with an APP0 block before the frame header.
  const jpeg = [0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, ...new Array(14).fill(0), 0xff, 0xc0, 0x00, 0x11, 0x08, 0x02, 0x58, 0x03, 0x20, 0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0];
  assert.deepEqual(readImageDimensions(bytes(jpeg)), { width: 800, height: 600 });
  assert.equal(readImageDimensions(bytes([0xff, 0xd8, 0xff, 0xda, 0, 0, 0, 0, 0, 0, 0, 0])), null, 'no frame before scan data');
});

test('R4: a plaintext export of a full 1,000-account vault can be imported again', async () => {
  const lines = Array.from({ length: 1000 }, (_, i) => toOtpAuthUri({
    issuer: '漢'.repeat(80),
    name: `${i} ${'a'.repeat(110)}`,
    secret: 'GEZDGNBVGY3TQOJQ',
  }));
  const text = lines.join('\n');
  const { readTextImportFile } = await import('../src/backup/migration.js');
  const file = { size: new TextEncoder().encode(text).length, text: async () => text };
  assert.equal(parseTextFileImport(await readTextImportFile(file)).entries.length, 1000);
});

test('L2: periods must be whole seconds from 5 to 300, never rounded', () => {
  const uri = (period) => `otpauth://totp/Acme:alice?secret=JBSWY3DPEHPK3PXP&issuer=Acme&period=${period}`;
  for (const ok of ['5', '30', '60', '300', ' 45 ']) {
    const entry = parseOtpAuthUri(uri(ok));
    assert.equal(entry.supported, true, ok);
    assert.equal(entry.period, Number(ok), ok);
  }
  for (const bad of ['30.4', '29.6', '4', '301', '0x1E', '3e1', '-30', '', 'abc', '0030']) {
    const entry = parseOtpAuthUri(uri(bad));
    assert.equal(entry.supported, false, `otpauth period ${JSON.stringify(bad)} must be refused`);
    assert.match(entry.warning, /Unsupported period/);
  }

  assert.equal(parseTextFileImport('Acme,alice,JBSWY3DPEHPK3PXP,SHA1,6,60').entries[0].period, 60);
  assert.equal(parseTextFileImport('Acme,alice,JBSWY3DPEHPK3PXP').entries[0].period, 30);
  for (const bad of ['30.4', '0x1E', '301']) {
    assert.throws(
      () => parseTextFileImport(`Acme,alice,JBSWY3DPEHPK3PXP,SHA1,6,${bad}`),
      /Line 1: period must be a whole number from 5 to 300 seconds/,
      bad
    );
  }
});
