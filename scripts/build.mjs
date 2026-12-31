import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { generateSbom } from './sbom.mjs';

const RUNTIME_PATHS = [
  'LICENSE',
  'THIRD_PARTY_NOTICES.md',
  'manifest.json',
  'backup.html',
  'icons/icon16.png',
  'icons/icon32.png',
  'icons/icon48.png',
  'icons/icon128.png',
  'lib/jsqr.js',
  'lib/jsqr.LICENSE.txt',
  'src',
];

function collectRuntimeFiles(relPath, out = []) {
  const stat = fs.statSync(relPath);
  if (stat.isDirectory()) {
    const entries = fs.readdirSync(relPath).sort();
    for (const entry of entries) {
      collectRuntimeFiles(path.posix.join(relPath.replace(/\\/g, '/'), entry), out);
    }
  } else {
    out.push(relPath.replace(/\\/g, '/'));
  }
  return out;
}

// IEEE 802.3 CRC-32 table
const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i += 1) {
  let c = i;
  for (let k = 0; k < 8; k += 1) {
    c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  CRC_TABLE[i] = c >>> 0;
}

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc = CRC_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Deterministic ZIP writer (sorted entries, fixed 1980-01-01 00:00:00 DOS time,
 * fixed permissions) so two builds from the same source produce identical bytes.
 */
function createDeterministicZip(entries) {
  const FIXED_DOS_TIME = 0x0000;
  const FIXED_DOS_DATE = 0x0021; // 1980-01-01
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const { name, data } of entries) {
    const nameBuf = Buffer.from(name, 'utf8');
    const uncompressedCrc = crc32(data);
    const compressed = zlib.deflateRawSync(data, { level: 9 });
    const useDeflate = compressed.length < data.length;
    const payload = useDeflate ? compressed : data;
    const method = useDeflate ? 8 : 0;

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4); // version needed
    localHeader.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    localHeader.writeUInt16LE(method, 8);
    localHeader.writeUInt16LE(FIXED_DOS_TIME, 10);
    localHeader.writeUInt16LE(FIXED_DOS_DATE, 12);
    localHeader.writeUInt32LE(uncompressedCrc, 14);
    localHeader.writeUInt32LE(payload.length, 18);
    localHeader.writeUInt32LE(data.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);

    localParts.push(localHeader, nameBuf, payload);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE((3 << 8) | 20, 4); // UNIX + 2.0
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0x0800, 8);
    centralHeader.writeUInt16LE(method, 10);
    centralHeader.writeUInt16LE(FIXED_DOS_TIME, 12);
    centralHeader.writeUInt16LE(FIXED_DOS_DATE, 14);
    centralHeader.writeUInt32LE(uncompressedCrc, 16);
    centralHeader.writeUInt32LE(payload.length, 20);
    centralHeader.writeUInt32LE(data.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE((0o100644 << 16) >>> 0, 38);
    centralHeader.writeUInt32LE(offset, 42);

    centralParts.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + payload.length;
  }

  const centralDirBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDirBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralDirBuf, eocd]);
}

const pkg = JSON.parse(fs.readFileSync('package.json', 'utf8'));
const manifest = JSON.parse(fs.readFileSync('manifest.json', 'utf8'));
if (pkg.version !== manifest.version) {
  throw new Error(`Version mismatch: package.json (${pkg.version}) != manifest.json (${manifest.version})`);
}

const distDir = path.resolve('dist');
const unpackedDir = path.join(distDir, 'unpacked');
fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(unpackedDir, { recursive: true });

const allRelFiles = RUNTIME_PATHS.flatMap((p) => collectRuntimeFiles(p)).sort();
const entries = [];
const checksumLines = [];

for (const rel of allRelFiles) {
  const data = fs.readFileSync(rel);
  const dest = path.join(unpackedDir, rel);
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(dest, data);

  entries.push({ name: rel, data });
  const hash = crypto.createHash('sha256').update(data).digest('hex');
  checksumLines.push(`${hash}  unpacked/${rel}`);
}

const zipFilename = `${pkg.name}-${pkg.version}.zip`;
const zipPath = path.join(distDir, zipFilename);
const zipBytes = createDeterministicZip(entries);
fs.writeFileSync(zipPath, zipBytes);

const zipSha256 = crypto.createHash('sha256').update(zipBytes).digest('hex');
checksumLines.unshift(`${zipSha256}  ${zipFilename}`);
fs.writeFileSync(path.join(distDir, 'SHA256SUMS.txt'), checksumLines.join('\n') + '\n', 'utf8');

generateSbom(path.join(distDir, 'sbom.cdx.json'));

console.info(`Built dist/${zipFilename} (${entries.length} files, ${zipBytes.length} bytes, SHA256=${zipSha256})`);
