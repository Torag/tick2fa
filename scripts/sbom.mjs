import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { JSQR_SHA256 } from './pins.mjs';

export function generateSbom(outPath = 'dist/sbom.cdx.json') {
  const pkg = JSON.parse(fs.readFileSync('package.json', 'utf8'));
  const jsqrBytes = fs.readFileSync('lib/jsqr.js');
  const jsqrSha256 = crypto.createHash('sha256').update(jsqrBytes).digest('hex');
  if (jsqrSha256 !== JSQR_SHA256) {
    throw new Error('lib/jsqr.js does not match the pinned release hash.');
  }

  const sbom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    metadata: {
      component: {
        type: 'application',
        name: pkg.name,
        version: pkg.version,
        licenses: [{ license: { id: 'MIT' } }],
      },
    },
    components: [
      {
        type: 'library',
        name: 'jsqr',
        version: '1.4.0',
        description: 'Pure JavaScript QR code reading library bundled locally at lib/jsqr.js',
        licenses: [{ license: { id: 'Apache-2.0' } }],
        hashes: [{ alg: 'SHA-256', content: jsqrSha256 }],
      },
    ],
  };

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify(sbom, null, 2) + '\n', 'utf8');
  return sbom;
}

if (import.meta.url === `file://${process.argv[1].replace(/\\/g, '/')}` || process.argv[1]?.endsWith('sbom.mjs')) {
  const outPath = process.argv[2] || 'dist/sbom.cdx.json';
  const sbom = generateSbom(outPath);
  console.info(`Generated CycloneDX 1.5 SBOM at ${outPath} (${sbom.components.length} runtime component).`);
}
