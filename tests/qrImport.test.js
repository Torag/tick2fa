import test from 'node:test';
import assert from 'node:assert/strict';

import { installBackupPageGlobals } from './helpers/backupTestEnv.mjs';
import {
  MAX_MIGRATION_BYTES,
  MAX_MIGRATION_ENTRIES,
  MAX_MIGRATION_URI_LENGTH,
  encodeMigrationUri,
  parseMigrationUri,
  splitImportUriLines,
} from '../src/backup/migration.js';
import { decodeQrFromImage } from '../src/backup/qr.js';
import { decodeQrFromSource } from '../src/qrCore.js';

// A PNG header declaring the given size. Pixels come from the mocked decoder.
function pngBlob(width, height) {
  const b = new Uint8Array(33);
  b.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52]);
  new DataView(b.buffer).setUint32(16, width);
  new DataView(b.buffer).setUint32(20, height);
  return new Blob([b], { type: 'image/png' });
}

function createMockQrDom({ width, height, fillPattern = 'blank', matchAttempt }) {
  const attempts = [];
  let closed = false;
  let lastPixels = null;

  const prevDoc = globalThis.document;
  const prevJsQR = globalThis.jsQR;
  const prevCreateImageBitmap = globalThis.createImageBitmap;
  const prevImage = globalThis.Image;

  globalThis.createImageBitmap = async () => ({
    width,
    height,
    close() {
      closed = true;
    },
  });

  globalThis.Image = class MockImage {
    constructor() {
      this.naturalWidth = width;
      this.naturalHeight = height;
      this.width = width;
      this.height = height;
      this.onload = null;
      this.onerror = null;
    }
    set src(_v) {
      queueMicrotask(() => this.onload?.());
    }
  };

  globalThis.document = {
    createElement(tag) {
      assert.equal(tag, 'canvas');
      let cw = 0;
      let ch = 0;
      const ctx = {
        fillStyle: '#000000',
        imageSmoothingEnabled: true,
        save() {},
        restore() {},
        translate() {},
        rotate() {},
        fillRect() {},
        clearRect() {},
        drawImage(_img, sx, sy, sw, sh, dx, dy, dw, dh) {
          this._lastDraw = { sx, sy, sw, sh, dx, dy, dw, dh, fillStyle: this.fillStyle, smooth: this.imageSmoothingEnabled };
        },
        getImageData(_x, _y, gw, gh) {
          const data = new Uint8ClampedArray(gw * gh * 4);
          if (fillPattern === 'dense') {
            for (let y = 0; y < gh; y += 1) {
              for (let x = 0; x < gw; x += 1) {
                const v = ((x + y) % 2 === 0) ? 0 : 255;
                const i = (y * gw + x) * 4;
                data[i] = v;
                data[i + 1] = v;
                data[i + 2] = v;
                data[i + 3] = 255;
              }
            }
          } else {
            data.fill(255);
          }
          lastPixels = data;
          return { data, width: gw, height: gh };
        },
      };
      return {
        get width() { return cw; },
        set width(v) { cw = v; },
        get height() { return ch; },
        set height(v) { ch = v; },
        getContext() { return ctx; },
        _ctx: ctx,
      };
    },
  };

  globalThis.jsQR = (data, w, h, opts) => {
    const rec = { width: w, height: h, inversionAttempts: opts?.inversionAttempts };
    attempts.push(rec);
    if (matchAttempt && matchAttempt(rec, attempts.length)) {
      return { data: 'otpauth-migration://offline?data=CiYKBTEyMzQ1EhFhbGljZUBleGFtcGxlLmNvbRoEQWNtZSABKAEwAhABGAEgAChN' };
    }
    return null;
  };

  return {
    attempts,
    wasClosed: () => closed,
    lastPixelsZeroed: () => !lastPixels || lastPixels.every((b) => b === 0),
    restore() {
      if (prevDoc === undefined) delete globalThis.document; else globalThis.document = prevDoc;
      if (prevJsQR === undefined) delete globalThis.jsQR; else globalThis.jsQR = prevJsQR;
      if (prevCreateImageBitmap === undefined) delete globalThis.createImageBitmap; else globalThis.createImageBitmap = prevCreateImageBitmap;
      if (prevImage === undefined) delete globalThis.Image; else globalThis.Image = prevImage;
    },
  };
}

test('Migration URI quirks: trailing slash, base64url unpadded, URL-encoding, fragment, case-insensitive key, and wrapped paste', () => {
  const cleanup = installBackupPageGlobals();
  try {
    const acmeStd = 'otpauth-migration://offline?data=CiYKBTEyMzQ1EhFhbGljZUBleGFtcGxlLmNvbRoEQWNtZSABKAEwAhABGAEgAChN';
    const withSlash = acmeStd.replace('offline?data=', 'offline/?data=');
    const withFrag = `${acmeStd}#ignored-fragment`;
    const withUpperKey = acmeStd.replace('?data=', '?Data=');

    for (const variant of [acmeStd, withSlash, withFrag, withUpperKey]) {
      const parsed = parseMigrationUri(variant);
      assert.equal(parsed.entries.length, 1);
      assert.equal(parsed.entries[0].issuer, 'Acme');
      assert.equal(parsed.entries[0].name, 'alice@example.com');
    }

    // base64url unpadded with - and _ equivalents
    const stdWithPlusSlash = encodeMigrationUri({
      version: 1,
      batchSize: 1,
      batchIndex: 0,
      batchId: 5,
      entries: [
        {
          secretBytes: new Uint8Array([0xfb, 0xff, 0xfe, 0x3e, 0x3f, 0xfb, 0xef, 0xbe, 0xff, 0xfe]),
          name: 'plus@example.com',
          issuer: 'Acme+',
          algorithm: 1,
          digits: 1,
          type: 2,
        },
      ],
    });
    const rawB64 = decodeURIComponent(stdWithPlusSlash.split('data=')[1]);
    const b64url = rawB64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const parsedUrlSafe = parseMigrationUri(`otpauth-migration://offline?data=${b64url}`);
    assert.equal(parsedUrlSafe.entries[0].issuer, 'Acme+');
    assert.equal(parsedUrlSafe.entries[0].name, 'plus@example.com');

    // Space decoded as '+' in non-encoded query string
    const rawPlusAsSpace = rawB64.replace(/\+/g, ' ');
    const parsedSpace = parseMigrationUri(`otpauth-migration://offline?data=${rawPlusAsSpace}`);
    assert.equal(parsedSpace.entries[0].issuer, 'Acme+');

    // Wrapped paste joins continuation lines onto preceding otpauth-migration:// URI
    const joined = splitImportUriLines(
      'otpauth-migration://offline?data=CiYKBTEyMzQ1\nEhFhbGljZUBleGFtcGxlLmNvbRoEQWNtZSABKAEwAhABGAEgAChN\notpauth://totp/GitHub:octo?secret=JBSWY3DPEHPK3PXP&issuer=GitHub'
    );
    assert.equal(joined.length, 2);
    assert.equal(parseMigrationUri(joined[0]).entries[0].issuer, 'Acme');
    assert.match(joined[1], /^otpauth:\/\/totp\//);
  } finally {
    cleanup();
  }
});

test('Migration URI error taxonomy: non-GA export, incomplete link, and size/entry limits', () => {
  const cleanup = installBackupPageGlobals();
  try {
    assert.throws(
      () => parseMigrationUri('https://example.com/qr'),
      /not a Google Authenticator export/i
    );
    assert.throws(
      () => parseMigrationUri('otpauth-migration://offline?data='),
      /Link is incomplete/i
    );
    assert.throws(
      () => parseMigrationUri('otpauth-migration://offline?data=%E0%A4%A'),
      /Link is incomplete/i
    );
    assert.throws(
      () => parseMigrationUri('otpauth-migration://offline?data=!!!not-base64!!!'),
      /Link is incomplete/i
    );
    assert.throws(
      () => parseMigrationUri('otpauth-migration://offline?data=CiYKBTEyMzQ1EhFhbGlj'),
      /Link is incomplete/i
    );
    assert.throws(
      () => parseMigrationUri(`otpauth-migration://offline?data=${'A'.repeat(MAX_MIGRATION_URI_LENGTH + 1)}`),
      /maximum allowed length/i
    );
    assert.throws(
      () => parseMigrationUri(`otpauth-migration://offline?data=${'A'.repeat(Math.ceil(MAX_MIGRATION_BYTES * 1.4))}`),
      /maximum allowed size/i
    );

    const tooMany = Array.from({ length: MAX_MIGRATION_ENTRIES + 1 }, (_, i) => ({
      secretBytes: new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]),
      name: `u${i}@example.com`,
      issuer: 'Acme',
      algorithm: 1,
      digits: 1,
      type: 2,
    }));
    assert.throws(() => parseMigrationUri(encodeMigrationUri({ entries: tooMany })), /exceeds 100 entries/i);
  } finally {
    cleanup();
  }
});

test('decodeQrFromSource / decodeQrFromImage: multi-scale, huge downscale, inverted, quiet-zone, zero-wipe, and error messages', async () => {
  const cleanup = installBackupPageGlobals();
  try {
    // 1. 15 MB file limit -> "Image too large"
    await assert.rejects(
      () => decodeQrFromImage(new Blob([new Uint8Array(15 * 1024 * 1024 + 1)], { type: 'image/png' })),
      /Image too large.*15 MB/i
    );

    // 2. blob: URL rejected (CSP does not allow blob: in img-src)
    await assert.rejects(
      () => decodeQrFromSource('blob:chrome-extension://abc/123'),
      /Only local image files/i
    );

    // 3. 10,001 px dimension limit -> "Image too large"
    const domOver = createMockQrDom({ width: 10_001, height: 800 });
    try {
      await assert.rejects(
        () => decodeQrFromImage(pngBlob(10_001, 800)),
        /Image too large.*10000px/i
      );
      // Refused from the file header, so no bitmap was ever decoded.
      assert.equal(domOver.wasClosed(), false);
    } finally {
      domOver.restore();
    }

    // 4. 300px small image: tries upscaled nearest-neighbor + quiet-zone padding + attemptBoth
    const dom300 = createMockQrDom({
      width: 300,
      height: 300,
      matchAttempt: (rec) => rec.width >= 600,
    });
    try {
      const qr = await decodeQrFromImage(pngBlob(800, 800));
      assert.match(qr, /^otpauth-migration:\/\//);
      assert.ok(dom300.attempts.every((a) => a.inversionAttempts === 'attemptBoth'));
      assert.equal(dom300.lastPixelsZeroed(), true);
      assert.equal(dom300.wasClosed(), true);
    } finally {
      dom300.restore();
    }

    // 5. 4000px huge photo: downscales <= 2400 and succeeds on downscaled pass
    const dom4000 = createMockQrDom({
      width: 4000,
      height: 3000,
      matchAttempt: (rec) => rec.width === 1200,
    });
    try {
      const qr = await decodeQrFromImage(pngBlob(4000, 3000));
      assert.match(qr, /^otpauth-migration:\/\//);
      assert.ok(dom4000.attempts.every((a) => a.width <= 2400 && a.height <= 2400));
      assert.equal(dom4000.wasClosed(), true);
    } finally {
      dom4000.restore();
    }

    // 6. Blank image -> "No QR code found in this image" (file) vs "No QR code found on this tab" (tab)
    const domBlank = createMockQrDom({ width: 800, height: 800, fillPattern: 'blank' });
    try {
      await assert.rejects(
        () => decodeQrFromImage(pngBlob(800, 800)),
        /No QR code found in this image/i
      );
      await assert.rejects(
        () => decodeQrFromSource('data:image/png;base64,AA==', { context: 'tab' }),
        /No QR code found on this tab/i
      );
    } finally {
      domBlank.restore();
    }

    // 7. Dense pattern failing decode -> "QR too dense, export fewer accounts"
    const domDense = createMockQrDom({ width: 800, height: 800, fillPattern: 'dense' });
    try {
      await assert.rejects(
        () => decodeQrFromImage(pngBlob(800, 800)),
        /QR too dense, export fewer accounts/i
      );
      await assert.rejects(
        () => decodeQrFromSource('data:image/png;base64,AA==', { context: 'tab' }),
        /QR too dense, export fewer accounts/i
      );
      assert.equal(domDense.lastPixelsZeroed(), true);
    } finally {
      domDense.restore();
    }

    // 8. Portrait phone screenshot (1080x2400): tries full-width square band (1080+padding) so QR edges aren't cropped
    const domPortrait = createMockQrDom({
      width: 1080,
      height: 2400,
      matchAttempt: (rec) => rec.width === 1128 && rec.height === 1128,
    });
    try {
      const qr = await decodeQrFromImage(pngBlob(800, 800));
      assert.match(qr, /^otpauth-migration:\/\//);
      assert.equal(domPortrait.wasClosed(), true);
    } finally {
      domPortrait.restore();
    }

    // 9. File upload failure NEVER shows tab-only wording ("on this tab" / "use Backup & Restore")
    const domFileErr = createMockQrDom({ width: 1080, height: 2400, fillPattern: 'blank' });
    try {
      await assert.rejects(
        () => decodeQrFromImage(pngBlob(800, 800)),
        (err) => {
          assert.match(err.message, /No QR code found in this image/i);
          assert.equal(/on this tab|Backup & Restore/i.test(err.message), false);
          return true;
        }
      );
    } finally {
      domFileErr.restore();
    }

    // 10. Small dense anti-aliased QR (366x350): exercises smooth 2.5x/3x padded threshold & sharpen passes
    const domSmallDense = createMockQrDom({
      width: 366,
      height: 350,
      matchAttempt: (rec) => rec.width === Math.round(366 * 2.5) + 48 && rec.height === Math.round(350 * 2.5) + 48,
    });
    try {
      const qr = await decodeQrFromImage(pngBlob(800, 800));
      assert.match(qr, /^otpauth-migration:\/\//);
      assert.equal(domSmallDense.lastPixelsZeroed(), true);
      assert.equal(domSmallDense.wasClosed(), true);
    } finally {
      domSmallDense.restore();
    }
  } finally {
    cleanup();
  }
});
