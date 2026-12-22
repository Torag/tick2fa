/**
 * Shared local pixel-level QR decoder backed by bundled lib/jsqr.js.
 * Contains zero URI parsing, migration protobuf, or backup/export logic.
 */

import { zeroBytes } from './crypto.js';

const MAX_IMAGE_FILE_BYTES = 15 * 1024 * 1024; // 15 MB
const MAX_DATA_URL_LENGTH = Math.ceil(MAX_IMAGE_FILE_BYTES * 1.4);
const MAX_IMAGE_DIM = 10_000;
// About 160 MB of pixels once decoded. Checked from the file header, before decoding.
const MAX_IMAGE_PIXELS = 40_000_000;
// JPEG size markers can follow large metadata blocks, so look this far into the file.
const MAX_HEADER_BYTES = 1024 * 1024;
const MAX_CANVAS_DIM = 2400;
// Stop trying more crops and filters after this long, so a hostile image cannot freeze the page.
const MAX_DECODE_MS = 10_000;

/**
 * Read width and height from a PNG, JPEG, GIF, WebP or BMP header without decoding pixels.
 * @param {Uint8Array} b
 * @returns {{ width: number, height: number } | null} null when the format is not recognized.
 */
export function readImageDimensions(b) {
  const u16be = (i) => (b[i] << 8) | b[i + 1];
  const u16le = (i) => b[i] | (b[i + 1] << 8);
  const u24le = (i) => b[i] | (b[i + 1] << 8) | (b[i + 2] << 16);
  const i32le = (i) => b[i] | (b[i + 1] << 8) | (b[i + 2] << 16) | (b[i + 3] << 24);
  const u32be = (i) => ((b[i] << 24) >>> 0) + ((b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]);
  const ascii = (i, n) => String.fromCharCode(...b.subarray(i, i + n));
  if (!(b instanceof Uint8Array) || b.length < 10) return null;

  // PNG: signature, then the IHDR chunk.
  if (b.length >= 24 && u32be(0) === 0x89504e47 && u32be(4) === 0x0d0a1a0a && ascii(12, 4) === 'IHDR') {
    return { width: u32be(16), height: u32be(20) };
  }
  // GIF: logical screen size.
  if (ascii(0, 6) === 'GIF87a' || ascii(0, 6) === 'GIF89a') {
    return { width: u16le(6), height: u16le(8) };
  }
  // BMP: size in the DIB header (old 12-byte headers use 16-bit fields; height may be negative).
  if (b.length >= 26 && ascii(0, 2) === 'BM') {
    const dibSize = i32le(14);
    if (dibSize === 12) return { width: u16le(18), height: u16le(20) };
    return { width: Math.abs(i32le(18)), height: Math.abs(i32le(22)) };
  }
  // WebP: lossy, lossless or extended.
  if (b.length >= 30 && ascii(0, 4) === 'RIFF' && ascii(8, 4) === 'WEBP') {
    const chunk = ascii(12, 4);
    if (chunk === 'VP8 ') return { width: u16le(26) & 0x3fff, height: u16le(28) & 0x3fff };
    if (chunk === 'VP8L' && b[20] === 0x2f) {
      return {
        width: 1 + (((b[22] & 0x3f) << 8) | b[21]),
        height: 1 + (((b[24] & 0x0f) << 10) | (b[23] << 2) | ((b[22] & 0xc0) >> 6)),
      };
    }
    if (chunk === 'VP8X') return { width: 1 + u24le(24), height: 1 + u24le(27) };
    return null;
  }
  // JPEG: walk the markers to the first start-of-frame.
  if (b[0] === 0xff && b[1] === 0xd8) {
    let i = 2;
    while (i + 9 < b.length) {
      if (b[i] !== 0xff) return null;
      const marker = b[i + 1];
      if (marker === 0xff) { i += 1; continue; }
      if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) { i += 2; continue; }
      if (marker === 0xd9 || marker === 0xda) return null;
      const isFrame = marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc;
      if (isFrame) return { width: u16be(i + 7), height: u16be(i + 5) };
      i += 2 + u16be(i + 2);
    }
    return null;
  }
  return null;
}

/**
 * Refuse an image file whose header declares a size too large to decode safely.
 * @param {Blob} blob
 */
async function checkImageHeader(blob) {
  const head = new Uint8Array(await blob.slice(0, MAX_HEADER_BYTES).arrayBuffer());
  const dims = readImageDimensions(head);
  zeroBytes(head);
  if (!dims) {
    throw new Error('Unsupported image. Use a PNG, JPG, GIF, WebP or BMP file.');
  }
  if (!dims.width || !dims.height) {
    throw new Error('Image has zero dimensions.');
  }
  if (Math.max(dims.width, dims.height) > MAX_IMAGE_DIM || dims.width * dims.height > MAX_IMAGE_PIXELS) {
    throw new Error(`Image too large: dimensions exceed maximum allowed size (${MAX_IMAGE_DIM}px, 40 megapixels).`);
  }
}

async function loadImage(source) {
  if (source instanceof Blob) {
    if (source.size > MAX_IMAGE_FILE_BYTES) {
      throw new Error('Image too large: file exceeds maximum allowed size (15 MB).');
    }
    await checkImageHeader(source);
    if (typeof createImageBitmap !== 'function') {
      throw new Error('Image bitmap decoding is unavailable.');
    }
    try {
      return await createImageBitmap(source);
    } catch {
      throw new Error('Failed to load image for QR scanning. Try a PNG or JPG screenshot.');
    }
  }
  if (typeof source !== 'string' || !source.startsWith('data:image/')) {
    throw new Error('Only local image files or image data URLs are allowed.');
  }
  if (source.length > MAX_DATA_URL_LENGTH) {
    throw new Error('Image too large: image data URL exceeds maximum allowed size.');
  }

  return await new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error('Failed to load image for QR scanning.'));
    img.src = source;
  });
}

function measureEdgeDensity(pixels, width, height) {
  if (!pixels || width < 4 || height < 4) return 0;
  const step = Math.max(1, Math.floor(Math.max(width, height) / 160));
  let transitions = 0;
  let samples = 0;
  let prevLuma = -1;
  for (let y = 0; y < height; y += step) {
    prevLuma = -1;
    const rowOff = y * width * 4;
    for (let x = 0; x < width; x += step) {
      const i = rowOff + x * 4;
      const luma = (pixels[i] * 299 + pixels[i + 1] * 587 + pixels[i + 2] * 114) / 1000;
      if (prevLuma >= 0) {
        samples += 1;
        if (Math.abs(luma - prevLuma) > 45) {
          transitions += 1;
        }
      }
      prevLuma = luma;
    }
  }
  return samples > 0 ? transitions / samples : 0;
}

function sharpenPixels(pixels, width, height, amount) {
  const src = new Uint8ClampedArray(pixels);
  try {
    const stride = width * 4;
    for (let y = 1; y < height - 1; y += 1) {
      const rowOff = y * stride;
      for (let x = 1; x < width - 1; x += 1) {
        const i = rowOff + x * 4;
        const c = (src[i] * 299 + src[i + 1] * 587 + src[i + 2] * 114) / 1000;
        const up = (src[i - stride] * 299 + src[i - stride + 1] * 587 + src[i - stride + 2] * 114) / 1000;
        const dn = (src[i + stride] * 299 + src[i + stride + 1] * 587 + src[i + stride + 2] * 114) / 1000;
        const lf = (src[i - 4] * 299 + src[i - 3] * 587 + src[i - 2] * 114) / 1000;
        const rt = (src[i + 4] * 299 + src[i + 5] * 587 + src[i + 6] * 114) / 1000;
        const v = Math.max(0, Math.min(255, Math.round(c + amount * (4 * c - up - dn - lf - rt))));
        pixels[i] = v;
        pixels[i + 1] = v;
        pixels[i + 2] = v;
        pixels[i + 3] = 255;
      }
    }
  } finally {
    src.fill(0);
  }
}

function enhanceContrast(pixels, thresholdFraction = 0.5) {
  let min = 255;
  let max = 0;
  for (let i = 0; i < pixels.length; i += 4) {
    const luma = (pixels[i] * 299 + pixels[i + 1] * 587 + pixels[i + 2] * 114) / 1000;
    if (luma < min) min = luma;
    if (luma > max) max = luma;
  }
  const range = max - min;
  if (range < 10) return;
  const threshold = min + range * thresholdFraction;
  for (let i = 0; i < pixels.length; i += 4) {
    const luma = (pixels[i] * 299 + pixels[i + 1] * 587 + pixels[i + 2] * 114) / 1000;
    const v = luma >= threshold ? 255 : 0;
    pixels[i] = v;
    pixels[i + 1] = v;
    pixels[i + 2] = v;
    pixels[i + 3] = 255;
  }
}

function enhanceContrastAdaptive(pixels, width, height) {
  const n = width * height;
  if (n < 16) return;
  const luma = new Uint8Array(n);
  for (let i = 0, p = 0; i < n; i += 1, p += 4) {
    luma[i] = Math.round((pixels[p] * 299 + pixels[p + 1] * 587 + pixels[p + 2] * 114) / 1000);
  }
  // Integral image for fast O(W*H) local mean thresholding (handles glare & shadows)
  const stride = width + 1;
  const integral = new Uint32Array(stride * (height + 1));
  for (let y = 0; y < height; y += 1) {
    let rowSum = 0;
    const rowOff = y * width;
    const intRow = (y + 1) * stride;
    const prevIntRow = y * stride;
    for (let x = 0; x < width; x += 1) {
      rowSum += luma[rowOff + x];
      integral[intRow + x + 1] = integral[prevIntRow + x + 1] + rowSum;
    }
  }
  const halfWin = Math.max(8, Math.round(Math.min(width, height) / 16));
  const bias = 10;
  for (let y = 0; y < height; y += 1) {
    const y0 = Math.max(0, y - halfWin);
    const y1 = Math.min(height, y + halfWin + 1);
    const row0 = y0 * stride;
    const row1 = y1 * stride;
    for (let x = 0; x < width; x += 1) {
      const x0 = Math.max(0, x - halfWin);
      const x1 = Math.min(width, x + halfWin + 1);
      const area = (x1 - x0) * (y1 - y0);
      const sum = integral[row1 + x1] - integral[row0 + x1] - integral[row1 + x0] + integral[row0 + x0];
      const idx = y * width + x;
      const v = luma[idx] < sum / area - bias ? 0 : 255;
      const p = idx * 4;
      pixels[p] = v;
      pixels[p + 1] = v;
      pixels[p + 2] = v;
      pixels[p + 3] = 255;
    }
  }
  luma.fill(0);
  integral.fill(0);
}

function tryDecodeRegion(img, region, scale, options = {}) {
  const {
    rotationDeg = 0,
    paddingPx = 0,
    borderColor = '#ffffff',
    smooth = true,
    highContrast = false,
    thresholdFraction = 0.5,
    sharpenAmount = 0,
    adaptiveContrast = false,
  } = typeof options === 'number' ? { rotationDeg: options } : options;

  if (typeof globalThis.jsQR !== 'function') {
    throw new Error('QR decoder library (jsQR) is not loaded.');
  }

  const rawW = Math.max(1, Math.round(region.sw * scale));
  const rawH = Math.max(1, Math.round(region.sh * scale));
  const capRatio = Math.min(1, MAX_CANVAS_DIM / Math.max(rawW + paddingPx * 2, rawH + paddingPx * 2));
  const drawW = Math.max(1, Math.round(rawW * capRatio));
  const drawH = Math.max(1, Math.round(rawH * capRatio));
  const pad = Math.max(0, Math.round(paddingPx * capRatio));
  const swapAxes = rotationDeg === 90 || rotationDeg === 270;
  const width = (swapAxes ? drawH : drawW) + pad * 2;
  const height = (swapAxes ? drawW : drawH) + pad * 2;

  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  if (!ctx) return { data: null, edgeDensity: 0 };

  ctx.fillStyle = borderColor;
  ctx.fillRect(0, 0, width, height);
  ctx.imageSmoothingEnabled = smooth;

  let imageData = null;
  try {
    ctx.save();
    ctx.translate(width / 2, height / 2);
    if (rotationDeg) {
      ctx.rotate((rotationDeg * Math.PI) / 180);
    }
    ctx.drawImage(img, region.sx, region.sy, region.sw, region.sh, -drawW / 2, -drawH / 2, drawW, drawH);
    ctx.restore();

    imageData = ctx.getImageData(0, 0, width, height);
    const edgeDensity = options.measureEdges ? measureEdgeDensity(imageData.data, width, height) : 0;
    if (sharpenAmount > 0) {
      sharpenPixels(imageData.data, width, height, sharpenAmount);
    }
    if (adaptiveContrast) {
      enhanceContrastAdaptive(imageData.data, width, height);
    } else if (highContrast) {
      enhanceContrast(imageData.data, thresholdFraction);
    }
    const code = globalThis.jsQR(imageData.data, width, height, {
      inversionAttempts: 'attemptBoth',
    });
    return {
      data: code && code.data ? code.data.trim() : null,
      edgeDensity,
    };
  } finally {
    if (imageData && imageData.data) {
      if (imageData.data instanceof Uint8ClampedArray) {
        imageData.data.fill(0);
      } else {
        zeroBytes(imageData.data);
      }
    }
    ctx.clearRect(0, 0, width, height);
    canvas.width = 0;
    canvas.height = 0;
  }
}

/**
 * Decode a QR code string from a local Blob, File, or data:image/ URL.
 * @param {Blob | string} source
 * @param {{ context?: 'file' | 'tab' | 'selection' }} [options] 'selection' is an area the user selected on the tab.
 * @returns {Promise<string>}
 */
export async function decodeQrFromSource(source, { context = 'tab' } = {}) {
  const img = await loadImage(source);
  const w = img.naturalWidth ?? img.width ?? 0;
  const h = img.naturalHeight ?? img.height ?? 0;
  const maxDim = Math.max(w, h);
  try {
    if (maxDim === 0) {
      throw new Error('Image has zero dimensions.');
    }
    if (maxDim > MAX_IMAGE_DIM) {
      throw new Error(`Image too large: dimensions exceed maximum allowed size (${MAX_IMAGE_DIM}px).`);
    }

    const full = { sx: 0, sy: 0, sw: w, sh: h };
    const attempts = [{ region: full, scale: 1, options: { measureEdges: true } }];

    if (maxDim > 2400) {
      attempts.push(
        { region: full, scale: 1800 / maxDim, options: {} },
        { region: full, scale: 1200 / maxDim, options: {} },
        { region: full, scale: 800 / maxDim, options: {} }
      );
    } else if (maxDim > 1400) {
      attempts.push(
        { region: full, scale: 1200 / maxDim, options: {} },
        { region: full, scale: 800 / maxDim, options: {} },
        { region: full, scale: 1600 / maxDim, options: {} }
      );
    } else if (maxDim < 400) {
      attempts.push(
        { region: full, scale: 2, options: { smooth: false, paddingPx: 24 } },
        { region: full, scale: 3, options: { smooth: false, paddingPx: 24 } },
        { region: full, scale: 2.5, options: { smooth: true, paddingPx: 24 } },
        { region: full, scale: 2, options: { smooth: true } },
        { region: full, scale: 2.5, options: { smooth: true, paddingPx: 24, highContrast: true, thresholdFraction: 0.5 } },
        { region: full, scale: 2.5, options: { smooth: true, paddingPx: 24, highContrast: true, thresholdFraction: 0.4 } },
        { region: full, scale: 1.5, options: { smooth: true, paddingPx: 24, highContrast: true, thresholdFraction: 0.4 } },
        { region: full, scale: 3, options: { smooth: true, paddingPx: 24, sharpenAmount: 0.8, highContrast: true, thresholdFraction: 0.4 } }
      );
    } else {
      attempts.push(
        { region: full, scale: 0.65, options: {} },
        { region: full, scale: 1.5, options: {} },
        { region: full, scale: 0.5, options: {} }
      );
      if (maxDim < 900) {
        attempts.push(
          { region: full, scale: 2.5, options: { smooth: true, paddingPx: 24 } },
          { region: full, scale: 2.5, options: { smooth: true, paddingPx: 24, highContrast: true, thresholdFraction: 0.5 } },
          { region: full, scale: 2.5, options: { smooth: true, paddingPx: 24, highContrast: true, thresholdFraction: 0.4 } },
          { region: full, scale: 2.5, options: { smooth: true, paddingPx: 24, sharpenAmount: 0.8, highContrast: true, thresholdFraction: 0.4 } }
        );
      }
    }

    // Quiet-zone padding for tightly cropped QR codes (normal white & inverted black borders)
    const padScale = maxDim > 1400 ? 1200 / maxDim : 1;
    const padPx = 32;
    attempts.push(
      { region: full, scale: padScale, options: { paddingPx: padPx, borderColor: '#ffffff' } },
      { region: full, scale: padScale, options: { paddingPx: padPx, borderColor: '#000000' } }
    );

    // Full-width square bands for tall portrait phone screenshots (keeps all 3 finder patterns intact)
    if (h > w * 1.25 && w >= 300) {
      const bandScale = w > 1400 ? 1200 / w : 1;
      const ys = [
        Math.round((h - w) * 0.25),
        Math.round((h - w) * 0.5),
        Math.round((h - w) * 0.72),
      ];
      for (const sy of ys) {
        const clampedY = Math.max(0, Math.min(h - w, sy));
        attempts.push({
          region: { sx: 0, sy: clampedY, sw: w, sh: w },
          scale: bandScale,
          options: { paddingPx: 24, measureEdges: true },
        });
      }
    } else if (w > h * 1.25 && h >= 300) {
      const bandScale = h > 1400 ? 1200 / h : 1;
      attempts.push({
        region: { sx: Math.round((w - h) / 2), sy: 0, sw: h, sh: h },
        scale: bandScale,
        options: { paddingPx: 24, measureEdges: true },
      });
    }

    if (w >= 500 && h >= 400) {
      const cw = Math.round(w * 0.55);
      const ch = Math.round(h * 0.65);
      const cx = Math.round((w - cw) / 2);
      const cy = Math.round((h - ch) / 2);
      const center = { sx: cx, sy: cy, sw: cw, sh: ch };
      attempts.push(
        { region: center, scale: 1, options: {} },
        { region: center, scale: 2.5, options: { smooth: false, paddingPx: 20 } },
        { region: center, scale: 1.8, options: { smooth: true } }
      );

      // Tighter center crop for small dense QR codes on wide desktop tabs
      const tcw = Math.round(w * 0.28);
      const tch = Math.round(h * 0.42);
      const tightCenter = {
        sx: Math.round((w - tcw) / 2),
        sy: Math.round((h - tch) / 2),
        sw: tcw,
        sh: tch,
      };
      attempts.push(
        { region: tightCenter, scale: 3, options: { smooth: false, paddingPx: 24, measureEdges: true } }
      );

      const qw = Math.round(w * 0.58);
      const qh = Math.round(h * 0.58);
      const rx = w - qw;
      const by = h - qh;
      for (const region of [
        { sx: 0, sy: 0, sw: qw, sh: qh },
        { sx: rx, sy: 0, sw: qw, sh: qh },
        { sx: 0, sy: by, sw: qw, sh: qh },
        { sx: rx, sy: by, sw: qw, sh: qh },
      ]) {
        attempts.push({ region, scale: 1.4, options: {} });
      }
    }

    const rotScale = maxDim > 1200 ? 1200 / maxDim : 1;
    for (const rotationDeg of [90, 180, 270]) {
      attempts.push({ region: full, scale: rotScale, options: { rotationDeg } });
    }

    // High-contrast & adaptive local-threshold fallbacks for dim/uneven-lighting photos
    const hcScale = maxDim > 1200 ? 1200 / maxDim : 1;
    attempts.push(
      { region: full, scale: hcScale, options: { paddingPx: 24, highContrast: true } },
      { region: full, scale: hcScale, options: { paddingPx: 24, adaptiveContrast: true } }
    );
    if (h > w * 1.25 && w >= 300) {
      const bandScale = w > 1200 ? 1200 / w : 1;
      attempts.push({
        region: { sx: 0, sy: Math.round((h - w) * 0.45), sw: w, sh: w },
        scale: bandScale,
        options: { paddingPx: 24, adaptiveContrast: true },
      });
    }
    if (w >= 500 && h >= 400) {
      const cw = Math.round(w * 0.55);
      const ch = Math.round(h * 0.65);
      attempts.push({
        region: { sx: Math.round((w - cw) / 2), sy: Math.round((h - ch) / 2), sw: cw, sh: ch },
        scale: 1.5,
        options: { highContrast: true },
      });
    }

    let maxEdgeDensity = 0;
    const startedAt = Date.now();
    for (const { region, scale, options } of attempts) {
      if (Date.now() - startedAt > MAX_DECODE_MS) break;
      const { data, edgeDensity } = tryDecodeRegion(img, region, scale, options);
      if (edgeDensity > maxEdgeDensity) maxEdgeDensity = edgeDensity;
      if (data) {
        return data;
      }
    }

    if (context === 'file') {
      if (maxEdgeDensity >= 0.22) {
        throw new Error(
          'No QR code found — QR too dense, export fewer accounts per QR code (or try a sharper, closer image).'
        );
      }
      throw new Error(
        'No QR code found in this image. Make sure the QR code is clear, uncropped, and well-lit.'
      );
    }

    if (context === 'selection') {
      throw new Error(
        'No QR code found in the selected area. Drag the box around the whole QR code, including its white border, or zoom in on the page.'
      );
    }

    if (maxEdgeDensity >= 0.22) {
      throw new Error(
        'No QR code found on this tab — QR too dense, export fewer accounts or zoom in closely on the QR code.'
      );
    }
    throw new Error('No QR code found on this tab. Zoom in on the QR code or use Backup & Restore for image files.');
  } finally {
    if (typeof img?.close === 'function') {
      img.close();
    }
  }
}
