import test from 'node:test';
import assert from 'node:assert/strict';

import {
  MIN_SELECTION_PX,
  SELECTION_MARGIN_PX,
  clientToImagePoint,
  cropRect,
  normalizeSelection,
} from '../src/snipSelection.js';

test('Select QR Area: pointer positions map to image pixels at any display size', () => {
  // A 1920x1080 screenshot shown 640x360 CSS pixels wide, 20px from the popup's left and 100px from its top.
  const box = { left: 20, top: 100, width: 640, height: 360 };
  assert.deepEqual(clientToImagePoint(20, 100, box, 1920, 1080), { x: 0, y: 0 });
  assert.deepEqual(clientToImagePoint(340, 280, box, 1920, 1080), { x: 960, y: 540 });
  assert.deepEqual(clientToImagePoint(660, 460, box, 1920, 1080), { x: 1920, y: 1080 });

  // A drag that leaves the canvas stays on the image edge.
  assert.deepEqual(clientToImagePoint(-50, 900, box, 1920, 1080), { x: 0, y: 1080 });

  // Same point with the popup zoomed to 125%: the box is larger, the image point is the same.
  const zoomed = { left: 25, top: 125, width: 800, height: 450 };
  assert.deepEqual(clientToImagePoint(425, 350, zoomed, 1920, 1080), { x: 960, y: 540 });

  // No size yet: nothing to map.
  assert.equal(clientToImagePoint(10, 10, { left: 0, top: 0, width: 0, height: 0 }, 1920, 1080), null);
  assert.equal(clientToImagePoint(10, 10, box, 0, 1080), null);
});

test('Select QR Area: a box can be dragged in any direction', () => {
  const expected = { x: 100, y: 50, width: 200, height: 150 };
  assert.deepEqual(normalizeSelection({ x: 100, y: 50 }, { x: 300, y: 200 }), expected);
  assert.deepEqual(normalizeSelection({ x: 300, y: 200 }, { x: 100, y: 50 }), expected);
  assert.deepEqual(normalizeSelection({ x: 300, y: 50 }, { x: 100, y: 200 }), expected);
  assert.deepEqual(normalizeSelection({ x: 100, y: 200 }, { x: 300, y: 50 }), expected);
});

test('Select QR Area: the crop keeps a margin, stays inside the image and ignores clicks', () => {
  const m = SELECTION_MARGIN_PX;
  assert.deepEqual(
    cropRect({ x: 100.4, y: 200.6, width: 150, height: 150 }, 1920, 1080),
    { sx: Math.floor(100.4 - m), sy: Math.floor(200.6 - m), sw: Math.ceil(250.4 + m) - Math.floor(100.4 - m), sh: Math.ceil(350.6 + m) - Math.floor(200.6 - m) }
  );

  // Near the corners the margin is cut at the image edge.
  assert.deepEqual(cropRect({ x: 5, y: 5, width: 100, height: 100 }, 1920, 1080), { sx: 0, sy: 0, sw: 105 + m, sh: 105 + m });
  assert.deepEqual(
    cropRect({ x: 1850, y: 1000, width: 70, height: 80 }, 1920, 1080),
    { sx: 1850 - m, sy: 1000 - m, sw: 70 + m, sh: 80 + m }
  );

  // A click or a thin drag is not a selection.
  assert.equal(cropRect({ x: 10, y: 10, width: 0, height: 0 }, 1920, 1080), null);
  assert.equal(cropRect({ x: 10, y: 10, width: MIN_SELECTION_PX - 1, height: 300 }, 1920, 1080), null);
  assert.equal(cropRect({ x: 10, y: 10, width: 300, height: MIN_SELECTION_PX - 1 }, 1920, 1080), null);
  assert.notEqual(cropRect({ x: 10, y: 10, width: MIN_SELECTION_PX, height: MIN_SELECTION_PX }, 1920, 1080), null);

  // Nothing selected, or no image.
  assert.equal(cropRect(null, 1920, 1080), null);
  assert.equal(cropRect({ x: 0, y: 0, width: 100, height: 100 }, 0, 0), null);
});
