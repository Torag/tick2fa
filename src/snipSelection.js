/**
 * Geometry for "Select QR Area": the user drags a box over a screenshot of the visible tab.
 *
 * Points and boxes are in image pixels. The canvas that shows the screenshot keeps the
 * image's natural size as its drawing size and is only scaled by CSS, so one mapping from
 * the pointer position covers HiDPI screens, the UI scale setting and popup resizing.
 */

/** Boxes smaller than this (in image pixels) are treated as a stray click, not a selection. */
export const MIN_SELECTION_PX = 24;

/** Extra image pixels kept around the box so the QR code's white border is not cut off. */
export const SELECTION_MARGIN_PX = 16;

function clamp(value, min, max) {
  return Math.min(max, Math.max(min, value));
}

/**
 * Convert a pointer position to a point on the image.
 * @param {number} clientX
 * @param {number} clientY
 * @param {{ left: number, top: number, width: number, height: number }} box The canvas's getBoundingClientRect().
 * @param {number} imageWidth
 * @param {number} imageHeight
 * @returns {{ x: number, y: number } | null} null when the canvas has no size yet.
 */
export function clientToImagePoint(clientX, clientY, box, imageWidth, imageHeight) {
  if (!box || !(box.width > 0) || !(box.height > 0) || !(imageWidth > 0) || !(imageHeight > 0)) {
    return null;
  }
  const x = ((clientX - box.left) * imageWidth) / box.width;
  const y = ((clientY - box.top) * imageHeight) / box.height;
  if (!Number.isFinite(x) || !Number.isFinite(y)) return null;
  return { x: clamp(x, 0, imageWidth), y: clamp(y, 0, imageHeight) };
}

/**
 * Turn the drag start and current point into a box, whichever way the user dragged.
 * @param {{ x: number, y: number }} start
 * @param {{ x: number, y: number }} end
 * @returns {{ x: number, y: number, width: number, height: number }}
 */
export function normalizeSelection(start, end) {
  return {
    x: Math.min(start.x, end.x),
    y: Math.min(start.y, end.y),
    width: Math.abs(end.x - start.x),
    height: Math.abs(end.y - start.y),
  };
}

/**
 * The whole-pixel area of the image to decode: the selection plus a margin, kept inside the image.
 * @param {{ x: number, y: number, width: number, height: number } | null} selection
 * @param {number} imageWidth
 * @param {number} imageHeight
 * @param {{ margin?: number, minSize?: number }} [options]
 * @returns {{ sx: number, sy: number, sw: number, sh: number } | null} null when the box is too small.
 */
export function cropRect(
  selection,
  imageWidth,
  imageHeight,
  { margin = SELECTION_MARGIN_PX, minSize = MIN_SELECTION_PX } = {}
) {
  if (!selection || !(imageWidth > 0) || !(imageHeight > 0)) return null;
  if (!(selection.width >= minSize) || !(selection.height >= minSize)) return null;
  const sx = clamp(Math.floor(selection.x - margin), 0, imageWidth);
  const sy = clamp(Math.floor(selection.y - margin), 0, imageHeight);
  const ex = clamp(Math.ceil(selection.x + selection.width + margin), 0, imageWidth);
  const ey = clamp(Math.ceil(selection.y + selection.height + margin), 0, imageHeight);
  if (ex - sx < minSize || ey - sy < minSize) return null;
  return { sx, sy, sw: ex - sx, sh: ey - sy };
}
