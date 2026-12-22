/**
 * Backup-only QR image file decoder (isolated to top-level backup.html).
 * Enforces assertBackupPage() before delegating pixel decoding to src/qrCore.js.
 */

import { decodeQrFromSource } from '../qrCore.js';
import { assertBackupPage } from './guard.js';

export async function decodeQrFromImage(source) {
  assertBackupPage();
  return decodeQrFromSource(source, { context: 'file' });
}
