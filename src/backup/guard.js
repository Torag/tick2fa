/**
 * Origin and top-level window guard enforcing that backup, export, and import
 * operations can execute ONLY inside top-level chrome-extension://<id>/backup.html.
 */

/**
 * Verify that execution is taking place inside the top-level backup.html
 * extension tab with exact URL matching `chrome.runtime.getURL('backup.html')`
 * (no query params, no hash, not framed, not popup, not service worker).
 * @returns {string} Expected backup.html URL when valid.
 */
export function assertBackupPage() {
  if (
    typeof chrome === 'undefined' ||
    !chrome.runtime ||
    typeof chrome.runtime.getURL !== 'function'
  ) {
    throw new Error('Blocked: backup/export/import require the extension backup.html context.');
  }
  if (typeof window === 'undefined' || window.top !== window) {
    throw new Error('Blocked: backup.html cannot run inside an iframe or headless worker.');
  }
  const expectedUrl = chrome.runtime.getURL('backup.html');
  if (typeof location === 'undefined' || location.href !== expectedUrl) {
    throw new Error('Blocked: backup/export/import operations may run only on top-level backup.html.');
  }
  return expectedUrl;
}
