/**
 * Erase a copied code or export from the clipboard.
 *
 * Tick2FA has no clipboardRead permission and never reads the clipboard, so this overwrites
 * whatever is there, including anything copied after the code.
 */

/**
 * @returns {Promise<boolean>} False when the browser refused, so the caller must try again.
 */
export async function eraseClipboard() {
  try {
    await navigator.clipboard.writeText('');
    return true;
  } catch {
    return false;
  }
}
