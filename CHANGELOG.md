# Changelog — Tick2FA

All notable changes to Tick2FA (`tick2fa`) are documented in this file.

## [1.0.0] — 2027-01-01

This entry covers the consolidated v1.00 release (extension version 1.0.0).

### Added

- Search by issuer and account together, in either order. The popup shows the match count across all sites. Use the arrow keys to focus a result and Escape to clear the search.
- **Select QR Area:** in Add Account → Scan QR, drag a box around the QR code on a screenshot of the visible tab, like a snipping tool. Only the boxed area is decoded, so pages with several QR codes work. Releasing the mouse scans it; if nothing is found the screenshot stays so the box can be redrawn. The screenshot exists only inside the popup and is wiped on success, Cancel, Esc, tab switch, closing the sheet or lock. **Scan Whole Tab** still scans everything visible. No new permissions.
- **PIN unlock (optional, off by default):** in Settings → Security, set a 5 to 8 digit PIN for quick daily unlocking. Setting it needs the master password, and easy PINs (`12345`, `11111`, `12121`) are refused. The PIN works only after the master password has unlocked the vault once since Chrome started, and stops after 5 wrong PINs; the master password then re-arms it. It never replaces the master password: revealing secrets, deleting, exporting, changing the password and other sensitive actions still ask for it. The PIN does confirm settings changes: auto-lock, clipboard clearing, code masking and the clock offset. Changing the master password or resetting the vault removes the PIN. Nothing that opens with the PIN alone is written to disk. With a PIN on, locking leaves the vault key in browser memory, encrypted with the PIN, until Chrome closes. A 5-digit PIN has only 100,000 possibilities, so malware that can read Chrome's memory could guess it quickly; the 5-try limit only stops guessing through Tick2FA itself. PINs set in earlier builds keep working.
- **Recovery Key (optional):** create a 24-character key in Settings → Security and keep it offline to set a new master password if you forget yours. A new key replaces the old one only after you confirm that you saved it. Until then either key works, and you can close the popup and finish later. Copying the key uses the same clipboard timer as codes. Changing the master password removes the key, so create a new one afterwards.
- **Password hint (optional):** shown on the lock screen and saved unencrypted. A hint that gives away more than half of the password is refused, saving a new hint needs the master password, and changing or resetting the master password always replaces the old hint.
- **Passphrase generator:** fills in a random 8-word master passphrase (64 bits) and shows all of it so you can write it down.
- **Master password advice:** creating a vault now explains that a forgotten master password cannot be recovered without a Recovery Key or backup, and setting a PIN explains when the master password is still needed. The master password still needs 12 characters.

### Changed and fixed

- Locking or resetting the vault now clears the search, site labels and temporary **Show all** choice. The countdown reuses the visible cards instead of searching the vault on every tick.
- Include the Tick2FA license, third-party notices and full jsQR license in the packaged extension.
- Accounts that arrive with the same internal ID are saved with separate ones, so deleting one never deletes the other.
- Tall setup and Settings screens no longer lose their top edge, for example at 125% size.
- The privacy policy now covers the password hint, the Recovery Key and confirming settings with the PIN.

### Security review

This was an internal review. Tick2FA is still **not independently audited**.

- **Removed autofill, the right-click menu and saved websites.** Tick2FA no longer types codes into pages and no longer asks for the `scripting` or `contextMenus` permissions; it now uses only `storage`, `activeTab`, `clipboardWrite` and `alarms`. Websites and autofill settings saved by earlier test builds are removed on the next unlock or update. The Smart Filter still lists matching accounts first, using the issuer name only. Accounts that match a site by name only are labelled.
- **Passwords:** new master and backup passwords need 12 characters (an emoji counts as one) and are refused if common, a repeated short piece (`qwertyqwerty`), a keyboard or alphabet run, or a common word padded with digits or symbols (`Password1234!`, `iloveyou2026`); existing vaults still open. Generated backup passphrases have 10 words. Deleting an account always asks for the password.
- **Clipboard:** clearing overwrites the clipboard with empty text and never reads it; no hash of the copied code is stored. A failed erase is retried, and opening the Backup tab with a clear pending no longer breaks the page.
- **Locking:** status polling and on-screen code refreshes no longer postpone auto-lock, and exports or restores that finish after a lock show nothing. Deleting a locked vault requires typing `RESET`, checked by the service worker.
- **Accounts:** periods outside 5–300 seconds and digit counts other than 6 or 8 are refused instead of being silently changed. Names and issuers are shown in full and cut only on whole characters, more invisible characters are removed, and names mixing Latin with Cyrillic or Greek letters are labelled.
- **QR images:** image size is read from the file header before decoding, and images over 10,000 px or 40 megapixels, or in an unknown format, are refused.
- **Backups:** accept the same periods (5–300 s) and 1,000 accounts as the vault. Undo warns before discarding later changes, and its snapshot is deleted on expiry and at browser start.
- **Import:** text import accepts 1,000 accounts and 2 MB, so full plaintext exports can be imported again. Periods in `otpauth://` links, text files and QR codes scanned in the popup must be whole seconds from 5 to 300; fractions such as `30.4` are refused instead of rounded.
- **Password prompts:** a typed password always stays with the action it was typed for.
- **Data handling:** invisible characters no longer hide duplicate accounts, and reset restores default settings.
- **Release:** exact CSP, permission and jsQR hash checks in lint, which now also flags any use of `fetch`, script and frame elements, and dangerous properties reached with brackets (still a backstop, not a guarantee), pinned Node.js version and line endings, and a check of the tag's signature, name, version and branch that fails closed. Publishing still needs `.github/allowed_signers` on `main`.
- **CI:** runs the browser tests (the installed extension in headless Chromium) as well as the unit tests.

### Core features

- Manifest V3 offline TOTP authenticator supporting RFC 6238 (`HMAC-SHA1`, `HMAC-SHA256`, `HMAC-SHA512`), 6/8 digits, configurable periods, and offline clock calibration (`src/totp.js`).
- AES-256-GCM encrypted vault with PBKDF2-HMAC-SHA256 (`600,000` iterations, random 16-byte salt & 12-byte IV, header AAD binding, and atomic staged `vaultNext` commits) (`src/crypto.js`, `src/background.js`).
- Memory-only unlocked session (`chrome.storage.session` restricted to `TRUSTED_CONTEXTS`), `chrome.alarms` auto-lock, shared exponential backoff throttling, and reusable master-password re-authentication (`src/popup/reauth.js`).
- Active-tab site-aware filtering (`src/urlMatch.js`), click-to-copy with clipboard clearing while Tick2FA is open or the next time it opens, optional code masking, and single-TOTP active-tab QR scanning (`src/totpQrScan.js`, `src/qrCore.js`).
- Isolated `backup.html` workspace for `.authbackup` v1 encrypted backups/restores (Merge/Replace + 10-minute Undo snapshot), Google Authenticator `otpauth-migration://` multi-batch import, `.txt`/`.csv` import, and guarded plaintext export (`src/backup/`).
- Clock-Bow Key UI with instant light/dark theme switching, keyboard focus trapping, strict CSP (`connect-src 'none'`, zero inline scripts/styles), deterministic ZIP builds, and CycloneDX SBOM.
