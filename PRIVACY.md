# Privacy Policy for Tick2FA

**Effective date:** January 1, 2027
**Developer:** Minhaj Ul Karim Torag  
**Contact:** `Tick2FA@torag.bd`  
**Source code:** https://github.com/torag/tick2fa

## 1. Summary

Tick2FA does not collect, transmit, share, or sell any personal or authentication data. Everything you add stays on your device. Your accounts and secret keys are encrypted with your master password; your settings, including an optional password hint, are not encrypted. The extension makes zero outbound network requests and works completely offline.

## 2. Who we are and how to contact us

Tick2FA is an open-source Chrome extension (Manifest V3, MIT License) developed and maintained by Minhaj Ul Karim Torag.

- **Email:** `Tick2FA@torag.bd`
- **Source code & issues:** https://github.com/torag/tick2fa

## 3. What the extension stores on your device

All stored data remains inside your Chrome browser profile on your device and never leaves your computer:

- **Your accounts (encrypted vault):** Account issuers, account names, algorithm/digit/period settings, and TOTP secret keys (`Base32`) are stored **encrypted** in `chrome.storage.local` (`vault`) using `AES-256-GCM` with a key derived from your master password (`PBKDF2-HMAC-SHA256`, 600,000 iterations, random 16-byte salt, fresh 12-byte IV, authenticated header AAD in `v2`; legacy `v1` vaults seamlessly upgrade to `v2` on unlock). When you perform a Merge or Replace restore on the Backup page, a temporary encrypted pre-restore safety snapshot (`preRestoreSnapshot`) is also saved in `chrome.storage.local`. It is deleted after 10 minutes, when the vault locks, or at the next browser start if the browser was closed first. **Your master password is never stored, and no hash of it is stored.**
- **Settings:** Your theme, UI scale, language, auto-lock timeout, clipboard auto-clear delay, code masking, Smart Filter toggle, manual clock offset (`±300s`), optional password hint, and timestamp of your last backup or account change are stored **unencrypted** in `chrome.storage.local` (`settings`). Your theme (`auth_theme`), scale (`auth_scale`) and whether you dismissed the setup tip (`tick2fa_hide_quick_banner`) are also kept in extension-local `localStorage`. Changing the clock offset, or disabling auto-lock, clipboard auto-clear, or code masking requires your master password or, if you turned it on, your PIN.
- **Optional password hint:** If you write a hint, anyone who can open Tick2FA's lock screen or read your Chrome profile can read it. Tick2FA refuses a hint that gives away more than half of your password, but any hint can help someone guess it. Changing or resetting your master password removes the old hint.
- **Security counters:** Failed master-password and Recovery Key attempts (`authThrottle`), failed backup-restore password attempts (`restoreThrottle`), last-activity time (`lastActivityAt`), and clipboard clear state (`clipboardClearDeadline` and `clipboardClearPending`, a time and a yes/no flag only; no copy or hash of the copied code) are held in `chrome.storage.session` for the active browser session to enforce exponential backoff, idle lock, and clipboard clearing. The backoff also resets when the browser closes. Earlier test builds stored a hash of the copied code; it is no longer written.
- **Temporary session data:** While your vault is unlocked, the derived AES-GCM session key (`sessionKeyJwk`) is held in browser memory via `chrome.storage.session` (restricted to `TRUSTED_CONTEXTS`) for as long as the vault is unlocked. The service worker uses a non-extractable copy. Both are erased when you click **Lock**, when the `chrome.alarms` idle timeout fires, when you change your master password, when you reset the vault, or when the browser closes.
- **Optional PIN:** If you turn on PIN unlock, `chrome.storage.local` keeps `pinRecord`, a key derived from your PIN and encrypted under your vault key (it cannot be opened without your master password). While Chrome is open, `chrome.storage.session` keeps `pinUnlock`: your vault key encrypted with that PIN key, and how many PIN tries are left. `pinUnlock` is erased when the browser closes, after 5 wrong PINs, when you remove the PIN, change your master password or reset the vault; `pinRecord` is erased on the last three. The PIN itself is never stored. The PIN can also confirm settings changes. With a PIN on, locking leaves the vault key in browser memory, encrypted with the PIN, until Chrome closes. A 5-digit PIN has only 100,000 possibilities, so malware that can read Chrome's memory could guess it quickly; the 5-try limit only stops guessing through Tick2FA itself.
- **Optional Recovery Key:** If you create a Recovery Key, `chrome.storage.local` keeps your vault key encrypted with it (`recoveryRecord`, or `recoveryPending` until you confirm that you saved the key). The Recovery Key itself is shown once and never stored by Tick2FA. If you choose **Download**, it is saved **unencrypted** as a text file in your downloads folder; if you choose **Copy Key**, it goes to your clipboard. Anyone who has the key and access to your Chrome profile can open your vault. Both records are erased when you remove the key, change your master password or reset the vault.

## 4. What we do not collect or do

- We do **not** collect personal information, browsing history, keystrokes, or usage data.
- We do **not** use analytics, telemetry, crash reporting, advertising SDKs, or tracking of any kind.
- We do **not** make network requests, load remote scripts, fonts, or images, or contact any server. Our Content Security Policy sets `connect-src 'none'`.
- We do **not** run user accounts, servers, or cloud databases, so we cannot view, access, recover, or reset your vault, your codes, or your master password.
- We do **not** sell or share data with third parties, and we do **not** use data for advertising, creditworthiness, lending, or any purpose unrelated to the extension's single purpose (generating and managing two-factor authentication codes).

## 5. How features use your data

- **Site-aware Smart Filter:** When you open the popup, Tick2FA reads the active tab's `http`/`https` hostname locally (`parseTabHost`) to highlight accounts matching that website. Hostnames are compared in memory, never stored and never sent anywhere. Websites saved on accounts by earlier test builds are removed from the vault the next time you unlock it.
- **QR scanning on the current tab:** Only when you click **"Select QR Area"** or **"Scan Whole Tab"**, Tick2FA captures a one-time screenshot of the visible tab (`chrome.tabs.captureVisibleTab`) and decodes an `otpauth://totp/` QR code locally using bundled `jsQR`. With **Scan Whole Tab** the image is discarded as soon as it is decoded. With **Select QR Area** the screenshot is shown only inside the popup while you drag a box around the QR code; only the boxed area is decoded, and the screenshot is wiped when the scan succeeds, or when you cancel, press Esc, switch tabs, close the sheet or the vault locks. Decoding zeroes its pixel buffers. The screenshot is never stored or sent anywhere.
- **No autofill:** Tick2FA does not insert codes into web pages, has no right-click menu, and has no `scripting` permission. It never reads page contents.
- **Clipboard copy and auto-clear:** When you click to copy a verification code, a new Recovery Key or a plaintext export, Tick2FA writes the text to your clipboard, records only a clear deadline in `chrome.storage.session`, and runs a local timer (default 30 seconds) while the popup or Backup tab is open (plus a reminder that clears it the next time you open Tick2FA). Clearing overwrites the clipboard with empty text without reading it first. Tick2FA has no permission to read the clipboard, so it cannot tell whether you copied something else since: clearing erases whatever is there. A **Clear now** button is shown while the timer runs.
- **Importing from Google Authenticator or files:** On the isolated Backup & Restore tab (`backup.html`), uploaded QR screenshots, `.txt`/`.csv` files, and pasted `otpauth-migration://` or `otpauth://` links are decoded entirely locally in your browser. Imported issuer and account names are treated as untrusted text, stripped of control characters, and rendered safely with `textContent`.
- **Diagnostics (Feedback panel):** In Settings -> Feedback, Tick2FA displays non-secret summary counters (extension version, account count, auto-lock setting, masking state, CSP string) that never contain secrets, account names, or URLs, and are copied only if you click **Copy Diagnostics**.
- **Optional local console debug toggle:** The Backup & Restore page includes an opt-in **Debug** toggle and **Self-Test** button that log only non-secret step names, byte counts, and KDF iteration counts to your local browser console; no passwords, keys, or secrets are ever logged.

## 6. Permissions and why they are needed

Tick2FA requests **zero `host_permissions`** and registers **zero `content_scripts`**. Only the permissions declared in `manifest.json` are requested:

| Permission | What it is used for and when |
|---|---|
| `storage` | Saves your AES-256-GCM encrypted vault, local settings, 10-minute encrypted undo snapshot and, if you use them, encrypted PIN and Recovery Key records in `chrome.storage.local`, and holds your unlocked session key, throttle counters and, if you turned on PIN unlock, the PIN-encrypted key and its try counter in `chrome.storage.session` while Chrome is running. |
| `activeTab` | Used when you open the popup to read the active tab's hostname locally for Smart Filter, and only when you click **"Select QR Area"** or **"Scan Whole Tab"** to capture the visible tab once. |
| `clipboardWrite` | Used only when you click to copy a code or a new Recovery Key (or copy an explicitly confirmed plaintext export) and when erasing the clipboard after your timeout, the next time Tick2FA opens, or via **Clear now**. |
| `alarms` | Used in the background service worker solely to run the `vaultAutoLock`, `clipboardAutoClear` and `undoSnapshotExpiry` alarms while the Manifest V3 service worker is asleep. |

## 7. Backups and exports

Backup and export tools exist **only** on the extension's isolated `backup.html` browser tab, and require re-entering your master password:

- **Encrypted `.authbackup` files:** Created only when you ask for one, encrypted locally with a dedicated backup password you choose (minimum 12 characters or a generated 10-word passphrase, `PBKDF2-HMAC-SHA256` 600,000 iterations + `AES-256-GCM` with authenticated header AAD), and saved to your downloads folder. Tick2FA never uploads backups anywhere. Where you store the file and who can access it are your responsibility.
- **Plaintext `otpauth://` exports:** Hidden under **Advanced** on `backup.html`, requiring typing `EXPORT` and entering your master password. Plaintext exports contain unencrypted secret keys—anyone who accesses the file or clipboard can generate your 2FA codes.

## 8. Data retention and deletion

Your data stays on your device until you delete individual accounts, use **Reset Entire Vault** (also restores default settings; requires typing `RESET`, plus your master password while unlocked), or uninstall Tick2FA from Chrome (which deletes all extension storage). Because we operate no servers and store no copy of your data, **we cannot recover your accounts. If you forget your master password, you need a Recovery Key you saved, or an encrypted backup and its password. A forgotten backup password cannot be recovered.**

## 9. Third parties

Tick2FA uses zero third-party network services, analytics SDKs, or external APIs (QR decoding uses the `jsQR` library bundled locally inside the extension). If you install Tick2FA from the Chrome Web Store, Google may collect install and usage telemetry under Google's own privacy policy; the developer receives no personal information from Google.

## 10. Children

Tick2FA is a general-purpose security utility and does not knowingly collect personal information from anyone, including children.

## 11. Security and its limits

We engineer Tick2FA with local `AES-256-GCM` encryption, `PBKDF2-HMAC-SHA256` (600,000 iterations), a strict offline Content Security Policy (`connect-src 'none'`), isolated backup/import pages, and open-source code. **However, Tick2FA has not been independently audited**, and no software can guarantee protection against every threat. Honest limits include:

- **Device malware:** Malware or unauthorized users with access to your unlocked device or Chrome profile can read unlocked memory or capture keystrokes.
- **Clipboard managers, popup lifecycle & OS clipboard history:** Tools like Windows Clipboard History or cloud-synced clipboards may save copied codes before Tick2FA clears the clipboard, and closing the popup before the timer expires postpones clearing until you open Tick2FA again. Disabling OS clipboard history reduces this risk.
- **Weak or forgotten passwords:** Weak master/backup passwords make offline cracking easier if your device or backup file is stolen. A forgotten master password can be replaced only with a Recovery Key you saved; a forgotten backup password cannot be recovered.

See our Security Policy ([SECURITY.md](SECURITY.md)) to report vulnerabilities privately.

## 12. Your rights and choices

Because all data lives strictly on your own device and the developer collects nothing, you remain in direct control at all times:

- **Access & export:** Unlock your vault in Tick2FA to view your saved issuers and account names, reveal individual secrets on Edit (after master-password verification), or export all accounts via **Menu -> Backup & Restore** (`.authbackup` or `otpauth://`).
- **Correct & delete:** Edit, reorder, or delete any account inside the popup, reset the entire vault, or uninstall the extension to erase all stored browser data.
- **Privacy choices:** Disable **Smart Filter**, or adjust **Code masking**, **Auto-lock**, and **Clipboard clear** delays anytime in Settings.
- **Users in the EEA, UK, and other regions:** Under laws such as the GDPR / UK GDPR, because the developer neither receives nor processes your personal data on any server, rights of access, portability, and erasure are exercised directly on your device using the controls above. For any privacy questions, contact `Tick2FA@torag.bd`.

## 13. Changes to this policy

If this policy changes—for example, if a future release ever adds a new permission or feature—we will update this policy, change the **Effective date** above, document the update in [CHANGELOG.md](CHANGELOG.md), and update Chrome Web Store disclosures before publishing the change. We will never introduce data collection without clearly informing users and updating both this policy and our store listing first.

## 14. Limited Use statement

Tick2FA's handling of information received from Chrome APIs adheres to the Chrome Web Store User Data Policy, including the Limited Use requirements:

- User data is processed **only on your device** solely to provide and improve Tick2FA's single purpose (generating TOTP two-factor authentication codes and managing user-initiated offline backups).
- User data is **never transferred** to third parties (except when you explicitly export or back up a file to your own storage, or if required by valid applicable law).
- User data is **never used for advertising**, never transferred to data brokers, and never sold.
