# Tick2FA

Generate time-based two-factor authentication codes in Chrome, even when you're offline. Tick2FA keeps your accounts in an encrypted vault on this device. You can add a single QR code, import a batch from Google Authenticator, or enter a key by hand.

**[Install from source](#install) · [Try a demo account](#try-a-demo-account) · [Privacy](PRIVACY.md) · [Report a security concern](SECURITY.md) · [Contribute](CONTRIBUTING.md)**

<p>
  <img src="docs/screenshots/vault.png" width="320" alt="Light theme showing four fictional accounts with masked codes and countdowns">
  <img src="docs/screenshots/search.png" width="320" alt="Dark theme showing two GitHub accounts after searching for github alex">
</p>

> **Before using real accounts**
>
> Tick2FA has not been independently audited. There is no cloud recovery. This development build supports an optional offline Recovery Key. Read the [limitations](#limitations), keep your recovery codes, and save an encrypted backup offline.

## Install

Use a desktop Chromium browser, Git and the Node.js version in [`.nvmrc`](.nvmrc). For a first look, use a separate browser profile with no real accounts.

```sh
git clone https://github.com/Torag/tick2fa.git
cd tick2fa
npm ci
npm run lint
npm run build
```

1. Go to `chrome://extensions` and enable **Developer mode**.
2. Select **Load unpacked** and choose the **`dist/unpacked`** folder containing `manifest.json`.
3. Open Tick2FA from the Extensions menu. Choose a unique master password of at least 12 characters and select **Create Encrypted Vault**.

Keep the unpacked folder in place. To test changes in the same profile, rebuild in the same location and click **Reload** on the extension card. Back up real accounts before updating. Removing the extension can erase the local vault.

## Try a demo account

Choose **Add your first account → Manual**. Use the following fictional account and leave the advanced settings at their defaults. The key is public test data. **Never use it to secure an account.**

| Field | Demo value |
| --- | --- |
| Issuer | `GitHub` |
| Account Name | `alex+work@example.com` |
| Secret Key (Base32) | `GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ` |

Select **Save Account**. If the current tab filters out the demo, select **Show all**. The code starts masked and the ring counts down to the next code.

| To do this | In the popup |
| --- | --- |
| Find the demo | Press **/** outside a text field and type `work github`. Both terms must match the same card, in either order. Searches include all sites. |
| Check the selected account | Press **↓** for the first match or **↑** for the last. Moving focus leaves the clipboard untouched. |
| Copy a code | Check the site and account, then press **Enter** on the focused card or click the card. The code is briefly visible with default settings. |
| Return to the previous filter | Press **Esc** or choose **Clear**. Open menus and dialogs take precedence over search. |
| Lock the vault | Choose **⋮ → Lock vault**. Unlock again to confirm the search is empty. |

**Trying this with a service?** Use the unique QR code or secret supplied by that service. Keep the previous authenticator and recovery codes available until you've verified a sign-in. Use **⋮ → Backup & Restore** to create an encrypted `.authbackup` and keep the passphrase separately.

**Something unexpected?** [Report a bug with demo data](https://github.com/Torag/tick2fa/issues/new?template=bug_report.yml) and include the browser version and steps to reproduce it. Report security issues [privately](SECURITY.md). Keep real keys, account names, screenshots and backup files out of public reports.

## Features

- **RFC 6238 TOTP (`src/totp.js`):** Supports `HMAC-SHA1`, `HMAC-SHA256`, and `HMAC-SHA512`, 6 or 8 digits, configurable periods, and offline clock calibration.
- **Encrypted local vault (`src/crypto.js`, `src/background.js`):** Secrets are encrypted at rest with `AES-256-GCM` and `PBKDF2-HMAC-SHA256` (`600,000` iterations, random 16-byte salt, fresh 12-byte IV, authenticated header AAD).
- **Add accounts cleanly (`src/popup/popup.js`, `src/totpQrScan.js`):** Manual Base32 entry or single-TOTP active-tab QR capture (`activeTab`): **Select QR Area** lets you drag a box around the QR code on a screenshot of the visible tab, shown inside the popup (`src/snipSelection.js`), or **Scan Whole Tab** scans everything visible. Only what the visible tab shows can be scanned, not the rest of the screen.
- **Site-aware Smart Filter & Scale (`src/urlMatch.js`):** Filters accounts by the active tab's hostname, without host permissions or content scripts, and supports UI Scale (`85%`–`125%`). Tick2FA never types codes into web pages: you copy a code and paste it yourself.
- **Isolated Backup & Import workspace (`backup.html`, `src/backup/backupEngine.js`, `src/backup/migration.js`):**
  - Import from Google Authenticator (`otpauth-migration://` QR screenshots, multi-QR batches, or pasted URIs), `otpauth://` URIs, or `.txt`/`.csv` files.
  - Create and restore `.authbackup` encrypted backups with dedicated 12+ char passphrases or a generated 10-word passphrase (80 bits, `src/backup/wordlist.js`), Merge or Replace modes, and a 10-minute Undo snapshot.
- **Optional PIN unlock:** a 5–8 digit PIN for quick daily unlocking after the master password has opened the vault once since Chrome started. It also confirms settings changes. Off by default; 5 wrong PINs, a Chrome restart or a password change bring back the master password, which revealing, replacing, deleting and exporting accounts always need.
- **Passphrase generator, Password Hint & Recovery Key:** generate an 8-word passphrase (64 bits) during setup, set an optional lock-screen hint, and create an offline 24-character Recovery Key to reset a forgotten master password without losing your accounts. A new key replaces the old one only after you confirm you saved it; until then either key works.
- **Session & privacy protections (`src/popup/reauth.js`, `src/background.js`):** Auto-lock via `chrome.alarms`, brute-force throttling, fresh re-authentication for sensitive actions (the master password to delete an account; the master password or PIN to change the clock offset), deleting a locked vault only after typing `RESET`, code masking (`••• •••`), click-to-copy with configurable clipboard auto-clear while the popup or Backup tab is open (otherwise the next time Tick2FA opens) and **Clear now**, Clock-Bow Key light & dark themes, and keyboard navigation.

---

## Verify the release

Check [GitHub Releases](https://github.com/Torag/tick2fa/releases) for a published tag and its `SHA256SUMS.txt`. If none is available, the source build above is for testing. A version in the manifest alone does not establish that a release exists.

For a published version, check out its exact tag in a clean clone. Verify the signed tag against a trusted maintainer key with `git verify-tag <tag>` before building. Use the Node.js version in that tag's `.nvmrc`. Run `npm ci`, `npm run lint` and `npm run build` in that checkout, then compare the ZIP's hash against the matching filename in the release checksums.

| Platform | Command from the repository root |
| --- | --- |
| Linux | `sha256sum dist/*.zip` |
| macOS | `shasum -a 256 dist/*.zip` |
| Windows PowerShell | `Get-FileHash dist/*.zip -Algorithm SHA256` |

The [release workflow](.github/workflows/ci-release.yml) checks the signer list on `main`, the tag name, the manifest version and the commit's ancestry. A missing `.github/allowed_signers` blocks publication. Restrict who can create release tags, since a tag can carry its own workflow. See [SECURITY.md](SECURITY.md).

---

## How it works

| Area | Design |
|---|---|
| Encryption | `AES-256-GCM`, fresh random 12-byte IV on every write (`encryptWithKey` in `src/crypto.js`) |
| Key derivation | `PBKDF2-HMAC-SHA256`, `600,000` default/minimum iterations (`5,000,000` max ceiling), random 16-byte salt, Unicode `NFKC` normalization |
| Master password | New passwords need 12+ characters and are refused if common, a repeated short piece, a keyboard run, or a common word padded with digits or symbols; older shorter ones still unlock. Never stored, and no hash of it is stored; `verifyMasterPassword()` verifies solely by decrypting the vault envelope (legacy `v1` AAD-less vaults auto-upgrade to `v2` on unlock; downgrades to `v1` are rejected) |
| Session key | While unlocked, the raw key is kept as a JWK in `chrome.storage.session` (memory only, `TRUSTED_CONTEXTS`), so the vault stays open when Chrome suspends the worker. The worker itself uses a non-extractable copy. Both are wiped on lock, idle alarm, password change, vault reset, or browser close |
| PIN unlock (optional) | A 5–8 digit PIN reopens a vault the master password already opened since Chrome started, and confirms settings changes. `pinRecord` in `chrome.storage.local` holds a PBKDF2-SHA-256 (600,000 iterations) PIN key encrypted under the vault key, so it is useless without the master password. `pinUnlock` in `chrome.storage.session` holds the session key encrypted under that PIN key, plus a 5-try counter decremented before each check; it is gone when Chrome closes. A PIN check never counts as a master-password check. With a PIN on, locking leaves the vault key in browser memory, encrypted with the PIN, until Chrome closes. A 5-digit PIN has only 100,000 possibilities, so malware that can read Chrome's memory could guess it quickly; the 5-try limit only stops guessing through Tick2FA itself. |
| Recovery Key (optional) | A 24-character unambiguous key (~119 bits) lets you unlock and set a new master password if you forget it. The vault key is encrypted under it (`PBKDF2-SHA-256` 600,000 iterations + `AES-256-GCM`). A new key is kept in `recoveryPending` until you confirm it and only then replaces `recoveryRecord`. Changing the master password removes both. |
| Password hint (optional) | Saved **unencrypted**, because the lock screen shows it. A hint that gives away more than half of the password is refused, and changing or resetting the master password always replaces it |
| Backups | `.authbackup` v1 JSON envelope binding header metadata as AES-GCM `additionalData` + inner SHA-256 checksum |
| Backup, export, import | Isolated strictly to top-level `backup.html` (`assertBackupPage()`, `isBackupPageSender()`), never exposed from popup or worker |
| Network | Zero outbound requests (`connect-src 'none'` CSP) |
| Strict CSP | `default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; connect-src 'none'; img-src 'self' data:` |

See [CRYPTO.md](CRYPTO.md) and [THREAT_MODEL.md](THREAT_MODEL.md) for full details.

---

## Permissions

| Permission | Purpose |
|---|---|
| `storage` | Store the encrypted vault (`chrome.storage.local`) and memory-only session key (`chrome.storage.session`) |
| `activeTab` | Read the active tab hostname for relevant code filtering and capture the visible tab once on explicit click to scan a TOTP QR |
| `clipboardWrite` | Copy clicked verification codes and erase the clipboard after the configured delay while the popup or Backup tab is open, the next time Tick2FA opens, or on **Clear now** |
| `alarms` | Run idle auto-lock, clipboard-clear and undo-snapshot expiry alarms when the MV3 service worker is suspended |

There are **zero** `host_permissions`, **zero** `content_scripts`, **zero** `web_accessible_resources`, and **zero** `externally_connectable` entries.

---

## Limitations

Please read these carefully:

- **Recovery requires preparation.** If you forget your master password, you need a previously saved Recovery Key or an encrypted backup and its passphrase. Keep offline encrypted backups and your services' emergency recovery codes.
- **OS malware can defeat any browser authenticator.** Keyloggers, native memory scrapers, or malicious extensions granted broad browser permissions can capture codes or secrets while unlocked.
- **Clipboard limitations:** Chrome closes the popup when you click elsewhere, and then nothing can clear the clipboard until you open Tick2FA again. Tick2FA has no permission to read the clipboard, so clearing erases whatever is on it, including something you copied later. OS clipboard history and cloud clipboard sync can keep copied codes. No copy or hash of the copied code is stored to decide when to clear.
- **Auto-lock counts what you do, not how long the popup is open.** Clicks, copies and edits restart the idle timer; the popup refreshing codes on screen does not, so an open popup still locks on time.
- **Unlock throttling is not a defense against theft.** The delay after wrong passwords resets when the browser restarts and does not slow anyone who has a copy of the vault file.
- **Lookalike letters are only partly detected.** A name that mixes Latin with Cyrillic or Greek letters is labelled "Mixes letters from different alphabets", but it is still not flagged as a conflict on import, and names written fully in another alphabet are not labelled. Names and issuers are shown in full, never cut off. Check names before importing.
- **Weak passphrases** can be brute-forced offline if device storage or a `.authbackup` file is stolen. Use a strong, unique passphrase.
- **Not independently audited** and provided with **no warranty**.
- Not affiliated with Google Authenticator, Microsoft, Authy, or any other authenticator vendor.

---

## Development & Tests

For the full suite, use the Node.js version in [`.nvmrc`](.nvmrc) and a Chromium build that supports loading unpacked extensions from the command line.

```bash
npm ci
npm run lint       # Backstop check: pins the CSP, permissions and jsQR hash, and flags common risky patterns (innerHTML, eval, fetch, inline styles, script elements, unused imports). Pattern matching can be evaded on purpose (for example a property name built in a variable), so code review and the CSP remain the real protection
npm test           # Unit & security suites (RFC 6238 vectors, crypto, backup tampering, migration protobuf, isolation)
npm run test:e2e   # Chromium MV3 end-to-end suite loading the unpacked extension (set CHROME_PATH on Linux/macOS if Chromium is not found; CI runs it too)
npm run audit      # Dependency security audit
```

Use only synthetic data in tests and screenshots (e.g., RFC 6238 test secret `GEZDGNBVGY3TQOJQ` and `@example.com` emails). **Never commit real TOTP secrets, QR screenshots, or `.authbackup` files.**

---

## Security & Contributing

- **Contact / Security Reports:** Report vulnerabilities privately via GitHub Private Vulnerability Reporting or `Tick2FA@torag.bd`. See [SECURITY.md](SECURITY.md).
- **Privacy Policy:** [PRIVACY.md](PRIVACY.md) (https://github.com/torag/tick2fa/blob/main/PRIVACY.md).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Changes to crypto, `manifest.json`, or `src/backup/` require code owner review.

## License

MIT — Copyright (c) 2026 Minhaj Ul Karim Torag. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Disclaimer

This software is provided "as is", without warranty of any kind. You are solely responsible for maintaining backups of your accounts and recovery codes.
