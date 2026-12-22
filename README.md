# Tick2FA

**Offline, encrypted two-factor codes. No accounts, no tracking.**

Tick2FA is a free, open-source Manifest V3 Chrome extension for TOTP two-factor authentication. Codes are generated locally via the Web Crypto API (`src/totp.js`) and secrets stay encrypted on your device (`src/crypto.js`). The extension makes **zero network requests** and collects **zero data**.

> **Status:** Tick2FA has **not been independently audited**. Read the [Limitations](#limitations) before storing critical accounts, and always maintain offline `.authbackup` copies plus your services' emergency recovery codes.

---

## Features

- **RFC 6238 TOTP (`src/totp.js`):** Supports `HMAC-SHA1`, `HMAC-SHA256`, and `HMAC-SHA512`, 6 or 8 digits, configurable periods, and offline clock calibration.
- **Encrypted local vault (`src/crypto.js`, `src/background.js`):** Secrets are encrypted at rest with `AES-256-GCM` and `PBKDF2-HMAC-SHA256` (`600,000` iterations, random 16-byte salt, fresh 12-byte IV, authenticated header AAD).
- **Add accounts cleanly (`src/popup/popup.js`, `src/totpQrScan.js`):** Manual Base32 entry or single-TOTP active-tab QR capture (`activeTab`): **Select QR Area** lets you drag a box around the QR code on a screenshot of the visible tab, shown inside the popup (`src/snipSelection.js`), or **Scan Whole Tab** scans everything visible. Only what the visible tab shows can be scanned, not the rest of the screen.
- **Site-aware Smart Filter & Scale (`src/urlMatch.js`):** Lists accounts that match the active tab's hostname first, without host permissions or content scripts, and supports UI Scale (`85%`–`125%`). Tick2FA never types codes into web pages: you copy a code and paste it yourself.
- **Isolated Backup & Import workspace (`backup.html`, `src/backup/backupEngine.js`, `src/backup/migration.js`):**
  - Import from Google Authenticator (`otpauth-migration://` QR screenshots, multi-QR batches, or pasted URIs), `otpauth://` URIs, or `.txt`/`.csv` files.
  - Create and restore `.authbackup` encrypted backups with dedicated 12+ char passphrases or a generated 10-word passphrase (80 bits, `src/backup/wordlist.js`), Merge or Replace modes, and a 10-minute Undo snapshot.
- **Optional PIN unlock:** a 5–8 digit PIN for quick daily unlocking after the master password has opened the vault once since Chrome started. Off by default; 5 wrong PINs, a Chrome restart or a password change bring back the master password, which sensitive actions always need.
- **Session & privacy protections (`src/popup/reauth.js`, `src/background.js`):** Auto-lock via `chrome.alarms`, brute-force throttling, fresh master-password re-authentication for sensitive actions (including deleting an account and changing the clock offset), deleting a locked vault only after typing `RESET`, code masking (`••• •••`), click-to-copy with configurable clipboard auto-clear while the popup or Backup tab is open (otherwise the next time Tick2FA opens) and **Clear now**, Clock-Bow Key light & dark themes, and full keyboard accessibility.

---

## Install

### From the Chrome Web Store
*(Chrome Web Store listing link will be added after publication.)*

### From source / reproducible build

```bash
git clone https://github.com/torag/tick2fa.git
cd tick2fa
# use the Node.js version in .nvmrc if you want to compare the ZIP hash
npm ci
npm run lint
npm run build          # outputs dist/unpacked/ and dist/tick2fa-1.0.1.zip
```

1. Open `chrome://extensions` in Chrome.
2. Enable **Developer mode** (top right).
3. Click **Load unpacked** and select the `dist/unpacked/` folder.

---

## Verify the release

The release workflow checks that the tag is signed by a key listed in `.github/allowed_signers` on `main`, that the signed name and `manifest.json` version match the release, and that the commit is on `main`. If any check fails, or the file is missing, it does not publish. Someone who can push tags could change the workflow in their own tag, so this also depends on GitHub rules limiting who can create `v*` tags. You can check the signature yourself with `git verify-tag`. Builds are deterministic: the same commit and the Node.js version in `.nvmrc` give the same ZIP. Another Node.js version can compress differently and give a different hash.

```bash
git checkout v1.0.1
npm ci && npm run lint && npm run build
sha256sum dist/tick2fa-1.0.1.zip
# Compare the output with SHA256SUMS.txt from the GitHub Release
```

Windows PowerShell:

```powershell
Get-FileHash dist\tick2fa-1.0.1.zip -Algorithm SHA256
# Compare with SHA256SUMS.txt from the GitHub Release
```

---

## How it works

| Area | Design |
|---|---|
| Encryption | `AES-256-GCM`, fresh random 12-byte IV on every write (`encryptWithKey` in `src/crypto.js`) |
| Key derivation | `PBKDF2-HMAC-SHA256`, `600,000` default/minimum iterations (`5,000,000` max ceiling), random 16-byte salt, Unicode `NFKC` normalization |
| Master password | New passwords need 12+ characters and are refused if common, a repeated short piece, a keyboard run, or a common word padded with digits or symbols; older shorter ones still unlock. Never stored, and no hash of it is stored; `verifyMasterPassword()` verifies solely by decrypting the vault envelope (legacy `v1` AAD-less vaults auto-upgrade to `v2` on unlock; downgrades to `v1` are rejected) |
| Session key | While unlocked, the raw key is kept as a JWK in `chrome.storage.session` (memory only, `TRUSTED_CONTEXTS`), so the vault stays open when Chrome suspends the worker. The worker itself uses a non-extractable copy. Both are wiped on lock, idle alarm, password change, vault reset, or browser close |
| PIN unlock (optional) | A 5–8 digit PIN reopens a vault the master password already opened since Chrome started. `pinRecord` in `chrome.storage.local` holds a PBKDF2-SHA-256 (600,000 iterations) PIN key encrypted under the vault key, so it is useless without the master password. `pinUnlock` in `chrome.storage.session` holds the session key encrypted under that PIN key, plus a 5-try counter decremented before each check; it is gone when Chrome closes. A PIN unlock never counts as a fresh master-password check. With a PIN on, locking leaves the vault key in browser memory, encrypted with the PIN, until Chrome closes. A 5-digit PIN has only 100,000 possibilities, so malware that can read Chrome's memory could guess it quickly; the 5-try limit only stops guessing through Tick2FA itself. |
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

- **Lost master or backup password = lost data.** There is no server, cloud recovery, or password reset. Keep offline encrypted backups and your services' emergency recovery codes.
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

Requires Node.js 20+. CI and releases use the version in `.nvmrc`:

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
