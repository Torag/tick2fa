# Chrome Web Store Listing & Release Readiness

## 1. Store Listing Copy

- **Title:** `Tick2FA: Authenticator Codes`
  *(Do NOT include "Google Authenticator", "Microsoft Authenticator", or "Authy" in the title or icon to avoid Chrome Web Store impersonation/trademark rejection.)*
- **Short Description (<= 132 chars):**
  `Offline, encrypted two-factor codes. AES-256-GCM local vault, active-tab QR scan, and Google Authenticator import.` *(114 chars)*
- **Developer Display Name:** `Minhaj Ul Karim Torag` (`Torag`)
- **Website:** `https://github.com/torag/tick2fa`
- **Privacy Policy URL:** `https://github.com/torag/tick2fa/blob/main/PRIVACY.md`
- **Support / Contact Email:** `Tick2FA@torag.bd`
- **Category:** `Productivity` (or `Privacy & Security` where available)
- **Single-Purpose Statement:**
  `Generates time-based one-time passwords (TOTP) locally and manages encrypted offline backups for two-factor authentication.`
- **Detailed Description:**
  ```text
  Tick2FA is a free, open-source, 100% offline TOTP two-factor authentication extension for Chrome by Minhaj Ul Karim Torag.

  CORE FEATURES
  • RFC 6238 TOTP codes (SHA-1, SHA-256, SHA-512, 6 or 8 digits, custom periods) with live countdown ring and click-to-copy. Codes are never typed into web pages.
  • Master-password vault encrypted on your device using AES-256-GCM and PBKDF2-HMAC-SHA256 (600,000 iterations, random 16-byte salt & 12-byte IV).
  • Add accounts manually or scan a single TOTP QR code from the active browser tab: drag a box around just the QR code, or scan everything visible.
  • Site-aware filtering surfaces matching accounts for your current tab without requesting host permissions or injecting page scripts.
  • Dedicated Backup & Restore page (full browser tab) supporting:
    - Versioned encrypted `.authbackup` backups with header authentication and anti-downgrade verification.
    - Importing exports from Google Authenticator (`otpauth-migration://`, including multi-QR exports), `otpauth://` links, QR screenshots, and `.txt`/`.csv` files.
  • Optional PIN for quick daily unlocking (5–8 digits, off by default). The master password is still needed after Chrome restarts, after 5 wrong PINs, and for sensitive actions such as revealing secrets or exporting.
  • Optional offline Recovery Key that you save yourself, to set a new master password if you forget it.
  • Privacy conveniences: code masking, configurable idle auto-lock, clipboard clearing while open or the next time you open Tick2FA, brute-force unlock throttling, and light/dark themes.

  PRIVACY & HONEST LIMITATIONS
  • Zero network access (`connect-src 'none'`), zero telemetry, zero analytics, zero cloud servers.
  • Not independently audited.
  • Not affiliated with Google, Microsoft, Authy, 1Password, or Bitwarden.
  • Because your vault stays encrypted on your device with no server, we cannot recover forgotten passwords. Only a Recovery Key or an encrypted backup that you saved earlier can bring your accounts back. Keep offline backups and your services' emergency recovery codes.
  • Source code and reproducible build instructions are available at https://github.com/torag/tick2fa (Privacy: https://github.com/torag/tick2fa/blob/main/PRIVACY.md)
  ```

---

## 2. Permission Justifications (Chrome Web Store Developer Dashboard)

- **`storage`:** Saves the user's AES-256-GCM encrypted TOTP vault, UI preferences and, if the user sets them up, encrypted PIN and Recovery Key records in `chrome.storage.local`, and holds the unlocked session key (and, if the user turns on PIN unlock, that key encrypted with the PIN) strictly in browser memory via `chrome.storage.session`.
- **`activeTab`:** Reads the active tab's hostname only when the popup is opened to prioritize matching 2FA codes, and captures a one-time screenshot of the visible tab only when the user clicks "Select QR Area" (the user then boxes the QR code inside the popup) or "Scan Whole Tab".
- **`clipboardWrite`:** Writes a clicked TOTP code or newly created Recovery Key (or explicitly confirmed export text) to the system clipboard and erases the clipboard after the configured delay while Tick2FA is open, the next time it opens, or via Clear now.
- **`alarms`:** Executes the configurable idle auto-lock, clipboard-clear deadline and undo-snapshot expiry alarms while the Manifest V3 service worker is inactive.
- **No remote code:** Confirmed — `script-src 'self'`, `connect-src 'none'`, all scripts (`lib/jsqr.js`) bundled inside the ZIP.

---

## 3. Store Graphic Assets Required (Use Fake Data Only)

- **Extension Icons (in `dist/unpacked/icons/`):** `16×16`, `32×32`, `48×48`, `128×128` PNGs (do NOT upload mockup spec sheet graphics).
- **Screenshots (`1280×800` or `640×400` JPEG/24-bit PNG, no alpha):** At least 2–4 showing:
  1. Unlocked popup with synthetic accounts (`GitHub — alice@example.com`, RFC secret codes) in Light mode.
  2. Popup in Dark mode / Edit or Add Account modal.
  3. Dedicated `backup.html` tab showing Create Backup / Restore 4-Step Wizard / Google Authenticator multi-batch import preview.
- **Small Promo Tile (optional/recommended):** `440×280` JPEG/24-bit PNG.

---

## 4. Common Web Store Rejection Pitfalls & Mitigations

| Rejection Reason | Status / Mitigation Applied |
|---|---|
| Misleading affiliation ("Google Authenticator Extension") | Named **Tick2FA: Authenticator Codes** with clear non-affiliation disclosure; Google Authenticator mentioned only in compatibility text. |
| Broad/unjustified permissions (`<all_urls>`, `downloads`, `tabs`) | Only `storage`, `activeTab`, `clipboardWrite`, `alarms`; zero host permissions or `content_scripts`. |
| Missing privacy policy or telemetry disclosure | Hosted `PRIVACY.md` link + Store Privacy tab set to zero data collected/sold/transmitted. |
| Inline scripts / remote code / weak CSP | `script-src 'self'; style-src 'self'; object-src 'none'; connect-src 'none'`, verified by `npm run lint`. |
| Unsupported marketing claims ("military-grade", "unhackable") | Avoided; explicitly discloses honest limitations and unaudited status. |

---

## 5. Trademark & Logo Verification Checklist (Manual Pre-Publish)

1. Search **USPTO TESS** (https://tmsearch.uspto.gov/), **EUIPO eSearch**, and **WIPO Global Brand Database** for `Tick2FA` in Class 9 / Class 42 ("security software", "authenticator").
2. Because the original logo concept used an AI-generated image sheet, ship only the clean, freshly authored vector SVG ([icons/logo.svg](icons/logo.svg)) and derived PNG icons (`icons/icon16..128.png`) — never upload the spec sheet's text or mockups.
