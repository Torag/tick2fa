# Contributing to Tick2FA

Thank you for helping improve Tick2FA (`tick2fa`)! Because this is security-sensitive software, please follow these rules when contributing.

## Security First (Strict Requirements)
- **Never paste real TOTP secrets, real `otpauth://` / `otpauth-migration://` URIs, real QR screenshots, or real `.authbackup` files** in issues, PRs, commits, or tests. Use RFC 6238 test secrets (`GEZDGNBVGY3TQOJQ`) and `@example.com` emails only.
- Preserve strict CSP (`script-src 'self'; style-src 'self'; connect-src 'none'; img-src 'self' data:`). Do not add:
  - `.innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`
  - `eval`, `new Function`, inline `style="..."`, `<style>`, `.style.*`, `.cssText`, or inline `on*=` attributes
  - `fetch`, `XMLHttpRequest`, `WebSocket`, `sendBeacon`, or `Math.random()`
  - Any new `manifest.json` permission, host permission, `web_accessible_resources`, or external dependency without explicit maintainer design approval.
- Keep all backup, restore, export, and migration logic strictly isolated to `backup.html` and `src/backup/*`.

## Development Checks
Run all verification commands before opening a pull request:

```bash
npm ci
npm run lint
npm run build
npm test
npm run test:e2e
npm run audit
```

## Review Process
- Changes touching cryptography (`src/crypto.js`, `src/totp.js`), `manifest.json`, `src/background.js`, or `src/backup/` require approval from a code owner listed in `.github/CODEOWNERS`.
- Sign your commits with GPG or SSH keys where possible.
