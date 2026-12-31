# Contributing to Tick2FA

Thank you for helping improve Tick2FA (`tick2fa`)! Because this is security-sensitive software, please follow these rules when contributing.

## Try a small change

Start with the [demo account](README.md#try-a-demo-account) in a separate browser profile. If you use the keyboard, a screen reader, a non-Latin script or a larger UI scale, feedback on finding the right account is especially useful.

1. Reproduce the behavior with synthetic labels. Note your browser version, operating system and UI scale.
2. Check [existing issues](https://github.com/Torag/tick2fa/issues). For an ordinary bug, share the steps, expected result and actual result. Report security concerns [privately](SECURITY.md).
3. For a search change, start with `src/popup/accountSearch.js` and run `node --test tests/accountSearch.test.js`. For a keyboard or focus change, add a browser assertion in `tests/e2e.chromium.mjs`.
4. Run `npm run build` and reload the unpacked extension after edits. Check that arrow keys leave codes masked, Escape clears the search, and locking and unlocking removes the previous query.

Use the Node.js version in [`.nvmrc`](.nvmrc). Browser tests use disposable profiles. Set `CHROME_PATH` to a Chromium executable that supports `--load-extension` if automatic detection fails. The clipboard tests write and clear a synthetic code, so save any clipboard contents you need first.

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
