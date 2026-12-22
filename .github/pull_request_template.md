## Summary
<!-- Describe the change and why it is needed. -->

## Security & CSP Checklist
- [ ] Zero `.innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`, or `Math.random()` added.
- [ ] Zero inline styles (`style="..."`, `<style>`, `.style.*`, `.cssText`) or inline HTML event handlers (`on*=`).
- [ ] Zero network requests (`fetch`, `XMLHttpRequest`, `WebSocket`, `sendBeacon`, CDNs) or new `manifest.json` permissions.
- [ ] Backup/export/restore/migration code remains strictly isolated to `backup.html` and `src/backup/*`.
- [ ] All tests/screenshots use synthetic data only (no real secrets, QR codes, personal emails, or `.authbackup` files).
- [ ] Verified locally with `npm run lint`, `npm test`, `npm run test:e2e`, `npm run build`, and `npm run audit`.
