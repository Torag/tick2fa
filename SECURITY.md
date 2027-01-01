# Security Policy — Tick2FA

Tick2FA (`tick2fa`) protects users' two-factor secrets, so we take security reports seriously. Thank you for helping keep users safe.

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Report privately using either:

1. **GitHub private vulnerability reporting:** click **Report a vulnerability** under this repository's **Security** tab (preferred), or
2. **Email:** `Tick2FA@torag.bd`.

Please include:

- A description of the issue and its impact
- Steps to reproduce or a proof of concept
- Affected Tick2FA version and Chrome/Chromium version
- Any suggested fix

**Never include real 2FA secrets, real `.authbackup` files, or real account data.** Use RFC 6238 test secrets (`12345678901234567890` / `GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ`) and synthetic accounts only.

## What to expect

| Step | Target time |
|---|---|
| Acknowledge your report | Within 3 business days |
| Initial assessment and severity | Within 7 days |
| Fix or mitigation plan | Within 30 days for High/Critical, 90 days for others |
| Public disclosure | After a fix is released, coordinated with you |

These are response targets for a maintainer-run open-source project, not guarantees. We will keep you informed and credit you in release notes unless you prefer to stay anonymous.

## Scope

**In scope**

- Vault encryption, PBKDF2 key derivation, unlock, lock, and session handling
- Backup and restore (`backup.html`), including malformed, tampered, or KDF-downgraded files
- Google Authenticator migration protobuf parsing and `otpauth://` / `.txt` / QR decoding
- Smart Filter host matching, auto-lock, the typed `RESET` confirmation, and fresh re-authentication gates
- Optional PIN unlock: the 5-try limit, PIN data that can be used without the master password reaching `chrome.storage.local`, or a PIN unlock passing a master-password gate
- Optional Recovery Key and password hint: recovery without the key, an unconfirmed key replacing a working one, or a saved hint that gives the password away
- XSS or injection through imported data (issuer, account name) or DOM state
- CSP bypasses, permission abuse, or message spoofing across extension pages
- Secrets leaking to storage, logs, errors, DOM attributes, URLs, clipboard, or the network
- Reproducible build, CI, and supply-chain vulnerabilities in this repository

**Out of scope**

- Attacks requiring local OS malware or full control of the user's device/browser profile
- Weak or lost master/backup passwords and external clipboard-manager history
- Physical access to an unlocked browser or shoulder surfing
- Vulnerabilities in Chromium or third-party websites
- Automated scanner output without a demonstrated impact

## Safe harbor

If you act in good faith, follow this policy, avoid accessing other users' data, and give us reasonable time to remediate before public disclosure, we will not pursue legal action against you and will collaborate to resolve the issue.

## Supported versions

| Version | Supported |
|---|---|
| `1.0.x` | Yes |
| Older releases | No — please update |

## Audit status

Tick2FA is **not independently audited**. Treat it accordingly and always maintain backups and recovery codes. We will update this section if a third-party audit is completed.

## Verifying releases

The release workflow checks the tag's signature against `.github/allowed_signers` on `main`, plus its name, version and branch, and does not publish if a check fails. This depends on GitHub rules limiting who can create `v*` tags. Builds are deterministic for the Node.js version in `.nvmrc`, with published `SHA256SUMS.txt` and CycloneDX SBOM (`sbom.cdx.json`). See **Verify the release** in [README.md](README.md).
