# Cryptography Specification — Tick2FA

Tick2FA (`tick2fa`) uses the built-in browser **Web Crypto API** (`crypto.subtle` and `crypto.getRandomValues`) exclusively, with zero custom cryptographic primitives.

---

## 1. Password Normalization & Key Derivation (`src/crypto.js`)

- **Normalization:** All password inputs (setup, unlock, re-authentication, password change, backup creation, backup restore) use `normalizePassword()`, applying Unicode `NFKC` normalization.
- **New master passwords:** `12`–`256` characters, checked against a small list of common passwords (`src/passwordPolicy.js`). Vaults created earlier with a shorter password still unlock.
- **KDF:** `PBKDF2-HMAC-SHA256`
  - **Minimum / Default Iterations:** `600,000` (`MIN_KDF_ITERATIONS = 600_000`)
  - **Maximum Ceiling:** `5,000,000` (`MAX_KDF_ITERATIONS = 5_000_000`, prevents browser-freeze DoS from crafted backup headers)
  - **Salt:** Fresh `16` cryptographically random bytes per vault initialization, password change, or `.authbackup` creation (`SALT_BYTES = 16`).
- **Derived Cipher Key:** 256-bit `AES-GCM` key.

---

## 2. Vault Storage Envelope (`chrome.storage.local`)

Stored under `vault` (atomically staged via `vaultNext`, verified via decryption, committed, then cleaned):

```json
{
  "version": 2,
  "kind": "authenticator-vault",
  "kdf": {
    "name": "PBKDF2",
    "hash": "SHA-256",
    "iterations": 600000,
    "salt": "<base64 16+ bytes>"
  },
  "cipher": {
    "name": "AES-GCM",
    "iv": "<base64 12 bytes>"
  },
  "ciphertext": "<base64>"
}
```

- **IV:** Fresh random 12-byte IV (`IV_BYTES = 12`) per encryption.
- **AAD Binding:** `buildEnvelopeAad()` serializes `{ version, kind, kdf: { name, hash, iterations, salt } }` and binds it as AES-GCM `additionalData`.
- **Password Verification:** `verifyMasterPassword()` verifies solely by deriving the key from the vault header and attempting AES-GCM decryption — no password or password hash is stored.
- **Legacy v1 Migration:** Pre-AAD v1 vaults decrypt once on unlock (`decryptWithKey`) and automatically re-encrypt into v2 with AAD.

---

## 3. Session & Memory Handling (`src/background.js`, `src/crypto.js`)

- While unlocked, the raw session key stays as a JWK (`sessionKeyJwk`) in `chrome.storage.session` (memory only, `TRUSTED_CONTEXTS`), because Chrome suspends the worker. The worker uses a **non-extractable** `cachedKey`.
- Sensitive byte buffers (`passwordBytes`, `plaintext`, `iv`, `aad`, `ctBytes`, `hmac`, `keyBytes`) are overwritten with `0` via `zeroBytes()`.
- Locking, `chrome.alarms` idle timeout, or password change wipes session state, `recentVerifiedAt`, and any temporary `preRestoreSnapshot`. The snapshot is also deleted after 10 minutes and at browser start when no session exists.

---

## 4. Backup Format (`.authbackup` v1, `src/backup/backupEngine.js`)

Encrypted backups require a dedicated password (min `12` chars, common-password checked, `NFKC` normalized) or a generated 10-word passphrase (`generateRecoveryPassphrase()`: unbiased choice from 256 words, 8 bits per word, 80 bits in total).

```json
{
  "format": "authbackup",
  "v": 1,
  "kdf": {
    "name": "PBKDF2",
    "hash": "SHA-256",
    "iter": 600000,
    "salt": "<base64 16 bytes>"
  },
  "cipher": {
    "name": "AES-256-GCM",
    "iv": "<base64 12 bytes>"
  },
  "ct": "<base64 ciphertext>"
}
```

- **Bounds:** `2 MB` file limit, `1,000` accounts max and `5`–`300` second periods (the same as the vault), KDF iterations strictly `600,000`–`5,000,000`, salt `16`–`64` bytes, IV `12` bytes.
- **Integrity:** Canonical header JSON bound as `additionalData` (`buildAuthBackupAad`), inner SHA-256 account checksum verified via `constantTimeEqual()`, and JSON parsed safely (`DANGEROUS_KEYS` blocked).
- **Generic Error:** Failed decryption/tampering surfaces `"Wrong password or damaged file."`

---

## 5. TOTP Generation (`src/totp.js`)

Implements **RFC 6238** / **RFC 4226** using Web Crypto `HMAC` (`SHA-1`, `SHA-256`, `SHA-512`), 8-byte big-endian counter, dynamic truncation, `6` or `8` digits.

---

## 6. Protection Boundaries

- **Protected:** Offline brute-force resistance bounded by PBKDF2 work factor & password entropy, tamper detection via AES-GCM + AAD, zero outbound network traffic, isolated import/backup context, XSS-safe text rendering.
- **Not Protected:** Device/OS malware, keyloggers, memory dumps while unlocked, clipboard managers retaining copied codes, weak or forgotten passwords, and JavaScript string immutability prior to V8 GC.
